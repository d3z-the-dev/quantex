{-# LANGUAGE DataKinds #-}
{-# LANGUAGE RoleAnnotations #-}
{-# LANGUAGE TypeFamilies #-}
{-# LANGUAGE UndecidableSuperClasses #-}

module Quantex.Internal.KEM (
  KEM (..),
  PublicKey (..),
  SecretKey (..),
  Ciphertext (..),
  SharedSecret (..),
  Seed (..),
  EncapsSeed (..),
  publicKey,
  publicKeyBytes,
  secretKey,
  secretKeyBytes,
  secretKeyFromSeed,
  secretKeyAllocate,
  withSecretKey,
  ciphertext,
  ciphertextBytes,
  seed,
  seedBytes,
  encapsSeed,
  sharedSecretBytes,
  withSharedSecret,
  sharedSecretEq,
  keypairVia,
  encapsVia,
  decapsVia,
) where

import Control.DeepSeq (NFData, force)
import Control.Exception (evaluate)
import Data.ByteString (ByteString)
import Data.ByteString.Internal qualified as Internal
import Data.ByteString.Unsafe qualified as Unsafe
import Data.Kind (Type)
import Data.Proxy (Proxy (Proxy))
import Data.Word (Word8)
import Foreign.Ptr (Ptr, castPtr)
import GHC.TypeLits (KnownNat, Nat)
import Quantex.Error (QuantexError (..), Scheme)
import Quantex.Internal.Bytes (SecretBytes)
import Quantex.Internal.Bytes qualified as Bytes
import Quantex.Internal.MLKEM (Decaps, EncapsDerand, KeypairDerand)
import Quantex.Internal.Validation (check, intVal, keypairWith, redacted, validated)
import Quantex.Random (entropySecret)
import System.IO.Unsafe (unsafePerformIO)

-- The roles are nominal: after 'coerce' to another parameter set, a primitive would
-- read past the end of the value.
type role PublicKey nominal

newtype PublicKey (a :: Type) = PublicKey ByteString
  deriving stock (Eq)
  deriving newtype (NFData)

instance Show (PublicKey a) where
  showsPrec precedence (PublicKey bytes) = redacted precedence "PublicKey" bytes

type role SecretKey nominal

newtype SecretKey (a :: Type) = SecretKey SecretBytes
  deriving newtype (NFData)

type role Ciphertext nominal

newtype Ciphertext (a :: Type) = Ciphertext ByteString
  deriving stock (Eq)
  deriving newtype (NFData)

instance Show (Ciphertext a) where
  showsPrec precedence (Ciphertext bytes) = redacted precedence "Ciphertext" bytes

newtype SharedSecret = SharedSecret SecretBytes
  deriving newtype (NFData)

type role Seed nominal

newtype Seed (a :: Type) = Seed SecretBytes
  deriving newtype (NFData)

type role EncapsSeed nominal

newtype EncapsSeed (a :: Type) = EncapsSeed SecretBytes
  deriving newtype (NFData)

class
  ( KnownNat (PublicSize a)
  , KnownNat (SecretSize a)
  , KnownNat (CiphertextSize a)
  , KnownNat (SharedSecretSize a)
  , KnownNat (SeedSize a)
  , KnownNat (EncapsSeedSize a)
  ) =>
  KEM a
  where
  type PublicSize a :: Nat

  type SecretSize a :: Nat

  type CiphertextSize a :: Nat

  type SharedSecretSize a :: Nat

  type SeedSize a :: Nat

  type EncapsSeedSize a :: Nat

  scheme :: Proxy a -> Scheme

  keypairFrom :: Seed a -> (PublicKey a, SecretKey a)

  encapsFrom :: EncapsSeed a -> PublicKey a -> (Ciphertext a, SharedSecret)

  decaps :: SecretKey a -> Ciphertext a -> SharedSecret

  keypair :: IO (PublicKey a, SecretKey a)
  keypair = do
    coins <- entropySecret (intVal @(SeedSize a))
    evaluate (force (keypairFrom (Seed coins)))

  encaps :: PublicKey a -> IO (Ciphertext a, SharedSecret)
  encaps public = do
    coins <- entropySecret (intVal @(EncapsSeedSize a))
    evaluate (force (encapsFrom (EncapsSeed coins) public))

  -- | Public-key encoding check run on import; no default, so each instance must state one.
  checkPublic :: Proxy a -> ByteString -> Bool

  -- | Secret-key encoding check run on import; no default, so each instance must state one.
  checkSecret :: Proxy a -> ByteString -> Bool

publicKey :: forall a. KEM a => ByteString -> Either QuantexError (PublicKey a)
publicKey bytes = do
  wrapped <-
    validated (intVal @(PublicSize a)) PublicKey (InvalidKeyLength (scheme (Proxy @a))) bytes
  if checkPublic (Proxy @a) bytes
    then Right wrapped
    else Left (InvalidKeyEncoding (scheme (Proxy @a)))

publicKeyBytes :: PublicKey a -> ByteString
publicKeyBytes (PublicKey bytes) = bytes

secretKey :: forall a. KEM a => ByteString -> Either QuantexError (SecretKey a)
secretKey bytes = do
  () <- validated (intVal @(SecretSize a)) (const ()) (InvalidKeyLength (scheme (Proxy @a))) bytes
  if checkSecret (Proxy @a) bytes
    then Right (SecretKey (Bytes.secret bytes))
    else Left (InvalidKeyEncoding (scheme (Proxy @a)))

-- | Unprotected copy; never zeroized. Prefer 'withSecretKey'.
secretKeyBytes :: SecretKey a -> ByteString
secretKeyBytes (SecretKey stored) = Bytes.reveal stored

secretKeyFromSeed :: KEM a => Seed a -> SecretKey a
secretKeyFromSeed = snd . keypairFrom

-- | Borrow the secret key in place, without an unprotected copy.
withSecretKey :: SecretKey a -> (Ptr Word8 -> Int -> IO b) -> IO b
withSecretKey (SecretKey stored) = Bytes.withSecret stored

secretKeyAllocate ::
  forall a. KEM a => (Ptr Word8 -> IO ()) -> IO (Either QuantexError (SecretKey a))
secretKeyAllocate fill = do
  stored <- Bytes.allocate (intVal @(SecretSize a)) fill
  accepted <- Bytes.withSecret stored $ \buffer count -> do
    view <- Unsafe.unsafePackCStringLen (castPtr buffer, count)
    evaluate (checkSecret (Proxy @a) view)
  if accepted
    then pure (Right (SecretKey stored))
    else do
      Bytes.destroy stored
      pure (Left (InvalidKeyEncoding (scheme (Proxy @a))))

ciphertext :: forall a. KEM a => ByteString -> Either QuantexError (Ciphertext a)
ciphertext = validated (intVal @(CiphertextSize a)) Ciphertext (InvalidCiphertextLength (scheme (Proxy @a)))

ciphertextBytes :: Ciphertext a -> ByteString
ciphertextBytes (Ciphertext bytes) = bytes

seed :: forall a. KEM a => ByteString -> Either QuantexError (Seed a)
seed = validated (intVal @(SeedSize a)) (Seed . Bytes.secret) (InvalidSeedLength (scheme (Proxy @a)))

-- | Unprotected copy; never zeroized.
seedBytes :: Seed a -> ByteString
seedBytes (Seed stored) = Bytes.reveal stored

encapsSeed :: forall a. KEM a => ByteString -> Either QuantexError (EncapsSeed a)
encapsSeed =
  validated
    (intVal @(EncapsSeedSize a))
    (EncapsSeed . Bytes.secret)
    (InvalidSeedLength (scheme (Proxy @a)))

-- | Unprotected copy; never zeroized. Prefer 'withSharedSecret' or 'sharedSecretEq'.
sharedSecretBytes :: SharedSecret -> ByteString
sharedSecretBytes (SharedSecret stored) = Bytes.reveal stored

-- | Borrow the shared secret in place, without an unprotected copy.
withSharedSecret :: SharedSecret -> (Ptr Word8 -> Int -> IO a) -> IO a
withSharedSecret (SharedSecret stored) = Bytes.withSecret stored

-- | Constant-time comparison.
sharedSecretEq :: SharedSecret -> SharedSecret -> Bool
sharedSecretEq (SharedSecret left) (SharedSecret right) = Bytes.constEq left right

keypairVia :: forall a. KEM a => KeypairDerand -> Seed a -> (PublicKey a, SecretKey a)
keypairVia raw (Seed coins) = unsafePerformIO $ do
  (public, stored) <- keypairWith (intVal @(PublicSize a)) (intVal @(SecretSize a)) coins raw
  pure (PublicKey public, SecretKey stored)
{-# NOINLINE keypairVia #-}

encapsVia ::
  forall a. KEM a => EncapsDerand -> EncapsSeed a -> PublicKey a -> (Ciphertext a, SharedSecret)
encapsVia raw (EncapsSeed coins) (PublicKey public) = unsafePerformIO $
  Bytes.withSecret coins $ \coinsBuffer _ ->
    Unsafe.unsafeUseAsCString public $ \publicBuffer -> do
      shared <- Bytes.reserve (intVal @(SharedSecretSize a))
      encapsulated <- Internal.create (intVal @(CiphertextSize a)) $ \ciphertextBuffer ->
        Bytes.withSecret shared $ \sharedBuffer _ ->
          raw ciphertextBuffer sharedBuffer (castPtr publicBuffer) coinsBuffer >>= check
      pure (Ciphertext encapsulated, SharedSecret shared)
{-# NOINLINE encapsVia #-}

decapsVia :: forall a. KEM a => Decaps -> SecretKey a -> Ciphertext a -> SharedSecret
decapsVia raw (SecretKey stored) (Ciphertext encapsulated) = unsafePerformIO $
  Bytes.withSecret stored $ \secretBuffer _ ->
    Unsafe.unsafeUseAsCString encapsulated $ \ciphertextBuffer -> do
      shared <- Bytes.reserve (intVal @(SharedSecretSize a))
      Bytes.withSecret shared $ \sharedBuffer _ ->
        raw sharedBuffer (castPtr ciphertextBuffer) secretBuffer >>= check
      pure (SharedSecret shared)
{-# NOINLINE decapsVia #-}
