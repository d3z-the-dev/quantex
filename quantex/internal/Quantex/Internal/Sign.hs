{-# LANGUAGE DataKinds #-}
{-# LANGUAGE RoleAnnotations #-}
{-# LANGUAGE TypeFamilies #-}
{-# LANGUAGE UndecidableSuperClasses #-}

module Quantex.Internal.Sign (
  DSA (..),
  PublicKey (..),
  SecretKey (..),
  Signature (..),
  Seed (..),
  SignSeed (..),
  Context (..),
  Mu (..),
  publicKey,
  publicKeyBytes,
  secretKey,
  secretKeyBytes,
  secretKeyAllocate,
  withSecretKey,
  signature,
  signatureBytes,
  seed,
  seedBytes,
  signSeed,
  context,
  contextEmpty,
  contextBytes,
  mu,
  muBytes,
  muOf,
  muOfMessage,
  muOfDigest,
  zeroSignSeed,
  hedged,
  keypairVia,
  signVia,
  signDigestVia,
  verifyVia,
  verifyDigestVia,
  signMuVia,
  verifyMuVia,
  slhKeypairVia,
  slhVerifyCore,
  slhSignVia,
  slhSignDeterministicVia,
  slhSignDigestVia,
  slhSignDigestDeterministicVia,
  slhVerifyVia,
  slhVerifyDigestVia,
) where

import Control.DeepSeq (NFData, force)
import Control.Exception (evaluate)
import Control.Monad (unless)
import Data.ByteString (ByteString)
import Data.ByteString qualified as ByteString
import Data.ByteString.Internal qualified as Internal
import Data.ByteString.Unsafe qualified as Unsafe
import Data.Kind (Type)
import Data.Proxy (Proxy (Proxy))
import Data.Word (Word8)
import Foreign.C.Types (CInt (..), CSize (..))
import Foreign.Ptr (Ptr, castPtr, nullPtr, plusPtr)
import GHC.TypeLits (KnownNat, Nat)
import Quantex.Error (QuantexError (..), Scheme)
import Quantex.Internal.Bytes (SecretBytes)
import Quantex.Internal.Bytes qualified as Bytes
import Quantex.Internal.Impossible (impossible)
import Quantex.Internal.MLDSA (KeypairSeeded, SignInternal, VerifyInternal)
import Quantex.Internal.MLDSA qualified as MLDSA
import Quantex.Internal.Prehash (
  Digest,
  PrehashAlgorithm,
  digestAlgorithm,
  digestBytes,
  oid,
  prehash,
  prehashDomain,
  pureDomain,
 )
import Quantex.Internal.SLHDSA (SlhParam)
import Quantex.Internal.SLHDSA qualified as SLHDSA
import Quantex.Internal.Validation (
  check,
  intVal,
  keypairWith,
  redacted,
  slhdsaFailureMessage,
  validated,
  verifyStatusMessage,
 )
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

type role Signature nominal

newtype Signature (a :: Type) = Signature ByteString
  deriving stock (Eq)
  deriving newtype (NFData)

instance Show (Signature a) where
  showsPrec precedence (Signature bytes) = redacted precedence "Signature" bytes

type role Seed nominal

newtype Seed (a :: Type) = Seed SecretBytes
  deriving newtype (NFData)

type role SignSeed nominal

newtype SignSeed (a :: Type) = SignSeed SecretBytes
  deriving newtype (NFData)

newtype Context = Context ByteString
  deriving stock (Eq)
  deriving newtype (NFData)

instance Show Context where
  showsPrec precedence (Context bytes) = redacted precedence "Context" bytes

type role Mu nominal

-- | The FIPS 204 message representative @mu = H(tr || M')@, which the external-mu
-- interface (section 6.2) signs. It holds no secret material.
newtype Mu (a :: Type) = Mu ByteString
  deriving stock (Eq)
  deriving newtype (NFData)

instance Show (Mu a) where
  showsPrec precedence (Mu bytes) = redacted precedence "Mu" bytes

class
  ( KnownNat (PublicSize a)
  , KnownNat (SecretSize a)
  , KnownNat (SignatureSize a)
  , KnownNat (SeedSize a)
  , KnownNat (SignSeedSize a)
  ) =>
  DSA a
  where
  type PublicSize a :: Nat

  type SecretSize a :: Nat

  type SignatureSize a :: Nat

  type SeedSize a :: Nat

  type SignSeedSize a :: Nat

  scheme :: Proxy a -> Scheme

  keypairFrom :: Seed a -> (PublicKey a, SecretKey a)

  signFrom :: SignSeed a -> SecretKey a -> Context -> ByteString -> Signature a

  verify :: PublicKey a -> Context -> ByteString -> Signature a -> Either QuantexError ()

  keypair :: IO (PublicKey a, SecretKey a)
  keypair = do
    coins <- entropySecret (intVal @(SeedSize a))
    evaluate (force (keypairFrom (Seed coins)))

  sign :: SecretKey a -> Context -> ByteString -> IO (Signature a)
  sign secret signContext message =
    hedged (\coins -> signFrom coins secret signContext message)

  -- | Deterministic signing: the signature depends only on key, context and
  -- message. ML-DSA fixes @rnd@ to zeros (FIPS 204 section 3.4), SLH-DSA fixes
  -- @opt_rand@ to @PK.seed@ (FIPS 205 section 9.2).
  signDeterministic :: SecretKey a -> Context -> ByteString -> Signature a
  signDeterministic = signFrom zeroSignSeed

  signDigestFrom :: SignSeed a -> SecretKey a -> Context -> Digest -> Signature a

  verifyDigest :: PublicKey a -> Context -> Digest -> Signature a -> Either QuantexError ()

  signDigest :: SecretKey a -> Context -> Digest -> IO (Signature a)
  signDigest secret signContext dgst =
    hedged (\coins -> signDigestFrom coins secret signContext dgst)

  -- | Prehashed counterpart of 'signDeterministic'.
  signDigestDeterministic :: SecretKey a -> Context -> Digest -> Signature a
  signDigestDeterministic = signDigestFrom zeroSignSeed

  signPrehashed :: SecretKey a -> Context -> PrehashAlgorithm -> ByteString -> IO (Signature a)
  signPrehashed secret signContext algorithm message =
    signDigest secret signContext (prehash algorithm message)

  verifyPrehashed ::
    PublicKey a -> Context -> PrehashAlgorithm -> ByteString -> Signature a -> Either QuantexError ()
  verifyPrehashed public signContext algorithm message =
    verifyDigest public signContext (prehash algorithm message)

  checkPublic :: Proxy a -> ByteString -> Bool
  checkPublic _ _ = True

  checkSecret :: Proxy a -> ByteString -> Bool
  checkSecret _ _ = True

publicKey :: forall a. DSA a => ByteString -> Either QuantexError (PublicKey a)
publicKey bytes = do
  wrapped <-
    validated (intVal @(PublicSize a)) PublicKey (InvalidKeyLength (scheme (Proxy @a))) bytes
  if checkPublic (Proxy @a) bytes
    then Right wrapped
    else Left (InvalidKeyEncoding (scheme (Proxy @a)))

publicKeyBytes :: PublicKey a -> ByteString
publicKeyBytes (PublicKey bytes) = bytes

secretKey :: forall a. DSA a => ByteString -> Either QuantexError (SecretKey a)
secretKey bytes = do
  () <- validated (intVal @(SecretSize a)) (const ()) (InvalidKeyLength (scheme (Proxy @a))) bytes
  if checkSecret (Proxy @a) bytes
    then Right (SecretKey (Bytes.secret bytes))
    else Left (InvalidKeyEncoding (scheme (Proxy @a)))

-- | Unprotected copy; never zeroized. Prefer 'withSecretKey'.
secretKeyBytes :: SecretKey a -> ByteString
secretKeyBytes (SecretKey stored) = Bytes.reveal stored

-- | Borrow the secret key in place, without an unprotected copy.
withSecretKey :: SecretKey a -> (Ptr Word8 -> Int -> IO b) -> IO b
withSecretKey (SecretKey stored) = Bytes.withSecret stored

secretKeyAllocate ::
  forall a. DSA a => (Ptr Word8 -> IO ()) -> IO (Either QuantexError (SecretKey a))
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

signature :: forall a. DSA a => ByteString -> Either QuantexError (Signature a)
signature =
  validated (intVal @(SignatureSize a)) Signature (InvalidSignatureLength (scheme (Proxy @a)))

signatureBytes :: Signature a -> ByteString
signatureBytes (Signature bytes) = bytes

seed :: forall a. DSA a => ByteString -> Either QuantexError (Seed a)
seed = validated (intVal @(SeedSize a)) (Seed . Bytes.secret) (InvalidSeedLength (scheme (Proxy @a)))

-- | Unprotected copy; never zeroized.
seedBytes :: Seed a -> ByteString
seedBytes (Seed stored) = Bytes.reveal stored

signSeed :: forall a. DSA a => ByteString -> Either QuantexError (SignSeed a)
signSeed =
  validated
    (intVal @(SignSeedSize a))
    (SignSeed . Bytes.secret)
    (InvalidSeedLength (scheme (Proxy @a)))

zeroSignSeed :: forall a. DSA a => SignSeed a
zeroSignSeed = SignSeed (Bytes.secret (ByteString.replicate (intVal @(SignSeedSize a)) 0))

contextLimit :: Int
contextLimit = 255

context :: ByteString -> Either QuantexError Context
context bytes
  | ByteString.length bytes <= contextLimit = Right (Context bytes)
  | otherwise = Left (ContextTooLong (ByteString.length bytes))

contextEmpty :: Context
contextEmpty = Context ByteString.empty

contextBytes :: Context -> ByteString
contextBytes (Context bytes) = bytes

mu :: ByteString -> Either QuantexError (Mu a)
mu = validated MLDSA.muBytes Mu InvalidMuLength

muBytes :: Mu a -> ByteString
muBytes (Mu bytes) = bytes

muOf :: PublicKey a -> [ByteString] -> Mu a
muOf (PublicKey public) = Mu . MLDSA.mu public

muOfMessage :: PublicKey a -> Context -> ByteString -> Mu a
muOfMessage public signContext message =
  muOf public [domainPrefix pureDomain signContext, message]

muOfDigest :: PublicKey a -> Context -> Digest -> Mu a
muOfDigest public signContext dgst =
  muOf public [domainPrefix prehashDomain signContext, representative dgst]

hedged :: forall a b. (DSA a, NFData b) => (SignSeed a -> b) -> IO b
hedged run = do
  coins <- entropySecret (intVal @(SignSeedSize a))
  evaluate (force (run (SignSeed coins)))

keypairVia :: forall a. DSA a => KeypairSeeded -> Seed a -> (PublicKey a, SecretKey a)
keypairVia raw (Seed coins) = unsafePerformIO $ do
  (public, stored) <- keypairWith (intVal @(PublicSize a)) (intVal @(SecretSize a)) coins raw
  pure (PublicKey public, SecretKey stored)
{-# NOINLINE keypairVia #-}

domainPrefix :: Word8 -> Context -> ByteString
domainPrefix domain (Context ctx) =
  ByteString.concat
    [ ByteString.singleton domain
    , ByteString.singleton (fromIntegral (ByteString.length ctx))
    , ctx
    ]

representative :: Digest -> ByteString
representative dgst = oid (digestAlgorithm dgst) <> digestBytes dgst

-- The input of the mldsa-native internal API: M' as a prefix and a message, or mu.
data Input = Formatted ByteString ByteString | Precomputed ByteString

formatted :: Word8 -> Context -> ByteString -> Input
formatted domain signContext = Formatted (domainPrefix domain signContext)

-- The @externalmu@, @pre@ and @m@ arguments of that API.
arguments :: Input -> (CInt, ByteString, ByteString)
arguments (Formatted prefix message) = (0, prefix, message)
arguments (Precomputed bytes) = (1, ByteString.empty, bytes)

signWith :: forall a. DSA a => SignInternal -> Input -> SignSeed a -> SecretKey a -> Signature a
signWith raw input (SignSeed coins) (SecretKey stored) = unsafePerformIO $
  Bytes.withSecret coins $ \coinsBuffer _ ->
    Bytes.withSecret stored $ \secretBuffer _ ->
      Unsafe.unsafeUseAsCStringLen message $ \(messageBuffer, messageLength) ->
        Unsafe.unsafeUseAsCStringLen prefix $ \(prefixBuffer, prefixLength) ->
          fmap Signature . Internal.create (intVal @(SignatureSize a)) $ \signatureBuffer ->
            raw
              signatureBuffer
              (castPtr messageBuffer)
              (fromIntegral messageLength)
              (castPtr prefixBuffer)
              (fromIntegral prefixLength)
              coinsBuffer
              secretBuffer
              flag
              >>= check
  where
    (flag, prefix, message) = arguments input
{-# NOINLINE signWith #-}

signVia ::
  DSA a => SignInternal -> SignSeed a -> SecretKey a -> Context -> ByteString -> Signature a
signVia raw coins secret signContext message =
  signWith raw (formatted pureDomain signContext message) coins secret

signDigestVia ::
  DSA a => SignInternal -> SignSeed a -> SecretKey a -> Context -> Digest -> Signature a
signDigestVia raw coins secret signContext dgst =
  signWith raw (formatted prehashDomain signContext (representative dgst)) coins secret

signMuVia :: DSA a => SignInternal -> SignSeed a -> SecretKey a -> Mu a -> Signature a
signMuVia raw coins secret (Mu bytes) = signWith raw (Precomputed bytes) coins secret

mldsaSuccess :: CInt
mldsaSuccess = 0

-- MLD_ERR_INVALID_SIGNATURE. With inputs of validated length and the default
-- allocator, @verify_internal@ has no other failure status.
mldsaFail :: CInt
mldsaFail = -6

slhdsaSuccess :: CInt
slhdsaSuccess = 1

slhdsaFail :: CInt
slhdsaFail = 0

verdict :: CInt -> CInt -> CInt -> Either QuantexError ()
verdict success failure status
  | status == success = Right ()
  | status == failure = Left VerifyFailure
  | otherwise = impossible verifyStatusMessage

verifyWith :: VerifyInternal -> Input -> PublicKey a -> Signature a -> Either QuantexError ()
verifyWith raw input (PublicKey public) (Signature signed) = unsafePerformIO $
  Unsafe.unsafeUseAsCString signed $ \signatureBuffer ->
    Unsafe.unsafeUseAsCString public $ \publicBuffer ->
      Unsafe.unsafeUseAsCStringLen message $ \(messageBuffer, messageLength) ->
        Unsafe.unsafeUseAsCStringLen prefix $ \(prefixBuffer, prefixLength) ->
          verdict mldsaSuccess mldsaFail
            <$> raw
              (castPtr signatureBuffer)
              (castPtr messageBuffer)
              (fromIntegral messageLength)
              (castPtr prefixBuffer)
              (fromIntegral prefixLength)
              (castPtr publicBuffer)
              flag
  where
    (flag, prefix, message) = arguments input
{-# NOINLINE verifyWith #-}

verifyVia ::
  VerifyInternal -> PublicKey a -> Context -> ByteString -> Signature a -> Either QuantexError ()
verifyVia raw public signContext message =
  verifyWith raw (formatted pureDomain signContext message) public

verifyDigestVia ::
  VerifyInternal -> PublicKey a -> Context -> Digest -> Signature a -> Either QuantexError ()
verifyDigestVia raw public signContext dgst =
  verifyWith raw (formatted prehashDomain signContext (representative dgst)) public

verifyMuVia :: VerifyInternal -> PublicKey a -> Mu a -> Signature a -> Either QuantexError ()
verifyMuVia raw public (Mu bytes) = verifyWith raw (Precomputed bytes) public

slhKeypairVia :: forall a. DSA a => Ptr SlhParam -> Seed a -> (PublicKey a, SecretKey a)
slhKeypairVia prm (Seed coins) = unsafePerformIO $
  Bytes.withSecret coins $ \coinsBuffer _ -> do
    -- Every SLH-DSA seed is sk.seed || sk.prf || pk.seed: three n-byte parts,
    -- so the division is exact.
    let n = intVal @(SeedSize a) `div` 3
    stored <- Bytes.reserve (intVal @(SecretSize a))
    public <- Internal.create (intVal @(PublicSize a)) $ \publicBuffer ->
      Bytes.withSecret stored $ \secretBuffer _ ->
        SLHDSA.keygen
          secretBuffer
          publicBuffer
          coinsBuffer
          (coinsBuffer `plusPtr` n)
          (coinsBuffer `plusPtr` (2 * n))
          prm
          >>= check
    pure (PublicKey public, SecretKey stored)
{-# NOINLINE slhKeypairVia #-}

slhRepresentative :: Context -> Digest -> ByteString
slhRepresentative signContext dgst =
  domainPrefix prehashDomain signContext <> representative dgst

slhSignCore ::
  forall a.
  DSA a =>
  SecretKey a ->
  ByteString ->
  (Ptr Word8 -> Ptr Word8 -> CSize -> Ptr Word8 -> IO CSize) ->
  IO (Signature a)
slhSignCore (SecretKey stored) input raw =
  Bytes.withSecret stored $ \secretBuffer _ ->
    Unsafe.unsafeUseAsCStringLen input $ \(inputBuffer, inputLength) -> do
      signed <- Internal.create (intVal @(SignatureSize a)) $ \signatureBuffer -> do
        written <-
          raw
            signatureBuffer
            (castPtr inputBuffer)
            (fromIntegral inputLength)
            secretBuffer
        unless
          (fromIntegral written == intVal @(SignatureSize a))
          (impossible slhdsaFailureMessage)
      pure (Signature signed)

slhSignWith ::
  forall a.
  DSA a =>
  Ptr SlhParam ->
  Ptr Word8 ->
  SecretKey a ->
  Context ->
  ByteString ->
  IO (Signature a)
slhSignWith prm randomness secret (Context ctx) message =
  Unsafe.unsafeUseAsCStringLen ctx $ \(ctxBuffer, ctxLength) ->
    slhSignCore secret message $ \signatureBuffer messageBuffer messageLength secretBuffer ->
      SLHDSA.sign
        signatureBuffer
        messageBuffer
        messageLength
        (castPtr ctxBuffer)
        (fromIntegral ctxLength)
        secretBuffer
        randomness
        prm

slhSignVia ::
  DSA a => Ptr SlhParam -> SignSeed a -> SecretKey a -> Context -> ByteString -> Signature a
slhSignVia prm (SignSeed coins) secret signContext message = unsafePerformIO $
  Bytes.withSecret coins $ \coinsBuffer _ ->
    slhSignWith prm coinsBuffer secret signContext message
{-# NOINLINE slhSignVia #-}

slhSignDeterministicVia ::
  DSA a => Ptr SlhParam -> SecretKey a -> Context -> ByteString -> Signature a
slhSignDeterministicVia prm secret signContext message =
  unsafePerformIO (slhSignWith prm nullPtr secret signContext message)
{-# NOINLINE slhSignDeterministicVia #-}

slhSignDigestWith ::
  forall a. DSA a => Ptr SlhParam -> Ptr Word8 -> SecretKey a -> Context -> Digest -> IO (Signature a)
slhSignDigestWith prm randomness secret signContext dgst =
  slhSignCore secret (slhRepresentative signContext dgst) $
    \signatureBuffer messageBuffer messageLength secretBuffer ->
      SLHDSA.signInternal
        signatureBuffer
        messageBuffer
        messageLength
        secretBuffer
        randomness
        prm

slhSignDigestVia ::
  DSA a => Ptr SlhParam -> SignSeed a -> SecretKey a -> Context -> Digest -> Signature a
slhSignDigestVia prm (SignSeed coins) secret signContext dgst = unsafePerformIO $
  Bytes.withSecret coins $ \coinsBuffer _ ->
    slhSignDigestWith prm coinsBuffer secret signContext dgst
{-# NOINLINE slhSignDigestVia #-}

slhSignDigestDeterministicVia ::
  DSA a => Ptr SlhParam -> SecretKey a -> Context -> Digest -> Signature a
slhSignDigestDeterministicVia prm secret signContext dgst =
  unsafePerformIO (slhSignDigestWith prm nullPtr secret signContext dgst)
{-# NOINLINE slhSignDigestDeterministicVia #-}

slhVerifyCore ::
  PublicKey a ->
  ByteString ->
  Signature a ->
  (Ptr Word8 -> CSize -> Ptr Word8 -> CSize -> Ptr Word8 -> IO CInt) ->
  IO (Either QuantexError ())
slhVerifyCore (PublicKey public) input (Signature signed) raw =
  Unsafe.unsafeUseAsCStringLen input $ \(inputBuffer, inputLength) ->
    Unsafe.unsafeUseAsCStringLen signed $ \(signatureBuffer, signatureLength) ->
      Unsafe.unsafeUseAsCString public $ \publicBuffer -> do
        status <-
          raw
            (castPtr inputBuffer)
            (fromIntegral inputLength)
            (castPtr signatureBuffer)
            (fromIntegral signatureLength)
            (castPtr publicBuffer)
        pure (verdict slhdsaSuccess slhdsaFail status)

slhVerifyVia ::
  Ptr SlhParam -> PublicKey a -> Context -> ByteString -> Signature a -> Either QuantexError ()
slhVerifyVia prm public (Context ctx) message signed = unsafePerformIO $
  Unsafe.unsafeUseAsCStringLen ctx $ \(ctxBuffer, ctxLength) ->
    slhVerifyCore public message signed $
      \messageBuffer messageLength signatureBuffer signatureLength publicBuffer ->
        SLHDSA.verify
          messageBuffer
          messageLength
          signatureBuffer
          signatureLength
          (castPtr ctxBuffer)
          (fromIntegral ctxLength)
          publicBuffer
          prm
{-# NOINLINE slhVerifyVia #-}

slhVerifyDigestVia ::
  Ptr SlhParam -> PublicKey a -> Context -> Digest -> Signature a -> Either QuantexError ()
slhVerifyDigestVia prm public signContext dgst signed = unsafePerformIO $
  slhVerifyCore public (slhRepresentative signContext dgst) signed $
    \messageBuffer messageLength signatureBuffer signatureLength publicBuffer ->
      SLHDSA.verifyInternal
        messageBuffer
        messageLength
        signatureBuffer
        signatureLength
        publicBuffer
        prm
{-# NOINLINE slhVerifyDigestVia #-}
