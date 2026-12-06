{-# LANGUAGE DataKinds #-}
{-# LANGUAGE TypeFamilies #-}

module Quantex.Sign.MLDSA (
  MLDSA44,
  MLDSA65,
  MLDSA87,
  MLDSA (messageMu, digestMu),
  Mu,
  mu,
  muBytes,
  signMuFrom,
  signMu,
  signMuDeterministic,
  verifyMu,
) where

import Data.ByteString (ByteString)
import Data.Proxy (Proxy (Proxy))
import Quantex.Error (QuantexError)
import Quantex.Internal.MLDSA (SignInternal, VerifyInternal)
import Quantex.Internal.MLDSA qualified as Foreign
import Quantex.Internal.Prehash (Digest)
import Quantex.Internal.Sign (
  Context,
  DSA (..),
  Mu,
  PublicKey,
  SecretKey,
  SignSeed,
  Signature,
  hedged,
  keypairVia,
  mu,
  muBytes,
  muOfDigest,
  muOfMessage,
  signDigestVia,
  signMuVia,
  signVia,
  verifyDigestVia,
  verifyMuVia,
  verifyVia,
  zeroSignSeed,
 )
import Quantex.Scheme (Scheme (MLDSA))
import Quantex.Scheme.MLDSA qualified as MLDSA

data MLDSA44

data MLDSA65

data MLDSA87

-- | The parameter sets that have the external-mu interface of FIPS 204 section 6.2.
class DSA a => MLDSA a where
  signer :: Proxy a -> SignInternal
  verifier :: Proxy a -> VerifyInternal

  -- | Computes @mu@ for a message under a public key and a context. 'sign' derives
  -- the same value and signs it.
  messageMu :: PublicKey a -> Context -> ByteString -> Mu a
  messageMu = muOfMessage

  -- | Computes @mu@ for a prehashed message (HashML-DSA).
  digestMu :: PublicKey a -> Context -> Digest -> Mu a
  digestMu = muOfDigest

signMuFrom :: forall a. MLDSA a => SignSeed a -> SecretKey a -> Mu a -> Signature a
signMuFrom = signMuVia (signer (Proxy @a))

signMu :: MLDSA a => SecretKey a -> Mu a -> IO (Signature a)
signMu secret representative = hedged (\coins -> signMuFrom coins secret representative)

signMuDeterministic :: forall a. MLDSA a => SecretKey a -> Mu a -> Signature a
signMuDeterministic = signMuFrom zeroSignSeed

-- | Verifies a signature against @mu@. It accepts a signature that 'sign' made over
-- the message of this @mu@, and 'verify' accepts a signature that 'signMu' made.
verifyMu :: forall a. MLDSA a => PublicKey a -> Mu a -> Signature a -> Either QuantexError ()
verifyMu = verifyMuVia (verifier (Proxy @a))

instance DSA MLDSA44 where
  type PublicSize MLDSA44 = 1312
  type SecretSize MLDSA44 = 2560
  type SignatureSize MLDSA44 = 2420
  type SeedSize MLDSA44 = 32
  type SignSeedSize MLDSA44 = 32
  scheme _ = MLDSA MLDSA.MLDSA44
  keypairFrom = keypairVia Foreign.keypair44
  signFrom = signVia Foreign.sign44
  verify = verifyVia Foreign.verifyInternal44
  signDigestFrom = signDigestVia Foreign.sign44
  verifyDigest = verifyDigestVia Foreign.verifyInternal44
  checkSecret _ = Foreign.etaBounded 4 4 2

instance MLDSA MLDSA44 where
  signer _ = Foreign.sign44
  verifier _ = Foreign.verifyInternal44

instance DSA MLDSA65 where
  type PublicSize MLDSA65 = 1952
  type SecretSize MLDSA65 = 4032
  type SignatureSize MLDSA65 = 3309
  type SeedSize MLDSA65 = 32
  type SignSeedSize MLDSA65 = 32
  scheme _ = MLDSA MLDSA.MLDSA65
  keypairFrom = keypairVia Foreign.keypair65
  signFrom = signVia Foreign.sign65
  verify = verifyVia Foreign.verifyInternal65
  signDigestFrom = signDigestVia Foreign.sign65
  verifyDigest = verifyDigestVia Foreign.verifyInternal65
  checkSecret _ = Foreign.etaBounded 5 6 4

instance MLDSA MLDSA65 where
  signer _ = Foreign.sign65
  verifier _ = Foreign.verifyInternal65

instance DSA MLDSA87 where
  type PublicSize MLDSA87 = 2592
  type SecretSize MLDSA87 = 4896
  type SignatureSize MLDSA87 = 4627
  type SeedSize MLDSA87 = 32
  type SignSeedSize MLDSA87 = 32
  scheme _ = MLDSA MLDSA.MLDSA87
  keypairFrom = keypairVia Foreign.keypair87
  signFrom = signVia Foreign.sign87
  verify = verifyVia Foreign.verifyInternal87
  signDigestFrom = signDigestVia Foreign.sign87
  verifyDigest = verifyDigestVia Foreign.verifyInternal87
  checkSecret _ = Foreign.etaBounded 7 8 2

instance MLDSA MLDSA87 where
  signer _ = Foreign.sign87
  verifier _ = Foreign.verifyInternal87
