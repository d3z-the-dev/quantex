{-# LANGUAGE DataKinds #-}
{-# LANGUAGE TypeFamilies #-}

module Quantex.Sign.SLHDSA (
  SLHDSA_SHA2_128s,
  SLHDSA_SHAKE_128s,
  SLHDSA_SHA2_128f,
  SLHDSA_SHAKE_128f,
  SLHDSA_SHA2_192s,
  SLHDSA_SHAKE_192s,
  SLHDSA_SHA2_192f,
  SLHDSA_SHAKE_192f,
  SLHDSA_SHA2_256s,
  SLHDSA_SHAKE_256s,
  SLHDSA_SHA2_256f,
  SLHDSA_SHAKE_256f,
) where

import Quantex.Internal.SLHDSA qualified as Foreign
import Quantex.Internal.Sign (
  DSA (..),
  slhKeypairVia,
  slhSignDeterministicVia,
  slhSignDigestDeterministicVia,
  slhSignDigestVia,
  slhSignVia,
  slhVerifyDigestVia,
  slhVerifyVia,
 )
import Quantex.Scheme (Scheme (SLHDSA))
import Quantex.Scheme.SLHDSA qualified as SLHDSA

data SLHDSA_SHA2_128s

data SLHDSA_SHAKE_128s

data SLHDSA_SHA2_128f

data SLHDSA_SHAKE_128f

data SLHDSA_SHA2_192s

data SLHDSA_SHAKE_192s

data SLHDSA_SHA2_192f

data SLHDSA_SHAKE_192f

data SLHDSA_SHA2_256s

data SLHDSA_SHAKE_256s

data SLHDSA_SHA2_256f

data SLHDSA_SHAKE_256f

instance DSA SLHDSA_SHA2_128s where
  type PublicSize SLHDSA_SHA2_128s = 32
  type SecretSize SLHDSA_SHA2_128s = 64
  type SignatureSize SLHDSA_SHA2_128s = 7856
  type SeedSize SLHDSA_SHA2_128s = 48
  type SignSeedSize SLHDSA_SHA2_128s = 16
  scheme _ = SLHDSA SLHDSA.SHA2_128s
  keypairFrom = slhKeypairVia Foreign.sha2_128s
  signFrom = slhSignVia Foreign.sha2_128s
  signDeterministic = slhSignDeterministicVia Foreign.sha2_128s
  verify = slhVerifyVia Foreign.sha2_128s
  signDigestFrom = slhSignDigestVia Foreign.sha2_128s
  signDigestDeterministic = slhSignDigestDeterministicVia Foreign.sha2_128s
  verifyDigest = slhVerifyDigestVia Foreign.sha2_128s

instance DSA SLHDSA_SHAKE_128s where
  type PublicSize SLHDSA_SHAKE_128s = 32
  type SecretSize SLHDSA_SHAKE_128s = 64
  type SignatureSize SLHDSA_SHAKE_128s = 7856
  type SeedSize SLHDSA_SHAKE_128s = 48
  type SignSeedSize SLHDSA_SHAKE_128s = 16
  scheme _ = SLHDSA SLHDSA.SHAKE_128s
  keypairFrom = slhKeypairVia Foreign.shake_128s
  signFrom = slhSignVia Foreign.shake_128s
  signDeterministic = slhSignDeterministicVia Foreign.shake_128s
  verify = slhVerifyVia Foreign.shake_128s
  signDigestFrom = slhSignDigestVia Foreign.shake_128s
  signDigestDeterministic = slhSignDigestDeterministicVia Foreign.shake_128s
  verifyDigest = slhVerifyDigestVia Foreign.shake_128s

instance DSA SLHDSA_SHA2_128f where
  type PublicSize SLHDSA_SHA2_128f = 32
  type SecretSize SLHDSA_SHA2_128f = 64
  type SignatureSize SLHDSA_SHA2_128f = 17088
  type SeedSize SLHDSA_SHA2_128f = 48
  type SignSeedSize SLHDSA_SHA2_128f = 16
  scheme _ = SLHDSA SLHDSA.SHA2_128f
  keypairFrom = slhKeypairVia Foreign.sha2_128f
  signFrom = slhSignVia Foreign.sha2_128f
  signDeterministic = slhSignDeterministicVia Foreign.sha2_128f
  verify = slhVerifyVia Foreign.sha2_128f
  signDigestFrom = slhSignDigestVia Foreign.sha2_128f
  signDigestDeterministic = slhSignDigestDeterministicVia Foreign.sha2_128f
  verifyDigest = slhVerifyDigestVia Foreign.sha2_128f

instance DSA SLHDSA_SHAKE_128f where
  type PublicSize SLHDSA_SHAKE_128f = 32
  type SecretSize SLHDSA_SHAKE_128f = 64
  type SignatureSize SLHDSA_SHAKE_128f = 17088
  type SeedSize SLHDSA_SHAKE_128f = 48
  type SignSeedSize SLHDSA_SHAKE_128f = 16
  scheme _ = SLHDSA SLHDSA.SHAKE_128f
  keypairFrom = slhKeypairVia Foreign.shake_128f
  signFrom = slhSignVia Foreign.shake_128f
  signDeterministic = slhSignDeterministicVia Foreign.shake_128f
  verify = slhVerifyVia Foreign.shake_128f
  signDigestFrom = slhSignDigestVia Foreign.shake_128f
  signDigestDeterministic = slhSignDigestDeterministicVia Foreign.shake_128f
  verifyDigest = slhVerifyDigestVia Foreign.shake_128f

instance DSA SLHDSA_SHA2_192s where
  type PublicSize SLHDSA_SHA2_192s = 48
  type SecretSize SLHDSA_SHA2_192s = 96
  type SignatureSize SLHDSA_SHA2_192s = 16224
  type SeedSize SLHDSA_SHA2_192s = 72
  type SignSeedSize SLHDSA_SHA2_192s = 24
  scheme _ = SLHDSA SLHDSA.SHA2_192s
  keypairFrom = slhKeypairVia Foreign.sha2_192s
  signFrom = slhSignVia Foreign.sha2_192s
  signDeterministic = slhSignDeterministicVia Foreign.sha2_192s
  verify = slhVerifyVia Foreign.sha2_192s
  signDigestFrom = slhSignDigestVia Foreign.sha2_192s
  signDigestDeterministic = slhSignDigestDeterministicVia Foreign.sha2_192s
  verifyDigest = slhVerifyDigestVia Foreign.sha2_192s

instance DSA SLHDSA_SHAKE_192s where
  type PublicSize SLHDSA_SHAKE_192s = 48
  type SecretSize SLHDSA_SHAKE_192s = 96
  type SignatureSize SLHDSA_SHAKE_192s = 16224
  type SeedSize SLHDSA_SHAKE_192s = 72
  type SignSeedSize SLHDSA_SHAKE_192s = 24
  scheme _ = SLHDSA SLHDSA.SHAKE_192s
  keypairFrom = slhKeypairVia Foreign.shake_192s
  signFrom = slhSignVia Foreign.shake_192s
  signDeterministic = slhSignDeterministicVia Foreign.shake_192s
  verify = slhVerifyVia Foreign.shake_192s
  signDigestFrom = slhSignDigestVia Foreign.shake_192s
  signDigestDeterministic = slhSignDigestDeterministicVia Foreign.shake_192s
  verifyDigest = slhVerifyDigestVia Foreign.shake_192s

instance DSA SLHDSA_SHA2_192f where
  type PublicSize SLHDSA_SHA2_192f = 48
  type SecretSize SLHDSA_SHA2_192f = 96
  type SignatureSize SLHDSA_SHA2_192f = 35664
  type SeedSize SLHDSA_SHA2_192f = 72
  type SignSeedSize SLHDSA_SHA2_192f = 24
  scheme _ = SLHDSA SLHDSA.SHA2_192f
  keypairFrom = slhKeypairVia Foreign.sha2_192f
  signFrom = slhSignVia Foreign.sha2_192f
  signDeterministic = slhSignDeterministicVia Foreign.sha2_192f
  verify = slhVerifyVia Foreign.sha2_192f
  signDigestFrom = slhSignDigestVia Foreign.sha2_192f
  signDigestDeterministic = slhSignDigestDeterministicVia Foreign.sha2_192f
  verifyDigest = slhVerifyDigestVia Foreign.sha2_192f

instance DSA SLHDSA_SHAKE_192f where
  type PublicSize SLHDSA_SHAKE_192f = 48
  type SecretSize SLHDSA_SHAKE_192f = 96
  type SignatureSize SLHDSA_SHAKE_192f = 35664
  type SeedSize SLHDSA_SHAKE_192f = 72
  type SignSeedSize SLHDSA_SHAKE_192f = 24
  scheme _ = SLHDSA SLHDSA.SHAKE_192f
  keypairFrom = slhKeypairVia Foreign.shake_192f
  signFrom = slhSignVia Foreign.shake_192f
  signDeterministic = slhSignDeterministicVia Foreign.shake_192f
  verify = slhVerifyVia Foreign.shake_192f
  signDigestFrom = slhSignDigestVia Foreign.shake_192f
  signDigestDeterministic = slhSignDigestDeterministicVia Foreign.shake_192f
  verifyDigest = slhVerifyDigestVia Foreign.shake_192f

instance DSA SLHDSA_SHA2_256s where
  type PublicSize SLHDSA_SHA2_256s = 64
  type SecretSize SLHDSA_SHA2_256s = 128
  type SignatureSize SLHDSA_SHA2_256s = 29792
  type SeedSize SLHDSA_SHA2_256s = 96
  type SignSeedSize SLHDSA_SHA2_256s = 32
  scheme _ = SLHDSA SLHDSA.SHA2_256s
  keypairFrom = slhKeypairVia Foreign.sha2_256s
  signFrom = slhSignVia Foreign.sha2_256s
  signDeterministic = slhSignDeterministicVia Foreign.sha2_256s
  verify = slhVerifyVia Foreign.sha2_256s
  signDigestFrom = slhSignDigestVia Foreign.sha2_256s
  signDigestDeterministic = slhSignDigestDeterministicVia Foreign.sha2_256s
  verifyDigest = slhVerifyDigestVia Foreign.sha2_256s

instance DSA SLHDSA_SHAKE_256s where
  type PublicSize SLHDSA_SHAKE_256s = 64
  type SecretSize SLHDSA_SHAKE_256s = 128
  type SignatureSize SLHDSA_SHAKE_256s = 29792
  type SeedSize SLHDSA_SHAKE_256s = 96
  type SignSeedSize SLHDSA_SHAKE_256s = 32
  scheme _ = SLHDSA SLHDSA.SHAKE_256s
  keypairFrom = slhKeypairVia Foreign.shake_256s
  signFrom = slhSignVia Foreign.shake_256s
  signDeterministic = slhSignDeterministicVia Foreign.shake_256s
  verify = slhVerifyVia Foreign.shake_256s
  signDigestFrom = slhSignDigestVia Foreign.shake_256s
  signDigestDeterministic = slhSignDigestDeterministicVia Foreign.shake_256s
  verifyDigest = slhVerifyDigestVia Foreign.shake_256s

instance DSA SLHDSA_SHA2_256f where
  type PublicSize SLHDSA_SHA2_256f = 64
  type SecretSize SLHDSA_SHA2_256f = 128
  type SignatureSize SLHDSA_SHA2_256f = 49856
  type SeedSize SLHDSA_SHA2_256f = 96
  type SignSeedSize SLHDSA_SHA2_256f = 32
  scheme _ = SLHDSA SLHDSA.SHA2_256f
  keypairFrom = slhKeypairVia Foreign.sha2_256f
  signFrom = slhSignVia Foreign.sha2_256f
  signDeterministic = slhSignDeterministicVia Foreign.sha2_256f
  verify = slhVerifyVia Foreign.sha2_256f
  signDigestFrom = slhSignDigestVia Foreign.sha2_256f
  signDigestDeterministic = slhSignDigestDeterministicVia Foreign.sha2_256f
  verifyDigest = slhVerifyDigestVia Foreign.sha2_256f

instance DSA SLHDSA_SHAKE_256f where
  type PublicSize SLHDSA_SHAKE_256f = 64
  type SecretSize SLHDSA_SHAKE_256f = 128
  type SignatureSize SLHDSA_SHAKE_256f = 49856
  type SeedSize SLHDSA_SHAKE_256f = 96
  type SignSeedSize SLHDSA_SHAKE_256f = 32
  scheme _ = SLHDSA SLHDSA.SHAKE_256f
  keypairFrom = slhKeypairVia Foreign.shake_256f
  signFrom = slhSignVia Foreign.shake_256f
  signDeterministic = slhSignDeterministicVia Foreign.shake_256f
  verify = slhVerifyVia Foreign.shake_256f
  signDigestFrom = slhSignDigestVia Foreign.shake_256f
  signDigestDeterministic = slhSignDigestDeterministicVia Foreign.shake_256f
  verifyDigest = slhVerifyDigestVia Foreign.shake_256f
