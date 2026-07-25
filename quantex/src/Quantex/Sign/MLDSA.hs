{-# LANGUAGE DataKinds #-}
{-# LANGUAGE TypeFamilies #-}

module Quantex.Sign.MLDSA (
  MLDSA44,
  MLDSA65,
  MLDSA87,
) where

import Quantex.Internal.MLDSA qualified as Foreign
import Quantex.Internal.Sign (
  DSA (..),
  keypairVia,
  signDigestVia,
  signVia,
  verifyDigestVia,
  verifyVia,
 )
import Quantex.Scheme (Scheme (MLDSA))
import Quantex.Scheme.MLDSA qualified as MLDSA

data MLDSA44

data MLDSA65

data MLDSA87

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
