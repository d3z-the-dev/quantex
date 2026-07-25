{-# LANGUAGE DataKinds #-}
{-# LANGUAGE TypeFamilies #-}

module Quantex.KEM.MLKEM (
  MLKEM512,
  MLKEM768,
  MLKEM1024,
) where

import Quantex.Internal.KEM (KEM (..), decapsVia, encapsVia, keypairVia)
import Quantex.Internal.MLKEM qualified as Foreign
import Quantex.Scheme (Scheme (MLKEM))
import Quantex.Scheme.MLKEM qualified as MLKEM

data MLKEM512

data MLKEM768

data MLKEM1024

instance KEM MLKEM512 where
  type PublicSize MLKEM512 = 800
  type SecretSize MLKEM512 = 1632
  type CiphertextSize MLKEM512 = 768
  type SharedSecretSize MLKEM512 = 32
  type SeedSize MLKEM512 = 64
  type EncapsSeedSize MLKEM512 = 32
  scheme _ = MLKEM MLKEM.MLKEM512
  keypairFrom = keypairVia Foreign.keypair512
  encapsFrom = encapsVia Foreign.encaps512
  decaps = decapsVia Foreign.decaps512
  checkPublic _ = Foreign.modulus 2
  checkSecret _ = Foreign.consistent 2

instance KEM MLKEM768 where
  type PublicSize MLKEM768 = 1184
  type SecretSize MLKEM768 = 2400
  type CiphertextSize MLKEM768 = 1088
  type SharedSecretSize MLKEM768 = 32
  type SeedSize MLKEM768 = 64
  type EncapsSeedSize MLKEM768 = 32
  scheme _ = MLKEM MLKEM.MLKEM768
  keypairFrom = keypairVia Foreign.keypair768
  encapsFrom = encapsVia Foreign.encaps768
  decaps = decapsVia Foreign.decaps768
  checkPublic _ = Foreign.modulus 3
  checkSecret _ = Foreign.consistent 3

instance KEM MLKEM1024 where
  type PublicSize MLKEM1024 = 1568
  type SecretSize MLKEM1024 = 3168
  type CiphertextSize MLKEM1024 = 1568
  type SharedSecretSize MLKEM1024 = 32
  type SeedSize MLKEM1024 = 64
  type EncapsSeedSize MLKEM1024 = 32
  scheme _ = MLKEM MLKEM.MLKEM1024
  keypairFrom = keypairVia Foreign.keypair1024
  encapsFrom = encapsVia Foreign.encaps1024
  decaps = decapsVia Foreign.decaps1024
  checkPublic _ = Foreign.modulus 4
  checkSecret _ = Foreign.consistent 4
