{-# LANGUAGE DataKinds #-}
{-# LANGUAGE TypeFamilies #-}

module Quantex.KEM.XWing (
  XWing,
) where

import Quantex.Internal.KEM (KEM (..), decapsVia, encapsVia, keypairVia)
import Quantex.Internal.MLKEM qualified as MLKEM
import Quantex.Internal.XWing qualified as Foreign
import Quantex.Scheme (Scheme (XWing))

data XWing

instance KEM XWing where
  type PublicSize XWing = 1216
  type SecretSize XWing = 32
  type CiphertextSize XWing = 1120
  type SharedSecretSize XWing = 32
  type SeedSize XWing = 32
  type EncapsSeedSize XWing = 64
  scheme _ = XWing
  keypairFrom = keypairVia Foreign.keypair
  encapsFrom = encapsVia Foreign.encaps
  decaps = decapsVia Foreign.decaps
  checkPublic _ = MLKEM.modulus 3

  -- The secret key is a 32-byte seed: any value is valid.
  checkSecret _ _ = True
