module Quantex.Internal.XWing (
  keypair,
  encaps,
  decaps,
) where

import Foreign.C.Types (CInt (..))
import Quantex.Internal.MLKEM (Decaps, EncapsDerand, KeypairDerand)

foreign import ccall safe "quantex_xwing_keypair_derand"
  keypair :: KeypairDerand

foreign import ccall safe "quantex_xwing_enc_derand"
  encaps :: EncapsDerand

foreign import ccall safe "quantex_xwing_dec"
  decaps :: Decaps
