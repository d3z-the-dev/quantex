module Quantex.Internal.SLHDSA (
  SlhParam,
  KeygenSeeded,
  SignExternal,
  VerifyExternal,
  SignInternal,
  VerifyInternal,
  keygen,
  sign,
  verify,
  signInternal,
  verifyInternal,
  publicSize,
  secretSize,
  signatureSize,
  sha2_128s,
  sha2_128f,
  sha2_192s,
  sha2_192f,
  sha2_256s,
  sha2_256f,
  shake_128s,
  shake_128f,
  shake_192s,
  shake_192f,
  shake_256s,
  shake_256f,
) where

import Data.Word (Word8)
import Foreign.C.Types (CInt (..), CSize (..))
import Foreign.Ptr (Ptr)

data SlhParam

type KeygenSeeded =
  Ptr Word8 -> Ptr Word8 -> Ptr Word8 -> Ptr Word8 -> Ptr Word8 -> Ptr SlhParam -> IO CInt

type SignExternal =
  Ptr Word8 ->
  Ptr Word8 ->
  CSize ->
  Ptr Word8 ->
  CSize ->
  Ptr Word8 ->
  Ptr Word8 ->
  Ptr SlhParam ->
  IO CSize

type VerifyExternal =
  Ptr Word8 ->
  CSize ->
  Ptr Word8 ->
  CSize ->
  Ptr Word8 ->
  CSize ->
  Ptr Word8 ->
  Ptr SlhParam ->
  IO CInt

type SignInternal =
  Ptr Word8 ->
  Ptr Word8 ->
  CSize ->
  Ptr Word8 ->
  Ptr Word8 ->
  Ptr SlhParam ->
  IO CSize

type VerifyInternal =
  Ptr Word8 ->
  CSize ->
  Ptr Word8 ->
  CSize ->
  Ptr Word8 ->
  Ptr SlhParam ->
  IO CInt

foreign import ccall safe "slh_keygen_internal"
  keygen :: KeygenSeeded

foreign import ccall safe "slh_sign"
  sign :: SignExternal

foreign import ccall safe "slh_verify"
  verify :: VerifyExternal

foreign import ccall safe "slh_sign_internal"
  signInternal :: SignInternal

foreign import ccall safe "slh_verify_internal"
  verifyInternal :: VerifyInternal

foreign import ccall unsafe "slh_pk_sz"
  publicSize :: Ptr SlhParam -> CSize

foreign import ccall unsafe "slh_sk_sz"
  secretSize :: Ptr SlhParam -> CSize

foreign import ccall unsafe "slh_sig_sz"
  signatureSize :: Ptr SlhParam -> CSize

foreign import ccall unsafe "&slh_dsa_sha2_128s"
  sha2_128s :: Ptr SlhParam

foreign import ccall unsafe "&slh_dsa_sha2_128f"
  sha2_128f :: Ptr SlhParam

foreign import ccall unsafe "&slh_dsa_sha2_192s"
  sha2_192s :: Ptr SlhParam

foreign import ccall unsafe "&slh_dsa_sha2_192f"
  sha2_192f :: Ptr SlhParam

foreign import ccall unsafe "&slh_dsa_sha2_256s"
  sha2_256s :: Ptr SlhParam

foreign import ccall unsafe "&slh_dsa_sha2_256f"
  sha2_256f :: Ptr SlhParam

foreign import ccall unsafe "&slh_dsa_shake_128s"
  shake_128s :: Ptr SlhParam

foreign import ccall unsafe "&slh_dsa_shake_128f"
  shake_128f :: Ptr SlhParam

foreign import ccall unsafe "&slh_dsa_shake_192s"
  shake_192s :: Ptr SlhParam

foreign import ccall unsafe "&slh_dsa_shake_192f"
  shake_192f :: Ptr SlhParam

foreign import ccall unsafe "&slh_dsa_shake_256s"
  shake_256s :: Ptr SlhParam

foreign import ccall unsafe "&slh_dsa_shake_256f"
  shake_256f :: Ptr SlhParam
