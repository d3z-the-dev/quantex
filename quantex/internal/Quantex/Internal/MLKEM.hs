module Quantex.Internal.MLKEM (
  KeypairDerand,
  EncapsDerand,
  Decaps,
  keypair512,
  encaps512,
  decaps512,
  keypair768,
  encaps768,
  decaps768,
  keypair1024,
  encaps1024,
  decaps1024,
  modulus,
  consistent,
) where

import Data.Bits (shiftL, shiftR, (.&.), (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as ByteString
import Data.ByteString.Internal qualified as Internal
import Data.ByteString.Unsafe qualified as Unsafe
import Data.Word (Word16, Word8)
import Foreign.C.Types (CInt (..), CSize (..))
import Foreign.Ptr (Ptr, castPtr)
import System.IO.Unsafe (unsafePerformIO)

type KeypairDerand = Ptr Word8 -> Ptr Word8 -> Ptr Word8 -> IO CInt

type EncapsDerand = Ptr Word8 -> Ptr Word8 -> Ptr Word8 -> Ptr Word8 -> IO CInt

type Decaps = Ptr Word8 -> Ptr Word8 -> Ptr Word8 -> IO CInt

foreign import ccall safe "mlkem512_keypair_derand"
  keypair512 :: KeypairDerand

foreign import ccall safe "mlkem512_enc_derand"
  encaps512 :: EncapsDerand

foreign import ccall safe "mlkem512_dec"
  decaps512 :: Decaps

foreign import ccall safe "mlkem768_keypair_derand"
  keypair768 :: KeypairDerand

foreign import ccall safe "mlkem768_enc_derand"
  encaps768 :: EncapsDerand

foreign import ccall safe "mlkem768_dec"
  decaps768 :: Decaps

foreign import ccall safe "mlkem1024_keypair_derand"
  keypair1024 :: KeypairDerand

foreign import ccall safe "mlkem1024_enc_derand"
  encaps1024 :: EncapsDerand

foreign import ccall safe "mlkem1024_dec"
  decaps1024 :: Decaps

foreign import ccall unsafe "sha3"
  sha3 :: Ptr Word8 -> CSize -> Ptr Word8 -> CSize -> IO ()

prime :: Word16
prime = 3329

polynomialBytes :: Int
polynomialBytes = 384

rhoBytes :: Int
rhoBytes = 32

digestBytes :: Int
digestBytes = 32

modulus :: Int -> ByteString -> Bool
modulus rank key = all packed [0, 3 .. polynomialBytes * rank - 3]
  where
    byte position = fromIntegral (ByteString.index key position) :: Word16
    packed offset = low < prime && high < prime
      where
        low = byte offset .|. shiftL (byte (offset + 1) .&. 0x0F) 8
        high = shiftR (byte (offset + 1)) 4 .|. shiftL (byte (offset + 2)) 4

consistent :: Int -> ByteString -> Bool
consistent rank key = digest embedded == stored
  where
    encoded = polynomialBytes * rank
    embedded = ByteString.take (encoded + rhoBytes) (ByteString.drop encoded key)
    stored = ByteString.take digestBytes (ByteString.drop (2 * encoded + rhoBytes) key)

digest :: ByteString -> ByteString
digest input = unsafePerformIO $
  Unsafe.unsafeUseAsCStringLen input $ \(buffer, size) ->
    Internal.create digestBytes $ \output ->
      sha3 output (fromIntegral digestBytes) (castPtr buffer) (fromIntegral size)
{-# NOINLINE digest #-}
