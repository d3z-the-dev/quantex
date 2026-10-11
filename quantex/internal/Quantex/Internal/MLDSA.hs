module Quantex.Internal.MLDSA (
  KeypairSeeded,
  SignInternal,
  VerifyInternal,
  keypair44,
  sign44,
  verifyInternal44,
  keypair65,
  sign65,
  verifyInternal65,
  keypair87,
  sign87,
  verifyInternal87,
  etaBounded,
  muBytes,
  mu,
) where

import Data.Bits (shiftL, shiftR, (.&.), (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as ByteString
import Data.ByteString.Internal qualified as Internal
import Data.ByteString.Unsafe qualified as Unsafe
import Data.Word (Word8)
import Foreign.C.Types (CInt (..), CSize (..))
import Foreign.Ptr (Ptr, castPtr)
import System.IO.Unsafe (unsafePerformIO)

type KeypairSeeded = Ptr Word8 -> Ptr Word8 -> Ptr Word8 -> IO CInt

type SignInternal =
  Ptr Word8 ->
  Ptr Word8 ->
  CSize ->
  Ptr Word8 ->
  CSize ->
  Ptr Word8 ->
  Ptr Word8 ->
  CInt ->
  IO CInt

type VerifyInternal =
  Ptr Word8 ->
  Ptr Word8 ->
  CSize ->
  Ptr Word8 ->
  CSize ->
  Ptr Word8 ->
  CInt ->
  IO CInt

foreign import ccall safe "mldsa44_keypair_internal"
  keypair44 :: KeypairSeeded

foreign import ccall safe "mldsa44_signature_internal"
  sign44 :: SignInternal

foreign import ccall safe "mldsa44_verify_internal"
  verifyInternal44 :: VerifyInternal

foreign import ccall safe "mldsa65_keypair_internal"
  keypair65 :: KeypairSeeded

foreign import ccall safe "mldsa65_signature_internal"
  sign65 :: SignInternal

foreign import ccall safe "mldsa65_verify_internal"
  verifyInternal65 :: VerifyInternal

foreign import ccall safe "mldsa87_keypair_internal"
  keypair87 :: KeypairSeeded

foreign import ccall safe "mldsa87_signature_internal"
  sign87 :: SignInternal

foreign import ccall safe "mldsa87_verify_internal"
  verifyInternal87 :: VerifyInternal

-- The SHAKE of slhdsa-c. mldsa-native has its own, but that one is static.
foreign import ccall safe "shake"
  shake :: Ptr Word8 -> CSize -> Ptr Word8 -> CSize -> CSize -> IO ()

-- The @r_sz@ argument that selects SHAKE256, as in the @shake256@ macro of @sha3_api.h@.
shake256Strength :: CSize
shake256Strength = 32

shake256 :: Int -> ByteString -> ByteString
shake256 count input = unsafePerformIO $
  Unsafe.unsafeUseAsCStringLen input $ \(buffer, size) ->
    Internal.create count $ \output ->
      shake output (fromIntegral count) (castPtr buffer) (fromIntegral size) shake256Strength
{-# NOINLINE shake256 #-}

seedBytes :: Int
seedBytes = 32

trBytes :: Int
trBytes = 64

muBytes :: Int
muBytes = 64

-- FIPS 204 Algorithm 7 step 6, with M' given in parts. tr = H(pk, 64) is Algorithm 6
-- step 9.
mu :: ByteString -> [ByteString] -> ByteString
mu public formatted =
  shake256 muBytes (ByteString.concat (shake256 trBytes public : formatted))

s1s2Offset :: Int
s1s2Offset = 2 * seedBytes + trBytes

polynomialCoefficients :: Int
polynomialCoefficients = 256

etaBounded :: Int -> Int -> Int -> ByteString -> Bool
etaBounded l k eta key
  | eta /= 2 && eta /= 4 = False
  | ByteString.length key < s1s2Offset + polynomials * etaPackedBytes = False
  | otherwise = all bounded [0 .. polynomials * polynomialCoefficients - 1]
  where
    polynomials = l + k
    bitsPerCoefficient = if eta == 2 then 3 else 4
    etaPackedBytes = polynomialCoefficients * bitsPerCoefficient `div` 8
    ceiling2eta = 2 * eta
    mask = (1 `shiftL` bitsPerCoefficient) - 1
    bounded index = extract index <= ceiling2eta
    extract index =
      let bitOffset = index * bitsPerCoefficient
          byteOffset = s1s2Offset + bitOffset `shiftR` 3
          shift = bitOffset .&. 7
          low = fromIntegral (ByteString.index key byteOffset) :: Int
          high =
            if shift + bitsPerCoefficient > 8
              then fromIntegral (ByteString.index key (byteOffset + 1)) :: Int
              else 0
       in ((low `shiftR` shift) .|. (high `shiftL` (8 - shift))) .&. mask
