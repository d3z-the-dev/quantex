module Quantex.Internal.Prehash (
  PrehashAlgorithm (..),
  Digest (..),
  digest,
  digestAlgorithm,
  digestBytes,
  digestSize,
  oid,
  prehash,
  computeDigest,
  pureDomain,
  prehashDomain,
) where

import Control.Exception (throwIO)
import Data.ByteString (ByteString)
import Data.ByteString qualified as ByteString
import Data.ByteString.Internal qualified as Internal
import Data.ByteString.Unsafe qualified as Unsafe
import Data.IORef (newIORef, readIORef, writeIORef)
import Data.Word (Word8)
import Foreign.C.Types (CInt (..), CSize (..))
import Foreign.Ptr (Ptr, castPtr)
import Quantex.Error (QuantexError (InvalidDigestLength, PrehashShimContractViolation))
import System.IO.Unsafe (unsafePerformIO)

-- | Derived 'Enum' order is the wire contract with C @quantex_prehash@; do not reorder.
data PrehashAlgorithm
  = SHA2_224
  | SHA2_256
  | SHA2_384
  | SHA2_512
  | SHA2_512_224
  | SHA2_512_256
  | SHA3_224
  | SHA3_256
  | SHA3_384
  | SHA3_512
  | SHAKE_128
  | SHAKE_256
  deriving stock (Eq, Ord, Enum, Bounded, Show)

data Digest = Digest PrehashAlgorithm ByteString

instance Show Digest where
  showsPrec precedence (Digest algorithm bytes) =
    showParen (precedence > 10) $
      showString "Digest "
        . showsPrec 11 algorithm
        . showString " <"
        . shows (ByteString.length bytes)
        . showString " bytes>"

digestSize :: PrehashAlgorithm -> Int
digestSize algorithm = case algorithm of
  SHA2_224 -> 28
  SHA2_256 -> 32
  SHA2_384 -> 48
  SHA2_512 -> 64
  SHA2_512_224 -> 28
  SHA2_512_256 -> 32
  SHA3_224 -> 28
  SHA3_256 -> 32
  SHA3_384 -> 48
  SHA3_512 -> 64
  SHAKE_128 -> 32
  SHAKE_256 -> 64

oidPrefix :: [Word8]
oidPrefix = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02]

oidTag :: PrehashAlgorithm -> Word8
oidTag algorithm = case algorithm of
  SHA2_256 -> 0x01
  SHA2_384 -> 0x02
  SHA2_512 -> 0x03
  SHA2_224 -> 0x04
  SHA2_512_224 -> 0x05
  SHA2_512_256 -> 0x06
  SHA3_224 -> 0x07
  SHA3_256 -> 0x08
  SHA3_384 -> 0x09
  SHA3_512 -> 0x0A
  SHAKE_128 -> 0x0B
  SHAKE_256 -> 0x0C

oid :: PrehashAlgorithm -> ByteString
oid algorithm = ByteString.pack (oidPrefix ++ [oidTag algorithm])

digestAlgorithm :: Digest -> PrehashAlgorithm
digestAlgorithm (Digest algorithm _) = algorithm

digestBytes :: Digest -> ByteString
digestBytes (Digest _ bytes) = bytes

digest :: PrehashAlgorithm -> ByteString -> Either QuantexError Digest
digest algorithm bytes
  | ByteString.length bytes == expected = Right (Digest algorithm bytes)
  | otherwise = Left (InvalidDigestLength expected (ByteString.length bytes))
  where
    expected = digestSize algorithm

pureDomain :: Word8
pureDomain = 0

prehashDomain :: Word8
prehashDomain = 1

foreign import ccall safe "quantex_prehash"
  c_prehash :: Ptr Word8 -> CInt -> Ptr Word8 -> CSize -> IO CSize

computeDigest :: PrehashAlgorithm -> ByteString -> ByteString
computeDigest algorithm message = unsafePerformIO $ do
  let expected = digestSize algorithm
  reported <- newIORef 0
  buffer <- Unsafe.unsafeUseAsCStringLen message $ \(messageBuffer, messageLength) ->
    Internal.create expected $ \digestBuffer -> do
      written <-
        c_prehash
          digestBuffer
          (fromIntegral (fromEnum algorithm))
          (castPtr messageBuffer)
          (fromIntegral messageLength)
      writeIORef reported (fromIntegral written)
  produced <- readIORef reported
  if produced == expected
    then pure buffer
    else throwIO (PrehashShimContractViolation expected produced)
{-# NOINLINE computeDigest #-}

prehash :: PrehashAlgorithm -> ByteString -> Digest
prehash algorithm message = Digest algorithm (computeDigest algorithm message)
