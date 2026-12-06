module Quantex.Internal.Bytes (
  SecretBytes,
  secret,
  reveal,
  size,
  constEq,
  allocate,
  reserve,
  withSecret,
  destroy,
  allocationFailureMessage,
) where

import Control.DeepSeq (NFData (rnf), rwhnf)
import Control.Exception (mask, onException)
import Control.Monad (when)
import Data.ByteString (ByteString)
import Data.ByteString qualified as ByteString
import Data.ByteString.Unsafe qualified as Unsafe
import Data.Word (Word8)
import Foreign.C.Types (CInt (..), CSize (..))
import Foreign.Concurrent qualified as Concurrent
import Foreign.ForeignPtr (ForeignPtr, finalizeForeignPtr, withForeignPtr)
import Foreign.Marshal.Utils (copyBytes)
import Foreign.Ptr (Ptr, castPtr, nullPtr)
import Quantex.Internal.Impossible (impossible)
import System.IO.Unsafe (unsafePerformIO)

data SecretBytes = SecretBytes !(ForeignPtr Word8) !Int

instance NFData SecretBytes where
  rnf = rwhnf

-- FFI convention: cryptographic entry points are imported "safe",
-- so a long call never blocks its capability (GC, green threads).
-- "unsafe" is reserved for sub-microsecond helpers: memory operations,
-- size getters, static addresses, one-shot hashing of short inputs.
foreign import ccall unsafe "quantex_memory.h quantex_zeroize"
  zeroize :: Ptr Word8 -> CSize -> IO ()

foreign import ccall unsafe "quantex_memory.h quantex_compare"
  compareBuffers :: Ptr Word8 -> Ptr Word8 -> CSize -> IO CInt

foreign import ccall unsafe "quantex_memory.h quantex_lock"
  lockPages :: Ptr Word8 -> CSize -> IO ()

foreign import ccall unsafe "quantex_memory.h quantex_unlock"
  unlockPages :: Ptr Word8 -> CSize -> IO ()

foreign import ccall unsafe "quantex_memory.h quantex_alloc"
  claimPages :: CSize -> IO (Ptr Word8)

foreign import ccall unsafe "quantex_memory.h quantex_free"
  releasePages :: Ptr Word8 -> IO ()

allocationFailureMessage :: String
allocationFailureMessage = "quantex: secret allocation failed"

allocate :: Int -> (Ptr Word8 -> IO ()) -> IO SecretBytes
allocate count fill = mask $ \restore -> do
  buffer <- claimPages (fromIntegral count)
  when (buffer == nullPtr) (impossible allocationFailureMessage)
  -- claimPages returns recycled heap; a partial 'fill' would leave stale bytes.
  zeroize buffer (fromIntegral count)
  lockPages buffer (fromIntegral count)
  let bury = do
        zeroize buffer (fromIntegral count)
        unlockPages buffer (fromIntegral count)
        releasePages buffer
  pointer <- Concurrent.newForeignPtr buffer bury
  restore (fill buffer) `onException` finalizeForeignPtr pointer
  pure (SecretBytes pointer count)

reserve :: Int -> IO SecretBytes
reserve count = allocate count (const (pure ()))

secret :: ByteString -> SecretBytes
secret bytes = unsafePerformIO $
  Unsafe.unsafeUseAsCStringLen bytes $ \(source, count) ->
    allocate count $ \buffer -> copyBytes buffer (castPtr source) count
{-# NOINLINE secret #-}

reveal :: SecretBytes -> ByteString
reveal secretBytes = unsafePerformIO $
  withSecret secretBytes $ \buffer count ->
    ByteString.packCStringLen (castPtr buffer, count)
{-# NOINLINE reveal #-}

size :: SecretBytes -> Int
size (SecretBytes _ count) = count

constEq :: SecretBytes -> SecretBytes -> Bool
constEq left right
  | size left /= size right = False
  | otherwise = unsafePerformIO $
      withSecret left $ \leftBuffer count ->
        withSecret right $ \rightBuffer _ ->
          (== 0) <$> compareBuffers leftBuffer rightBuffer (fromIntegral count)
{-# NOINLINE constEq #-}

withSecret :: SecretBytes -> (Ptr Word8 -> Int -> IO a) -> IO a
withSecret (SecretBytes pointer count) action =
  withForeignPtr pointer $ \buffer -> action buffer count

destroy :: SecretBytes -> IO ()
destroy (SecretBytes pointer _) = finalizeForeignPtr pointer
