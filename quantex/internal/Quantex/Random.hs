module Quantex.Random (
  entropy,
  entropySecret,
) where

import Control.Exception (throwIO)
import Control.Monad (unless)
import Data.ByteString (ByteString)
import Data.ByteString.Internal qualified as Internal
import Data.Word (Word8)
import Foreign.C.Error (Errno (Errno), getErrno, resetErrno)
import Foreign.C.Types (CInt (..), CSize (..))
import Foreign.Ptr (Ptr)
import Quantex.Error (QuantexError (EntropyFailure, EntropyRequestInvalid))
import Quantex.Internal.Bytes (SecretBytes)
import Quantex.Internal.Bytes qualified as Bytes

foreign import ccall safe "quantex_entropy.h quantex_entropy"
  fill :: Ptr Word8 -> CSize -> IO CInt

entropy :: Int -> IO ByteString
entropy count = draw count Internal.create

entropySecret :: Int -> IO SecretBytes
entropySecret count = draw count Bytes.allocate

draw :: Int -> (Int -> (Ptr Word8 -> IO ()) -> IO a) -> IO a
draw count allocate = do
  unless (count >= 0) (throwIO (EntropyRequestInvalid count))
  allocate count $ \buffer -> do
    resetErrno
    status <- fill buffer (fromIntegral count)
    unless (status == 0) $ do
      Errno saved <- getErrno
      throwIO (EntropyFailure status saved)
