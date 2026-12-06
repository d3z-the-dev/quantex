{-# LANGUAGE AllowAmbiguousTypes #-}

module Quantex.Internal.Validation (
  validated,
  redacted,
  check,
  intVal,
  keypairWith,
  primitiveFailureMessage,
  slhdsaFailureMessage,
  verifyStatusMessage,
) where

import Control.Monad (unless)
import Data.ByteString (ByteString)
import Data.ByteString qualified as ByteString
import Data.ByteString.Internal qualified as Internal
import Data.Proxy (Proxy (Proxy))
import Data.Word (Word8)
import Foreign.C.Types (CInt)
import Foreign.Ptr (Ptr)
import GHC.Stack (HasCallStack)
import GHC.TypeLits (KnownNat, natVal)
import Quantex.Error (QuantexError)
import Quantex.Internal.Bytes (SecretBytes)
import Quantex.Internal.Bytes qualified as Bytes
import Quantex.Internal.Impossible (impossible)

intVal :: forall n. KnownNat n => Int
intVal = fromIntegral (natVal (Proxy @n))

validated ::
  Int -> (ByteString -> b) -> (Int -> Int -> QuantexError) -> ByteString -> Either QuantexError b
validated expected wrap failure bytes
  | actual == expected = Right (wrap bytes)
  | otherwise = Left (failure expected actual)
  where
    actual = ByteString.length bytes

redacted :: Int -> String -> ByteString -> ShowS
redacted precedence constructor bytes =
  showParen (precedence > 10) $
    showString constructor
      . showString " <"
      . shows (ByteString.length bytes)
      . showString " bytes>"

primitiveFailureMessage :: String
primitiveFailureMessage = "quantex: native primitive returned nonzero status"

slhdsaFailureMessage :: String
slhdsaFailureMessage = "quantex: slhdsa-c primitive returned an unexpected signature size"

verifyStatusMessage :: String
verifyStatusMessage = "quantex: verify primitive returned an unexpected status"

check :: HasCallStack => CInt -> IO ()
check status = unless (status == 0) (impossible primitiveFailureMessage)

keypairWith ::
  HasCallStack =>
  Int ->
  Int ->
  SecretBytes ->
  (Ptr Word8 -> Ptr Word8 -> Ptr Word8 -> IO CInt) ->
  IO (ByteString, SecretBytes)
keypairWith publicSize secretSize coins raw =
  Bytes.withSecret coins $ \coinsBuffer _ -> do
    stored <- Bytes.reserve secretSize
    public <- Internal.create publicSize $ \publicBuffer ->
      Bytes.withSecret stored $ \secretBuffer _ ->
        raw publicBuffer secretBuffer coinsBuffer >>= check
    pure (public, stored)
