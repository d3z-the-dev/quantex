module Quantex.Error (
  QuantexError (..),
  Scheme (..),
) where

import Control.Exception (Exception)
import Foreign.C.Types (CInt)
import Quantex.Scheme (Scheme (..))

data QuantexError
  = InvalidKeyLength Scheme Int Int
  | InvalidCiphertextLength Scheme Int Int
  | InvalidSignatureLength Scheme Int Int
  | InvalidSeedLength Scheme Int Int
  | InvalidDigestLength Int Int
  | InvalidMuLength Int Int
  | InvalidKeyEncoding Scheme
  | ContextTooLong Int
  | VerifyFailure
  | EntropyFailure CInt CInt
  | EntropyRequestInvalid Int
  | PrehashShimContractViolation Int Int
  deriving stock (Eq, Show)

instance Exception QuantexError
