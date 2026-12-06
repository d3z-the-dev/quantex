{-# LANGUAGE DataKinds #-}
{-# LANGUAGE TypeFamilies #-}

module Failures (
  tests,
) where

import Control.Exception (ErrorCall (ErrorCall), evaluate, throwIO, try)
import Data.ByteString (ByteString)
import Data.ByteString qualified as ByteString
import Data.ByteString.Unsafe qualified as Unsafe
import Data.Word (Word8)
import Errors qualified
import Foreign.Marshal.Utils (copyBytes)
import Foreign.Ptr (Ptr, castPtr)
import Quantex.Error (QuantexError (InvalidKeyEncoding, InvalidSeedLength))
import Quantex.Internal.Bytes (allocate, allocationFailureMessage, reserve)
import Quantex.Internal.MLDSA (etaBounded)
import Quantex.Internal.MLDSA qualified as MLDSAForeign
import Quantex.Internal.SLHDSA qualified as Foreign
import Quantex.Internal.Sign (
  Context (Context),
  PublicKey (PublicKey),
  Signature (Signature),
  keypairVia,
  signDigestVia,
  signVia,
  slhSignVia,
  slhVerifyCore,
  verifyDigestVia,
  verifyVia,
 )
import Quantex.Internal.Validation (
  primitiveFailureMessage,
  slhdsaFailureMessage,
  verifyStatusMessage,
 )
import Quantex.KEM qualified as KEM
import Quantex.KEM.MLKEM (MLKEM768)
import Quantex.Scheme (Scheme (MLDSA, MLKEM))
import Quantex.Scheme.MLDSA qualified as MLDSA
import Quantex.Scheme.MLKEM qualified as MLKEM
import Quantex.Sign qualified as Sign
import Quantex.Sign.MLDSA (MLDSA65)
import Quantex.Sign.SLHDSA (SLHDSA_SHA2_128f)
import Support (orCrash)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (Assertion, assertFailure, testCase, (@?=))

tests :: TestTree
tests =
  testGroup
    "failure paths"
    [ testCase "a nonzero primitive status is a contract violation"
        . contractViolation primitiveFailureMessage
        . evaluate
        $ keypairVia @MLDSA65 (\_ _ _ -> pure 1) (orCrash (Sign.seed (filled 32 1)))
    , testCase "an unknown ML-DSA verify status is a contract violation"
        . contractViolation verifyStatusMessage
        . evaluate
        $ verifyVia
          (\_ _ _ _ _ _ _ -> pure (-2))
          (PublicKey @MLDSA65 (filled 1952 2))
          Sign.contextEmpty
          ByteString.empty
          (Signature (filled 3309 3))
    , testCase "an SLH-DSA signature of the wrong size is a contract violation"
        . contractViolation slhdsaFailureMessage
        . evaluate
        $ slhSignVia
          Foreign.sha2_128f
          (orCrash (Sign.signSeed @SLHDSA_SHA2_128f (filled 16 4)))
          (orCrash (Sign.secretKey (filled 64 5)))
          (Context (filled 256 6))
          ByteString.empty
    , testCase "an unknown SLH-DSA verify status is a contract violation"
        . contractViolation verifyStatusMessage
        $ slhVerifyCore
          (PublicKey @SLHDSA_SHA2_128f (filled 32 7))
          ByteString.empty
          (Signature (filled 17088 8))
          (\_ _ _ _ _ -> pure 7)
          >>= evaluate
    , testCase "an unsatisfiable allocation is a contract violation" $
        contractViolation allocationFailureMessage (reserve (-1))
    , testCase "a downstream DSA instance may reject a public key encoding" $ do
        rejection (Sign.publicKey @Checked (filled 1312 0))
          @?= Just (InvalidKeyEncoding (MLDSA MLDSA.MLDSA44))
        fmap Sign.publicKeyBytes (Sign.publicKey @Checked (filled 1312 1)) @?= Right (filled 1312 1)
    , testCase "a failing fill rethrows its exception" $ do
        outcome <- try (allocate 32 (\_ -> throwIO (userError Errors.fillFailure)))
        case outcome of
          Left failure -> failure @?= userError Errors.fillFailure
          Right _ -> assertFailure Errors.unnoticed
    , testCase "a signing seed of the wrong length is rejected" $
        rejection (Sign.signSeed @MLDSA65 (filled 31 0))
          @?= Just (InvalidSeedLength (MLDSA MLDSA.MLDSA65) 32 31)
    , testCase "an encapsulation seed of the wrong length is rejected" $
        rejection (KEM.encapsSeed @MLKEM768 (filled 31 0))
          @?= Just (InvalidSeedLength (MLKEM MLKEM.MLKEM768) 32 31)
    , testCase "an ML-DSA secret key with out-of-range coefficients is rejected" $ do
        rejection (Sign.secretKey @MLDSA65 (filled 4032 0xFF))
          @?= Just (InvalidKeyEncoding (MLDSA MLDSA.MLDSA65))
        outcome <- Sign.secretKeyAllocate @MLDSA65 (copyInto (filled 4032 0xFF))
        rejection outcome @?= Just (InvalidKeyEncoding (MLDSA MLDSA.MLDSA65))
    , testCase "KEM secretKeyAllocate imports a well-formed key" $ do
        let (_, expected) = KEM.keypairFrom (orCrash (KEM.seed @MLKEM768 (filled 64 9)))
            encoded = KEM.secretKeyBytes expected
        outcome <- KEM.secretKeyAllocate @MLKEM768 (copyInto encoded)
        fmap KEM.secretKeyBytes outcome @?= Right encoded
    , testCase "KEM secretKeyAllocate rejects an inconsistent key" $ do
        outcome <- KEM.secretKeyAllocate @MLKEM768 (copyInto (filled 2400 0))
        rejection outcome @?= Just (InvalidKeyEncoding (MLKEM MLKEM.MLKEM768))
    , testCase "etaBounded rejects an unsupported eta and a short key" $ do
        etaBounded 4 4 3 (filled 2560 0) @?= False
        etaBounded 4 4 2 (filled 10 0) @?= False
    ]

-- ML-DSA-44 with a check on public-key encodings, which no instance in the package
-- has. The check refuses an all-zero key.
data Checked

instance Sign.DSA Checked where
  type PublicSize Checked = 1312
  type SecretSize Checked = 2560
  type SignatureSize Checked = 2420
  type SeedSize Checked = 32
  type SignSeedSize Checked = 32
  scheme _ = MLDSA MLDSA.MLDSA44
  keypairFrom = keypairVia MLDSAForeign.keypair44
  signFrom = signVia MLDSAForeign.sign44
  verify = verifyVia MLDSAForeign.verifyInternal44
  signDigestFrom = signDigestVia MLDSAForeign.sign44
  verifyDigest = verifyDigestVia MLDSAForeign.verifyInternal44
  checkPublic _ = ByteString.any (/= 0)

filled :: Int -> Word8 -> ByteString
filled = ByteString.replicate

rejection :: Either QuantexError v -> Maybe QuantexError
rejection = either Just (const Nothing)

copyInto :: ByteString -> Ptr Word8 -> IO ()
copyInto source buffer =
  Unsafe.unsafeUseAsCStringLen source $ \(bytes, count) ->
    copyBytes buffer (castPtr bytes) count

contractViolation :: String -> IO v -> Assertion
contractViolation expected action = do
  outcome <- try action
  case outcome of
    Left (ErrorCall message) -> message @?= expected
    Right _ -> assertFailure Errors.unnoticed
