module Main (main) where

import Codec qualified
import Control.Exception (try)
import Data.ByteString qualified as ByteString
import Data.Maybe (fromMaybe)
import Errors qualified
import Failures qualified
import Instances qualified
import MLDSA qualified
import MLKEM qualified
import Prehash qualified
import Quantex.Error (QuantexError (EntropyRequestInvalid))
import Quantex.Internal.Bytes (constEq, destroy, reserve, reveal, secret, size)
import Quantex.Random (entropy, entropySecret)
import Roles qualified
import SLHDSA qualified
import Scheme qualified
import Sizes qualified
import Smoke qualified
import Support (bytes)
import System.Environment (lookupEnv)
import Test.Tasty (TestTree, defaultMain, testGroup)
import Test.Tasty.HUnit (assertBool, assertFailure, testCase, (@?=))
import Test.Tasty.QuickCheck (testProperty, (===), (==>))
import Test.Tasty.QuickCheck qualified as QuickCheck
import Vectors qualified
import XWing qualified

main :: IO ()
main = do
  kem <-
    MLKEM.katTests
      Vectors.bundledLabel
      Vectors.mlkemKeyGen
      Vectors.mlkemEncapDecap
  dsa <-
    MLDSA.katTests
      Vectors.bundledLabel
      Vectors.mldsaKeyGen
      Vectors.mldsaSigGen
      Vectors.mldsaSigVer
  slh <-
    SLHDSA.katTests
      Vectors.bundledLabel
      Vectors.slhdsaKeyGen
      Vectors.slhdsaSigGen
      Vectors.slhdsaSigVer
  xwing <-
    XWing.katTests
      Vectors.specLabel
      Vectors.xwing
  kemRevised <- MLKEM.encapDecapTests Vectors.bundledRevisedLabel Vectors.mlkemEncapDecapRevised
  dsaRevised <- MLDSA.sigGenTests Vectors.bundledRevisedLabel Vectors.mldsaSigGenRevised
  extended <- extendedTests
  defaultMain $
    testGroup
      "quantex"
      ( [ testGroup "Quantex.Internal.Bytes" bytesTests
        , testGroup "Quantex.Random" randomTests
        , testGroup "Quantex.KEM.MLKEM" [kem, kemRevised, MLKEM.propertyTests]
        , testGroup "Quantex.Sign.MLDSA" [dsa, dsaRevised, MLDSA.propertyTests]
        , testGroup "Quantex.Sign.SLHDSA" [slh, SLHDSA.sizeTests, SLHDSA.propertyTests]
        , testGroup "Quantex.KEM.XWing" [xwing, XWing.propertyTests]
        , testGroup "Quantex.Codec" [Codec.tests]
        , testGroup "Quantex.Sign.Prehash" [Prehash.digestTests, Prehash.propertyTests]
        , testGroup "Quantex.Scheme" [Scheme.tests]
        , testGroup "Quantex.KEM & Quantex.Sign" [Smoke.tests]
        , Sizes.tests
        , Instances.tests
        , Failures.tests
        , Roles.tests
        ]
          <> extended
      )

extendedTests :: IO [TestTree]
extendedTests = do
  requested <- lookupEnv Vectors.extendedFlag
  cache <- fromMaybe Vectors.defaultCache <$> lookupEnv Vectors.cacheEnv
  case requested of
    Just flag
      | flag /= "" && flag /= "0" -> do
          kem <-
            MLKEM.katTests
              Vectors.extendedMlkemLabel
              (Vectors.extendedMlkemKeyGen cache)
              (Vectors.extendedMlkemEncapDecap cache)
          dsa <-
            MLDSA.katTests
              Vectors.extendedMldsaLabel
              (Vectors.extendedMldsaKeyGen cache)
              (Vectors.extendedMldsaSigGen cache)
              (Vectors.extendedMldsaSigVer cache)
          slh <-
            SLHDSA.katTests
              Vectors.extendedSlhdsaLabel
              (Vectors.extendedSlhdsaKeyGen cache)
              (Vectors.extendedSlhdsaSigGen cache)
              (Vectors.extendedSlhdsaSigVer cache)
          kemRevised <-
            MLKEM.encapDecapTests
              Vectors.extendedMlkemRevisedLabel
              (Vectors.extendedMlkemEncapDecapRevised cache)
          dsaRevised <-
            MLDSA.sigGenTests
              Vectors.extendedMldsaRevisedLabel
              (Vectors.extendedMldsaSigGenRevised cache)
          pure [kem, kemRevised, dsa, dsaRevised, slh]
    _ -> pure []

bytesTests :: [TestTree]
bytesTests =
  [ testProperty "secret/reveal roundtrip" $
      QuickCheck.forAll bytes $ \original ->
        reveal (secret original) === original
  , testProperty "size matches source length" $
      QuickCheck.forAll bytes $ \original ->
        size (secret original) === ByteString.length original
  , testProperty "constEq is reflexive over equal contents" $
      QuickCheck.forAll bytes $ \original ->
        constEq (secret original) (secret original)
  , testProperty "constEq detects differing contents" $
      QuickCheck.forAll bytes $ \left ->
        QuickCheck.forAll bytes $ \right ->
          left /= right ==> not (constEq (secret left) (secret right))
  , testCase "constEq rejects length mismatch" $
      constEq (secret (ByteString.replicate 32 0)) (secret (ByteString.replicate 31 0))
        @?= False
  , testCase "reserve yields a zeroed buffer of the requested size" $
      mapM_
        ( \count -> do
            reserved <- reserve count
            size reserved @?= count
            reveal reserved @?= ByteString.replicate count 0
        )
        [0, 1, 4096, 4097]
  , -- Reading a destroyed secret is a use-after-free, so idempotence is the
    -- only observable contract.
    testCase "destroy is idempotent" $ do
      stored <- reserve 64
      destroy stored
      destroy stored
  ]

randomTests :: [TestTree]
randomTests =
  [ testCase "entropy returns the requested length" $
      mapM_
        (\count -> entropy count >>= \drawn -> ByteString.length drawn @?= count)
        [0, 1, 33, 4096]
  , testCase "entropy draws are not degenerate" $ do
      first <- entropy 32
      second <- entropy 32
      assertBool "two 32-byte draws must differ" (first /= second)
      assertBool "a 32-byte draw must not be all zeros" (first /= ByteString.replicate 32 0)
  , testCase "entropy rejects a negative request" $ do
      outcome <- try (entropy (-1))
      case outcome of
        Left (EntropyRequestInvalid requested) -> requested @?= (-1)
        Left failure -> assertFailure (Errors.unexpected <> show failure)
        Right _ -> assertFailure "negative entropy request accepted"
  , testCase "entropySecret returns the requested length" $
      mapM_
        (\count -> entropySecret count >>= \drawn -> size drawn @?= count)
        [0, 1, 33, 4096]
  , testCase "entropySecret draws are not degenerate" $ do
      first <- entropySecret 32
      second <- entropySecret 32
      assertBool "two 32-byte draws must differ" (not (constEq first second))
      assertBool
        "a 32-byte draw must not be all zeros"
        (reveal first /= ByteString.replicate 32 0)
  , testCase "entropySecret rejects a negative request" $ do
      outcome <- try (entropySecret (-1))
      case outcome of
        Left (EntropyRequestInvalid requested) -> requested @?= (-1)
        Left failure -> assertFailure (Errors.unexpected <> show failure)
        Right _ -> assertFailure "negative entropy request accepted"
  ]
