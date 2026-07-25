module Smoke (
  tests,
) where

import Data.ByteString (ByteString)
import Data.ByteString qualified as ByteString
import Quantex.KEM qualified as KEM
import Quantex.KEM.MLKEM (MLKEM768)
import Quantex.Sign qualified as Sign
import Quantex.Sign.MLDSA (MLDSA65)
import Quantex.Sign.Prehash (PrehashAlgorithm (SHA2_256))
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, testCase, (@?=))

message :: ByteString
message = ByteString.replicate 32 5

tests :: TestTree
tests =
  testGroup
    "entropy-backed wrappers"
    [ testCase "keypair/encaps/decaps agree on the shared secret" $ do
        (public, secret) <- KEM.keypair @MLKEM768
        (encapsulated, shared) <- KEM.encaps public
        assertBool
          "decapsulated secret must match the encapsulated one"
          (KEM.sharedSecretEq (KEM.decaps secret encapsulated) shared)
    , testCase "keypair/sign/verify roundtrip" $ do
        (public, secret) <- Sign.keypair @MLDSA65
        signed <- Sign.sign secret Sign.contextEmpty message
        Sign.verify public Sign.contextEmpty message signed @?= Right ()
    , testCase "signPrehashed/verifyPrehashed roundtrip" $ do
        (public, secret) <- Sign.keypair @MLDSA65
        signed <- Sign.signPrehashed secret Sign.contextEmpty SHA2_256 message
        Sign.verifyPrehashed public Sign.contextEmpty SHA2_256 message signed @?= Right ()
    ]
