module Scheme (
  tests,
) where

import Quantex.Scheme (Scheme (MLDSA, MLKEM, SLHDSA, XWing), fromName, name)
import Quantex.Scheme.XWing qualified as XWing
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (testCase, (@?=))

schemes :: [Scheme]
schemes =
  map MLKEM [minBound .. maxBound]
    <> map MLDSA [minBound .. maxBound]
    <> map SLHDSA [minBound .. maxBound]
    <> [XWing]

strangers :: [String]
strangers =
  [ ""
  , " "
  , "ml-kem-768"
  , "ML_KEM_768"
  , "ML-KEM"
  , "ML-KEM-768 "
  , "ML-KEM-7680"
  , "ML-KEM-2048"
  , "SLH-DSA-SHA2-128"
  , "X25519"
  ]

tests :: TestTree
tests =
  testGroup
    "names"
    [ testCase "fromName inverts name for every scheme" $
        mapM_ (\candidate -> fromName (name candidate) @?= Just candidate) schemes
    , testCase "fromName rejects an unknown name" $
        mapM_ (\candidate -> fromName candidate @?= Nothing) strangers
    , testCase "the X-Wing name parses on its own" $
        XWing.fromName XWing.name @?= Just ()
    ]
