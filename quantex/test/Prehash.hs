{-# LANGUAGE DataKinds #-}

module Prehash (
  digestTests,
  propertyTests,
) where

import Data.ByteString (ByteString)
import Data.ByteString qualified as ByteString
import Data.Proxy (Proxy (Proxy))
import Hex qualified
import Quantex.Error (QuantexError (InvalidDigestLength, VerifyFailure))
import Quantex.Internal.Validation (intVal)
import Quantex.Scheme qualified as Scheme
import Quantex.Sign (
  DSA (SeedSize, SignSeedSize),
  context,
  contextEmpty,
  keypairFrom,
  scheme,
  seed,
  signDigestFrom,
  signFrom,
  signSeed,
  verify,
  verifyDigest,
  verifyPrehashed,
 )
import Quantex.Sign.MLDSA (MLDSA44, MLDSA65, MLDSA87)
import Quantex.Sign.Prehash (
  PrehashAlgorithm (..),
  digest,
  digestAlgorithm,
  digestBytes,
  digestSize,
  prehash,
 )
import Quantex.Sign.SLHDSA (SLHDSA_SHA2_128f, SLHDSA_SHAKE_128f)
import Support (bytes, orCrash, sized, tamper)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (Assertion, assertFailure, testCase, (@?=))
import Test.Tasty.QuickCheck (testProperty, (===), (==>))
import Test.Tasty.QuickCheck qualified as QuickCheck

message :: ByteString
message = ByteString.pack [0x61, 0x62, 0x63]

digestVectors :: [(PrehashAlgorithm, String)]
digestVectors =
  [ (SHA2_224, "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7")
  , (SHA2_256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
  ,
    ( SHA2_384
    , "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed"
        <> "8086072ba1e7cc2358baeca134c825a7"
    )
  ,
    ( SHA2_512
    , "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        <> "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    )
  , (SHA2_512_224, "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa")
  , (SHA2_512_256, "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23")
  , (SHA3_224, "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf")
  , (SHA3_256, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532")
  ,
    ( SHA3_384
    , "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b2"
        <> "98d88cea927ac7f539f1edf228376d25"
    )
  ,
    ( SHA3_512
    , "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e"
        <> "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
    )
  , (SHAKE_128, "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8")
  ,
    ( SHAKE_256
    , "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
        <> "d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4"
    )
  ]

digestTests :: TestTree
digestTests =
  testGroup
    "Quantex.Sign.Prehash"
    [ testGroup
        "known answers over \"abc\""
        [ testCase (show algorithm) (digestAssert algorithm expected)
        | (algorithm, expected) <- digestVectors
        ]
    , testGroup
        "declared size matches output"
        [ testCase
            (show algorithm)
            (digestSize algorithm @?= ByteString.length (digestBytes (prehash algorithm message)))
        | algorithm <- [minBound .. maxBound]
        ]
    , testGroup "smart constructor accepts the exact length" acceptCases
    , testGroup "smart constructor rejects a longer input" longerCases
    , testGroup "smart constructor rejects a shorter input" shorterCases
    , testGroup "smart constructor rejects the empty input" emptyCases
    ]
  where
    acceptCases =
      [ testCase (show algorithm) $
          fmap digestAlgorithm (digest algorithm (ByteString.replicate (digestSize algorithm) 0))
            @?= Right algorithm
      | algorithm <- [minBound .. maxBound]
      ]
    longerCases =
      [rejection algorithm (digestSize algorithm + 1) | algorithm <- [minBound .. maxBound]]
    shorterCases =
      [rejection algorithm (digestSize algorithm - 1) | algorithm <- [minBound .. maxBound]]
    emptyCases = [rejection algorithm 0 | algorithm <- [minBound .. maxBound]]
    rejection algorithm count =
      testCase (show algorithm) $
        case digest algorithm (ByteString.replicate count 0) of
          Left failure -> failure @?= InvalidDigestLength (digestSize algorithm) count
          Right _ -> assertFailure "digest accepted a mismatched input length"

digestAssert :: PrehashAlgorithm -> String -> Assertion
digestAssert algorithm expected = do
  want <- maybe (assertFailure "malformed KAT hex") pure (Hex.decode expected)
  digestBytes (prehash algorithm message) @?= want

latticeRuns, hashRuns :: Int
latticeRuns = 100
hashRuns = 10

propertyTests :: TestTree
propertyTests =
  testGroup
    "properties"
    [ schemeProperties latticeRuns (Proxy @MLDSA44)
    , schemeProperties latticeRuns (Proxy @MLDSA65)
    , schemeProperties latticeRuns (Proxy @MLDSA87)
    , schemeProperties hashRuns (Proxy @SLHDSA_SHA2_128f)
    , schemeProperties hashRuns (Proxy @SLHDSA_SHAKE_128f)
    ]

algorithms :: QuickCheck.Gen PrehashAlgorithm
algorithms = QuickCheck.elements [minBound .. maxBound]

digestBound :: Int
digestBound = maximum (map digestSize [minBound .. maxBound])

schemeProperties :: forall a. DSA a => Int -> Proxy a -> TestTree
schemeProperties count proxy =
  testGroup
    (Scheme.name (scheme proxy))
    [ testProperty "prehash sign/verify roundtrip" $
        QuickCheck.withNumTests count $
          QuickCheck.forAll material $ \(keySeed, rnd, algorithm, payload) ->
            let (public, secret) = generate keySeed
                signed = attest rnd secret contextEmpty (prehash algorithm payload)
             in verifyPrehashed public contextEmpty algorithm payload signed === Right ()
    , testProperty "digest sign/verify roundtrip" $
        QuickCheck.withNumTests count $
          QuickCheck.forAll material $ \(keySeed, rnd, algorithm, payload) ->
            let (public, secret) = generate keySeed
                dgst = prehash algorithm payload
                signed = attest rnd secret contextEmpty dgst
             in verifyDigest public contextEmpty dgst signed === Right ()
    , testProperty "a pure signature is rejected by prehash verification" $
        QuickCheck.withNumTests count $
          QuickCheck.forAll material $ \(keySeed, rnd, algorithm, payload) ->
            let (public, secret) = generate keySeed
                signed = pureAttest rnd secret contextEmpty payload
             in verifyPrehashed public contextEmpty algorithm payload signed === Left VerifyFailure
    , testProperty "a prehash signature is rejected by pure verification" $
        QuickCheck.withNumTests count $
          QuickCheck.forAll material $ \(keySeed, rnd, algorithm, payload) ->
            let (public, secret) = generate keySeed
                signed = attest rnd secret contextEmpty (prehash algorithm payload)
             in verify public contextEmpty payload signed === Left VerifyFailure
    , testProperty "digest tampering fails verification" $
        QuickCheck.withNumTests count $
          QuickCheck.forAll tampering $ \(keySeed, rnd, algorithm, payload, offset, patch) ->
            patch /= 0 ==>
              let (public, secret) = generate keySeed
                  dgst = prehash algorithm payload
                  signed = attest rnd secret contextEmpty dgst
                  tampered = tamper offset patch (digestBytes dgst)
                  mangled = orCrash (digest algorithm tampered)
               in verifyDigest public contextEmpty mangled signed === Left VerifyFailure
    , testProperty "context mismatch fails verification" $
        QuickCheck.withNumTests count $
          QuickCheck.forAll material $ \(keySeed, rnd, algorithm, payload) ->
            let (public, secret) = generate keySeed
                bound = orCrash (context (ByteString.singleton 1))
                dgst = prehash algorithm payload
                signed = attest rnd secret bound dgst
             in verifyDigest public contextEmpty dgst signed === Left VerifyFailure
    ]
  where
    material =
      (,,,)
        <$> sized (intVal @(SeedSize a))
        <*> sized (intVal @(SignSeedSize a))
        <*> algorithms
        <*> bytes
    tampering =
      (,,,,,)
        <$> sized (intVal @(SeedSize a))
        <*> sized (intVal @(SignSeedSize a))
        <*> algorithms
        <*> bytes
        <*> QuickCheck.choose (0, digestBound - 1)
        <*> QuickCheck.arbitrary
    generate keySeed = keypairFrom (orCrash (seed @a keySeed))
    attest rnd = signDigestFrom (orCrash (signSeed @a rnd))
    pureAttest rnd = signFrom (orCrash (signSeed @a rnd))
