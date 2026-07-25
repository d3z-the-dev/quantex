module Support (
  orCrash,
  orFail,
  unsupported,
  dispatched,
  bytes,
  sized,
  tamper,
  rhoBytes,
  digestTrailerBytes,
  dsaKeyGenTree,
  dsaSigGenTree,
  dsaSigVerTree,
  SigVerDecode (..),
) where

import ACVP (
  SigGenCase (..),
  SigGenGroup (..),
  SigKeyGenCase (..),
  SigKeyGenGroup (..),
  SigVerCase (..),
  SigVerGroup (..),
 )
import Data.Bits (xor)
import Data.ByteString (ByteString)
import Data.ByteString qualified as ByteString
import Data.Maybe (fromMaybe)
import Data.Proxy (Proxy)
import Data.Word (Word8)
import Errors qualified
import Labels qualified
import Quantex.Error (QuantexError (VerifyFailure))
import Quantex.Sign (
  DSA,
  context,
  keypairFrom,
  publicKey,
  publicKeyBytes,
  secretKey,
  secretKeyBytes,
  seed,
  signSeed,
  signature,
  signatureBytes,
 )
import Quantex.Sign qualified as Sign
import Quantex.Sign.Prehash (PrehashAlgorithm, prehash)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (Assertion, assertFailure, testCase, (@?=))
import Test.Tasty.QuickCheck qualified as QuickCheck

orCrash :: Show e => Either e v -> v
orCrash = either (error . show) id

orFail :: Show e => Either e v -> IO v
orFail = either (\failure -> assertFailure (Errors.unexpected <> show failure)) pure

unsupported :: String -> TestTree
unsupported set = testCase ("unsupported parameter set " <> set) (assertFailure set)

dispatched :: String -> Maybe TestTree -> TestTree
dispatched set = fromMaybe (unsupported set)

bytes :: QuickCheck.Gen ByteString
bytes = ByteString.pack <$> QuickCheck.arbitrary

sized :: Int -> QuickCheck.Gen ByteString
sized count = ByteString.pack <$> QuickCheck.vectorOf count QuickCheck.arbitrary

-- FIPS 203 §7.1-§7.3: ek ends with rho (32), dk ends with H(ek) || z (64).
-- Both trailers are fixed-width across parameter sets, so end offsets hold.
rhoBytes :: Int
rhoBytes = 32

digestTrailerBytes :: Int
digestTrailerBytes = 64

tamper :: Int -> Word8 -> ByteString -> ByteString
tamper offset patch source =
  let index = offset `mod` ByteString.length source
      original = ByteString.index source index
   in ByteString.concat
        [ ByteString.take index source
        , ByteString.singleton (original `xor` patch)
        , ByteString.drop (index + 1) source
        ]

dsaKeyGenTree :: forall a. DSA a => Proxy a -> SigKeyGenGroup -> TestTree
dsaKeyGenTree proxy group =
  testGroup
    ("keyGen " <> sigKeyGenSet group)
    [ testCase (Labels.tcId <> show (sigKeyGenId kase)) (keyGenAssert proxy kase)
    | kase <- sigKeyGenCases group
    ]

keyGenAssert :: forall a. DSA a => Proxy a -> SigKeyGenCase -> Assertion
keyGenAssert _ kase = do
  coins <- orFail (seed @a (sigKeyGenSeed kase))
  let (public, secret) = keypairFrom coins
  publicKeyBytes public @?= sigKeyGenPk kase
  secretKeyBytes secret @?= sigKeyGenSk kase

dsaSigGenTree :: forall a. DSA a => Proxy a -> SigGenGroup -> [TestTree]
dsaSigGenTree _ (UnsupportedSigGenGroup _) = []
dsaSigGenTree proxy (SigGenGroup set deterministic cases) =
  [ testGroup
      ("sigGen " <> mode deterministic <> " " <> set)
      [ testCase (Labels.tcId <> show (sigGenId kase)) (pureSigGenAssert proxy deterministic kase)
      | kase <- cases
      ]
  ]
dsaSigGenTree proxy (PrehashSigGenGroup set deterministic algorithm cases) =
  [ testGroup
      ("sigGen preHash " <> show algorithm <> " " <> mode deterministic <> " " <> set)
      [ testCase
          (Labels.tcId <> show (sigGenId kase))
          (prehashSigGenAssert proxy deterministic algorithm kase)
      | kase <- cases
      ]
  ]

mode :: Bool -> String
mode deterministic = if deterministic then "deterministic" else "hedged"

pureSigGenAssert :: forall a. DSA a => Proxy a -> Bool -> SigGenCase -> Assertion
pureSigGenAssert _ deterministic kase = do
  key <- orFail (secretKey @a (sigGenSk kase))
  signContext <- orFail (context (sigGenContext kase))
  signed <-
    if deterministic
      then pure (Sign.signDeterministic key signContext (sigGenMessage kase))
      else do
        rnd <- maybe (assertFailure Errors.hedgedWithoutRandomness) pure (sigGenRnd kase)
        coins <- orFail (signSeed @a rnd)
        pure (Sign.signFrom coins key signContext (sigGenMessage kase))
  signatureBytes signed @?= sigGenSignature kase

prehashSigGenAssert ::
  forall a. DSA a => Proxy a -> Bool -> PrehashAlgorithm -> SigGenCase -> Assertion
prehashSigGenAssert _ deterministic algorithm kase = do
  key <- orFail (secretKey @a (sigGenSk kase))
  signContext <- orFail (context (sigGenContext kase))
  let dgst = prehash algorithm (sigGenMessage kase)
  signed <-
    if deterministic
      then pure (Sign.signDigestDeterministic key signContext dgst)
      else do
        rnd <- maybe (assertFailure Errors.hedgedWithoutRandomness) pure (sigGenRnd kase)
        coins <- orFail (signSeed @a rnd)
        pure (Sign.signDigestFrom coins key signContext dgst)
  signatureBytes signed @?= sigGenSignature kase

data SigVerDecode = Strict | Lenient

dsaSigVerTree :: forall a. DSA a => Proxy a -> SigVerDecode -> SigVerGroup -> [TestTree]
dsaSigVerTree _ _ (UnsupportedSigVerGroup _) = []
dsaSigVerTree proxy discipline (SigVerGroup set cases) =
  [ testGroup
      ("sigVer " <> set)
      [ testCase (Labels.tcId <> show (sigVerId kase)) (pureSigVerAssert proxy discipline kase)
      | kase <- cases
      ]
  ]
dsaSigVerTree proxy discipline (PrehashSigVerGroup set algorithm cases) =
  [ testGroup
      ("sigVer preHash " <> show algorithm <> " " <> set)
      [ testCase
          (Labels.tcId <> show (sigVerId kase))
          (prehashSigVerAssert proxy discipline algorithm kase)
      | kase <- cases
      ]
  ]

pureSigVerAssert :: forall a. DSA a => Proxy a -> SigVerDecode -> SigVerCase -> Assertion
pureSigVerAssert _ discipline kase = do
  public <- orFail (publicKey @a (sigVerPk kase))
  signContext <- orFail (context (sigVerContext kase))
  case (discipline, signature @a (sigVerSignature kase)) of
    (Strict, decoded) -> do
      signed <- orFail decoded
      Sign.verify public signContext (sigVerMessage kase) signed
        @?= if sigVerPassed kase then Right () else Left VerifyFailure
    (Lenient, Left rejection)
      | sigVerPassed kase -> assertFailure (Errors.prematureRejection <> show rejection)
      | otherwise -> pure ()
    (Lenient, Right signed) ->
      Sign.verify public signContext (sigVerMessage kase) signed
        @?= if sigVerPassed kase then Right () else Left VerifyFailure

prehashSigVerAssert ::
  forall a. DSA a => Proxy a -> SigVerDecode -> PrehashAlgorithm -> SigVerCase -> Assertion
prehashSigVerAssert _ discipline algorithm kase = do
  public <- orFail (publicKey @a (sigVerPk kase))
  signContext <- orFail (context (sigVerContext kase))
  let dgst = prehash algorithm (sigVerMessage kase)
  case (discipline, signature @a (sigVerSignature kase)) of
    (Strict, decoded) -> do
      signed <- orFail decoded
      Sign.verifyDigest public signContext dgst signed
        @?= if sigVerPassed kase then Right () else Left VerifyFailure
    (Lenient, Left rejection)
      | sigVerPassed kase -> assertFailure (Errors.prematureRejection <> show rejection)
      | otherwise -> pure ()
    (Lenient, Right signed) ->
      Sign.verifyDigest public signContext dgst signed
        @?= if sigVerPassed kase then Right () else Left VerifyFailure
