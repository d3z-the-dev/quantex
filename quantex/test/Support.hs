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
  signingKey,
  signingCoins,
  mode,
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
  SecretKey,
  SignSeed,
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

-- FIPS 203 sections 7.1 to 7.3: ek ends with rho (32), dk ends with H(ek) || z (64).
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
dsaSigGenTree _ (InternalSigGenGroup {}) = []
dsaSigGenTree proxy (SigGenGroup set deterministic cases) =
  [ testGroup
      ("sigGen " <> mode deterministic <> " " <> set)
      [ testCase (Labels.tcId <> show (sigGenId kase)) (pureSigGenAssert proxy deterministic kase)
      | kase <- cases
      ]
  ]
dsaSigGenTree proxy (PrehashSigGenGroup set deterministic cases) =
  [ testGroup
      ("sigGen preHash " <> mode deterministic <> " " <> set)
      [ testCase
          (Labels.tcId <> show (sigGenId kase) <> hashLabel (sigGenHashAlg kase))
          (prehashSigGenAssert proxy deterministic kase)
      | kase <- cases
      ]
  ]

hashLabel :: Maybe PrehashAlgorithm -> String
hashLabel = maybe "" ((" " <>) . show)

hashAlgorithm :: Maybe PrehashAlgorithm -> IO PrehashAlgorithm
hashAlgorithm = maybe (assertFailure Errors.missingHashAlgorithm) pure

mode :: Bool -> String
mode deterministic = if deterministic then "deterministic" else "hedged"

-- A FIPS 204-tr1 case may give the signing key as its 32-byte seed. The expanded sk
-- of the case then checks key expansion.
signingKey :: forall a. DSA a => SigGenCase -> IO (SecretKey a)
signingKey kase = case sigGenSeed kase of
  Nothing -> orFail (secretKey @a (sigGenSk kase))
  Just material -> do
    coins <- orFail (seed @a material)
    let (_, key) = keypairFrom coins
    secretKeyBytes key @?= sigGenSk kase
    pure key

signingCoins :: forall a. DSA a => SigGenCase -> IO (SignSeed a)
signingCoins kase =
  maybe (assertFailure Errors.hedgedWithoutRandomness) pure (sigGenRnd kase) >>= orFail . signSeed

pureSigGenAssert :: forall a. DSA a => Proxy a -> Bool -> SigGenCase -> Assertion
pureSigGenAssert _ deterministic kase = do
  key <- signingKey @a kase
  signContext <- orFail (context (sigGenContext kase))
  signed <-
    if deterministic
      then pure (Sign.signDeterministic key signContext (sigGenMessage kase))
      else (\coins -> Sign.signFrom coins key signContext (sigGenMessage kase)) <$> signingCoins kase
  signatureBytes signed @?= sigGenSignature kase

prehashSigGenAssert :: forall a. DSA a => Proxy a -> Bool -> SigGenCase -> Assertion
prehashSigGenAssert _ deterministic kase = do
  algorithm <- hashAlgorithm (sigGenHashAlg kase)
  key <- signingKey @a kase
  signContext <- orFail (context (sigGenContext kase))
  let dgst = prehash algorithm (sigGenMessage kase)
  signed <-
    if deterministic
      then pure (Sign.signDigestDeterministic key signContext dgst)
      else (\coins -> Sign.signDigestFrom coins key signContext dgst) <$> signingCoins kase
  signatureBytes signed @?= sigGenSignature kase

data SigVerDecode = Strict | Lenient

dsaSigVerTree :: forall a. DSA a => Proxy a -> SigVerDecode -> SigVerGroup -> [TestTree]
dsaSigVerTree _ _ (UnsupportedSigVerGroup _) = []
dsaSigVerTree _ _ (InternalSigVerGroup {}) = []
dsaSigVerTree proxy discipline (SigVerGroup set cases) =
  [ testGroup
      ("sigVer " <> set)
      [ testCase (Labels.tcId <> show (sigVerId kase)) (pureSigVerAssert proxy discipline kase)
      | kase <- cases
      ]
  ]
dsaSigVerTree proxy discipline (PrehashSigVerGroup set cases) =
  [ testGroup
      ("sigVer preHash " <> set)
      [ testCase
          (Labels.tcId <> show (sigVerId kase) <> hashLabel (sigVerHashAlg kase))
          (prehashSigVerAssert proxy discipline kase)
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

prehashSigVerAssert :: forall a. DSA a => Proxy a -> SigVerDecode -> SigVerCase -> Assertion
prehashSigVerAssert _ discipline kase = do
  algorithm <- hashAlgorithm (sigVerHashAlg kase)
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
