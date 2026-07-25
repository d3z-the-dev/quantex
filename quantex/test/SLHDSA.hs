{-# LANGUAGE DataKinds #-}

module SLHDSA (
  katTests,
  propertyTests,
  sizeTests,
) where

import ACVP (
  SigGenGroup (..),
  SigKeyGenGroup (..),
  SigVerGroup (..),
  sigGenGroups,
  sigKeyGenGroups,
  sigVerGroups,
 )
import Data.ByteString (ByteString)
import Data.ByteString qualified as ByteString
import Data.ByteString.Unsafe qualified as Unsafe
import Data.Maybe (fromMaybe)
import Data.Proxy (Proxy (Proxy))
import Data.Word (Word8)
import Foreign.Marshal.Utils (copyBytes)
import Foreign.Ptr (Ptr, castPtr)
import Quantex.Error (QuantexError (VerifyFailure))
import Quantex.Internal.SLHDSA (SlhParam)
import Quantex.Internal.SLHDSA qualified as Foreign
import Quantex.Internal.Validation (intVal)
import Quantex.Scheme.SLHDSA qualified as SLHDSA
import Quantex.Sign (
  DSA (PublicSize, SecretSize, SeedSize, SignSeedSize, SignatureSize),
  context,
  contextEmpty,
  keypairFrom,
  publicKey,
  publicKeyBytes,
  secretKeyAllocate,
  secretKeyBytes,
  seed,
  signDeterministic,
  signFrom,
  signSeed,
  signature,
  signatureBytes,
  verify,
 )
import Quantex.Sign.SLHDSA (
  SLHDSA_SHA2_128f,
  SLHDSA_SHA2_128s,
  SLHDSA_SHA2_192f,
  SLHDSA_SHA2_192s,
  SLHDSA_SHA2_256f,
  SLHDSA_SHA2_256s,
  SLHDSA_SHAKE_128f,
  SLHDSA_SHAKE_128s,
  SLHDSA_SHAKE_192f,
  SLHDSA_SHAKE_192s,
  SLHDSA_SHAKE_256f,
  SLHDSA_SHAKE_256s,
 )
import Support (
  SigVerDecode (Lenient),
  bytes,
  dispatched,
  dsaKeyGenTree,
  dsaSigGenTree,
  dsaSigVerTree,
  orCrash,
  sized,
  tamper,
  unsupported,
 )
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (testCase, (@?=))
import Test.Tasty.QuickCheck (testProperty, (===), (==>))
import Test.Tasty.QuickCheck qualified as QuickCheck

dispatch :: String -> (forall a. DSA a => Proxy a -> r) -> Maybe r
dispatch label run = withEnum <$> SLHDSA.fromName label
  where
    withEnum SLHDSA.SHA2_128s = run (Proxy @SLHDSA_SHA2_128s)
    withEnum SLHDSA.SHAKE_128s = run (Proxy @SLHDSA_SHAKE_128s)
    withEnum SLHDSA.SHA2_128f = run (Proxy @SLHDSA_SHA2_128f)
    withEnum SLHDSA.SHAKE_128f = run (Proxy @SLHDSA_SHAKE_128f)
    withEnum SLHDSA.SHA2_192s = run (Proxy @SLHDSA_SHA2_192s)
    withEnum SLHDSA.SHAKE_192s = run (Proxy @SLHDSA_SHAKE_192s)
    withEnum SLHDSA.SHA2_192f = run (Proxy @SLHDSA_SHA2_192f)
    withEnum SLHDSA.SHAKE_192f = run (Proxy @SLHDSA_SHAKE_192f)
    withEnum SLHDSA.SHA2_256s = run (Proxy @SLHDSA_SHA2_256s)
    withEnum SLHDSA.SHAKE_256s = run (Proxy @SLHDSA_SHAKE_256s)
    withEnum SLHDSA.SHA2_256f = run (Proxy @SLHDSA_SHA2_256f)
    withEnum SLHDSA.SHAKE_256f = run (Proxy @SLHDSA_SHAKE_256f)

katTests :: String -> FilePath -> FilePath -> FilePath -> IO TestTree
katTests label keyGenFile sigGenFile sigVerFile = do
  keyGen <- sigKeyGenGroups keyGenFile
  sigGen <- sigGenGroups sigGenFile
  sigVer <- sigVerGroups sigVerFile
  pure $
    testGroup
      label
      (map keyGenTree keyGen <> concatMap sigGenTree sigGen <> concatMap sigVerTree sigVer)

keyGenTree :: SigKeyGenGroup -> TestTree
keyGenTree group =
  dispatched
    (sigKeyGenSet group)
    (dispatch (sigKeyGenSet group) (`dsaKeyGenTree` group))

sigGenTree :: SigGenGroup -> [TestTree]
sigGenTree (UnsupportedSigGenGroup _) = []
sigGenTree group =
  fromMaybe
    [unsupported (sigGenSet group)]
    (dispatch (sigGenSet group) (`dsaSigGenTree` group))

sigVerTree :: SigVerGroup -> [TestTree]
sigVerTree (UnsupportedSigVerGroup _) = []
sigVerTree group =
  fromMaybe
    [unsupported (sigVerSet group)]
    (dispatch (sigVerSet group) (\proxy -> dsaSigVerTree proxy Lenient group))

sigGenSet :: SigGenGroup -> String
sigGenSet (SigGenGroup set _ _) = set
sigGenSet (PrehashSigGenGroup set _ _ _) = set
sigGenSet (UnsupportedSigGenGroup label) = label

sigVerSet :: SigVerGroup -> String
sigVerSet (SigVerGroup set _) = set
sigVerSet (PrehashSigVerGroup set _ _) = set
sigVerSet (UnsupportedSigVerGroup label) = label

sizeTests :: TestTree
sizeTests =
  testGroup
    "sizes match slh_param_t"
    [ sizeCase (SLHDSA.name SLHDSA.SHA2_128s) (Proxy @SLHDSA_SHA2_128s) Foreign.sha2_128s
    , sizeCase (SLHDSA.name SLHDSA.SHAKE_128s) (Proxy @SLHDSA_SHAKE_128s) Foreign.shake_128s
    , sizeCase (SLHDSA.name SLHDSA.SHA2_128f) (Proxy @SLHDSA_SHA2_128f) Foreign.sha2_128f
    , sizeCase (SLHDSA.name SLHDSA.SHAKE_128f) (Proxy @SLHDSA_SHAKE_128f) Foreign.shake_128f
    , sizeCase (SLHDSA.name SLHDSA.SHA2_192s) (Proxy @SLHDSA_SHA2_192s) Foreign.sha2_192s
    , sizeCase (SLHDSA.name SLHDSA.SHAKE_192s) (Proxy @SLHDSA_SHAKE_192s) Foreign.shake_192s
    , sizeCase (SLHDSA.name SLHDSA.SHA2_192f) (Proxy @SLHDSA_SHA2_192f) Foreign.sha2_192f
    , sizeCase (SLHDSA.name SLHDSA.SHAKE_192f) (Proxy @SLHDSA_SHAKE_192f) Foreign.shake_192f
    , sizeCase (SLHDSA.name SLHDSA.SHA2_256s) (Proxy @SLHDSA_SHA2_256s) Foreign.sha2_256s
    , sizeCase (SLHDSA.name SLHDSA.SHAKE_256s) (Proxy @SLHDSA_SHAKE_256s) Foreign.shake_256s
    , sizeCase (SLHDSA.name SLHDSA.SHA2_256f) (Proxy @SLHDSA_SHA2_256f) Foreign.sha2_256f
    , sizeCase (SLHDSA.name SLHDSA.SHAKE_256f) (Proxy @SLHDSA_SHAKE_256f) Foreign.shake_256f
    ]

sizeCase :: forall a. DSA a => String -> Proxy a -> Ptr SlhParam -> TestTree
sizeCase name _ prm = testCase name $ do
  fromIntegral (Foreign.publicSize prm) @?= intVal @(PublicSize a)
  fromIntegral (Foreign.secretSize prm) @?= intVal @(SecretSize a)
  fromIntegral (Foreign.signatureSize prm) @?= intVal @(SignatureSize a)
  intVal @(SeedSize a) @?= 3 * fromIntegral (Foreign.publicSize prm) `div` 2
  intVal @(SignSeedSize a) @?= fromIntegral (Foreign.publicSize prm) `div` 2

propertyTests :: TestTree
propertyTests =
  testGroup
    "properties"
    [ schemeProperties (SLHDSA.name SLHDSA.SHA2_128f) (Proxy @SLHDSA_SHA2_128f)
    , schemeProperties (SLHDSA.name SLHDSA.SHAKE_128f) (Proxy @SLHDSA_SHAKE_128f)
    , testCase "SLH-DSA-SHA2-128f sign/verify roundtrip on an empty message" $ do
        let (public, secret) = keypairFrom (orCrash (seed @SLHDSA_SHA2_128f (sampleSeed 0x33)))
            signed = signDeterministic secret contextEmpty ByteString.empty
        verify public contextEmpty ByteString.empty signed @?= Right ()
    ]

sampleSeed :: Word8 -> ByteString
sampleSeed = ByteString.replicate (intVal @(SeedSize SLHDSA_SHA2_128f))

-- Hash-based signing is orders of magnitude slower than the lattice schemes.
hashRuns :: Int
hashRuns = 10

limited :: (Show v, QuickCheck.Testable p) => QuickCheck.Gen v -> (v -> p) -> QuickCheck.Property
limited generator = QuickCheck.withNumTests hashRuns . QuickCheck.forAll generator

schemeProperties :: forall a. DSA a => String -> Proxy a -> TestTree
schemeProperties name _ =
  testGroup
    name
    [ testProperty "sign/verify roundtrip" $
        limited material $ \(keySeed, rnd, message) ->
          let (public, secret) = generate keySeed
           in verify public contextEmpty message (attest rnd secret contextEmpty message) === Right ()
    , testProperty "deterministic signing is reproducible" $
        limited ((,) <$> sized (intVal @(SeedSize a)) <*> bytes) $ \(keySeed, message) ->
          let (_, secret) = generate keySeed
              left = signDeterministic secret contextEmpty message
              right = signDeterministic secret contextEmpty message
           in signatureBytes left === signatureBytes right
    , testProperty "deterministic equals hedged with addrnd = PK.seed" $
        limited ((,) <$> sized (intVal @(SeedSize a)) <*> bytes) $ \(keySeed, message) ->
          let (public, secret) = generate keySeed
              pkSeed = ByteString.take (intVal @(SignSeedSize a)) (publicKeyBytes public)
              hedged = attest pkSeed secret contextEmpty message
           in signatureBytes (signDeterministic secret contextEmpty message)
                === signatureBytes hedged
    , testProperty "signature tampering fails verification" $
        limited tampering $ \(keySeed, rnd, message, offset, patch) ->
          patch /= 0 ==>
            let (public, secret) = generate keySeed
                mangled = tamper offset patch (signatureBytes (attest rnd secret contextEmpty message))
                hostile = orCrash (signature @a mangled)
             in verify public contextEmpty message hostile === Left VerifyFailure
    , testProperty "message tampering fails verification" $
        limited tampering $ \(keySeed, rnd, message, offset, patch) ->
          patch /= 0 && not (ByteString.null message) ==>
            let (public, secret) = generate keySeed
                signed = attest rnd secret contextEmpty message
             in verify public contextEmpty (tamper offset patch message) signed === Left VerifyFailure
    , testProperty "context mismatch fails verification" $
        limited material $ \(keySeed, rnd, message) ->
          let (public, secret) = generate keySeed
              bound = orCrash (context (ByteString.singleton 1))
              signed = attest rnd secret bound message
           in verify public contextEmpty message signed === Left VerifyFailure
    , testProperty "public key length is validated" $
        limited (QuickCheck.choose (0, 2 * intVal @(PublicSize a))) $ \count ->
          count /= intVal @(PublicSize a) ==>
            case publicKey @a (ByteString.replicate count 0) of
              Left _ -> True
              Right _ -> False
    , testProperty "secretKeyAllocate imports a well-formed key" $
        limited (sized (intVal @(SeedSize a))) $ \keySeed ->
          let (_, secret) = generate keySeed
              stored = secretKeyBytes secret
           in QuickCheck.ioProperty $ do
                outcome <- secretKeyAllocate @a $ \buffer ->
                  Unsafe.unsafeUseAsCStringLen stored $ \(source, count) ->
                    copyBytes buffer (castPtr source) count
                pure $ case outcome of
                  Right imported -> secretKeyBytes imported === stored
                  Left failure -> QuickCheck.counterexample (show failure) False
    ]
  where
    material = (,,) <$> sized (intVal @(SeedSize a)) <*> sized (intVal @(SignSeedSize a)) <*> bytes
    tampering =
      (,,,,)
        <$> sized (intVal @(SeedSize a))
        <*> sized (intVal @(SignSeedSize a))
        <*> bytes
        <*> QuickCheck.choose (0, intVal @(SignatureSize a) - 1)
        <*> QuickCheck.arbitrary
    generate keySeed = keypairFrom (orCrash (seed @a keySeed))
    attest rnd = signFrom (orCrash (signSeed @a rnd))
