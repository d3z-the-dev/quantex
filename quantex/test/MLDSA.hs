module MLDSA (
  katTests,
  propertyTests,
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
import Foreign.Ptr (castPtr)
import Quantex.Error (QuantexError (ContextTooLong, InvalidKeyEncoding, VerifyFailure))
import Quantex.Internal.Validation (intVal)
import Quantex.Scheme.MLDSA qualified as MLDSA
import Quantex.Sign (
  DSA (PublicSize, SeedSize, SignSeedSize, SignatureSize),
  context,
  contextBytes,
  contextEmpty,
  keypairFrom,
  publicKey,
  secretKey,
  secretKeyAllocate,
  secretKeyBytes,
  seed,
  signDeterministic,
  signFrom,
  signSeed,
  signature,
  signatureBytes,
  verify,
  withSecretKey,
 )
import Quantex.Sign.MLDSA (MLDSA44, MLDSA65, MLDSA87)
import Support (
  SigVerDecode (Strict),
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
dispatch label run = withEnum <$> MLDSA.fromName label
  where
    withEnum MLDSA.MLDSA44 = run (Proxy @MLDSA44)
    withEnum MLDSA.MLDSA65 = run (Proxy @MLDSA65)
    withEnum MLDSA.MLDSA87 = run (Proxy @MLDSA87)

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
    (dispatch (sigVerSet group) (\proxy -> dsaSigVerTree proxy Strict group))

sigGenSet :: SigGenGroup -> String
sigGenSet (SigGenGroup set _ _) = set
sigGenSet (PrehashSigGenGroup set _ _ _) = set
sigGenSet (UnsupportedSigGenGroup label) = label

sigVerSet :: SigVerGroup -> String
sigVerSet (SigVerGroup set _) = set
sigVerSet (PrehashSigVerGroup set _ _) = set
sigVerSet (UnsupportedSigVerGroup label) = label

propertyTests :: TestTree
propertyTests =
  testGroup
    "properties"
    [ schemeProperties (MLDSA.name MLDSA.MLDSA44) (Proxy @MLDSA44)
    , schemeProperties (MLDSA.name MLDSA.MLDSA65) (Proxy @MLDSA65)
    , schemeProperties (MLDSA.name MLDSA.MLDSA87) (Proxy @MLDSA87)
    , testProperty "context longer than 255 bytes is rejected" $
        QuickCheck.forAll (QuickCheck.choose (256, 1024)) $ \count ->
          case context (ByteString.replicate count 0) of
            Left (ContextTooLong reported) -> reported === count
            _ -> QuickCheck.property False
    , testCase "context of exactly 255 bytes is accepted" $
        fmap contextBytes (context (ByteString.replicate 255 0xAB))
          @?= Right (ByteString.replicate 255 0xAB)
    , testCase "sign/verify roundtrip on an empty message" $ do
        let (public, secret) = keypairFrom (orCrash (seed @MLDSA65 (sampleSeed 0x11)))
            signed = signDeterministic secret contextEmpty ByteString.empty
        verify public contextEmpty ByteString.empty signed @?= Right ()
    , testCase "withSecretKey borrows the same bytes secretKeyBytes reveals" $ do
        let (_, secret) = keypairFrom (orCrash (seed @MLDSA65 (sampleSeed 0x22)))
            expected = secretKeyBytes secret
        observed <- withSecretKey secret $ \pointer count ->
          ByteString.packCStringLen (castPtr pointer, count)
        observed @?= expected
    ]

sampleSeed :: Word8 -> ByteString
sampleSeed = ByteString.replicate (intVal @(SeedSize MLDSA65))

-- FIPS 204 §7.2 layout rho (32) || K (32) || tr (64) || s1 || s2 || t0 puts s1 at
-- 128. 0xFF is not an eta-bounded coefficient, so a polluted s1 must fail decode.
coefficientStart, pollution :: Int
coefficientStart = 128
pollution = 96

pollute :: ByteString -> ByteString
pollute stored =
  ByteString.take coefficientStart stored
    <> ByteString.replicate (min pollution (ByteString.length trailer)) 0xFF
    <> ByteString.drop pollution trailer
  where
    trailer = ByteString.drop coefficientStart stored

schemeProperties :: forall a. DSA a => String -> Proxy a -> TestTree
schemeProperties name _ =
  testGroup
    name
    [ testProperty "sign/verify roundtrip" $
        QuickCheck.forAll material $ \(keySeed, rnd, message) ->
          let (public, secret) = generate keySeed
           in verify public contextEmpty message (attest rnd secret contextEmpty message) === Right ()
    , testProperty "deterministic signing is reproducible" $
        QuickCheck.forAll ((,) <$> sized (intVal @(SeedSize a)) <*> bytes) $ \(keySeed, message) ->
          let (_, secret) = generate keySeed
              left = signDeterministic secret contextEmpty message
              right = signDeterministic secret contextEmpty message
           in signatureBytes left === signatureBytes right
    , testProperty "signature tampering fails verification" $
        QuickCheck.forAll tampering $ \(keySeed, rnd, message, offset, patch) ->
          patch /= 0 ==>
            let (public, secret) = generate keySeed
                mangled = tamper offset patch (signatureBytes (attest rnd secret contextEmpty message))
                hostile = orCrash (signature @a mangled)
             in verify public contextEmpty message hostile === Left VerifyFailure
    , testProperty "message tampering fails verification" $
        QuickCheck.forAll tampering $ \(keySeed, rnd, message, offset, patch) ->
          patch /= 0 && not (ByteString.null message) ==>
            let (public, secret) = generate keySeed
                signed = attest rnd secret contextEmpty message
             in verify public contextEmpty (tamper offset patch message) signed === Left VerifyFailure
    , testProperty "context mismatch fails verification" $
        QuickCheck.forAll material $ \(keySeed, rnd, message) ->
          let (public, secret) = generate keySeed
              bound = orCrash (context (ByteString.singleton 1))
              signed = attest rnd secret bound message
           in verify public contextEmpty message signed === Left VerifyFailure
    , testProperty "public key length is validated" $
        QuickCheck.forAll (QuickCheck.choose (0, 2 * intVal @(PublicSize a))) $ \count ->
          count /= intVal @(PublicSize a) ==>
            case publicKey @a (ByteString.replicate count 0) of
              Left _ -> True
              Right _ -> False
    , testProperty "eta-bounded check rejects an oversized s1/s2 coefficient" $
        QuickCheck.forAll (sized (intVal @(SeedSize a))) $ \keySeed ->
          let (_, secret) = generate keySeed
              polluted = pollute (secretKeyBytes secret)
           in case secretKey @a polluted of
                Left (InvalidKeyEncoding _) -> True
                _ -> False
    , testProperty "secretKeyAllocate rejects an oversized s1/s2 coefficient" $
        QuickCheck.forAll (sized (intVal @(SeedSize a))) $ \keySeed ->
          let (_, secret) = generate keySeed
              polluted = pollute (secretKeyBytes secret)
           in QuickCheck.ioProperty $ do
                outcome <- secretKeyAllocate @a $ \buffer ->
                  Unsafe.unsafeUseAsCStringLen polluted $ \(source, count) ->
                    copyBytes buffer (castPtr source) count
                pure $ case outcome of
                  Left (InvalidKeyEncoding _) -> True
                  _ -> False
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
