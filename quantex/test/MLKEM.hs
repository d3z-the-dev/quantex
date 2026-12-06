module MLKEM (
  katTests,
  encapDecapTests,
  propertyTests,
) where

import ACVP (
  DecapsCase (..),
  EncapDecapGroup (..),
  EncapsCase (..),
  KeyCheckCase (..),
  KeyFormat (..),
  KeyGenCase (..),
  KeyGenGroup (..),
  encapDecapGroups,
  keyGenGroups,
 )
import Control.Monad (void)
import Data.ByteString qualified as ByteString
import Data.ByteString.Unsafe qualified as Unsafe
import Data.Proxy (Proxy (Proxy))
import Errors qualified
import Foreign.Marshal.Utils (copyBytes)
import Foreign.Ptr (castPtr)
import Labels qualified
import Quantex.Error (QuantexError (InvalidKeyEncoding))
import Quantex.Internal.Bytes qualified as Bytes
import Quantex.Internal.KEM (SharedSecret (..))
import Quantex.Internal.Validation (intVal)
import Quantex.KEM (
  KEM (CiphertextSize, EncapsSeedSize, PublicSize, SecretSize, SeedSize, SharedSecretSize, scheme),
  ciphertext,
  ciphertextBytes,
  decaps,
  encapsFrom,
  encapsSeed,
  keypairFrom,
  publicKey,
  publicKeyBytes,
  secretKey,
  secretKeyAllocate,
  secretKeyBytes,
  secretKeyFromSeed,
  seed,
  seedBytes,
  sharedSecretBytes,
  sharedSecretEq,
  withSecretKey,
  withSharedSecret,
 )
import Quantex.KEM.MLKEM (MLKEM1024, MLKEM512, MLKEM768)
import Quantex.Scheme.MLKEM qualified as MLKEM
import Support (digestTrailerBytes, dispatched, orCrash, orFail, rhoBytes, sized, tamper)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (Assertion, assertFailure, testCase, (@?=))
import Test.Tasty.QuickCheck (testProperty, (===), (==>))
import Test.Tasty.QuickCheck qualified as QuickCheck

dispatch :: String -> (forall a. KEM a => Proxy a -> r) -> Maybe r
dispatch label run = withEnum <$> MLKEM.fromName label
  where
    withEnum MLKEM.MLKEM512 = run (Proxy @MLKEM512)
    withEnum MLKEM.MLKEM768 = run (Proxy @MLKEM768)
    withEnum MLKEM.MLKEM1024 = run (Proxy @MLKEM1024)

katTests :: String -> FilePath -> FilePath -> IO TestTree
katTests label keyGenFile encapDecapFile = do
  keyGen <- keyGenGroups keyGenFile
  encapDecap <- encapDecapGroups encapDecapFile
  pure $
    testGroup
      label
      (map keyGenTree keyGen <> concatMap encapDecapTree encapDecap)

encapDecapTests :: String -> FilePath -> IO TestTree
encapDecapTests label encapDecapFile = do
  encapDecap <- encapDecapGroups encapDecapFile
  pure (testGroup label (concatMap encapDecapTree encapDecap))

caseTree ::
  String ->
  String ->
  (kase -> Int) ->
  (forall a. KEM a => Proxy a -> kase -> Assertion) ->
  [kase] ->
  TestTree
caseTree title set identifier assert cases = dispatched set (dispatch set run)
  where
    run :: forall a. KEM a => Proxy a -> TestTree
    run proxy =
      testGroup
        (title <> " " <> set)
        [testCase (Labels.tcId <> show (identifier kase)) (assert proxy kase) | kase <- cases]

keyGenTree :: KeyGenGroup -> TestTree
keyGenTree group = caseTree "keyGen" (keyGenSet group) keyGenId keyGenAssert (keyGenCases group)

keyGenAssert :: forall a. KEM a => Proxy a -> KeyGenCase -> Assertion
keyGenAssert _ kase = do
  coins <- orFail (seed @a (keyGenD kase <> keyGenZ kase))
  let (public, secret) = keypairFrom coins
  publicKeyBytes public @?= keyGenEk kase
  secretKeyBytes secret @?= keyGenDk kase

encapDecapTree :: EncapDecapGroup -> [TestTree]
encapDecapTree (UnsupportedGroup _) = []
encapDecapTree (EncapsGroup set cases) = [caseTree "encaps" set encapsId encapsAssert cases]
encapDecapTree (DecapsGroup set format cases) =
  [caseTree ("decaps " <> show format) set decapsId (`decapsAssert` format) cases]
encapDecapTree (EncapsKeyCheckGroup set cases) =
  [caseTree "encapsulationKeyCheck" set keyCheckId encapsKeyCheckAssert cases]
encapDecapTree (DecapsKeyCheckGroup set cases) =
  [caseTree "decapsulationKeyCheck" set keyCheckId decapsKeyCheckAssert cases]

encapsAssert :: forall a. KEM a => Proxy a -> EncapsCase -> Assertion
encapsAssert _ kase = do
  public <- orFail (publicKey @a (encapsEk kase))
  coins <- orFail (encapsSeed @a (encapsM kase))
  let (encapsulated, shared) = encapsFrom coins public
  ciphertextBytes encapsulated @?= encapsC kase
  sharedSecretBytes shared @?= encapsK kase
  secret <- orFail (secretKey @a (encapsDk kase))
  sharedSecretBytes (decaps secret encapsulated) @?= encapsK kase

decapsAssert :: forall a. KEM a => Proxy a -> KeyFormat -> DecapsCase -> Assertion
decapsAssert _ format kase = do
  secret <- case format of
    Expanded -> orFail (secretKey @a (decapsDk kase))
    Seeded -> do
      material <- maybe (assertFailure Errors.seedWithoutMaterial) pure (decapsSeed kase)
      coins <- orFail (seed @a material)
      let expanded = secretKeyFromSeed coins
      secretKeyBytes expanded @?= decapsDk kase
      pure expanded
  encapsulated <- orFail (ciphertext @a (decapsC kase))
  sharedSecretBytes (decaps secret encapsulated) @?= decapsK kase

-- Import runs the checks of FIPS 203 section 7.2 (modulus) and section 7.3 (hash).
-- Every case key has the right length, so a rejected key must fail on its encoding.
encapsKeyCheckAssert :: forall a. KEM a => Proxy a -> KeyCheckCase -> Assertion
encapsKeyCheckAssert proxy kase =
  void (publicKey @a (keyCheckEk kase)) @?= keyCheckVerdict proxy kase

decapsKeyCheckAssert :: forall a. KEM a => Proxy a -> KeyCheckCase -> Assertion
decapsKeyCheckAssert proxy kase =
  void (secretKey @a (keyCheckDk kase)) @?= keyCheckVerdict proxy kase

keyCheckVerdict :: KEM a => Proxy a -> KeyCheckCase -> Either QuantexError ()
keyCheckVerdict proxy kase
  | keyCheckPassed kase = Right ()
  | otherwise = Left (InvalidKeyEncoding (scheme proxy))

propertyTests :: TestTree
propertyTests =
  testGroup
    "properties"
    [ schemeProperties (MLKEM.name MLKEM.MLKEM512) (Proxy @MLKEM512)
    , schemeProperties (MLKEM.name MLKEM.MLKEM768) (Proxy @MLKEM768)
    , schemeProperties (MLKEM.name MLKEM.MLKEM1024) (Proxy @MLKEM1024)
    , testCase "sharedSecretEq rejects a length mismatch" $
        sharedSecretEq
          (SharedSecret (Bytes.secret (ByteString.replicate 32 7)))
          (SharedSecret (Bytes.secret (ByteString.replicate 31 7)))
          @?= False
    ]

schemeProperties :: forall a. KEM a => String -> Proxy a -> TestTree
schemeProperties name _ =
  testGroup
    name
    [ testProperty "encaps/decaps roundtrip" $
        QuickCheck.forAll material $ \(keySeed, encSeed) ->
          let (public, secret) = generate keySeed
              (encapsulated, sender) = encapsulate encSeed public
           in sharedSecretEq sender (decaps secret encapsulated)
    , testProperty "withSharedSecret borrows the same bytes sharedSecretBytes reveals" $
        QuickCheck.forAll material $ \(keySeed, encSeed) ->
          let (public, _) = generate keySeed
              (_, shared) = encapsulate encSeed public
              expected = sharedSecretBytes shared
           in QuickCheck.ioProperty $
                withSharedSecret shared $ \pointer count -> do
                  observed <- ByteString.packCStringLen (castPtr pointer, count)
                  pure (observed === expected QuickCheck..&&. count === intVal @(SharedSecretSize a))
    , testProperty "withSecretKey borrows the same bytes secretKeyBytes reveals" $
        QuickCheck.forAll (sized (intVal @(SeedSize a))) $ \keySeed ->
          let (_, secret) = generate keySeed
              expected = secretKeyBytes secret
           in QuickCheck.ioProperty $
                withSecretKey secret $ \pointer count -> do
                  observed <- ByteString.packCStringLen (castPtr pointer, count)
                  pure (observed === expected QuickCheck..&&. count === intVal @(SecretSize a))
    , testProperty "secretKeyFromSeed agrees with keypairFrom" $
        QuickCheck.forAll (sized (intVal @(SeedSize a))) $ \keySeed ->
          let coins = orCrash (seed @a keySeed)
           in secretKeyBytes (secretKeyFromSeed coins)
                === secretKeyBytes (snd (keypairFrom coins))
    , testProperty "seed round-trips through seedBytes" $
        QuickCheck.forAll (sized (intVal @(SeedSize a))) $ \keySeed ->
          let coins = orCrash (seed @a keySeed)
           in seedBytes coins === keySeed
    , testProperty "derand keypair is deterministic" $
        QuickCheck.forAll (sized (intVal @(SeedSize a))) $ \keySeed ->
          let (leftPublic, leftSecret) = generate keySeed
              (rightPublic, rightSecret) = generate keySeed
           in publicKeyBytes leftPublic === publicKeyBytes rightPublic
                QuickCheck..&&. secretKeyBytes leftSecret === secretKeyBytes rightSecret
    , testProperty "derand encaps is deterministic" $
        QuickCheck.forAll material $ \(keySeed, encSeed) ->
          let (public, _) = generate keySeed
              (leftCiphertext, leftShared) = encapsulate encSeed public
              (rightCiphertext, rightShared) = encapsulate encSeed public
           in ciphertextBytes leftCiphertext === ciphertextBytes rightCiphertext
                QuickCheck..&&. sharedSecretBytes leftShared === sharedSecretBytes rightShared
    , testProperty "ciphertext tampering flips the shared secret" $
        QuickCheck.forAll tampering $ \(keySeed, encSeed, offset, patch) ->
          patch /= 0 ==>
            let (public, secret) = generate keySeed
                (encapsulated, sender) = encapsulate encSeed public
                mangled = tamper offset patch (ciphertextBytes encapsulated)
                hostile = orCrash (ciphertext @a mangled)
             in not (sharedSecretEq sender (decaps secret hostile))
    , testProperty "public key length is validated" $
        QuickCheck.forAll (QuickCheck.choose (0, 2 * intVal @(PublicSize a))) $ \count ->
          count /= intVal @(PublicSize a) ==>
            case publicKey @a (ByteString.replicate count 0) of
              Left _ -> True
              Right _ -> False
    , testProperty "modulus check rejects an oversized coefficient" $
        QuickCheck.forAll (sized (intVal @(SeedSize a))) $ \keySeed ->
          let (public, _) = generate keySeed
              tHat = intVal @(PublicSize a) - rhoBytes
              stored = publicKeyBytes public
              mangled = ByteString.replicate tHat 0xFF <> ByteString.drop tHat stored
           in case publicKey @a mangled of
                Left (InvalidKeyEncoding _) -> True
                _ -> False
    , testProperty "hash consistency check rejects a corrupted digest" $
        QuickCheck.forAll (sized (intVal @(SeedSize a))) $ \keySeed ->
          let (_, secret) = generate keySeed
              stored = secretKeyBytes secret
              hpkStart = intVal @(SecretSize a) - digestTrailerBytes
              mangled = tamper hpkStart 1 stored
           in case secretKey @a mangled of
                Left (InvalidKeyEncoding _) -> True
                _ -> False
    , testProperty "secretKeyAllocate rejects a corrupted digest" $
        QuickCheck.forAll (sized (intVal @(SeedSize a))) $ \keySeed ->
          let (_, secret) = generate keySeed
              stored = secretKeyBytes secret
              hpkStart = intVal @(SecretSize a) - digestTrailerBytes
              mangled = tamper hpkStart 1 stored
           in QuickCheck.ioProperty $ do
                outcome <- secretKeyAllocate @a $ \buffer ->
                  Unsafe.unsafeUseAsCStringLen mangled $ \(source, count) ->
                    copyBytes buffer (castPtr source) count
                pure $ case outcome of
                  Left (InvalidKeyEncoding _) -> True
                  _ -> False
    ]
  where
    material = (,) <$> sized (intVal @(SeedSize a)) <*> sized (intVal @(EncapsSeedSize a))
    tampering =
      (,,,)
        <$> sized (intVal @(SeedSize a))
        <*> sized (intVal @(EncapsSeedSize a))
        <*> QuickCheck.choose (0, intVal @(CiphertextSize a) - 1)
        <*> QuickCheck.arbitrary
    generate keySeed = keypairFrom (orCrash (seed @a keySeed))
    encapsulate encSeed = encapsFrom (orCrash (encapsSeed @a encSeed))
