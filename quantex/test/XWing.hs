{-# LANGUAGE OverloadedStrings #-}

module XWing (
  katTests,
  propertyTests,
) where

import ACVP qualified
import Data.Aeson (FromJSON (parseJSON), eitherDecodeFileStrict', withObject)
import Data.ByteString (ByteString)
import Data.ByteString qualified as ByteString
import Keys qualified
import Labels qualified
import Quantex.Error (QuantexError (InvalidKeyEncoding))
import Quantex.Internal.Validation (intVal)
import Quantex.KEM (
  KEM (CiphertextSize, EncapsSeedSize, PublicSize, SecretSize, SeedSize),
  ciphertext,
  ciphertextBytes,
  decaps,
  encapsFrom,
  encapsSeed,
  keypairFrom,
  publicKey,
  publicKeyBytes,
  secretKey,
  secretKeyBytes,
  seed,
  sharedSecretBytes,
  sharedSecretEq,
 )
import Quantex.KEM.XWing (XWing)
import Support (orCrash, orFail, rhoBytes, sized, tamper)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (testCase, (@?=))
import Test.Tasty.QuickCheck (testProperty, (===), (==>))
import Test.Tasty.QuickCheck qualified as QuickCheck

data Vector = Vector
  { vectorSeed :: ByteString
  , vectorEseed :: ByteString
  , vectorShared :: ByteString
  , vectorSecret :: ByteString
  , vectorPublic :: ByteString
  , vectorCiphertext :: ByteString
  }

mlkemComponentBytes :: Int
mlkemComponentBytes = 1184

instance FromJSON Vector where
  parseJSON = withObject Labels.vector $ \fields ->
    Vector
      <$> ACVP.hex fields Keys.seed
      <*> ACVP.hex fields Keys.eseed
      <*> ACVP.hex fields Keys.ss
      <*> ACVP.hex fields Keys.sk
      <*> ACVP.hex fields Keys.pk
      <*> ACVP.hex fields Keys.ct

katTests :: String -> FilePath -> IO TestTree
katTests label file = do
  vectors <- either fail pure =<< eitherDecodeFileStrict' file
  pure (testGroup label (zipWith vectorTree [0 :: Int ..] vectors))

vectorTree :: Int -> Vector -> TestTree
vectorTree index vector =
  testGroup
    ("vector " <> show index)
    [ testCase "keypair" $ do
        coins <- orFail (seed @XWing (vectorSeed vector))
        let (public, secret) = keypairFrom coins
        publicKeyBytes public @?= vectorPublic vector
        secretKeyBytes secret @?= vectorSecret vector
    , testCase "encaps" $ do
        public <- orFail (publicKey @XWing (vectorPublic vector))
        coins <- orFail (encapsSeed @XWing (vectorEseed vector))
        let (encapsulated, shared) = encapsFrom coins public
        ciphertextBytes encapsulated @?= vectorCiphertext vector
        sharedSecretBytes shared @?= vectorShared vector
    , testCase "decaps" $ do
        secret <- orFail (secretKey @XWing (vectorSecret vector))
        encapsulated <- orFail (ciphertext @XWing (vectorCiphertext vector))
        sharedSecretBytes (decaps secret encapsulated) @?= vectorShared vector
    ]

propertyTests :: TestTree
propertyTests =
  testGroup
    "properties"
    [ testProperty "encaps/decaps roundtrip" $
        QuickCheck.forAll material $ \(keySeed, encSeed) ->
          let (public, secret) = generate keySeed
              (encapsulated, sender) = encapsulate encSeed public
           in sharedSecretEq sender (decaps secret encapsulated)
    , testProperty "secret key is the generation seed" $
        QuickCheck.forAll (sized (intVal @(SeedSize XWing))) $ \keySeed ->
          secretKeyBytes (snd (generate keySeed)) === keySeed
    , testProperty "derand keypair is deterministic" $
        QuickCheck.forAll (sized (intVal @(SeedSize XWing))) $ \keySeed ->
          let (leftPublic, _) = generate keySeed
              (rightPublic, _) = generate keySeed
           in publicKeyBytes leftPublic === publicKeyBytes rightPublic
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
                hostile = orCrash (ciphertext @XWing mangled)
             in not (sharedSecretEq sender (decaps secret hostile))
    , testProperty "public key length is validated" $
        QuickCheck.forAll (QuickCheck.choose (0, 2 * intVal @(PublicSize XWing))) $ \count ->
          count /= intVal @(PublicSize XWing) ==>
            case publicKey @XWing (ByteString.replicate count 0) of
              Left _ -> True
              Right _ -> False
    , testProperty "secret key length is validated" $
        QuickCheck.forAll (QuickCheck.choose (0, 2 * intVal @(SecretSize XWing))) $ \count ->
          count /= intVal @(SecretSize XWing) ==>
            case secretKey @XWing (ByteString.replicate count 0) of
              Left _ -> True
              Right _ -> False
    , testProperty "any seed-sized value imports as a secret key" $
        QuickCheck.forAll material $ \(keySeed, encSeed) ->
          let (public, _) = generate keySeed
              (encapsulated, sender) = encapsulate encSeed public
              imported = orCrash (secretKey @XWing keySeed)
           in sharedSecretEq sender (decaps imported encapsulated)
    , testProperty "modulus check covers the ML-KEM component" $
        QuickCheck.forAll (sized (intVal @(SeedSize XWing))) $ \keySeed ->
          let (public, _) = generate keySeed
              tHat = mlkemComponentBytes - rhoBytes
              stored = publicKeyBytes public
              mangled = ByteString.replicate tHat 0xFF <> ByteString.drop tHat stored
           in case publicKey @XWing mangled of
                Left (InvalidKeyEncoding _) -> True
                _ -> False
    ]
  where
    material = (,) <$> sized (intVal @(SeedSize XWing)) <*> sized (intVal @(EncapsSeedSize XWing))
    tampering =
      (,,,)
        <$> sized (intVal @(SeedSize XWing))
        <*> sized (intVal @(EncapsSeedSize XWing))
        <*> QuickCheck.choose (0, intVal @(CiphertextSize XWing) - 1)
        <*> QuickCheck.arbitrary
    generate keySeed = keypairFrom (orCrash (seed @XWing keySeed))
    encapsulate encSeed = encapsFrom (orCrash (encapsSeed @XWing encSeed))
