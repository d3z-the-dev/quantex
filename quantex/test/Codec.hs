module Codec (
  tests,
) where

import Data.ByteString qualified as ByteString
import Data.Functor (void)
import Data.Proxy (Proxy (Proxy))
import Labels qualified
import Quantex.Codec (Codec (decode, encode))
import Quantex.Error (
  QuantexError (
    InvalidCiphertextLength,
    InvalidKeyLength,
    InvalidSeedLength,
    InvalidSignatureLength
  ),
 )
import Quantex.Internal.Validation (intVal)
import Quantex.KEM qualified as KEM
import Quantex.KEM.MLKEM (MLKEM768)
import Quantex.KEM.XWing (XWing)
import Quantex.Scheme.MLDSA qualified as MLDSA
import Quantex.Scheme.MLKEM qualified as MLKEM
import Quantex.Scheme.SLHDSA qualified as SLHDSA
import Quantex.Scheme.XWing qualified as XWing
import Quantex.Sign qualified as Sign
import Quantex.Sign.MLDSA (MLDSA65)
import Quantex.Sign.SLHDSA (SLHDSA_SHA2_128f)
import Support (orFail)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (Assertion, assertEqual, testCase, (@?=))

rejected :: String -> QuantexError -> Either QuantexError b -> Assertion
rejected label expected outcome = assertEqual label (Left expected) (void outcome)

tests :: TestTree
tests =
  testGroup
    "roundtrips"
    [ kemCase (MLKEM.name MLKEM.MLKEM768) (Proxy @MLKEM768)
    , kemCase XWing.name (Proxy @XWing)
    , dsaCase (MLDSA.name MLDSA.MLDSA65) (Proxy @MLDSA65)
    , dsaCase (SLHDSA.name SLHDSA.SHA2_128f) (Proxy @SLHDSA_SHA2_128f)
    ]

kemCase :: forall a. KEM.KEM a => String -> Proxy a -> TestTree
kemCase name _ = testCase name $ do
  coins <- orFail (KEM.seed @a (ByteString.replicate seedSize 7))
  let (public, secret) = KEM.keypairFrom coins
  encapsCoins <- orFail (KEM.encapsSeed @a (ByteString.replicate encapsSeedSize 8))
  let (encapsulated, _) = KEM.encapsFrom encapsCoins public
  decode (encode public) @?= Right public
  decode (encode encapsulated) @?= Right encapsulated
  fmap KEM.secretKeyBytes (KEM.secretKey @a (KEM.secretKeyBytes secret))
    @?= Right (KEM.secretKeyBytes secret)
  fmap KEM.seedBytes (KEM.seed @a (KEM.seedBytes coins))
    @?= Right (KEM.seedBytes coins)
  rejected
    Labels.seed
    (InvalidSeedLength kind seedSize (seedSize + 1))
    (KEM.seed @a (KEM.seedBytes coins <> ByteString.singleton 0))
  rejected
    Labels.public
    (InvalidKeyLength kind publicSize (publicSize - 1))
    (decode (ByteString.drop 1 (encode public)) :: Either QuantexError (KEM.PublicKey a))
  rejected
    Labels.secret
    (InvalidKeyLength kind secretSize (secretSize + 1))
    (KEM.secretKey @a (KEM.secretKeyBytes secret <> ByteString.singleton 0))
  rejected
    Labels.ciphertext
    (InvalidCiphertextLength kind ciphertextSize (ciphertextSize - 1))
    (decode (ByteString.drop 1 (encode encapsulated)) :: Either QuantexError (KEM.Ciphertext a))
  where
    kind = KEM.scheme (Proxy @a)
    seedSize = intVal @(KEM.SeedSize a)
    encapsSeedSize = intVal @(KEM.EncapsSeedSize a)
    publicSize = intVal @(KEM.PublicSize a)
    secretSize = intVal @(KEM.SecretSize a)
    ciphertextSize = intVal @(KEM.CiphertextSize a)

dsaCase :: forall a. Sign.DSA a => String -> Proxy a -> TestTree
dsaCase name _ = testCase name $ do
  coins <- orFail (Sign.seed @a (ByteString.replicate seedSize 9))
  let (public, secret) = Sign.keypairFrom coins
      signed = Sign.signDeterministic secret Sign.contextEmpty message
  decode (encode public) @?= Right public
  decode (encode signed) @?= Right signed
  fmap Sign.secretKeyBytes (Sign.secretKey @a (Sign.secretKeyBytes secret))
    @?= Right (Sign.secretKeyBytes secret)
  fmap Sign.seedBytes (Sign.seed @a (Sign.seedBytes coins))
    @?= Right (Sign.seedBytes coins)
  rejected
    Labels.seed
    (InvalidSeedLength kind seedSize (seedSize + 1))
    (Sign.seed @a (Sign.seedBytes coins <> ByteString.singleton 0))
  rejected
    Labels.public
    (InvalidKeyLength kind publicSize (publicSize - 1))
    (decode (ByteString.drop 1 (encode public)) :: Either QuantexError (Sign.PublicKey a))
  rejected
    Labels.secret
    (InvalidKeyLength kind secretSize (secretSize + 1))
    (Sign.secretKey @a (Sign.secretKeyBytes secret <> ByteString.singleton 0))
  rejected
    Labels.signature
    (InvalidSignatureLength kind signatureSize (signatureSize - 1))
    (decode (ByteString.drop 1 (encode signed)) :: Either QuantexError (Sign.Signature a))
  where
    message = ByteString.replicate 64 10
    kind = Sign.scheme (Proxy @a)
    seedSize = intVal @(Sign.SeedSize a)
    publicSize = intVal @(Sign.PublicSize a)
    secretSize = intVal @(Sign.SecretSize a)
    signatureSize = intVal @(Sign.SignatureSize a)
