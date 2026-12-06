module Smoke (
  tests,
) where

import Data.ByteString (ByteString)
import Data.ByteString qualified as ByteString
import Data.Proxy (Proxy (Proxy))
import Quantex.KEM qualified as KEM
import Quantex.KEM.MLKEM (MLKEM1024, MLKEM512, MLKEM768)
import Quantex.KEM.XWing (XWing)
import Quantex.Scheme (Scheme (MLDSA, MLKEM, SLHDSA), name)
import Quantex.Scheme qualified as Scheme
import Quantex.Scheme.MLDSA qualified as MLDSA
import Quantex.Scheme.MLKEM qualified as MLKEM
import Quantex.Scheme.SLHDSA qualified as SLHDSA
import Quantex.Sign qualified as Sign
import Quantex.Sign.MLDSA (MLDSA44, MLDSA65, MLDSA87)
import Quantex.Sign.Prehash (PrehashAlgorithm (SHA2_256), prehash)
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
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, testCase, (@?=))

message :: ByteString
message = ByteString.replicate 32 5

-- Each parameter set has its own copy of the class defaults, so the suite runs every
-- entropy-backed function once per set.
tests :: TestTree
tests =
  testGroup
    "entropy-backed wrappers"
    [ kemSurface (MLKEM MLKEM.MLKEM512) (Proxy @MLKEM512)
    , kemSurface (MLKEM MLKEM.MLKEM768) (Proxy @MLKEM768)
    , kemSurface (MLKEM MLKEM.MLKEM1024) (Proxy @MLKEM1024)
    , kemSurface Scheme.XWing (Proxy @XWing)
    , dsaSurface (MLDSA MLDSA.MLDSA44) (Proxy @MLDSA44)
    , dsaSurface (MLDSA MLDSA.MLDSA65) (Proxy @MLDSA65)
    , dsaSurface (MLDSA MLDSA.MLDSA87) (Proxy @MLDSA87)
    , dsaSurface (SLHDSA SLHDSA.SHA2_128s) (Proxy @SLHDSA_SHA2_128s)
    , dsaSurface (SLHDSA SLHDSA.SHAKE_128s) (Proxy @SLHDSA_SHAKE_128s)
    , dsaSurface (SLHDSA SLHDSA.SHA2_128f) (Proxy @SLHDSA_SHA2_128f)
    , dsaSurface (SLHDSA SLHDSA.SHAKE_128f) (Proxy @SLHDSA_SHAKE_128f)
    , dsaSurface (SLHDSA SLHDSA.SHA2_192s) (Proxy @SLHDSA_SHA2_192s)
    , dsaSurface (SLHDSA SLHDSA.SHAKE_192s) (Proxy @SLHDSA_SHAKE_192s)
    , dsaSurface (SLHDSA SLHDSA.SHA2_192f) (Proxy @SLHDSA_SHA2_192f)
    , dsaSurface (SLHDSA SLHDSA.SHAKE_192f) (Proxy @SLHDSA_SHAKE_192f)
    , dsaSurface (SLHDSA SLHDSA.SHA2_256s) (Proxy @SLHDSA_SHA2_256s)
    , dsaSurface (SLHDSA SLHDSA.SHAKE_256s) (Proxy @SLHDSA_SHAKE_256s)
    , dsaSurface (SLHDSA SLHDSA.SHA2_256f) (Proxy @SLHDSA_SHA2_256f)
    , dsaSurface (SLHDSA SLHDSA.SHAKE_256f) (Proxy @SLHDSA_SHAKE_256f)
    ]

kemSurface :: forall a. KEM.KEM a => Scheme -> Proxy a -> TestTree
kemSurface expected _ =
  testCase (name expected) $ do
    KEM.scheme (Proxy @a) @?= expected
    (public, secret) <- KEM.keypair @a
    fmap KEM.publicKeyBytes (KEM.publicKey @a (KEM.publicKeyBytes public))
      @?= Right (KEM.publicKeyBytes public)
    fmap KEM.secretKeyBytes (KEM.secretKey @a (KEM.secretKeyBytes secret))
      @?= Right (KEM.secretKeyBytes secret)
    (encapsulated, shared) <- KEM.encaps public
    assertBool
      "decapsulated secret must match the encapsulated one"
      (KEM.sharedSecretEq (KEM.decaps secret encapsulated) shared)

dsaSurface :: forall a. Sign.DSA a => Scheme -> Proxy a -> TestTree
dsaSurface expected _ =
  testCase (name expected) $ do
    Sign.scheme (Proxy @a) @?= expected
    (public, secret) <- Sign.keypair @a
    fmap Sign.publicKeyBytes (Sign.publicKey @a (Sign.publicKeyBytes public))
      @?= Right (Sign.publicKeyBytes public)
    fmap Sign.secretKeyBytes (Sign.secretKey @a (Sign.secretKeyBytes secret))
      @?= Right (Sign.secretKeyBytes secret)
    hedged <- Sign.sign secret Sign.contextEmpty message
    Sign.verify public Sign.contextEmpty message hedged @?= Right ()
    let deterministic = Sign.signDeterministic secret Sign.contextEmpty message
    Sign.verify public Sign.contextEmpty message deterministic @?= Right ()
    prehashed <- Sign.signPrehashed secret Sign.contextEmpty SHA2_256 message
    Sign.verifyPrehashed public Sign.contextEmpty SHA2_256 message prehashed @?= Right ()
    let dgst = prehash SHA2_256 message
        digestSigned = Sign.signDigestDeterministic secret Sign.contextEmpty dgst
    Sign.verifyDigest public Sign.contextEmpty dgst digestSigned @?= Right ()
