module Instances (
  tests,
) where

import Control.DeepSeq (NFData, rnf)
import Control.Exception (ErrorCall (ErrorCall), displayException, evaluate, try)
import Data.ByteString qualified as ByteString
import Errors qualified
import Quantex.Error (QuantexError (ContextTooLong, VerifyFailure))
import Quantex.Internal.KEM qualified as KEM
import Quantex.Internal.Prehash (PrehashAlgorithm (..), prehash)
import Quantex.Internal.Sign qualified as Sign
import Quantex.Scheme (Scheme (MLDSA, MLKEM, SLHDSA, XWing))
import Quantex.Scheme.MLDSA qualified as MLDSA
import Quantex.Scheme.MLKEM qualified as MLKEM
import Quantex.Scheme.SLHDSA qualified as SLHDSA
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (Assertion, assertFailure, testCase, (@?=))

data Phantom

tests :: TestTree
tests =
  testGroup
    "instances"
    [ testCase "QuantexError renders, compares and displays" $ do
        show VerifyFailure @?= "VerifyFailure"
        showsPrec 11 (ContextTooLong 300) "" @?= "(ContextTooLong 300)"
        showList [VerifyFailure] "" @?= "[VerifyFailure]"
        (VerifyFailure /= ContextTooLong 0) @?= True
        displayException VerifyFailure @?= show VerifyFailure
    , testCase "Scheme renders and compares" $ do
        show (MLKEM MLKEM.MLKEM768) @?= "MLKEM MLKEM768"
        showsPrec 11 (MLDSA MLDSA.MLDSA65) "" @?= "(MLDSA MLDSA65)"
        showList [XWing] "" @?= "[XWing]"
        (SLHDSA SLHDSA.SHA2_128s /= XWing) @?= True
    , testCase "ML-KEM parameter sets enumerate in declaration order" $
        enumeration [MLKEM.MLKEM512, MLKEM.MLKEM768, MLKEM.MLKEM1024]
    , testCase "ML-DSA parameter sets enumerate in declaration order" $
        enumeration [MLDSA.MLDSA44, MLDSA.MLDSA65, MLDSA.MLDSA87]
    , testCase "SLH-DSA parameter sets enumerate in declaration order" $
        enumeration
          [ SLHDSA.SHA2_128s
          , SLHDSA.SHAKE_128s
          , SLHDSA.SHA2_128f
          , SLHDSA.SHAKE_128f
          , SLHDSA.SHA2_192s
          , SLHDSA.SHAKE_192s
          , SLHDSA.SHA2_192f
          , SLHDSA.SHAKE_192f
          , SLHDSA.SHA2_256s
          , SLHDSA.SHAKE_256s
          , SLHDSA.SHA2_256f
          , SLHDSA.SHAKE_256f
          ]
    , testCase "prehash algorithms enumerate in declaration order" $
        enumeration
          [ SHA2_224
          , SHA2_256
          , SHA2_384
          , SHA2_512
          , SHA2_512_224
          , SHA2_512_256
          , SHA3_224
          , SHA3_256
          , SHA3_384
          , SHA3_512
          , SHAKE_128
          , SHAKE_256
          ]
    , testCase "prehash algorithms order by declaration" $ do
        compare SHA2_224 SHAKE_256 @?= LT
        (SHA2_256 < SHA3_256) @?= True
        (SHA2_256 <= SHA2_256) @?= True
        (SHAKE_128 > SHA3_512) @?= True
        (SHA2_384 >= SHA2_512) @?= False
        max SHA2_224 SHA3_224 @?= SHA3_224
        min SHA2_224 SHA3_224 @?= SHA2_224
    , testCase "prehash algorithms and digests render" $ do
        let dgst = prehash SHA2_256 ByteString.empty
        show SHA3_384 @?= "SHA3_384"
        showsPrec 11 SHAKE_128 "" @?= "SHAKE_128"
        showList [SHA2_224] "" @?= "[SHA2_224]"
        show dgst @?= "Digest SHA2_256 <32 bytes>"
        showsPrec 11 dgst "" @?= "(Digest SHA2_256 <32 bytes>)"
        showList [dgst] "" @?= "[Digest SHA2_256 <32 bytes>]"
    , testCase "KEM public values render their length only" $ do
        let public = KEM.PublicKey @Phantom (ByteString.replicate 800 1)
            encapsulated = KEM.Ciphertext @Phantom (ByteString.replicate 768 2)
        show public @?= "PublicKey <800 bytes>"
        show (Just public) @?= "Just (PublicKey <800 bytes>)"
        showsPrec 11 encapsulated "" @?= "(Ciphertext <768 bytes>)"
        showList [public] "" @?= "[PublicKey <800 bytes>]"
        showList [encapsulated] "" @?= "[Ciphertext <768 bytes>]"
        show encapsulated @?= "Ciphertext <768 bytes>"
        (public /= KEM.PublicKey ByteString.empty) @?= True
        (encapsulated /= KEM.Ciphertext ByteString.empty) @?= True
    , testCase "KEM seeds force their payload" $ do
        forcesPayload (KEM.Seed @Phantom (error Errors.payload))
        forcesPayload (KEM.EncapsSeed @Phantom (error Errors.payload))
    , testCase "signature public values render their length only" $ do
        let public = Sign.PublicKey @Phantom (ByteString.replicate 1312 1)
            signed = Sign.Signature @Phantom (ByteString.replicate 2420 2)
            bound = Sign.Context (ByteString.replicate 8 3)
            formatted = Sign.Mu @Phantom (ByteString.replicate 64 4)
        show public @?= "PublicKey <1312 bytes>"
        showsPrec 11 signed "" @?= "(Signature <2420 bytes>)"
        show signed @?= "Signature <2420 bytes>"
        show bound @?= "Context <8 bytes>"
        showsPrec 11 bound "" @?= "(Context <8 bytes>)"
        showList [public] "" @?= "[PublicKey <1312 bytes>]"
        showList [signed] "" @?= "[Signature <2420 bytes>]"
        showList [bound] "" @?= "[Context <8 bytes>]"
        showList [formatted] "" @?= "[Mu <64 bytes>]"
        (public /= Sign.PublicKey ByteString.empty) @?= True
        (signed /= Sign.Signature ByteString.empty) @?= True
        (bound /= Sign.Context ByteString.empty) @?= True
        (bound == Sign.Context (ByteString.replicate 8 3)) @?= True
        (formatted /= Sign.Mu ByteString.empty) @?= True
        (formatted == Sign.Mu (ByteString.replicate 64 4)) @?= True
    , testCase "signature seeds and public values force their payload" $ do
        forcesPayload (Sign.Seed @Phantom (error Errors.payload))
        forcesPayload (Sign.SignSeed @Phantom (error Errors.payload))
        forcesPayload (Sign.Context (error Errors.payload))
        forcesPayload (Sign.Mu @Phantom (error Errors.payload))
    ]

forcesPayload :: NFData v => v -> Assertion
forcesPayload value = do
  outcome <- try (evaluate (rnf value))
  case outcome of
    Left (ErrorCall message) -> message @?= Errors.payload
    Right () -> assertFailure Errors.unforced

enumeration :: (Bounded a, Enum a, Eq a, Show a) => [a] -> Assertion
enumeration declared = do
  [minBound ..] @?= declared
  [minBound, succ minBound ..] @?= declared
  [minBound, succ minBound .. maxBound] @?= declared
  map (succ . fst) neighbours @?= map snd neighbours
  map (pred . snd) neighbours @?= map fst neighbours
  showList declared "" @?= show declared
  map (\value -> showsPrec 11 value "") declared @?= map show declared
  map (uncurry (/=)) neighbours @?= map (const True) neighbours
  where
    neighbours = zip declared (drop 1 declared)
