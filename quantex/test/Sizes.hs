module Sizes (
  tests,
) where

import Data.Proxy (Proxy (Proxy))
import Labels qualified
import Quantex.Internal.Validation (intVal)
import Quantex.KEM qualified as KEM
import Quantex.KEM.MLKEM (MLKEM1024, MLKEM512, MLKEM768)
import Quantex.KEM.XWing (XWing)
import Quantex.Scheme.MLDSA qualified as MLDSA
import Quantex.Scheme.MLKEM qualified as MLKEM
import Quantex.Scheme.SLHDSA qualified as SLHDSA
import Quantex.Scheme.XWing qualified as XWing
import Quantex.Sign qualified as Sign
import Quantex.Sign.MLDSA (MLDSA44, MLDSA65, MLDSA87)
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
import Test.Tasty.HUnit (testCase, (@?=))

tests :: TestTree
tests =
  testGroup
    "sizes match the standards"
    [ testGroup
        Labels.fips203Sizes
        [ kemCase (MLKEM.name MLKEM.MLKEM512) (Proxy @MLKEM512) 800 1632 768
        , kemCase (MLKEM.name MLKEM.MLKEM768) (Proxy @MLKEM768) 1184 2400 1088
        , kemCase (MLKEM.name MLKEM.MLKEM1024) (Proxy @MLKEM1024) 1568 3168 1568
        ]
    , testGroup
        Labels.fips204Sizes
        [ dsaCase (MLDSA.name MLDSA.MLDSA44) (Proxy @MLDSA44) 1312 2560 2420 32 32
        , dsaCase (MLDSA.name MLDSA.MLDSA65) (Proxy @MLDSA65) 1952 4032 3309 32 32
        , dsaCase (MLDSA.name MLDSA.MLDSA87) (Proxy @MLDSA87) 2592 4896 4627 32 32
        ]
    , testGroup
        Labels.fips205Sizes
        [ dsaCase (SLHDSA.name SLHDSA.SHA2_128s) (Proxy @SLHDSA_SHA2_128s) 32 64 7856 48 16
        , dsaCase (SLHDSA.name SLHDSA.SHAKE_128s) (Proxy @SLHDSA_SHAKE_128s) 32 64 7856 48 16
        , dsaCase (SLHDSA.name SLHDSA.SHA2_128f) (Proxy @SLHDSA_SHA2_128f) 32 64 17088 48 16
        , dsaCase (SLHDSA.name SLHDSA.SHAKE_128f) (Proxy @SLHDSA_SHAKE_128f) 32 64 17088 48 16
        , dsaCase (SLHDSA.name SLHDSA.SHA2_192s) (Proxy @SLHDSA_SHA2_192s) 48 96 16224 72 24
        , dsaCase (SLHDSA.name SLHDSA.SHAKE_192s) (Proxy @SLHDSA_SHAKE_192s) 48 96 16224 72 24
        , dsaCase (SLHDSA.name SLHDSA.SHA2_192f) (Proxy @SLHDSA_SHA2_192f) 48 96 35664 72 24
        , dsaCase (SLHDSA.name SLHDSA.SHAKE_192f) (Proxy @SLHDSA_SHAKE_192f) 48 96 35664 72 24
        , dsaCase (SLHDSA.name SLHDSA.SHA2_256s) (Proxy @SLHDSA_SHA2_256s) 64 128 29792 96 32
        , dsaCase (SLHDSA.name SLHDSA.SHAKE_256s) (Proxy @SLHDSA_SHAKE_256s) 64 128 29792 96 32
        , dsaCase (SLHDSA.name SLHDSA.SHA2_256f) (Proxy @SLHDSA_SHA2_256f) 64 128 49856 96 32
        , dsaCase (SLHDSA.name SLHDSA.SHAKE_256f) (Proxy @SLHDSA_SHAKE_256f) 64 128 49856 96 32
        ]
    , testGroup
        Labels.xwingDraft
        [ xwingCase
        ]
    ]

kemCase :: forall a. KEM.KEM a => String -> Proxy a -> Int -> Int -> Int -> TestTree
kemCase name _ public secret encapsulated = testCase name $ do
  intVal @(KEM.PublicSize a) @?= public
  intVal @(KEM.SecretSize a) @?= secret
  intVal @(KEM.CiphertextSize a) @?= encapsulated
  intVal @(KEM.SharedSecretSize a) @?= 32
  intVal @(KEM.SeedSize a) @?= 64
  intVal @(KEM.EncapsSeedSize a) @?= 32

dsaCase ::
  forall a. Sign.DSA a => String -> Proxy a -> Int -> Int -> Int -> Int -> Int -> TestTree
dsaCase name _ public secret signed generation signing = testCase name $ do
  intVal @(Sign.PublicSize a) @?= public
  intVal @(Sign.SecretSize a) @?= secret
  intVal @(Sign.SignatureSize a) @?= signed
  intVal @(Sign.SeedSize a) @?= generation
  intVal @(Sign.SignSeedSize a) @?= signing

xwingCase :: TestTree
xwingCase = testCase XWing.name $ do
  intVal @(KEM.PublicSize XWing) @?= 1216
  intVal @(KEM.SecretSize XWing) @?= 32
  intVal @(KEM.CiphertextSize XWing) @?= 1120
  intVal @(KEM.SharedSecretSize XWing) @?= 32
  intVal @(KEM.SeedSize XWing) @?= 32
  intVal @(KEM.EncapsSeedSize XWing) @?= 64
