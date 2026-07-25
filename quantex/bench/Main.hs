{-# LANGUAGE DataKinds #-}

module Main (main) where

import Data.ByteString (ByteString)
import Data.ByteString qualified as ByteString
import Data.Proxy (Proxy (Proxy))
import Quantex.Internal.Validation (intVal)
import Quantex.KEM (
  EncapsSeedSize,
  KEM,
  PublicKey,
  SecretKey,
  SeedSize,
  ciphertext,
  ciphertextBytes,
  decaps,
  encapsFrom,
  encapsSeed,
  keypairFrom,
  publicKeyBytes,
  seed,
  sharedSecretBytes,
 )
import Quantex.KEM.MLKEM (MLKEM1024, MLKEM512, MLKEM768)
import Quantex.KEM.XWing (XWing)
import Quantex.Scheme.MLDSA qualified as MLDSA
import Quantex.Scheme.MLKEM qualified as MLKEM
import Quantex.Scheme.SLHDSA qualified as SLHDSA
import Quantex.Scheme.XWing qualified as XWing
import Quantex.Sign qualified as Sign
import Quantex.Sign.MLDSA (MLDSA44, MLDSA65, MLDSA87)
import Quantex.Sign.Prehash (PrehashAlgorithm (SHA2_512), prehash)
import Quantex.Sign.SLHDSA (
  SLHDSA_SHA2_128f,
  SLHDSA_SHA2_128s,
  SLHDSA_SHAKE_256f,
  SLHDSA_SHAKE_256s,
 )
import Test.Tasty.Bench (Benchmark, bench, bgroup, defaultMain, nf)

main :: IO ()
main =
  defaultMain
    [ suite (MLKEM.name MLKEM.MLKEM512) (Proxy @MLKEM512)
    , suite (MLKEM.name MLKEM.MLKEM768) (Proxy @MLKEM768)
    , suite (MLKEM.name MLKEM.MLKEM1024) (Proxy @MLKEM1024)
    , suite XWing.name (Proxy @XWing)
    , dsaSuite (MLDSA.name MLDSA.MLDSA44) (Proxy @MLDSA44)
    , dsaSuite (MLDSA.name MLDSA.MLDSA65) (Proxy @MLDSA65)
    , dsaSuite (MLDSA.name MLDSA.MLDSA87) (Proxy @MLDSA87)
    , dsaSuite (SLHDSA.name SLHDSA.SHA2_128s) (Proxy @SLHDSA_SHA2_128s)
    , dsaSuite (SLHDSA.name SLHDSA.SHA2_128f) (Proxy @SLHDSA_SHA2_128f)
    , dsaSuite (SLHDSA.name SLHDSA.SHAKE_256s) (Proxy @SLHDSA_SHAKE_256s)
    , dsaSuite (SLHDSA.name SLHDSA.SHAKE_256f) (Proxy @SLHDSA_SHAKE_256f)
    ]

suite :: forall a. KEM a => String -> Proxy a -> Benchmark
suite name _ =
  bgroup
    name
    [ bench "keypair" $ nf keypairRun keypairSeed
    , bench "encaps" $ nf encapsRun encapsCoins
    , bench "decaps" $ nf decapsRun (ciphertextBytes encapsulated)
    ]
  where
    keypairSeed = ByteString.replicate (intVal @(SeedSize a)) 42
    encapsCoins = ByteString.replicate (intVal @(EncapsSeedSize a)) 43
    pair = generate keypairSeed
    encapsulated = fst (encapsulate encapsCoins (fst pair))
    keypairRun material = publicKeyBytes (fst (generate material))
    encapsRun coins = sharedSecretBytes (snd (encapsulate coins (fst pair)))
    decapsRun raw =
      sharedSecretBytes
        ( decaps
            (snd pair)
            (either (error . show) id (ciphertext @a raw))
        )
    generate :: ByteString -> (PublicKey a, SecretKey a)
    generate material = either (error . show) keypairFrom (seed @a material)
    encapsulate coins public =
      either (error . show) (`encapsFrom` public) (encapsSeed @a coins)

dsaSuite :: forall a. Sign.DSA a => String -> Proxy a -> Benchmark
dsaSuite name _ =
  bgroup
    name
    [ bench "keypair" $ nf keypairRun keypairSeed
    , bench "sign-deterministic" $ nf deterministicRun message
    , bench "sign-hedged" $ nf hedgedRun message
    , bench "verify" $ nf verifyRun (Sign.signatureBytes signed)
    , bench "sign-prehashed" $ nf prehashedRun message
    , bench "verify-prehashed" $ nf verifyPrehashedRun (Sign.signatureBytes signedDigest)
    ]
  where
    keypairSeed = ByteString.replicate (intVal @(Sign.SeedSize a)) 44
    hedgeCoins = ByteString.replicate (intVal @(Sign.SignSeedSize a)) 45
    message = ByteString.replicate 1024 46
    pair = generate keypairSeed
    coins = either (error . show) id (Sign.signSeed @a hedgeCoins)
    signed = Sign.signDeterministic (snd pair) Sign.contextEmpty message
    digestSample = prehash SHA2_512 message
    signedDigest = Sign.signDigestFrom coins (snd pair) Sign.contextEmpty digestSample
    keypairRun material = Sign.publicKeyBytes (fst (generate material))
    deterministicRun input =
      Sign.signatureBytes (Sign.signDeterministic (snd pair) Sign.contextEmpty input)
    hedgedRun input =
      Sign.signatureBytes (Sign.signFrom coins (snd pair) Sign.contextEmpty input)
    verifyRun raw =
      either (error . show) id $
        Sign.verify
          (fst pair)
          Sign.contextEmpty
          message
          (either (error . show) id (Sign.signature @a raw))
    prehashedRun input =
      Sign.signatureBytes
        (Sign.signDigestFrom coins (snd pair) Sign.contextEmpty (prehash SHA2_512 input))
    verifyPrehashedRun raw =
      either (error . show) id $
        Sign.verifyDigest
          (fst pair)
          Sign.contextEmpty
          digestSample
          (either (error . show) id (Sign.signature @a raw))
    generate :: ByteString -> (Sign.PublicKey a, Sign.SecretKey a)
    generate material = either (error . show) Sign.keypairFrom (Sign.seed @a material)
