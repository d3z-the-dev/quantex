{-# OPTIONS_GHC -fdefer-type-errors -Wno-deferred-type-errors #-}

-- Every coercion in this module is ill-typed. GHC defers the error, so the coercion
-- raises 'TypeError' when a test forces it. A coercion that type-checks, because a
-- nominal role is lost, fails its test. The module imports public modules only: with a
-- constructor in scope, 'coerce' unwraps a newtype whatever its role.
module Roles (
  tests,
) where

import Control.Exception (TypeError (TypeError), evaluate, try)
import Data.ByteString qualified as ByteString
import Data.Coerce (coerce)
import Errors qualified
import Quantex.Error (QuantexError)
import Quantex.KEM qualified as KEM
import Quantex.KEM.MLKEM (MLKEM1024, MLKEM512)
import Quantex.Sign qualified as Sign
import Quantex.Sign.MLDSA (MLDSA44, MLDSA87, Mu, mu)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (Assertion, assertFailure, testCase)

tests :: TestTree
tests =
  testGroup
    "roles"
    [ testCase "KEM values cannot be coerced to another parameter set" $ do
        seeded <- accepted (KEM.seed @MLKEM512 (ByteString.replicate 64 1))
        let (public, private) = KEM.keypairFrom seeded
        encapsulated <- accepted (KEM.ciphertext @MLKEM512 (ByteString.replicate 768 2))
        encapsulator <- accepted (KEM.encapsSeed @MLKEM512 (ByteString.replicate 32 3))
        refused kemPublic public
        refused kemSecret private
        refused kemCiphertext encapsulated
        refused kemSeed seeded
        refused kemEncapsSeed encapsulator
    , testCase "signature values cannot be coerced to another parameter set" $ do
        seeded <- accepted (Sign.seed @MLDSA44 (ByteString.replicate 32 4))
        let (public, private) = Sign.keypairFrom seeded
        signed <- accepted (Sign.signature @MLDSA44 (ByteString.replicate 2420 5))
        signer <- accepted (Sign.signSeed @MLDSA44 (ByteString.replicate 32 6))
        representative <- accepted (mu @MLDSA44 (ByteString.replicate 64 7))
        refused dsaPublic public
        refused dsaSecret private
        refused dsaSignature signed
        refused dsaSeed seeded
        refused dsaSignSeed signer
        refused dsaMu representative
    ]

accepted :: Either QuantexError v -> IO v
accepted = either (assertFailure . show) pure

-- Each coercion has its own binding, so the deferred error that 'refused' forces
-- names one type.
kemPublic :: KEM.PublicKey MLKEM512 -> KEM.PublicKey MLKEM1024
kemPublic = coerce

kemSecret :: KEM.SecretKey MLKEM512 -> KEM.SecretKey MLKEM1024
kemSecret = coerce

kemCiphertext :: KEM.Ciphertext MLKEM512 -> KEM.Ciphertext MLKEM1024
kemCiphertext = coerce

kemSeed :: KEM.Seed MLKEM512 -> KEM.Seed MLKEM1024
kemSeed = coerce

kemEncapsSeed :: KEM.EncapsSeed MLKEM512 -> KEM.EncapsSeed MLKEM1024
kemEncapsSeed = coerce

dsaPublic :: Sign.PublicKey MLDSA44 -> Sign.PublicKey MLDSA87
dsaPublic = coerce

dsaSecret :: Sign.SecretKey MLDSA44 -> Sign.SecretKey MLDSA87
dsaSecret = coerce

dsaSignature :: Sign.Signature MLDSA44 -> Sign.Signature MLDSA87
dsaSignature = coerce

dsaSeed :: Sign.Seed MLDSA44 -> Sign.Seed MLDSA87
dsaSeed = coerce

dsaSignSeed :: Sign.SignSeed MLDSA44 -> Sign.SignSeed MLDSA87
dsaSignSeed = coerce

dsaMu :: Mu MLDSA44 -> Mu MLDSA87
dsaMu = coerce

refused :: (a -> b) -> a -> Assertion
refused moved value = do
  outcome <- try (evaluate (moved value))
  case outcome of
    Left (TypeError _) -> pure ()
    Right _ -> assertFailure Errors.coerced
