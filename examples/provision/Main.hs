{-# LANGUAGE OverloadedStrings #-}

module Main (main) where

import Data.ByteString (ByteString)
import Data.ByteString qualified as ByteString
import Data.Either (isRight)
import Demo (banner, demand, expect)
import Quantex.KEM qualified as KEM
import Quantex.KEM.MLKEM (MLKEM512)
import Quantex.Random (entropy)
import Quantex.Sign qualified as Sign
import Quantex.Sign.MLDSA (MLDSA44)

boot :: ByteString
boot = "boot: **** COMMODORE 64 BASIC V2 ****, 38911 BASIC BYTES FREE"

data Identity = Identity
  { exchange :: KEM.PublicKey MLKEM512
  , attest :: Sign.PublicKey MLDSA44
  }

subject :: Identity -> ByteString
subject device =
  KEM.publicKeyBytes (exchange device) <> Sign.publicKeyBytes (attest device)

main :: IO ()
main = do
  banner "provision: ML-KEM-512 exchange + ML-DSA-44 identity from device seeds"
  batch <- entropy 96
  let (kemBytes, dsaBytes) = ByteString.splitAt 64 batch

  kemSeed <- demand (KEM.seed @MLKEM512 kemBytes)
  dsaSeed <- demand (Sign.seed @MLDSA44 dsaBytes)
  let (exchangePublic, _) = KEM.keypairFrom kemSeed
      (attestPublic, attestSecret) = Sign.keypairFrom dsaSeed
      device = Identity {exchange = exchangePublic, attest = attestPublic}

  (factory, factorySecret) <- Sign.keypair @MLDSA44
  certificate <- Sign.sign factorySecret Sign.contextEmpty (subject device)
  expect
    "factory certificate over device keys accepted"
    (isRight (Sign.verify factory Sign.contextEmpty (subject device) certificate))

  report <- Sign.sign attestSecret Sign.contextEmpty boot
  expect
    "boot attestation accepted"
    (isRight (Sign.verify (attest device) Sign.contextEmpty boot report))

  let (rederived, _) = KEM.keypairFrom kemSeed
  expect
    "exchange key rederived from the same seed"
    (KEM.publicKeyBytes rederived == KEM.publicKeyBytes (exchange device))
