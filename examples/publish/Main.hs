{-# LANGUAGE OverloadedStrings #-}

module Main (main) where

import Data.ByteString (ByteString)
import Data.Either (isRight)
import Demo (banner, expect)
import Quantex.Sign (
  PublicKey,
  SecretKey,
  Signature,
  contextEmpty,
  keypair,
  signDeterministic,
  signatureBytes,
  verify,
 )
import Quantex.Sign.MLDSA (MLDSA87)

newtype Manifest = Manifest ByteString

release :: Manifest
release = Manifest "bitcoin-0.1.0.tar.gz satoshi-2009-01-09 sha256=9f86d081884c7d659a2feaa0c55ad015\n"

main :: IO ()
main = do
  banner "publish: ML-DSA-87 deterministic release manifest signature"
  (public, secret) <- keypair @MLDSA87

  let first = stamp secret release
      second = stamp secret release

  expect
    "repeated signatures are byte-identical"
    (signatureBytes first == signatureBytes second)
  expect
    "manifest accepted"
    (accepts public release first)
  expect
    "tampered manifest rejected"
    (not (accepts public (tamper release) first))

stamp :: SecretKey MLDSA87 -> Manifest -> Signature MLDSA87
stamp secret (Manifest bytes) = signDeterministic secret contextEmpty bytes

tamper :: Manifest -> Manifest
tamper (Manifest bytes) = Manifest (bytes <> "backdoor\n")

accepts :: PublicKey MLDSA87 -> Manifest -> Signature MLDSA87 -> Bool
accepts public (Manifest bytes) = isRight . verify public contextEmpty bytes
