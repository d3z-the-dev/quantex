{-# LANGUAGE OverloadedStrings #-}

module Main (main) where

import Crypto.Hash (Context, SHA512, hashFinalize, hashInit, hashUpdates)
import Data.ByteArray qualified as ByteArray
import Data.ByteString (ByteString)
import Data.Either (isLeft, isRight)
import Data.Proxy (Proxy (Proxy))
import Demo (banner, demand, expect)
import Quantex.Error (QuantexError)
import Quantex.Scheme (name)
import Quantex.Sign (
  contextEmpty,
  keypair,
  scheme,
  signDigest,
  signPrehashed,
  verify,
  verifyDigest,
  verifyPrehashed,
 )
import Quantex.Sign.Prehash (Digest, PrehashAlgorithm (SHA2_512), digest)
import Quantex.Sign.SLHDSA (SLHDSA_SHAKE_192s)

newtype Image = Image [ByteString]

released :: Image
released =
  Image
    [ "header: model=PSP-2000 fw=5.03 board=TA-088v3"
    , "ipl: KIRK CMD1 signed"
    , "kernel: sceKernel 5.03 PRX"
    , "vsh: XMB photo viewer"
    ]

implant :: ByteString
implant = "implant: libtiff HEN (Davee)"

patch :: Image -> Image
patch (Image segments) = Image (segments <> [implant])

flatten :: Image -> ByteString
flatten (Image segments) = mconcat segments

main :: IO ()
main = do
  banner
    ("firmware: streamed SHA-512 image digest signed with " <> name (scheme (Proxy @SLHDSA_SHAKE_192s)))
  (public, secret) <- keypair @SLHDSA_SHAKE_192s

  fingerprint <- demand (measure released)
  stamp <- signDigest secret contextEmpty fingerprint
  expect
    "released image accepted"
    (isRight (verifyDigest public contextEmpty fingerprint stamp))

  patched <- demand (measure (patch released))
  expect
    "patched image rejected"
    (isLeft (verifyDigest public contextEmpty patched stamp))

  short <- signPrehashed secret contextEmpty SHA2_512 (flatten released)
  expect
    "single-call prehash signature accepted"
    (isRight (verifyPrehashed public contextEmpty SHA2_512 (flatten released) short))
  expect
    "digest and single-call forms interchange"
    (isRight (verifyDigest public contextEmpty fingerprint short))
  expect
    "prehash signature rejected as a pure signature"
    (isLeft (verify public contextEmpty (flatten released) short))

measure :: Image -> Either QuantexError Digest
measure (Image segments) =
  digest SHA2_512 (ByteArray.convert (hashFinalize (hashUpdates sha segments)))
  where
    sha = hashInit :: Context SHA512
