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
  sign,
  verify,
 )
import Quantex.Sign.SLHDSA (SLHDSA_SHA2_256s)

newtype Deed = Deed ByteString

transfer :: Deed
transfer =
  Deed
    "Domesday survey 1086\n\
    \Manor of Aeldeberie, held by Robert de Statford\n\
    \value: 3 hides, 1 mill, woodland for 40 swine"

amend :: Deed -> Deed
amend (Deed bytes) = Deed (bytes <> " (amended)")

main :: IO ()
main = do
  banner "notary: SLH-DSA-SHA2-256s archival stamp, slow by design"
  (public, secret) <- keypair @SLHDSA_SHA2_256s

  stamp <- notarize secret transfer

  expect
    "original deed accepted"
    (accepts public transfer stamp)
  expect
    "amended deed rejected"
    (not (accepts public (amend transfer) stamp))

notarize :: SecretKey SLHDSA_SHA2_256s -> Deed -> IO (Signature SLHDSA_SHA2_256s)
notarize secret (Deed bytes) = sign secret contextEmpty bytes

accepts :: PublicKey SLHDSA_SHA2_256s -> Deed -> Signature SLHDSA_SHA2_256s -> Bool
accepts public (Deed bytes) = isRight . verify public contextEmpty bytes
