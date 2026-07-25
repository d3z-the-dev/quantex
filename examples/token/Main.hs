{-# LANGUAGE OverloadedStrings #-}

module Main (main) where

import Data.ByteString (ByteString)
import Data.ByteString.Base64.URL (decodeUnpadded, encodeUnpadded)
import Data.ByteString.Char8 qualified as Char8
import Data.Either (isRight)
import Demo (banner, demand, expect)
import Quantex.Sign (
  Context,
  PublicKey,
  SecretKey,
  Signature,
  context,
  keypair,
  sign,
  signature,
  signatureBytes,
  verify,
 )
import Quantex.Sign.MLDSA (MLDSA44)
import System.Exit (die)

data Audience = Handoff | Lab

label :: Audience -> ByteString
label Handoff = "aud:twin-pines-mall"
label Lab = "aud:brown-residence"

newtype Claims = Claims ByteString

session :: Claims
session = Claims "sub=emmett-brown;cargo=plutonium;iat=1985-10-26T01:15:00;exp=1985-10-26T01:20:00"

forgery :: Claims
forgery = Claims "sub=libyan-nationalists;cargo=plutonium;iat=1985-10-26T01:15:00;exp=1985-10-26T01:20:00"

separator :: Char
separator = '.'

malformed :: String
malformed = "token is not two dot-separated base64url parts"

main :: IO ()
main = do
  banner "token: ML-DSA-44 bearer token, context as audience, compact base64url serialization"
  (public, secret) <- keypair @MLDSA44
  handoff <- audience Handoff
  lab <- audience Lab

  signed <- grant secret handoff session
  let wire = issue session signed
  putStrLn
    ( "issued "
        <> show (Char8.length wire)
        <> " byte token: "
        <> Char8.unpack (Char8.take 48 wire)
        <> "..."
    )

  (claims, stamp) <- either die pure (parse wire)
  expect "handoff audience accepted" (accepts public handoff claims stamp)
  expect "lab audience rejected" (not (accepts public lab claims stamp))
  expect "forged claims rejected" (not (accepts public handoff forgery stamp))

grant :: SecretKey MLDSA44 -> Context -> Claims -> IO (Signature MLDSA44)
grant secret within (Claims body) = sign secret within body

accepts :: PublicKey MLDSA44 -> Context -> Claims -> Signature MLDSA44 -> Bool
accepts public within (Claims body) = isRight . verify public within body

issue :: Claims -> Signature MLDSA44 -> ByteString
issue (Claims body) stamp =
  encodeUnpadded body
    <> Char8.singleton separator
    <> encodeUnpadded (signatureBytes stamp)

parse :: ByteString -> Either String (Claims, Signature MLDSA44)
parse wire = case Char8.split separator wire of
  [bodyPart, stampPart] -> do
    body <- decodeUnpadded bodyPart
    raw <- decodeUnpadded stampPart
    stamp <- either (Left . show) Right (signature @MLDSA44 raw)
    Right (Claims body, stamp)
  _ -> Left malformed

audience :: Audience -> IO Context
audience = demand . context . label
