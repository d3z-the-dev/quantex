{-# LANGUAGE OverloadedStrings #-}

module Main (main) where

import Data.ByteString (ByteString)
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
  verify,
 )
import Quantex.Sign.MLDSA (MLDSA65)

data Workflow = Purchase | Invoice

label :: Workflow -> ByteString
label Purchase = "contracts/purchase"
label Invoice = "contracts/invoice"

newtype Document = Document ByteString

agreement :: Document
agreement =
  Document
    "Buyer: United States\nSeller: Russian Empire\nAsset: Alaska\nAmount: 7,200,000 USD\nDate: 1867"

main :: IO ()
main = do
  banner "contract: ML-DSA-65 hedged signature under context domain separation"
  (public, secret) <- keypair @MLDSA65
  purchase <- domain Purchase
  invoice <- domain Invoice

  endorsed <- endorse secret purchase agreement

  expect
    "purchase context accepted"
    (accepts public purchase agreement endorsed)
  expect
    "invoice context rejected"
    (not (accepts public invoice agreement endorsed))

endorse :: SecretKey MLDSA65 -> Context -> Document -> IO (Signature MLDSA65)
endorse secret within (Document bytes) = sign secret within bytes

accepts :: PublicKey MLDSA65 -> Context -> Document -> Signature MLDSA65 -> Bool
accepts public within (Document bytes) = isRight . verify public within bytes

domain :: Workflow -> IO Context
domain = demand . context . label
