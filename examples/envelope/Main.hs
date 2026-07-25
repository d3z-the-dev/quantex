{-# LANGUAGE OverloadedStrings #-}

module Main (main) where

import Data.ByteString (ByteString)
import Data.ByteString qualified as ByteString
import Data.Either (isRight)
import Demo (banner, demand, expect)
import Gcm (open, scrubbed, seal)
import Quantex.Error (QuantexError)
import Quantex.KEM (decaps, encaps)
import Quantex.KEM qualified as KEM
import Quantex.KEM.XWing (XWing)
import Quantex.Sign (
  PublicKey,
  SecretKey,
  Signature,
  contextEmpty,
  keypair,
  sign,
  signature,
  signatureBytes,
  verify,
 )
import Quantex.Sign.MLDSA (MLDSA65)
import System.Exit (die)

salt, aad, info :: ByteString
salt = "zimmermann-1917"
aad = "zimmermann-1917"
info = ""

envelopeTampered :: String
envelopeTampered = "envelope tampered in transit"

newtype Letter = Letter ByteString

letter :: Letter
letter =
  Letter "PROPOSE ALLIANCE WITH MEXICO. REGAIN TEXAS NEW MEXICO ARIZONA. -- ZIMMERMANN, 16 JAN 1917"

main :: IO ()
main = do
  banner "envelope: ML-DSA-65 sign-then-encrypt sealed inside an X-Wing envelope"
  (sender, senderSecret) <- keypair @MLDSA65
  (recipient, recipientSecret) <- KEM.keypair @XWing

  signed <- post senderSecret letter

  let envelope = wrap signed letter
      size = ByteString.length (signatureBytes signed)

  (encapsulated, outbound) <- encaps recipient
  outboundKey <- scrubbed outbound
  (tag, sealed) <- seal salt outboundKey info aad envelope

  inboundKey <- scrubbed (decaps recipientSecret encapsulated)
  opened <- open salt inboundKey info aad (tag, sealed)
  case opened of
    Nothing -> die envelopeTampered
    Just plain -> do
      (stamp, message) <- demand (unwrap size plain)
      let Letter body = letter
      expect
        "sender signature over the letter accepted"
        (accepts sender (Letter message) stamp)
      expect ("recipient read " <> show message) (message == body)

post :: SecretKey MLDSA65 -> Letter -> IO (Signature MLDSA65)
post secret (Letter bytes) = sign secret contextEmpty bytes

accepts :: PublicKey MLDSA65 -> Letter -> Signature MLDSA65 -> Bool
accepts public (Letter bytes) = isRight . verify public contextEmpty bytes

wrap :: Signature MLDSA65 -> Letter -> ByteString
wrap signed (Letter bytes) = signatureBytes signed <> bytes

unwrap :: Int -> ByteString -> Either QuantexError (Signature MLDSA65, ByteString)
unwrap size plain =
  let (raw, message) = ByteString.splitAt size plain
   in (,message) <$> signature @MLDSA65 raw
