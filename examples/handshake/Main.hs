{-# LANGUAGE OverloadedStrings #-}

module Main (main) where

import Crypto.Cipher.Types (AuthTag)
import Data.ByteArray (ScrubbedBytes)
import Data.ByteString (ByteString)
import Demo (banner, expect)
import Gcm (open, scrubbed, seal)
import Quantex.KEM (decaps, encaps, keypair)
import Quantex.KEM.XWing (XWing)

salt :: ByteString
salt = "arpanet-1969"

data Direction = Upstream | Downstream

route :: Direction -> ByteString
route Upstream = "ucla->sri"
route Downstream = "sri->ucla"

request, reply :: ByteString
request = "PING"
reply = "PONG"

main :: IO ()
main = do
  banner "handshake: X-Wing shared secret -> HKDF-SHA256 -> AES-256-GCM per direction"
  (public, secret) <- keypair @XWing
  (encapsulated, client) <- encaps public
  let server = decaps secret encapsulated

  clientKey <- scrubbed client
  serverKey <- scrubbed server

  outbound <- send clientKey Upstream request
  inbound <- send serverKey Downstream reply

  received <- receive serverKey Upstream outbound
  answered <- receive clientKey Downstream inbound
  expect ("server read " <> show request) (received == Just request)
  expect ("client read " <> show reply) (answered == Just reply)

send :: ScrubbedBytes -> Direction -> ByteString -> IO (AuthTag, ByteString)
send shared direction = seal salt shared (route direction) (route direction)

receive :: ScrubbedBytes -> Direction -> (AuthTag, ByteString) -> IO (Maybe ByteString)
receive shared direction = open salt shared (route direction) (route direction)
