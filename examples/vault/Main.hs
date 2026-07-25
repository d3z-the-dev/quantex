{-# LANGUAGE OverloadedStrings #-}

module Main (main) where

import Crypto.Cipher.Types (AuthTag)
import Data.ByteArray (ScrubbedBytes)
import Data.ByteString (ByteString)
import Demo (banner, demand, expect)
import Gcm (open, scrubbed, seal)
import Quantex.Codec (decode, encode)
import Quantex.Error (QuantexError)
import Quantex.KEM (Ciphertext, PublicKey, decaps, encaps, keypair)
import Quantex.KEM.MLKEM (MLKEM1024)

reloaded :: String
reloaded = "public key restored from its Codec wire form"

salt :: ByteString
salt = "pink-floyd-1973"

data Entry = Entry
  { path :: ByteString
  , content :: ByteString
  }

record :: Entry
record =
  Entry
    { path = "pink-floyd/dark-side-of-the-moon.master"
    , content = "Released: 1 March 1973;\nLength: 42:49;\nStudios: EMI, London;\nGenres: psychedelic rock"
    }

main :: IO ()
main = do
  banner "vault: ML-KEM-1024 KEM-DEM file encryption, wire format via Codec"
  (public, secret) <- keypair @MLKEM1024

  let stored = encode public
  loaded <- demand (decode stored :: Either QuantexError (PublicKey MLKEM1024))
  putStrLn reloaded

  (header, shared) <- encaps loaded
  sharedKey <- scrubbed shared
  (tag, sealed) <- store sharedKey record

  recovered <- demand (decode (encode header) :: Either QuantexError (Ciphertext MLKEM1024))
  recoveredKey <- scrubbed (decaps secret recovered)
  restored <- fetch recoveredKey (path record) (tag, sealed)
  expect
    ("vault returned " <> show (path record) <> " intact")
    (restored == Just (content record))

store :: ScrubbedBytes -> Entry -> IO (AuthTag, ByteString)
store shared entry = seal salt shared (path entry) (path entry) (content entry)

fetch :: ScrubbedBytes -> ByteString -> (AuthTag, ByteString) -> IO (Maybe ByteString)
fetch shared address = open salt shared address address
