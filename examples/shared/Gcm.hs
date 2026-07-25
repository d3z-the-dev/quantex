{-# LANGUAGE OverloadedStrings #-}

module Gcm (
  scrubbed,
  seal,
  open,
) where

import Crypto.Cipher.AES (AES256)
import Crypto.Cipher.Types (
  AEAD,
  AEADMode (AEAD_GCM),
  AuthTag,
  aeadInit,
  aeadSimpleDecrypt,
  aeadSimpleEncrypt,
  cipherInit,
 )
import Crypto.Error (throwCryptoErrorIO)
import Crypto.Hash.Algorithms (SHA256)
import Crypto.KDF.HKDF qualified as HKDF
import Data.ByteArray (ScrubbedBytes)
import Data.ByteArray qualified as ByteArray
import Data.ByteString (ByteString)
import Foreign.Marshal.Utils (copyBytes)
import Quantex.KEM (SharedSecret, withSharedSecret)

data Purpose = Key | Nonce

label :: Purpose -> ByteString
label Key = "|key"
label Nonce = "|nonce"

keyBytes, nonceBytes, tagBytes :: Int
keyBytes = 32
nonceBytes = 12
tagBytes = 16

scrubbed :: SharedSecret -> IO ScrubbedBytes
scrubbed shared =
  withSharedSecret shared $ \pointer count ->
    ByteArray.create count $ \destination -> copyBytes destination pointer count

seal ::
  ByteString ->
  ScrubbedBytes ->
  ByteString ->
  ByteString ->
  ByteString ->
  IO (AuthTag, ByteString)
seal salt secret info aad plaintext = do
  aead <- gcm salt secret info
  pure (aeadSimpleEncrypt aead aad plaintext tagBytes)

open ::
  ByteString ->
  ScrubbedBytes ->
  ByteString ->
  ByteString ->
  (AuthTag, ByteString) ->
  IO (Maybe ByteString)
open salt secret info aad (tag, sealed) = do
  aead <- gcm salt secret info
  pure (aeadSimpleDecrypt aead aad sealed tag)

gcm :: ByteString -> ScrubbedBytes -> ByteString -> IO (AEAD AES256)
gcm salt secret info = do
  let prk = HKDF.extract salt secret :: HKDF.PRK SHA256
      key = HKDF.expand prk (info <> label Key) keyBytes :: ScrubbedBytes
      nonce = HKDF.expand prk (info <> label Nonce) nonceBytes :: ScrubbedBytes
  cipher <- throwCryptoErrorIO (cipherInit key) :: IO AES256
  throwCryptoErrorIO (aeadInit AEAD_GCM cipher nonce)
