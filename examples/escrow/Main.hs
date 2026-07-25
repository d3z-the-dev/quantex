module Main (main) where

import Demo (banner, demand, expect)
import Quantex.Error (QuantexError)
import Quantex.KEM (
  SecretKey,
  decaps,
  encaps,
  keypairFrom,
  publicKeyBytes,
  secretKey,
  secretKeyBytes,
  seed,
  sharedSecretEq,
 )
import Quantex.KEM.MLKEM (MLKEM768)
import Quantex.Random (entropy)

main :: IO ()
main = do
  banner "escrow: ML-KEM-768 keypair rebuilt from an escrowed master seed"
  master <- entropy 64

  original <- demand (seed @MLKEM768 master)
  let (public, _) = keypairFrom original

  recovered <- demand (seed @MLKEM768 master)
  let (restored, restoredSecret) = keypairFrom recovered
  expect
    "public key rederived from the escrowed seed"
    (publicKeyBytes restored == publicKeyBytes public)

  reloaded <-
    demand (secretKey (secretKeyBytes restoredSecret) :: Either QuantexError (SecretKey MLKEM768))
  (encapsulated, shared) <- encaps restored
  expect
    "reloaded secret key decapsulates via the explicit bytes accessor"
    (sharedSecretEq shared (decaps reloaded encapsulated))
