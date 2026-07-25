module Quantex.Codec (
  Codec (..),
) where

import Data.ByteString (ByteString)
import Quantex.Error (QuantexError)
import Quantex.Internal.KEM qualified as KEM
import Quantex.Internal.Sign qualified as Sign

class Codec a where
  encode :: a -> ByteString
  decode :: ByteString -> Either QuantexError a

instance KEM.KEM a => Codec (KEM.PublicKey a) where
  encode = KEM.publicKeyBytes
  decode = KEM.publicKey

instance KEM.KEM a => Codec (KEM.Ciphertext a) where
  encode = KEM.ciphertextBytes
  decode = KEM.ciphertext

instance Sign.DSA a => Codec (Sign.PublicKey a) where
  encode = Sign.publicKeyBytes
  decode = Sign.publicKey

instance Sign.DSA a => Codec (Sign.Signature a) where
  encode = Sign.signatureBytes
  decode = Sign.signature
