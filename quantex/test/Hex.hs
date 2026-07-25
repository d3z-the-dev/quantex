module Hex (
  decode,
) where

import Data.Bits (shiftL, (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as ByteString
import Data.Char (isDigit)
import Data.Word (Word8)

decode :: String -> Maybe ByteString
decode text = ByteString.pack <$> pairs text
  where
    pairs [] = Just []
    pairs (high : low : rest) = (:) <$> byte high low <*> pairs rest
    pairs [_] = Nothing
    byte high low = (\h l -> shiftL h 4 .|. l) <$> nibble high <*> nibble low
    nibble :: Char -> Maybe Word8
    nibble c
      | isDigit c = Just (fromIntegral (fromEnum c - fromEnum '0'))
      | c >= 'a' && c <= 'f' = Just (fromIntegral (fromEnum c - fromEnum 'a' + 10))
      | c >= 'A' && c <= 'F' = Just (fromIntegral (fromEnum c - fromEnum 'A' + 10))
      | otherwise = Nothing
