module Quantex.Scheme.MLKEM (
  MLKEM (..),
  name,
  fromName,
) where

data MLKEM = MLKEM512 | MLKEM768 | MLKEM1024
  deriving stock (Bounded, Enum, Eq, Show)

name :: MLKEM -> String
name MLKEM512 = "ML-KEM-512"
name MLKEM768 = "ML-KEM-768"
name MLKEM1024 = "ML-KEM-1024"

fromName :: String -> Maybe MLKEM
fromName "ML-KEM-512" = Just MLKEM512
fromName "ML-KEM-768" = Just MLKEM768
fromName "ML-KEM-1024" = Just MLKEM1024
fromName _ = Nothing
