module Quantex.Scheme.MLDSA (
  MLDSA (..),
  name,
  fromName,
) where

data MLDSA = MLDSA44 | MLDSA65 | MLDSA87
  deriving stock (Bounded, Enum, Eq, Show)

name :: MLDSA -> String
name MLDSA44 = "ML-DSA-44"
name MLDSA65 = "ML-DSA-65"
name MLDSA87 = "ML-DSA-87"

fromName :: String -> Maybe MLDSA
fromName "ML-DSA-44" = Just MLDSA44
fromName "ML-DSA-65" = Just MLDSA65
fromName "ML-DSA-87" = Just MLDSA87
fromName _ = Nothing
