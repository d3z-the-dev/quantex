module Quantex.Scheme.SLHDSA (
  SLHDSA (..),
  name,
  fromName,
) where

data SLHDSA
  = SHA2_128s
  | SHAKE_128s
  | SHA2_128f
  | SHAKE_128f
  | SHA2_192s
  | SHAKE_192s
  | SHA2_192f
  | SHAKE_192f
  | SHA2_256s
  | SHAKE_256s
  | SHA2_256f
  | SHAKE_256f
  deriving stock (Bounded, Enum, Eq, Show)

name :: SLHDSA -> String
name SHA2_128s = "SLH-DSA-SHA2-128s"
name SHAKE_128s = "SLH-DSA-SHAKE-128s"
name SHA2_128f = "SLH-DSA-SHA2-128f"
name SHAKE_128f = "SLH-DSA-SHAKE-128f"
name SHA2_192s = "SLH-DSA-SHA2-192s"
name SHAKE_192s = "SLH-DSA-SHAKE-192s"
name SHA2_192f = "SLH-DSA-SHA2-192f"
name SHAKE_192f = "SLH-DSA-SHAKE-192f"
name SHA2_256s = "SLH-DSA-SHA2-256s"
name SHAKE_256s = "SLH-DSA-SHAKE-256s"
name SHA2_256f = "SLH-DSA-SHA2-256f"
name SHAKE_256f = "SLH-DSA-SHAKE-256f"

fromName :: String -> Maybe SLHDSA
fromName "SLH-DSA-SHA2-128s" = Just SHA2_128s
fromName "SLH-DSA-SHAKE-128s" = Just SHAKE_128s
fromName "SLH-DSA-SHA2-128f" = Just SHA2_128f
fromName "SLH-DSA-SHAKE-128f" = Just SHAKE_128f
fromName "SLH-DSA-SHA2-192s" = Just SHA2_192s
fromName "SLH-DSA-SHAKE-192s" = Just SHAKE_192s
fromName "SLH-DSA-SHA2-192f" = Just SHA2_192f
fromName "SLH-DSA-SHAKE-192f" = Just SHAKE_192f
fromName "SLH-DSA-SHA2-256s" = Just SHA2_256s
fromName "SLH-DSA-SHAKE-256s" = Just SHAKE_256s
fromName "SLH-DSA-SHA2-256f" = Just SHA2_256f
fromName "SLH-DSA-SHAKE-256f" = Just SHAKE_256f
fromName _ = Nothing
