module Quantex.Scheme.XWing (
  name,
  fromName,
) where

name :: String
name = "X-Wing"

fromName :: String -> Maybe ()
fromName "X-Wing" = Just ()
fromName _ = Nothing
