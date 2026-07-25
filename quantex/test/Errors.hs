module Errors (
  hexField,
  parse,
  unexpected,
  hedgedWithoutRandomness,
  prematureRejection,
) where

hexField :: String
hexField = "field is not hex: "

unexpected :: String
unexpected = "unexpected: "

hedgedWithoutRandomness :: String
hedgedWithoutRandomness = "hedged case without randomness"

prematureRejection :: String
prematureRejection = "valid signature rejected before verify: "

parse :: FilePath -> String -> String
parse path err = "cannot parse " <> path <> ": " <> err
