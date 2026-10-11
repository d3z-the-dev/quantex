module Errors (
  hexField,
  parse,
  unexpected,
  hedgedWithoutRandomness,
  missingHashAlgorithm,
  missingMu,
  missingPublicKey,
  seedWithoutMaterial,
  prematureRejection,
) where

hexField :: String
hexField = "field is not hex: "

unexpected :: String
unexpected = "unexpected: "

hedgedWithoutRandomness :: String
hedgedWithoutRandomness = "hedged case without randomness"

missingHashAlgorithm :: String
missingHashAlgorithm = "prehash case without a supported hashAlg"

missingMu :: String
missingMu = "external-mu case without mu"

missingPublicKey :: String
missingPublicKey = "internal case without pk"

seedWithoutMaterial :: String
seedWithoutMaterial = "seed-format case without d and z"

prematureRejection :: String
prematureRejection = "valid signature rejected before verify: "

parse :: FilePath -> String -> String
parse path err = "cannot parse " <> path <> ": " <> err
