module Demo (
  banner,
  expect,
  demand,
) where

import System.Exit (die)

failedPrefix :: String
failedPrefix = "failed: "

banner :: String -> IO ()
banner = putStrLn

expect :: String -> Bool -> IO ()
expect label holds
  | holds = putStrLn label
  | otherwise = die (failedPrefix <> label)

demand :: Show failure => Either failure v -> IO v
demand = either (die . show) pure
