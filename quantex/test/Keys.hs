{-# LANGUAGE OverloadedStrings #-}

module Keys (
  testGroups,
  tests,
  tcId,
  parameterSet,
  d,
  z,
  ek,
  dk,
  m,
  c,
  k,
  seed,
  eseed,
  ss,
  ct,
  skSeed,
  skPrf,
  pkSeed,
  pk,
  sk,
  signatureInterface,
  preHash,
  hashAlg,
  function,
  keyFormat,
  externalMu,
  mu,
  deterministic,
  message,
  rnd,
  additionalRandomness,
  context,
  signature,
  testPassed,
) where

import Data.Aeson.Key (Key)

testGroups, tests, tcId, parameterSet :: Key
testGroups = "testGroups"
tests = "tests"
tcId = "tcId"
parameterSet = "parameterSet"

d, z, ek, dk, m, c, k :: Key
d = "d"
z = "z"
ek = "ek"
dk = "dk"
m = "m"
c = "c"
k = "k"

seed, eseed, ss, ct, skSeed, skPrf, pkSeed, pk, sk :: Key
seed = "seed"
eseed = "eseed"
ss = "ss"
ct = "ct"
skSeed = "skSeed"
skPrf = "skPrf"
pkSeed = "pkSeed"
pk = "pk"
sk = "sk"

signatureInterface, preHash, hashAlg, function, keyFormat, externalMu, mu, deterministic :: Key
signatureInterface = "signatureInterface"
preHash = "preHash"
hashAlg = "hashAlg"
function = "function"
keyFormat = "keyFormat"
externalMu = "externalMu"
mu = "mu"
deterministic = "deterministic"

message, rnd, additionalRandomness, context :: Key
message = "message"
rnd = "rnd"
additionalRandomness = "additionalRandomness"
context = "context"

signature, testPassed :: Key
signature = "signature"
testPassed = "testPassed"
