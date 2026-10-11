module Vectors (
  extendedFlag,
  cacheEnv,
  defaultCache,
  bundledLabel,
  bundledRevisedLabel,
  specLabel,
  extendedMlkemLabel,
  extendedMlkemRevisedLabel,
  extendedMldsaLabel,
  extendedMldsaRevisedLabel,
  extendedSlhdsaLabel,
  mlkemKeyGen,
  mlkemEncapDecap,
  mlkemEncapDecapRevised,
  mldsaKeyGen,
  mldsaSigGen,
  mldsaSigGenRevised,
  mldsaSigVer,
  slhdsaKeyGen,
  slhdsaSigGen,
  slhdsaSigVer,
  xwing,
  extendedMlkemKeyGen,
  extendedMlkemEncapDecap,
  extendedMlkemEncapDecapRevised,
  extendedMldsaKeyGen,
  extendedMldsaSigGen,
  extendedMldsaSigGenRevised,
  extendedMldsaSigVer,
  extendedSlhdsaKeyGen,
  extendedSlhdsaSigGen,
  extendedSlhdsaSigVer,
) where

extendedFlag, cacheEnv :: String
extendedFlag = "QUANTEX_EXTENDED_TESTS"
cacheEnv = "QUANTEX_KAT_DIR"

defaultCache :: FilePath
defaultCache = "../../kat-cache"

bundledLabel, bundledRevisedLabel, specLabel :: String
bundledLabel = "ACVP bundled subset"
bundledRevisedLabel = "ACVP bundled subset tr1"
specLabel = "spec vectors"

extendedMlkemLabel, extendedMlkemRevisedLabel :: String
extendedMlkemLabel = "ACVP extended ML-KEM (kat-cache)"
extendedMlkemRevisedLabel = "ACVP extended ML-KEM tr1 (kat-cache)"

extendedMldsaLabel, extendedMldsaRevisedLabel, extendedSlhdsaLabel :: String
extendedMldsaLabel = "ACVP extended ML-DSA (kat-cache)"
extendedMldsaRevisedLabel = "ACVP extended ML-DSA tr1 (kat-cache)"
extendedSlhdsaLabel = "ACVP extended SLH-DSA (kat-cache)"

vectorsRoot :: FilePath
vectorsRoot = "test/vectors"

bundled :: String -> FilePath
bundled stem = vectorsRoot <> "/acvp/" <> stem <> ".json"

extended :: FilePath -> String -> FilePath
extended cache stem = cache <> "/acvp/" <> stem <> "/internalProjection.json"

mlkemKeyGenStem, mlkemEncapDecapStem, mlkemEncapDecapRevisedStem :: String
mlkemKeyGenStem = "ML-KEM-keyGen-FIPS203"
mlkemEncapDecapStem = "ML-KEM-encapDecap-FIPS203"
mlkemEncapDecapRevisedStem = "ML-KEM-encapDecap-FIPS203-tr1"

mldsaKeyGenStem, mldsaSigGenStem, mldsaSigGenRevisedStem, mldsaSigVerStem :: String
mldsaKeyGenStem = "ML-DSA-keyGen-FIPS204"
mldsaSigGenStem = "ML-DSA-sigGen-FIPS204"
mldsaSigGenRevisedStem = "ML-DSA-sigGen-FIPS204-tr1"
mldsaSigVerStem = "ML-DSA-sigVer-FIPS204"

slhdsaKeyGenStem, slhdsaSigGenStem, slhdsaSigVerStem :: String
slhdsaKeyGenStem = "SLH-DSA-keyGen-FIPS205"
slhdsaSigGenStem = "SLH-DSA-sigGen-FIPS205"
slhdsaSigVerStem = "SLH-DSA-sigVer-FIPS205"

mlkemKeyGen, mlkemEncapDecap, mlkemEncapDecapRevised :: FilePath
mlkemKeyGen = bundled mlkemKeyGenStem
mlkemEncapDecap = bundled mlkemEncapDecapStem
mlkemEncapDecapRevised = bundled mlkemEncapDecapRevisedStem

mldsaKeyGen, mldsaSigGen, mldsaSigGenRevised, mldsaSigVer :: FilePath
mldsaKeyGen = bundled mldsaKeyGenStem
mldsaSigGen = bundled mldsaSigGenStem
mldsaSigGenRevised = bundled mldsaSigGenRevisedStem
mldsaSigVer = bundled mldsaSigVerStem

slhdsaKeyGen, slhdsaSigGen, slhdsaSigVer :: FilePath
slhdsaKeyGen = bundled slhdsaKeyGenStem
slhdsaSigGen = bundled slhdsaSigGenStem
slhdsaSigVer = bundled slhdsaSigVerStem

xwing :: FilePath
xwing = vectorsRoot <> "/xwing/test-vectors.json"

extendedMlkemKeyGen, extendedMlkemEncapDecap, extendedMlkemEncapDecapRevised :: FilePath -> FilePath
extendedMlkemKeyGen cache = extended cache mlkemKeyGenStem
extendedMlkemEncapDecap cache = extended cache mlkemEncapDecapStem
extendedMlkemEncapDecapRevised cache = extended cache mlkemEncapDecapRevisedStem

extendedMldsaKeyGen, extendedMldsaSigGen, extendedMldsaSigGenRevised :: FilePath -> FilePath
extendedMldsaKeyGen cache = extended cache mldsaKeyGenStem
extendedMldsaSigGen cache = extended cache mldsaSigGenStem
extendedMldsaSigGenRevised cache = extended cache mldsaSigGenRevisedStem

extendedMldsaSigVer :: FilePath -> FilePath
extendedMldsaSigVer cache = extended cache mldsaSigVerStem

extendedSlhdsaKeyGen, extendedSlhdsaSigGen, extendedSlhdsaSigVer :: FilePath -> FilePath
extendedSlhdsaKeyGen cache = extended cache slhdsaKeyGenStem
extendedSlhdsaSigGen cache = extended cache slhdsaSigGenStem
extendedSlhdsaSigVer cache = extended cache slhdsaSigVerStem
