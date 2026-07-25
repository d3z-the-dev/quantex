module Vectors (
  extendedFlag,
  cacheEnv,
  defaultCache,
  bundledLabel,
  specLabel,
  extendedMlkemLabel,
  extendedMldsaLabel,
  extendedSlhdsaLabel,
  mlkemKeyGen,
  mlkemEncapDecap,
  mldsaKeyGen,
  mldsaSigGen,
  mldsaSigVer,
  slhdsaKeyGen,
  slhdsaSigGen,
  slhdsaSigVer,
  xwing,
  extendedMlkemKeyGen,
  extendedMlkemEncapDecap,
  extendedMldsaKeyGen,
  extendedMldsaSigGen,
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

bundledLabel, specLabel :: String
bundledLabel = "ACVP bundled subset"
specLabel = "spec vectors"

extendedMlkemLabel, extendedMldsaLabel, extendedSlhdsaLabel :: String
extendedMlkemLabel = "ACVP extended ML-KEM (kat-cache)"
extendedMldsaLabel = "ACVP extended ML-DSA (kat-cache)"
extendedSlhdsaLabel = "ACVP extended SLH-DSA (kat-cache)"

vectorsRoot :: FilePath
vectorsRoot = "test/vectors"

bundled :: String -> FilePath
bundled stem = vectorsRoot <> "/acvp/" <> stem <> ".json"

extended :: FilePath -> String -> FilePath
extended cache stem = cache <> "/acvp/" <> stem <> "/internalProjection.json"

mlkemKeyGenStem, mlkemEncapDecapStem :: String
mlkemKeyGenStem = "ML-KEM-keyGen-FIPS203"
mlkemEncapDecapStem = "ML-KEM-encapDecap-FIPS203"

mldsaKeyGenStem, mldsaSigGenStem, mldsaSigVerStem :: String
mldsaKeyGenStem = "ML-DSA-keyGen-FIPS204"
mldsaSigGenStem = "ML-DSA-sigGen-FIPS204"
mldsaSigVerStem = "ML-DSA-sigVer-FIPS204"

slhdsaKeyGenStem, slhdsaSigGenStem, slhdsaSigVerStem :: String
slhdsaKeyGenStem = "SLH-DSA-keyGen-FIPS205"
slhdsaSigGenStem = "SLH-DSA-sigGen-FIPS205"
slhdsaSigVerStem = "SLH-DSA-sigVer-FIPS205"

mlkemKeyGen, mlkemEncapDecap :: FilePath
mlkemKeyGen = bundled mlkemKeyGenStem
mlkemEncapDecap = bundled mlkemEncapDecapStem

mldsaKeyGen, mldsaSigGen, mldsaSigVer :: FilePath
mldsaKeyGen = bundled mldsaKeyGenStem
mldsaSigGen = bundled mldsaSigGenStem
mldsaSigVer = bundled mldsaSigVerStem

slhdsaKeyGen, slhdsaSigGen, slhdsaSigVer :: FilePath
slhdsaKeyGen = bundled slhdsaKeyGenStem
slhdsaSigGen = bundled slhdsaSigGenStem
slhdsaSigVer = bundled slhdsaSigVerStem

xwing :: FilePath
xwing = vectorsRoot <> "/xwing/test-vectors.json"

extendedMlkemKeyGen, extendedMlkemEncapDecap :: FilePath -> FilePath
extendedMlkemKeyGen cache = extended cache mlkemKeyGenStem
extendedMlkemEncapDecap cache = extended cache mlkemEncapDecapStem

extendedMldsaKeyGen, extendedMldsaSigGen, extendedMldsaSigVer :: FilePath -> FilePath
extendedMldsaKeyGen cache = extended cache mldsaKeyGenStem
extendedMldsaSigGen cache = extended cache mldsaSigGenStem
extendedMldsaSigVer cache = extended cache mldsaSigVerStem

extendedSlhdsaKeyGen, extendedSlhdsaSigGen, extendedSlhdsaSigVer :: FilePath -> FilePath
extendedSlhdsaKeyGen cache = extended cache slhdsaKeyGenStem
extendedSlhdsaSigGen cache = extended cache slhdsaSigGenStem
extendedSlhdsaSigVer cache = extended cache slhdsaSigVerStem
