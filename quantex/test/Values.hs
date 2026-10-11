module Values (
  encapsulation,
  decapsulation,
  encapsulationKeyCheck,
  decapsulationKeyCheck,
  seedFormat,
  external,
  internal,
  pureMode,
  prehashMode,
  sha2_224,
  sha2_256,
  sha2_384,
  sha2_512,
  sha2_512_224,
  sha2_512_256,
  sha3_224,
  sha3_256,
  sha3_384,
  sha3_512,
  shake_128,
  shake_256,
) where

encapsulation, decapsulation, encapsulationKeyCheck, decapsulationKeyCheck :: String
encapsulation = "encapsulation"
decapsulation = "decapsulation"
encapsulationKeyCheck = "encapsulationKeyCheck"
decapsulationKeyCheck = "decapsulationKeyCheck"

seedFormat :: String
seedFormat = "seed"

external, internal :: String
external = "external"
internal = "internal"

pureMode :: String
pureMode = "pure"

prehashMode :: String
prehashMode = "preHash"

sha2_224, sha2_256, sha2_384, sha2_512, sha2_512_224, sha2_512_256 :: String
sha2_224 = "SHA2-224"
sha2_256 = "SHA2-256"
sha2_384 = "SHA2-384"
sha2_512 = "SHA2-512"
sha2_512_224 = "SHA2-512/224"
sha2_512_256 = "SHA2-512/256"

sha3_224, sha3_256, sha3_384, sha3_512, shake_128, shake_256 :: String
sha3_224 = "SHA3-224"
sha3_256 = "SHA3-256"
sha3_384 = "SHA3-384"
sha3_512 = "SHA3-512"
shake_128 = "SHAKE-128"
shake_256 = "SHAKE-256"
