module Labels (
  tcId,
  vectors,
  vector,
  keyGenGroup,
  keyGenCase,
  encapDecapGroup,
  encapsCase,
  decapsCase,
  sigKeyGenGroup,
  sigKeyGenCase,
  sigGenGroup,
  sigGenCase,
  sigVerGroup,
  sigVerCase,
  public,
  secret,
  seed,
  ciphertext,
  signature,
  fips203Sizes,
  fips204Sizes,
  fips205Sizes,
  xwingDraft,
) where

tcId :: String
tcId = "tcId "

vectors, vector, keyGenGroup, keyGenCase :: String
vectors = "Vectors"
vector = "Vector"
keyGenGroup = "KeyGenGroup"
keyGenCase = "KeyGenCase"

encapDecapGroup, encapsCase, decapsCase :: String
encapDecapGroup = "EncapDecapGroup"
encapsCase = "EncapsCase"
decapsCase = "DecapsCase"

sigKeyGenGroup, sigKeyGenCase :: String
sigKeyGenGroup = "SigKeyGenGroup"
sigKeyGenCase = "SigKeyGenCase"

sigGenGroup, sigGenCase :: String
sigGenGroup = "SigGenGroup"
sigGenCase = "SigGenCase"

sigVerGroup, sigVerCase :: String
sigVerGroup = "SigVerGroup"
sigVerCase = "SigVerCase"

public, secret, seed, ciphertext, signature :: String
public = "public"
secret = "secret"
seed = "seed"
ciphertext = "ciphertext"
signature = "signature"

fips203Sizes, fips204Sizes, fips205Sizes, xwingDraft :: String
fips203Sizes = "FIPS 203 Table 3"
fips204Sizes = "FIPS 204 Table 2"
fips205Sizes = "FIPS 205 Table 2"
xwingDraft = "draft-connolly-cfrg-xwing-kem-10"
