# Changelog

All notable changes to `quantex` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow the
[Haskell PVP](https://pvp.haskell.org).

## 0.3.0.1 - 2026-12-12

### Changed

- Support GHC 9.8: the lower bound on `base` is 4.19 instead of 4.20, and
  `tested-with` lists GHC 9.8.4.
- Test with GHC 9.12.5 instead of 9.12.4.
- Update the bundled ACVP vectors to ACVP-Server v1.1.0.44. That release
  regenerates the ten vector sets that quantex uses. It adds decapsulation
  cases to ML-KEM FIPS 203-tr1 with the reasons
  `decrypt pass decapsulation fail` and `m' mismatch`. The bundled subset has
  318 cases instead of 300: it holds one case for every upstream `reason` in
  the ML-KEM and ML-DSA groups.

## 0.3.0.0 - 2026-12-11

### Changed

- Breaking: `Mu` takes its parameter set as an argument, `Mu a`. A signature
  that names `Mu` needs the argument. A representative moves to another
  parameter set only through `mu . muBytes`.
- Update mlkem-native and mldsa-native from v2.0.0 to v2.1.0.
- Update slhdsa-c to commit `4d41884`. That commit zeroizes intermediates,
  checks the RBG return value, fixes an overlapping `memcpy` in WOTS+ and
  fixes SHAKE on big-endian hosts.
- Test with GHC 9.14.2 instead of 9.14.1. The examples accept crypton 2.3.

### Fixed

- `PublicKey`, `SecretKey`, `Signature`, `Seed`, `SignSeed`, `Ciphertext`,
  `EncapsSeed` and `Mu` have nominal roles. `coerce` no longer moves a value to
  another parameter set, whose primitives would read past its buffer.
- `showsPrec` puts a redacted value in parentheses when the value is an
  argument, as in `Just (PublicKey <800 bytes>)`.
- On macOS, the wipe calls `memset_s`. Earlier versions called
  `explicit_bzero`, which macOS does not provide.

## 0.2.0.0 - 2026-10-11

### Added

- External-mu interface of ML-DSA (FIPS 204 section 6.2) in
  `Quantex.Sign.MLDSA`: the class `MLDSA` with `messageMu` and `digestMu`, the
  type `Mu` with `mu` and `muBytes`, and the functions `signMu`, `signMuFrom`,
  `signMuDeterministic` and `verifyMu`. `verify` accepts a signature made by
  `signMu`, and `verifyMu` accepts a signature made by `sign`.
- `InvalidMuLength` in `QuantexError`, which `mu` returns for input that is not
  64 bytes long. Breaking: an exhaustive match on `QuantexError` needs the new
  case.

### Changed

- Update mlkem-native from v1.2.0 to v2.0.0 and mldsa-native from v1.0.0-beta2
  to v2.0.0. The ML-DSA binding follows the v2 API: signing has no `siglen`
  output, and verification reports a rejected signature as
  `MLD_ERR_INVALID_SIGNATURE`.
- Update slhdsa-c to commit `174c02e`. The vendored sources are unchanged.
- Update the bundled ACVP vectors to ACVP-Server v1.1.0.43. That release
  corrects ML-KEM encapDecap values and ML-DSA keyGen, sigGen and sigVer
  values.
- Extend the known-answer tests to the FIPS 203-tr1 and 204-tr1 vector sets.
  They cover ML-KEM decapsulation keys in seed form, the key checks of FIPS 203
  sections 7.2 and 7.3, and ML-DSA signing from a key seed.
- Follow `draft-connolly-cfrg-xwing-kem-11` for X-Wing. The wire format is
  unchanged.

## 0.1.0.0 - 2026-07-25

First public release. Pre-release quality: the API is under construction and may
change without a major bump until 1.0.

### Added

- ML-KEM (FIPS 203) parameter sets 512, 768 and 1024, over vendored
  mlkem-native.
- ML-DSA (FIPS 204) parameter sets 44, 65 and 87, over vendored mldsa-native,
  with pure and prehashed (HashML-DSA) signing.
- SLH-DSA (FIPS 205), all twelve parameter sets, over vendored slhdsa-c, with
  pure and prehashed (HashSLH-DSA) signing.
- X-Wing hybrid KEM (`draft-connolly-cfrg-xwing-kem-10`), combining ML-KEM-768
  with X25519 from vendored Monocypher.
- Phantom-typed `PublicKey`, `SecretKey`, `Ciphertext`, `Signature`, `Seed`,
  `SharedSecret`, so scheme mismatches are compile errors.
- Pure `Either QuantexError` API with a deterministic seed-based core and `IO`
  wrappers that draw from a minimal platform entropy shim.
- Zeroizing, page-locked `SecretBytes` storage for secret keys, seeds, signing
  randomness and shared secrets, with constant-time equality and no `Show`.
- `withSecretKey` and `withSharedSecret`, which lend the raw zeroizing buffer to
  a callback so a KDF or AEAD key never materializes an unzeroized copy.
- `Quantex.Codec`: raw `encode`/`decode` for public material, with strict length
  validation plus the FIPS 203 section 7.2 modulus and section 7.3
  hash-consistency checks on ML-KEM and X-Wing key import.
- Known-answer tests against NIST ACVP vectors and the X-Wing draft vectors,
  with an extended offline suite gated behind `QUANTEX_EXTENDED_TESTS`.
