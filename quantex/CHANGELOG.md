# Changelog

All notable changes to `quantex` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow the
[Haskell PVP](https://pvp.haskell.org).

## 0.2.0.0 - unreleased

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
