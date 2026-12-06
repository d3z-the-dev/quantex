# Vendored C sources

quantex implements no cryptographic arithmetic itself. Every primitive is a
vendored C reference implementation, pinned by commit and compiled through
cabal `c-sources`; upstream build files and test scaffolding are dropped. Each
section records its upstream, the pinned commit, the vendoring script, and any
local patches.

## mlkem-native (ML-KEM)

Upstream: https://github.com/pq-code-package/mlkem-native.git
Commit: `4d69d6b0358e678e3a694ea1bb8404a41770f68e` (tag v2.1.0)
Vendored: 2026-12-09 via `scripts/vendor-mlkem-native.sh`

ML-KEM (FIPS 203) comes from pq-code-package/mlkem-native, the CBMC-verified
reference ML-KEM implementation. Vendored from the upstream
`examples/monolithic_build_multilevel` example: the monolithic multi-level
amalgamation (`mlkem_native_all.c` includes `mlkem_native.c` once per security
level, with all internal symbols `static`), exposing the three parameter sets
(512/768/1024) from a single translation unit.

Local configuration (`mlkem_native/mlkem_native_config.h`): the example ships
`MLK_CONFIG_MULTILEVEL_BUILD`, `MLK_CONFIG_NAMESPACE_PREFIX mlkem`, and
`MLK_CONFIG_INTERNAL_API_QUALIFIER static`; the vendoring script also
enables `MLK_CONFIG_NO_RANDOMIZED_API` (quantex calls only the `_derand`/`dec`
entry points and injects randomness from Haskell). There are no source patches.

Return codes: `0` on success. `MLK_ERR_INVALID_PK` (`-4`) and
`MLK_ERR_INVALID_SK` (`-5`) report a key that fails the modulus check of
FIPS 203 section 7.2 or the hash check of section 7.3. quantex runs both
checks on import, so the bound entry points receive accepted keys only, and
quantex treats any nonzero status as a contract violation.

Vendored contents: portable C only. The arch-specific `src/native/` and
`src/fips202/native/` backends (AVX2/AArch64/RISC-V/PPC assembly, compiled
solely under `MLK_CONFIG_USE_NATIVE_BACKEND_*`, never set here) are dropped.

## mldsa-native (ML-DSA)

Upstream: https://github.com/pq-code-package/mldsa-native.git
Commit: `c9999d77599a9f0f0281ad745ad59a83f177b22c` (tag v2.1.0)
Vendored: 2026-12-09 via `scripts/vendor-mldsa-native.sh`

ML-DSA (FIPS 204) comes from pq-code-package/mldsa-native, the CBMC-verified
reference ML-DSA implementation. Vendored from the upstream
`examples/monolithic_build_multilevel` example (monolithic multi-level
amalgamation, 44/65/87 from one translation unit, internal symbols `static`).

Local configuration (`mldsa_native/mldsa_native_config.h`): the example ships
`MLD_CONFIG_MULTILEVEL_BUILD`, `MLD_CONFIG_NAMESPACE_PREFIX mldsa`, and
`MLD_CONFIG_INTERNAL_API_QUALIFIER static`; the vendoring script also
enables `MLD_CONFIG_NO_RANDOMIZED_API`. quantex calls the derandomized
internal API (`_keypair_internal`, `_signature_internal`, `_verify_internal`);
the FIPS 204 message-representative prefix (0 = pure ML-DSA, 1 = HashML-DSA) is
built on the Haskell side and passed as `pre`, so the vendored C needs no
source patch.

Return codes: `_verify_internal` returns `MLD_ERR_INVALID_SIGNATURE` (`-6`)
for a rejected signature. That is the only status the Haskell side maps to
`VerifyFailure`. A signature is always `MLDSA_BYTES` long, and the v2 API has
no `siglen` parameter. The vendored configuration leaves
`MLD_CONFIG_MAX_SIGNING_ATTEMPTS` unset, so signing stops after
`MLD_MAX_KAPPA / MLDSA_L` attempts (`src/sign.c`, `src/params.h`). That is the
limit of the 16-bit rejection counter: 16382, 13106, and 9361 attempts for
ML-DSA-44, ML-DSA-65, and ML-DSA-87. quantex treats
`MLD_ERR_SIGN_ATTEMPTS_EXHAUSTED` as a contract violation.

Vendored contents: portable C only; the top-level `mldsa_native_asm.S` and the
arch-specific `src/native/` and `src/fips202/native/` backends are dropped.

## slhdsa-c (SLH-DSA)

Upstream: https://github.com/pq-code-package/slhdsa-c.git
Commit: `4d41884ab277ad7511fdc54123744a565b79b9a1`
Vendored: 2026-12-09 via `scripts/vendor-slhdsa.sh`

SLH-DSA (FIPS 205) comes from pq-code-package/slhdsa-c, a native FIPS 205
implementation (contexts, deterministic and hedged signing) with one
runtime-parameterized implementation (`slh_param_t`) covering all 12 parameter
sets. The alternative reference codebases carry only SPHINCS+ round-3.1, whose
FORS `message_to_indices` bit order differs from FIPS 205 `base_2b`. There are
no local patches; the derandomized entry points quantex needs
(`slh_keygen_internal`, `slh_sign` with explicit `addrnd`) exist upstream.
slhdsa-c publishes no release tags, so the pin tracks the upstream default
branch.

Vendored contents: library sources and headers only; upstream `test/`,
`proofs/`, and `integration/` are dropped. The `slh_keygen` RBG callback goes
unused, since all randomness is injected from the Haskell side. Hash primitives
are self-contained, and the `sha2_256`/`sha3`/`shake` symbol names do not
collide with the mlkem-native or mldsa-native FIPS202 code (which is `static`).

## Monocypher (X25519)

Upstream: https://github.com/LoupVaillant/Monocypher.git
Commit: `ab2b16dd619ad5f6979a4fbe69cfa324a6fcc35f` (tag 4.0.3)
Vendored: 2026-07-23 via `scripts/vendor-monocypher.sh`

X25519 (RFC 7748) for the X-Wing hybrid KEM comes from Monocypher: a single
self-contained C99 source pair, constant-time by design, with a direct
scalar-multiplication API (`crypto_x25519`, `crypto_x25519_public_key`). There
are no local patches.

Vendored contents: `monocypher.c`/`monocypher.h` and the upstream licence
only; the `src/optional` ed25519/sha512 sources, tests, and build scaffolding
are dropped. Its `crypto_*` symbols do not collide with the other vendored code.
