# Test vector provenance

This directory holds the known-answer test (KAT) vectors bundled with the
`quantex` package. Each set is vendored verbatim from its upstream source and
pinned, so its origin stays reproducible.

## ACVP vectors (`acvp/*.json`)

The ML-KEM (FIPS 203), ML-DSA (FIPS 204), and SLH-DSA (FIPS 205) vectors come
from the NIST ACVP server project.

- Source: <https://github.com/usnistgov/ACVP-Server>
- Pin: `975de31eb83d87039ec88934fdc47d8c312b892d`
  (release v1.1.0.43 with hotfix patches)
- Path in upstream: `gen-val/json-files/<vector>/`
- Fetched by: `scripts/fetch-kat.sh` (the pin lives there as `PIN=`)

The bundled subset checked in here is one representative `<vector>.json` per
algorithm operation, enough for the offline test run.

| File | Upstream vector directory |
|---|---|
| `ML-KEM-keyGen-FIPS203.json` | `ML-KEM-keyGen-FIPS203` |
| `ML-KEM-encapDecap-FIPS203.json` | `ML-KEM-encapDecap-FIPS203` |
| `ML-KEM-encapDecap-FIPS203-tr1.json` | `ML-KEM-encapDecap-FIPS203-tr1` |
| `ML-DSA-keyGen-FIPS204.json` | `ML-DSA-keyGen-FIPS204` |
| `ML-DSA-sigGen-FIPS204.json` | `ML-DSA-sigGen-FIPS204` |
| `ML-DSA-sigGen-FIPS204-tr1.json` | `ML-DSA-sigGen-FIPS204-tr1` |
| `ML-DSA-sigVer-FIPS204.json` | `ML-DSA-sigVer-FIPS204` |
| `SLH-DSA-keyGen-FIPS205.json` | `SLH-DSA-keyGen-FIPS205` |
| `SLH-DSA-sigGen-FIPS205.json` | `SLH-DSA-sigGen-FIPS205` |
| `SLH-DSA-sigVer-FIPS205.json` | `SLH-DSA-sigVer-FIPS205` |

The full suite at the same pin is not committed. `scripts/fetch-kat.sh` pulls it
on demand into `kat-cache/` outside the source tree, and the extended test run
consumes `kat-cache/` when present.

The bundled subset is a fixed selection of test groups and cases from
`internalProjection.json`, identified by `tgId` and `tcId`. A change of pin
extracts the same selection again.

The `*-tr1` sets (FIPS 203-tr1 and FIPS 204-tr1) add three kinds of cases:

- ML-KEM decapsulation with the key in seed form (`d || z`, imported with
  `secretKeyFromSeed`) and in expanded form.
- The encapsulation-key and decapsulation-key checks of FIPS 203 section 7.2
  (modulus) and section 7.3 (hash). Import must agree with `testPassed`.
- ML-DSA signing with the key given as its 32-byte seed.

The ML-DSA `internal` groups (raw `M'` or external `mu`) run through `signMu`
and `verifyMu`. The bundled sigVer subset has no `internal` group, so the
`verifyMu` vectors run in the extended suite only. The SLH-DSA `internal`
groups have no public counterpart, and the suite skips them.

## X-Wing vectors (`xwing/test-vectors.json`)

The X-Wing hybrid KEM vectors come from the CFRG draft that the C shim
implements.

- Specification: `draft-connolly-cfrg-xwing-kem-11`
- Source repository: <https://github.com/dconnolly/draft-connolly-cfrg-xwing-kem>
- Content: the three test vectors published in the draft, transcribed to JSON
  with fields `seed`, `eseed`, `ss`, `sk`, `pk`, `ct`.

Draft revision `-11` is also the reference for the size tables in `test/Sizes.hs`
and the combiner in `cbits/quantex_xwing.c`. Its vectors and label are the same
as in `-10`.
