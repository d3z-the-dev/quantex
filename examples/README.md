# quantex examples

Ten compact, self-contained programs, one per application domain. Together
they exercise every scheme family and the full public signing and KEM surface;
the derandomized `*From` variants are covered by the test suite instead. Each
program reads top to bottom as one realistic scenario, prints a narrated
transcript, and exits non-zero if any step deviates from the script, so the
package doubles as a smoke test. The package is never published. Build and run it
from the repository root:

```sh
cabal build quantex-examples
cabal run <name>
```

| Executable | Domain | Schemes | Demonstrates |
|---|---|---|---|
| `handshake` | Secure transport (TLS-like) | X-Wing | `keypair`/`encaps`/`decaps`, `withSharedSecret` scrubbing, HKDF -> AES-GCM per direction |
| `vault` | File encryption at rest | ML-KEM-1024 | KEM-DEM, `Codec` wire format for keys and KEM header |
| `publish` | Release manifest signing | ML-DSA-87 | `signDeterministic`, byte-identical reproducible signatures, tamper rejection |
| `contract` | Document workflows | ML-DSA-65 | hedged `sign`, `Context` domain separation |
| `notary` | Long-term archival | SLH-DSA-SHA2-256s | conservative hash-based signing (slow by design) |
| `firmware` | Firmware image signing | SLH-DSA-SHAKE-192s | prehash: streamed SHA-512 -> `signDigest`/`verifyDigest`, single-call `signPrehashed`, pure/prehash domain separation, `Scheme` names |
| `provision` | IoT device identity | ML-KEM-512 + ML-DSA-44 | `keypairFrom` over device seeds, certification chain |
| `envelope` | E2E messaging | X-Wing + ML-DSA-65 | sign-then-encrypt, `sign`, `signature` smart constructor round trip |
| `escrow` | Key backup and recovery | ML-KEM-768 | seed escrow, `keypairFrom`, secret-key round trip via explicit `secretKeyBytes`/`secretKey` |
| `token` | Short-lived API tokens | ML-DSA-44 | context-as-audience, compact `base64url(claims).base64url(sig)` serialization, forgery rejection |

Notes:

- Every parameter set is interchangeable by editing one type application: swap
  `SLHDSA_SHAKE_192s` for any of the other eleven SLH-DSA sets, or one ML-KEM set
  for another. Nothing else changes.
- Scheme-to-domain pairing follows deployed practice. Firmware signs with a
  hash-based `s` set (small signatures, fast verification, conservative
  assumptions for long-lived devices, the CNSA 2.0 stance), while release and
  document workflows use fast lattice ML-DSA for high-volume signing.
- `handshake`, `vault`, `envelope`, and `firmware` depend on crypton for HKDF,
  AES-256-GCM, and streaming SHA-512: the realistic KEM -> KDF -> AEAD and
  hash -> sign pipelines. `token` adds base64url encoding. The rest use only
  `quantex`.
- `handshake` derives one static nonce per direction, which is safe only because
  each derived key encrypts exactly one message. A real transport protocol
  derives a fresh nonce per record (static IV XOR sequence number in TLS 1.3).
- `notary` (SLH-DSA-SHA2-256s) and `firmware` (SLH-DSA-SHAKE-192s) each take a
  few seconds to sign. That is the `s` sets' design point, not a bug.
