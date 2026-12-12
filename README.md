# crypto-kat

A **provider-agnostic Known Answer Test (KAT) self-test** crate: a building block for the
power-up cryptographic algorithm self-tests (CAST) that FIPS 140-3 expects a cryptographic
module to run before it is allowed to do work.

* **Zero runtime dependencies by default.** The crate contains no cryptography and the default build
  pulls in nothing; `no_std` + `alloc`, `#![forbid(unsafe_code)]`. The optional `serde` feature (off by
  default) adds `serde` support for `Algorithm`, `KatEntry` and `KatReport`.
* **You bring the provider.** Pass your own implementation (native Rust, OpenSSL, a PKCS#11/HSM
  wrapper) as a trait object, a struct or a plain closure. The crate feeds it official NIST / RFC /
  BLAKE3 / C2SP Wycheproof test vectors and compares the result.
* **12 algorithms**, each behind its own Cargo feature: SHA-256, BLAKE3, SHA3-384, SHA3-512, SHAKE256,
  HMAC-SHA256, AES-256-GCM, ChaCha20-Poly1305 (RFC 8439, 12-byte nonce), XChaCha20-Poly1305 (24-byte
  nonce), ML-DSA-65, X25519 and ML-KEM-768.
* **Structured, loggable results.** Each check yields a `KatEntry` that prints as
  `<algo> [<vector_id>] | computed=<computed> | expected=<expected> | OK|NOK`.
* **Fail closed.** `KatSuite::finish()` returns `Err(KatReport)` if anything failed, and the report
  still holds *every* line so you can log it or seal it on a ledger before aborting.
* **Verify-only providers supported.** ML-DSA-65 verify is a separate KAT from deterministic
  signing, so an HSM that can only verify still gets a meaningful self-test.

## Example

```rust
use crypto_kat::{AeadFns, Algorithm, KatSuite};

let mut suite = KatSuite::new();
suite
    .kat_sha256(&|data: &[u8]| my_sha256(data))                 // closure -> Vec<u8>
    .kat_shake256(&|data: &[u8], n: usize| my_shake256(data, n))
    .kat_hmac_sha256(&|key: &[u8], data: &[u8]| my_hmac(key, data))
    .kat_aes_256_gcm(&AeadFns::new(my_aes_seal, my_aes_open))    // seal -> ct||tag, open -> Option<pt>
    .kat_ml_dsa_65_verify(&|pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]| my_mldsa_verify(pk, msg, ctx, sig));

// Fail closed, and also fail if a required algorithm was never exercised.
let report = match suite.finish_requiring(&[Algorithm::Sha256, Algorithm::Aes256Gcm]) {
    Ok(report) => report,
    Err(report) => {
        for line in report.log_lines() { eprintln!("{line}"); }   // every line, OK and NOK
        std::process::exit(1);                                    // refuse to start
    }
};
for line in report.log_lines() { println!("{line}"); }
```

A complete runnable version is in [`examples/startup.rs`](examples/startup.rs) (`cargo run --example startup`).
For providers that can fail (HSM, PKCS#11), implement the traits directly and return
`Err(ProviderError)`: a provider error is always a failed KAT.

### Log output

```text
SHA-256 [SHA-256-ACVP-tc62] | computed=a6e096febe98044d9a502757b2a1aad1d33d3d5aab0593651bf27210db8b64bb | expected=a6e096febe98044d9a502757b2a1aad1d33d3d5aab0593651bf27210db8b64bb | OK
BLAKE3 [BLAKE3-input_len-0] | computed=af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262 | expected=af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262 | OK
BLAKE3 [BLAKE3-input_len-1] | computed=2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213 | expected=2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213 | OK
BLAKE3 [BLAKE3-input_len-1025] | computed=d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444 | expected=d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444 | OK
BLAKE3 [BLAKE3-input_len-31744] | computed=62b6960e1a44bcc1eb1a611a8d6235b6b4b78f32e7abc4fb4c6cdcce94895c47 | expected=62b6960e1a44bcc1eb1a611a8d6235b6b4b78f32e7abc4fb4c6cdcce94895c47 | OK
SHA3-384 [SHA3-384-ACVP-tc882] | computed=634da3ecea77f875a073de435e5cf12b3c77ab55dbd95cde81d556af64abaaa68e91c221481793ba3b378b6e137fd61c | expected=634da3ecea77f875a073de435e5cf12b3c77ab55dbd95cde81d556af64abaaa68e91c221481793ba3b378b6e137fd61c | OK
SHA3-512 [SHA3-512-ACVP-tc118] | computed=bb4e922d85066e5ef0a215d59faade03f55728f59a552fc742065d41f189e17dea56a9338764f84bd714f043c2da71d157712921b69a4f23adaebd9366878371 | expected=bb4e922d85066e5ef0a215d59faade03f55728f59a552fc742065d41f189e17dea56a9338764f84bd714f043c2da71d157712921b69a4f23adaebd9366878371 | OK
SHAKE256 [SHAKE256-ACVP-tc208] | computed=b1126994d3a9a225ff49b382e11f04ca36430e49740f53a6732cd2e6c92d5369414a30999015837bf7f3d63c7a49bcf5b710f63809768481 | expected=b1126994d3a9a225ff49b382e11f04ca36430e49740f53a6732cd2e6c92d5369414a30999015837bf7f3d63c7a49bcf5b710f63809768481 | OK
HMAC-SHA256 [HMAC-SHA256-RFC4231-tc1] | computed=b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7 | expected=b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7 | OK
HMAC-SHA256 [HMAC-SHA256-RFC4231-tc2] | computed=5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843 | expected=5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843 | OK
HMAC-SHA256 [HMAC-SHA256-NIST-example-keylen-64] | computed=8bb9a1db9806f20df7f77b82138c7914d174d59e13dc4d0169c9057b133e1d62 | expected=8bb9a1db9806f20df7f77b82138c7914d174d59e13dc4d0169c9057b133e1d62 | OK
HMAC-SHA256 [HMAC-SHA256-NIST-example-keylen-32] | computed=a28cf43130ee696a98f14a37678b56bcfcbdd9e5cf69717fecf5480f0ebdf790 | expected=a28cf43130ee696a98f14a37678b56bcfcbdd9e5cf69717fecf5480f0ebdf790 | OK
HMAC-SHA256 [HMAC-SHA256-NIST-example-keylen-100] | computed=bdccb6c72ddeadb500ae768386cb38cc41c63dbb0878ddb9c7a38a431b78378d | expected=bdccb6c72ddeadb500ae768386cb38cc41c63dbb0878ddb9c7a38a431b78378d | OK
AES-256-GCM [AES-256-GCM-CAVP-encrypt-Count0/encrypt] | computed=8995ae2e6df3dbf96fac7b7137bae67feca5aa77d51d4a0a14d9c51e1da474ab | expected=8995ae2e6df3dbf96fac7b7137bae67feca5aa77d51d4a0a14d9c51e1da474ab | OK
AES-256-GCM [AES-256-GCM-CAVP-encrypt-Count0/decrypt] | computed=2d71bcfa914e4ac045b2aa60955fad24 | expected=2d71bcfa914e4ac045b2aa60955fad24 | OK
AES-256-GCM [AES-256-GCM-CAVP-encrypt-Count0/tamper-tag-bit] | computed=rejected | expected=rejected | OK
AES-256-GCM [AES-256-GCM-CAVP-decrypt-Count0/encrypt] | computed=426e0efc693b7be1f3018db7ddbb7e4dee8257795be6a1164d7e1d2d6cac77a7 | expected=426e0efc693b7be1f3018db7ddbb7e4dee8257795be6a1164d7e1d2d6cac77a7 | OK
AES-256-GCM [AES-256-GCM-CAVP-decrypt-Count0/decrypt] | computed=85fc3dfad9b5a8d3258e4fc44571bd3b | expected=85fc3dfad9b5a8d3258e4fc44571bd3b | OK
AES-256-GCM [AES-256-GCM-CAVP-decrypt-Count0/tamper-tag-bit] | computed=rejected | expected=rejected | OK
AES-256-GCM [AES-256-GCM-CAVP-decrypt-FAIL-Count2/must-reject] | computed=rejected | expected=rejected | OK
ChaCha20-Poly1305 [ChaCha20-Poly1305-RFC8439-2.8.2/encrypt] | computed=d31a8d34648e60db7b86afbc53ef7ec2...7e902ecbd0600691[130B] | expected=d31a8d34648e60db7b86afbc53ef7ec2...7e902ecbd0600691[130B] | OK
ChaCha20-Poly1305 [ChaCha20-Poly1305-RFC8439-2.8.2/decrypt] | computed=4c616469657320616e642047656e746c...642062652069742e[114B] | expected=4c616469657320616e642047656e746c...642062652069742e[114B] | OK
ChaCha20-Poly1305 [ChaCha20-Poly1305-RFC8439-2.8.2/tamper-tag-bit] | computed=rejected | expected=rejected | OK
XChaCha20-Poly1305 [XChaCha20-Poly1305-Wycheproof-tc1/encrypt] | computed=bd6d179d3e83d43b9576579493c0e939...47deafd8780acf49[130B] | expected=bd6d179d3e83d43b9576579493c0e939...47deafd8780acf49[130B] | OK
XChaCha20-Poly1305 [XChaCha20-Poly1305-Wycheproof-tc1/decrypt] | computed=4c616469657320616e642047656e746c...642062652069742e[114B] | expected=4c616469657320616e642047656e746c...642062652069742e[114B] | OK
XChaCha20-Poly1305 [XChaCha20-Poly1305-Wycheproof-tc1/tamper-tag-bit] | computed=rejected | expected=rejected | OK
XChaCha20-Poly1305 [XChaCha20-Poly1305-Wycheproof-FAIL-tc146/must-reject] | computed=rejected | expected=rejected | OK
ML-DSA-65 [ML-DSA-65-ACVP-sigGen-tc32/verify-valid] | computed=valid | expected=valid | OK
ML-DSA-65 [ML-DSA-65-ACVP-sigGen-tc32/verify-mutated-signature] | computed=rejected | expected=rejected | OK
ML-DSA-65 [ML-DSA-65-ACVP-sigGen-tc32/verify-mutated-message] | computed=rejected | expected=rejected | OK
ML-DSA-65 [ML-DSA-65-ACVP-sigGen-tc32/sign-deterministic] | computed=f07f9763d76d07e7a4c4c8c38b7f9f3a...0000040810161a1f[3309B] | expected=f07f9763d76d07e7a4c4c8c38b7f9f3a...0000040810161a1f[3309B] | OK
X25519 [X25519-RFC7748-6.1-alice] | computed=4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742 | expected=4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742 | OK
X25519 [X25519-RFC7748-6.1-bob] | computed=4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742 | expected=4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742 | OK
ML-KEM-768 [ML-KEM-768-ACVP-decaps-tc86] | computed=b7b86cecd1b330e902fa7f1b444d128ad918270b188c8444d84ffa2c0d72b936 | expected=b7b86cecd1b330e902fa7f1b444d128ad918270b188c8444d84ffa2c0d72b936 | OK
ML-KEM-768 [ML-KEM-768-ACVP-decaps-implicit-reject-tc87] | computed=41560743cde4c33804bc96a9ffb50b03fc52c5fc86240e975951496234733037 | expected=41560743cde4c33804bc96a9ffb50b03fc52c5fc86240e975951496234733037 | OK
35 KAT checks: 35 OK, 0 NOK
```

Values longer than 128 characters are abbreviated in the plain form (`first32...last16[NB]`); format
with `{:#}` for the full value. The vector id is always part of the line. For boolean checks, `computed`
and `expected` are `valid` / `rejected` (a provider that wrongly accepts shows `accepted`).
A provider error shows `error` and the message is in `KatEntry::detail`.

If `finish_requiring(&[...])` lists an algorithm for which no KAT was run at all, the report gets an
extra `NOK` entry for it with the vector id `not-executed` (`computed=none`, `expected=executed`), so a
forgotten or skipped algorithm can never count as a pass:

```text
HMAC-SHA256 [not-executed] | computed=none | expected=executed | NOK
```

### Recommended logging

Log the summary at `INFO`, each passing check at `DEBUG`, and each failing check at `ERROR`:

```rust
use crypto_kat::KatReport;

fn log_kat_report(report: &KatReport) {
    tracing::info!("{}", report.summary());
    for entry in report.entries() {
        if entry.passed {
            tracing::debug!("{entry}");
        } else {
            tracing::error!("{entry}");
        }
    }
}
```

## Algorithms and Cargo features

All features are enabled by default; disable default features and pick only what your node uses.

| Feature | Algorithm | What is checked | Vector source |
|---|---|---|---|
| `sha256` | SHA-256 | digest | NIST ACVP-Server, SHA2-256-1.0 |
| `blake3` | BLAKE3 | 32-byte digest, inputs of 0, 1, 1025 and 31744 bytes | official BLAKE3 `test_vectors.json` |
| `sha3-384` | SHA3-384 | digest | NIST ACVP-Server, SHA3-384-2.0 |
| `sha3-512` | SHA3-512 | digest | NIST ACVP-Server, SHA3-512-2.0 |
| `shake256` | SHAKE256 | 56-byte XOF output | NIST ACVP-Server, SHAKE-256-FIPS202 |
| `hmac-sha256` | HMAC-SHA256 | full 256-bit MAC. RFC 4231 cases 1 and 2 (20-byte and 4-byte keys), plus NIST examples at key lengths 32, 64 and 100 bytes. `kat_hmac_sha256_key_sizes` runs only the vectors a module's key-size range accepts | RFC 4231; NIST `hmac_sha256.pdf` |
| `aes-256-gcm` | AES-256-GCM | encrypt, decrypt, flipped tag bit **must fail**, official NIST FAIL vector **must fail** | NIST CAVP gcmtestvectors.zip |
| `chacha20-poly1305` | ChaCha20-Poly1305 (RFC 8439, **12-byte nonce**) | encrypt, decrypt, flipped tag bit **must fail** | RFC 8439 section 2.8.2 |
| `xchacha20-poly1305` | XChaCha20-Poly1305 (**24-byte nonce**; a different algorithm from RFC 8439 ChaCha20-Poly1305) | Wycheproof tcId 1: encrypt, decrypt, flipped tag bit **must fail**; Wycheproof tcId 146 (invalid, modified tag) **must fail** | C2SP/wycheproof `testvectors_v1/xchacha20_poly1305_test.json` (tcId 1 is identical to `draft-irtf-cfrg-xchacha-03` A.3.1) |
| `ml-dsa-65` | ML-DSA-65 | verify valid signature, mutated signature **must fail**, mutated message **must fail**; optional deterministic sign (byte-exact signature) | NIST ACVP-Server, ML-DSA-sigGen-FIPS204 |
| `x25519` | X25519 | both directions of RFC 7748 §6.1 (Alice's scalar with Bob's public key, and the reverse) produce the same 32-byte shared secret | RFC 7748 section 6.1 |
| `ml-kem-768` | ML-KEM-768 | decapsulation of a valid ciphertext, and decapsulation of a modified ciphertext (FIPS 203 implicit rejection: still a 32-byte shared secret, not an error) | NIST ACVP-Server, ML-KEM-encapDecap-FIPS203 |
| `serde` | (not an algorithm) | derives `serde::Serialize` / `Deserialize` on `Algorithm`, `KatEntry` and `KatReport`; off by default | none |

Exact provenance (commit, file, test-case ids) is in [`VECTORS.md`](VECTORS.md) and in the `source`
field of every vector in [`crypto_kat::vectors`](src/vectors). The vector files are generated
byte-for-byte from those sources by `tools/gen_vectors.py`; nothing is typed in by hand.

Runner methods on `KatSuite`: `kat_sha256`, `kat_blake3`, `kat_sha3_384`, `kat_sha3_512`,
`kat_shake256`, `kat_hmac_sha256`, `kat_hmac_sha256_key_sizes`, `kat_aes_256_gcm`, `kat_chacha20_poly1305`, `kat_xchacha20_poly1305`,
`kat_ml_dsa_65_verify`, `kat_ml_dsa_65_sign`, `kat_x25519`, `kat_ml_kem_768_decaps`. Provider traits:
`HashProvider`, `XofProvider`, `MacProvider`, `AeadProvider`, `MlDsa65VerifyProvider`,
`MlDsa65SignProvider`, `X25519Provider`, `MlKem768DecapsProvider` (closures work for hash, XOF, MAC,
verify, sign, X25519 and ML-KEM-768 decapsulation; `AeadFns` wraps two closures for AEAD).

## Conventions

* **AEAD**: `encrypt` returns `ciphertext || 16-byte tag`; `decrypt` takes the same and must return
  an error if authentication fails. The nonce is a byte slice: 12 bytes for AES-256-GCM and
  ChaCha20-Poly1305, **24 bytes for XChaCha20-Poly1305**. Do not feed the RFC 8439 vectors through
  XChaCha20-Poly1305 or the reverse: they are different algorithms, and a 12-byte ChaCha20-Poly1305
  provider wired into `kat_xchacha20_poly1305` fails the KAT (it is tested).
* **X25519**: `agree(scalar, point)` takes two 32-byte values and returns the 32-byte shared secret.
  The scalar is the RFC 7748 private key; the implementation is expected to clamp it.
* **ML-KEM-768**: `decapsulate(dk, ciphertext)` takes the 2400-byte expanded decapsulation key and
  the 1088-byte ciphertext. A modified ciphertext is implicit rejection and must still return the
  32-byte shared secret from the vector. Returning an error for that ciphertext fails the KAT.
* **ML-DSA-65**: the "pure" FIPS 204 interface with a context string (Algorithms 2 and 3); the secret
  key is the 4032-byte FIPS 204 encoding; deterministic signing means `rnd = 0^32`. The test secret
  key is a public NIST test key and must never be loaded into a real keystore. A provider that
  cannot sign with a caller-supplied key (HSM) simply skips `kat_ml_dsa_65_sign`.
* **Provider errors** (and a verify `Err`) are treated as "rejected" for negative checks and as a
  failure for positive checks, so a failing device can never produce a pass.

## Tests

```sh
cargo test --all-features
./scripts/check-features.sh    # builds, clippy (-D warnings) and tests: no features, each feature alone, serde, all
```

`tests/kat_verification.rs` runs every algorithm against independent reference implementations
(`sha2`, `sha3`, `blake3`, `hmac`, `aes-gcm`, `chacha20poly1305` (ChaCha20-Poly1305 and XChaCha20-Poly1305), `ml-dsa`, `x25519-dalek`, `ml-kem`,
all **dev-dependencies only**) and proves that wrong digests, bad decrypts, providers that accept a
tampered tag, providers that accept a bad ML-DSA-65 signature, a wrong X25519 shared secret, an
ML-KEM-768 provider that errors on implicit rejection, and failing providers are all caught.

MSRV: the library itself needs Rust 1.81 (`core::error::Error`); the test suite needs Rust 1.87
because of the `ml-dsa` dev-dependency.

## What this crate is, and is not (FIPS 140-3)

FIPS 140-3 requires a cryptographic module to run **cryptographic algorithm self-tests** (CASTs,
typically KATs) at power-up and to stop operating if one fails. This crate is a **provider-agnostic
KAT building block** for those startup self-tests: it supplies the official vectors, the comparison,
the fail-closed result and the log lines.

It is **not** a CMVP-validated cryptographic module, and using it does not make a product FIPS
140-3 validated or compliant. Validation is performed by an accredited laboratory on the complete
module within its cryptographic boundary (for example a validated HSM reached through PKCS#11, or a
validated provider such as OpenSSL FIPS or AWS-LC-FIPS). Which CASTs your module must run, with which
vectors and when, is defined by your own validation scope. Treat this crate as one component of that
work, not a substitute for it. A KAT also tests that an algorithm *computes correctly*; it says
nothing about *which* provider or key material is loaded (that is what a system manifest or
provenance record is for).

## License

Licensed under either of

* Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
* MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option (`MIT OR Apache-2.0`).
