# Test-vector provenance

No vector in this crate was typed in or invented. `tools/gen_vectors.py` downloads the official
files below (pinned by commit where the source is a git repository, and by SHA-256 for the Wycheproof JSON) and writes
`src/vectors/*.rs` byte-for-byte; re-running it reproduces the committed files exactly.

| Vector id | Official source |
|---|---|
| `SHA-256-ACVP-tc62` | NIST ACVP-Server @ `c719d09ba78c58c8a2083f0967c23fafb2e088bc`, `gen-val/json-files/SHA2-256-1.0/internalProjection.json`, tgId 1, tcId 62 (AFT, 1720-bit message) |
| `BLAKE3-input_len-{0,1,1025,31744}` | BLAKE3-team/BLAKE3 @ `3d2992d47ca48a023da9f20dd458d1dadc3ab895`, `test_vectors/test_vectors.json`, `hash` field (first 32 bytes of the 131-byte extended output); input byte i = i mod 251 |
| `SHA3-384-ACVP-tc882` | NIST ACVP-Server @ `c719d09...`, `SHA3-384-2.0/internalProjection.json`, tgId 1, tcId 882 (AFT, 8-bit message) |
| `SHA3-512-ACVP-tc118` | NIST ACVP-Server @ `c719d09...`, `SHA3-512-2.0/internalProjection.json`, tgId 1, tcId 118 (AFT, 8-bit message) |
| `SHAKE256-ACVP-tc208` | NIST ACVP-Server @ `c719d09...`, `SHAKE-256-FIPS202/internalProjection.json`, tgId 1, tcId 208 (AFT, 160-bit message, 448-bit = 56-byte output; no byte-aligned 512-bit-output vector exists in that file) |
| `HMAC-SHA256-RFC4231-tc1`, `-tc2` | RFC 4231 section 4.2 (Test Case 1) and 4.3 (Test Case 2), full 256-bit HMAC-SHA-256 |
| `HMAC-SHA256-NIST-example-keylen-32`, `-64`, `-100` | NIST HMAC-SHA-256 example `hmac_sha256.pdf` (cryptographic standards and guidelines examples). Key length 32, 64 or 100 bytes, tag length 32 bytes (full MAC). The 49-byte example is a truncated tag and is not included |
| `AES-256-GCM-CAVP-encrypt-Count0` | NIST CAVP `gcmtestvectors.zip` (SP 800-38D), `gcmEncryptExtIV256.rsp`, [Keylen=256][IVlen=96][PTlen=128][AADlen=128][Taglen=128], Count 0 |
| `AES-256-GCM-CAVP-decrypt-Count0` | same zip, `gcmDecrypt256.rsp`, same parameter group, Count 0 (authentic) |
| `AES-256-GCM-CAVP-decrypt-FAIL-Count2` | same zip, `gcmDecrypt256.rsp`, same parameter group, Count 2 (NIST marks it `FAIL`: must be rejected) |
| `ChaCha20-Poly1305-RFC8439-2.8.2` | RFC 8439 section 2.8.2, "Example and Test Vector for AEAD_CHACHA20_POLY1305" (key, nonce 07000000 4041424344454647, AAD, plaintext, ciphertext, tag) |
| `XChaCha20-Poly1305-Wycheproof-tc1` | C2SP/wycheproof @ `c0cfeee0654850a5f407628a00381e6e685227cd`, `testvectors_v1/xchacha20_poly1305_test.json`, tcId 1 (valid, flag `Ktv`, comment "draft-arciszewski-xchacha-02"): 256-bit key, **192-bit (24-byte) nonce**, 12-byte AAD, 114-byte plaintext, 128-bit tag. Bit-for-bit identical to `draft-irtf-cfrg-xchacha-03` appendix A.3.1 (`AEAD_XCHACHA20_POLY1305`) |
| `XChaCha20-Poly1305-Wycheproof-FAIL-tc146` | Same file, tcId 146 (invalid, flag `ModifiedTag`): a valid encryption of the empty plaintext with bit 0 of the tag flipped (`0418b3e7...` instead of `0518b3e7...`). Must be rejected |
| `ML-DSA-65-ACVP-sigGen-tc32` | NIST ACVP-Server @ `c719d09...`, `ML-DSA-sigGen-FIPS204/internalProjection.json`, tgId 3, tcId 32: ML-DSA-65, `deterministic: true`, `signatureInterface: external`, `preHash: pure`, `externalMu: false`. 1-byte message, 93-byte context, 1952-byte public key, 4032-byte expanded secret key, 3309-byte signature. This is the shortest message+context of the 15 tests in that group. |
| `X25519-RFC7748-6.1-alice`, `-bob` | RFC 7748 section 6.1. Alice's private key with Bob's public key, and Bob's private key with Alice's public key. Both directions expect the same 32-byte shared secret K. |
| `ML-KEM-768-ACVP-decaps-tc86` | NIST ACVP-Server @ `c719d09...`, `ML-KEM-encapDecap-FIPS203/internalProjection.json`, tgId 5, tcId 86: ML-KEM-768 VAL decapsulation, reason `valid decapsulation`, `testPassed: true`. 2400-byte expanded decapsulation key, 1088-byte ciphertext, 32-byte shared secret. Lowest `tcId` of the valid decapsulations in that group. |
| `ML-KEM-768-ACVP-decaps-implicit-reject-tc87` | Same file, tgId 5, tcId 87: reason `modified ciphertext`, `testPassed: false`. This is FIPS 203 implicit rejection. The expected result is still the 32-byte `k` from decapsulation, not an error. Lowest `tcId` of the modified-ciphertext tests in that group. |

## XChaCha20-Poly1305: why Wycheproof

XChaCha20-Poly1305 (24-byte nonce) is a different algorithm from ChaCha20-Poly1305 in RFC 8439.
Be precise about what each source does and does not cover:

* **RFC 8439** specifies ChaCha20-Poly1305 with a **12-byte nonce only**. Its vectors must not be fed
  through XChaCha20-Poly1305, and this crate does not do that. The 12-byte vector stays under the
  `chacha20-poly1305` feature.
* **NIST CAVP / ACVP** does not cover ChaCha20 or XChaCha20 (they are not FIPS-approved algorithms).
* **`draft-irtf-cfrg-xchacha-03`** (CFRG, Arciszewski) is the closest thing to a specification and has
  a test vector (appendix A.3.1), but it **expired** (its own header says "Expires July 13, 2020"; the
  datatracker lists it as an expired Internet-Draft in the state *Dead IRTF Document*) and **never became an RFC**.
  There is therefore no RFC test vector for XChaCha20-Poly1305 and nobody to request one from.
* **C2SP/wycheproof** (Project Wycheproof, originally Google, now maintained under C2SP) publishes
  `testvectors_v1/xchacha20_poly1305_test.json`. It is a widely used, independently generated
  test-vector corpus (used by RustCrypto, Go and BoringSSL, among others). It is **not** a standards body
  output and has a different status from NIST ACVP or an RFC; it is the best public, reproducible source
  that exists for this algorithm. `crypto-kat` uses it and says so.

Exactly two Wycheproof vectors are embedded, and **no vector was invented or typed in by hand**:

| tcId | Result | Why it is used |
|---|---|---|
| 1 | valid | Known-answer test with a non-empty plaintext and non-empty AAD. Cross-checked by `tools/gen_vectors.py` against the text of `draft-irtf-cfrg-xchacha-03` appendix A.3.1 (plaintext, AAD, key, 24-byte IV, ciphertext and tag all identical); generation aborts if they differ. The crate also flips one tag bit of it and requires rejection |
| 146 | invalid (`ModifiedTag`) | Official Wycheproof "must reject" vector. The generator checks that it differs from the correct tag in exactly one bit |

Source file pin (the generator aborts if the SHA-256 differs):

* URL: `https://raw.githubusercontent.com/C2SP/wycheproof/c0cfeee0654850a5f407628a00381e6e685227cd/testvectors_v1/xchacha20_poly1305_test.json`
  (identical bytes to the same path on `main` when vendored)
* C2SP/wycheproof `main` commit at vendoring time: `c0cfeee0654850a5f407628a00381e6e685227cd`; the file itself was last changed
  in `e0df04e0c033f2d25c5051dd06230336c7822358` ("testvectors_v1: reformat JSON files", 2025-10-07 UTC)
* JSON header: `"algorithm": "XCHACHA20-POLY1305"`, `"schema": "aead_test_schema_v1.json"`, `"numberOfTests": 315`,
  test-group `source` = `google-wycheproof` version `0.9rc5`
* SHA-256 of the file: `a79de072571b90eb40c3a63ce0c7f75dcb4b62323c8870228e1f61dcc61d63a9` (232350 bytes)
* Draft text: <https://www.ietf.org/archive/id/draft-irtf-cfrg-xchacha-03.txt> (not vendored; fetched by the generator for the cross-check)

Only two of the 315 Wycheproof vectors are embedded on purpose: this is a start-up self-test (a
power-up CAST), not a full conformance suite. Use the Wycheproof file directly for that.

ACVP-Server: <https://github.com/usnistgov/ACVP-Server> (NIST's published ACVP test vectors and expected results).
CAVP GCM: <https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/mac/gcmtestvectors.zip>.

## How the vectors were verified

1. **Independent reference crates** (tests, dev-dependencies only): `sha2`, `sha3`, `blake3`, `hmac`,
   `aes-gcm`, `chacha20poly1305`, `ml-dsa` 0.1.3 (RustCrypto, FIPS 204 final), `x25519-dalek` 2 and
   `ml-kem` 0.2 (RustCrypto, FIPS 203) all reproduce every expected value. For ML-DSA-65 the `ml-dsa`
   crate loads the NIST expanded secret key, produces the ACVP deterministic signature byte-for-byte,
   and verifies it against the NIST public key. It also rejects the mutated signature and message.
   For ML-KEM-768, `ml-kem` loads the 2400-byte expanded decapsulation key and reproduces both the
   valid shared secret and the implicit-rejection shared secret.
2. **OpenSSL 3.5.9 and Python `hashlib`/`hmac`** independently reproduced the SHA-256, SHA3-384,
   SHA3-512, SHAKE256 and HMAC-SHA256 values from the embedded messages.
3. The NIST FAIL vector, the Wycheproof tcId 146 vector and the flipped-tag-bit checks are rejected by the
   AEAD reference crates. The RustCrypto `chacha20poly1305` crate (`XChaCha20Poly1305`) reproduces Wycheproof
   tcId 1 byte for byte, and a plain 12-byte ChaCha20-Poly1305 wired into the XChaCha20-Poly1305 KAT is
   caught (test `rfc8439_chacha20_poly1305_wired_into_the_xchacha_kat_is_caught`).

Not independently re-derived here: the AES-256-GCM CAVP and BLAKE3 values are confirmed by the
reference crates only (not by OpenSSL), and the ChaCha20-Poly1305 RFC vector and the XChaCha20-Poly1305
Wycheproof vectors by the `chacha20poly1305` crate only (the tcId 1 vector is additionally identical to the draft text).
