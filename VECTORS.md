# Test-vector provenance

No vector in this crate was typed in or invented. `tools/gen_vectors.py` downloads the official
files below (pinned by commit where the source is a git repository) and writes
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
| `ML-DSA-65-ACVP-sigGen-tc32` | NIST ACVP-Server @ `c719d09...`, `ML-DSA-sigGen-FIPS204/internalProjection.json`, tgId 3, tcId 32: ML-DSA-65, `deterministic: true`, `signatureInterface: external`, `preHash: pure`, `externalMu: false`. 1-byte message, 93-byte context, 1952-byte public key, 4032-byte expanded secret key, 3309-byte signature. This is the shortest message+context of the 15 tests in that group. |
| `X25519-RFC7748-6.1-alice`, `-bob` | RFC 7748 section 6.1. Alice's private key with Bob's public key, and Bob's private key with Alice's public key. Both directions expect the same 32-byte shared secret K. |
| `ML-KEM-768-ACVP-decaps-tc86` | NIST ACVP-Server @ `c719d09...`, `ML-KEM-encapDecap-FIPS203/internalProjection.json`, tgId 5, tcId 86: ML-KEM-768 VAL decapsulation, reason `valid decapsulation`, `testPassed: true`. 2400-byte expanded decapsulation key, 1088-byte ciphertext, 32-byte shared secret. Lowest `tcId` of the valid decapsulations in that group. |
| `ML-KEM-768-ACVP-decaps-implicit-reject-tc87` | Same file, tgId 5, tcId 87: reason `modified ciphertext`, `testPassed: false`. This is FIPS 203 implicit rejection. The expected result is still the 32-byte `k` from decapsulation, not an error. Lowest `tcId` of the modified-ciphertext tests in that group. |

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
3. The NIST FAIL vector and the flipped-tag-bit checks are rejected by both AEAD reference crates.

Not independently re-derived here: the AES-256-GCM CAVP and BLAKE3 values are confirmed by the
reference crates only (not by OpenSSL), and the ChaCha20-Poly1305 RFC vector by the
`chacha20poly1305` crate only.
