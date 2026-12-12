# Changelog

All notable changes to this crate are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the crate follows
[Semantic Versioning](https://semver.org/).

## [0.2.0]

### Added

- **XChaCha20-Poly1305** (24-byte / 192-bit nonce) KAT behind the new Cargo feature
  `xchacha20-poly1305` (enabled by default):
  - `Algorithm::XChaCha20Poly1305` (name `"XChaCha20-Poly1305"`, feature `"xchacha20-poly1305"`);
    `Algorithm::ALL` now has 12 entries.
  - `KatSuite::kat_xchacha20_poly1305(&impl AeadProvider)`: encrypt, decrypt, a flipped tag bit that
    must be rejected, and an official Wycheproof invalid vector that must be rejected. It reuses the existing
    `AeadProvider` / `AeadFns` (the nonce is a slice; 24 bytes here).
  - `vectors::XCHACHA20_POLY1305_VECTORS` and `vectors::XCHACHA20_POLY1305_REJECT_VECTORS`.
  - Vectors from C2SP/wycheproof `testvectors_v1/xchacha20_poly1305_test.json` (commit
    `c0cfeee0654850a5f407628a00381e6e685227cd`, SHA-256 `a79de072...c61d63a9`): tcId 1 (identical to
    `draft-irtf-cfrg-xchacha-03` appendix A.3.1) and tcId 146 (invalid, modified tag). Nothing hand-typed;
    `tools/gen_vectors.py` regenerates them, verifies the file hash and cross-checks tcId 1 against the draft text.
- `VECTORS.md` documents the provenance honestly: RFC 8439 covers the 12-byte-nonce algorithm only, the CFRG
  XChaCha20 draft expired without becoming an RFC, and Wycheproof is a community corpus rather than a standard.
- `scripts/check-features.sh` covers the new feature alone and in the combined builds.
- Tests: reference-implementation pass, a wrong-implementation (12-byte ChaCha20-Poly1305) failure, tampered-tag and
  accept-everything providers, provider errors, vector size checks, and a doc test.

### Changed

- The "official FAIL vector must be rejected" check shared by AES-256-GCM and XChaCha20-Poly1305 is one internal helper;
  AES-256-GCM log lines are unchanged.
- The default feature set gains `xchacha20-poly1305`. Use `default-features = false` to select algorithms.

### Notes

- No change to the existing 11 algorithms, vectors, trait signatures or log format. The only API additions are
  the enum variant, the runner method and the two vector constants. Because `Algorithm` is not
  `#[non_exhaustive]`, exhaustive `match` statements on it in downstream code need a new arm.

## [0.1.0]

- Initial release: SHA-256, BLAKE3, SHA3-384, SHA3-512, SHAKE256, HMAC-SHA256, AES-256-GCM, ChaCha20-Poly1305,
  ML-DSA-65, X25519 and ML-KEM-768 startup KATs; fail-closed `KatSuite`; optional `serde` feature.
