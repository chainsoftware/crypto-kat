//! The set of algorithms this crate can self-test.

use core::fmt;

/// A cryptographic algorithm covered by a Known Answer Test.
///
/// All variants always exist, regardless of which Cargo features are enabled;
/// the features only control which KAT *runners* and vectors are compiled in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Algorithm {
    /// SHA-256 (FIPS 180-4).
    Sha256,
    /// BLAKE3 (default 256-bit output).
    Blake3,
    /// SHA3-384 (FIPS 202).
    Sha3_384,
    /// SHA3-512 (FIPS 202).
    Sha3_512,
    /// SHAKE256 extendable-output function (FIPS 202).
    Shake256,
    /// HMAC-SHA256 (RFC 2104 / FIPS 198-1).
    HmacSha256,
    /// AES-256-GCM (NIST SP 800-38D).
    Aes256Gcm,
    /// ChaCha20-Poly1305 AEAD (RFC 8439, 12-byte nonce).
    ChaCha20Poly1305,
    /// XChaCha20-Poly1305 AEAD (24-byte nonce). Not covered by RFC 8439; the vectors
    /// come from C2SP/wycheproof, see `VECTORS.md`.
    XChaCha20Poly1305,
    /// ML-DSA-65 (FIPS 204).
    MlDsa65,
    /// X25519 Diffie-Hellman (RFC 7748).
    X25519,
    /// ML-KEM-768 decapsulation (FIPS 203).
    MlKem768,
}

impl Algorithm {
    /// Every algorithm known to this crate.
    pub const ALL: [Algorithm; 12] = [
        Algorithm::Sha256,
        Algorithm::Blake3,
        Algorithm::Sha3_384,
        Algorithm::Sha3_512,
        Algorithm::Shake256,
        Algorithm::HmacSha256,
        Algorithm::Aes256Gcm,
        Algorithm::ChaCha20Poly1305,
        Algorithm::XChaCha20Poly1305,
        Algorithm::MlDsa65,
        Algorithm::X25519,
        Algorithm::MlKem768,
    ];

    /// Canonical display name, as used in the log line.
    pub const fn name(self) -> &'static str {
        match self {
            Algorithm::Sha256 => "SHA-256",
            Algorithm::Blake3 => "BLAKE3",
            Algorithm::Sha3_384 => "SHA3-384",
            Algorithm::Sha3_512 => "SHA3-512",
            Algorithm::Shake256 => "SHAKE256",
            Algorithm::HmacSha256 => "HMAC-SHA256",
            Algorithm::Aes256Gcm => "AES-256-GCM",
            Algorithm::ChaCha20Poly1305 => "ChaCha20-Poly1305",
            Algorithm::XChaCha20Poly1305 => "XChaCha20-Poly1305",
            Algorithm::MlDsa65 => "ML-DSA-65",
            Algorithm::X25519 => "X25519",
            Algorithm::MlKem768 => "ML-KEM-768",
        }
    }

    /// Name of the Cargo feature that enables this algorithm's KAT.
    pub const fn feature(self) -> &'static str {
        match self {
            Algorithm::Sha256 => "sha256",
            Algorithm::Blake3 => "blake3",
            Algorithm::Sha3_384 => "sha3-384",
            Algorithm::Sha3_512 => "sha3-512",
            Algorithm::Shake256 => "shake256",
            Algorithm::HmacSha256 => "hmac-sha256",
            Algorithm::Aes256Gcm => "aes-256-gcm",
            Algorithm::ChaCha20Poly1305 => "chacha20-poly1305",
            Algorithm::XChaCha20Poly1305 => "xchacha20-poly1305",
            Algorithm::MlDsa65 => "ml-dsa-65",
            Algorithm::X25519 => "x25519",
            Algorithm::MlKem768 => "ml-kem-768",
        }
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}
