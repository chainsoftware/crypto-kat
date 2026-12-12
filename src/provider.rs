//! Provider traits. The crate contains no cryptography: you hand it your own
//! implementation (a native Rust provider, OpenSSL, a PKCS#11/HSM wrapper, ...)
//! and it checks that provider's output against official test vectors.
//!
//! Hash, XOF, MAC, X25519 and ML-KEM-768 providers are also implemented for
//! plain closures, e.g. `|data: &[u8]| my_sha256(data).to_vec()`.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// An error reported by a provider (for example an HSM or PKCS#11 failure).
///
/// A provider error during a KAT always makes that KAT fail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderError {
    message: String,
}

impl ProviderError {
    /// Creates a provider error with a human-readable message.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    /// The message.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for ProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl core::error::Error for ProviderError {}

impl From<&str> for ProviderError {
    fn from(s: &str) -> Self {
        Self::new(s)
    }
}

impl From<String> for ProviderError {
    fn from(s: String) -> Self {
        Self::new(s)
    }
}

/// One-shot hash function (SHA-256, BLAKE3, SHA3-384, SHA3-512).
pub trait HashProvider {
    /// Returns the digest of `data` (the algorithm's default output length).
    fn hash(&self, data: &[u8]) -> Result<Vec<u8>, ProviderError>;
}

impl<F: Fn(&[u8]) -> Vec<u8>> HashProvider for F {
    fn hash(&self, data: &[u8]) -> Result<Vec<u8>, ProviderError> {
        Ok(self(data))
    }
}

/// Extendable-output function (SHAKE256).
pub trait XofProvider {
    /// Returns exactly `out_len` bytes of output for `data`.
    fn xof(&self, data: &[u8], out_len: usize) -> Result<Vec<u8>, ProviderError>;
}

impl<F: Fn(&[u8], usize) -> Vec<u8>> XofProvider for F {
    fn xof(&self, data: &[u8], out_len: usize) -> Result<Vec<u8>, ProviderError> {
        Ok(self(data, out_len))
    }
}

/// Message authentication code (HMAC-SHA256).
pub trait MacProvider {
    /// Returns the full-length MAC of `data` under `key`.
    fn mac(&self, key: &[u8], data: &[u8]) -> Result<Vec<u8>, ProviderError>;
}

impl<F: Fn(&[u8], &[u8]) -> Vec<u8>> MacProvider for F {
    fn mac(&self, key: &[u8], data: &[u8]) -> Result<Vec<u8>, ProviderError> {
        Ok(self(key, data))
    }
}

/// AEAD provider (AES-256-GCM, ChaCha20-Poly1305, XChaCha20-Poly1305). Combined-tag
/// convention: the ciphertext is followed by the 16-byte authentication tag.
///
/// The nonce is a byte slice whose length is fixed by the algorithm under test:
/// 12 bytes for AES-256-GCM and ChaCha20-Poly1305 (RFC 8439), 24 bytes for
/// XChaCha20-Poly1305. A provider must not truncate, pad or reinterpret the nonce:
/// a 12-byte ChaCha20-Poly1305 implementation wired into the XChaCha20-Poly1305 KAT
/// produces a different ciphertext and is reported as a failure.
pub trait AeadProvider {
    /// Encrypts `plaintext`; returns `ciphertext || tag` (tag = 16 bytes).
    fn encrypt(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, ProviderError>;

    /// Decrypts `ciphertext || tag`. MUST return `Err` if authentication
    /// fails; a provider that returns `Ok` for a modified tag is broken, and
    /// the KAT suite will report it.
    fn decrypt(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        ciphertext_and_tag: &[u8],
    ) -> Result<Vec<u8>, ProviderError>;
}

/// Convenience [`AeadProvider`] built from two closures.
///
/// `encrypt(key, nonce, aad, plaintext) -> ciphertext || tag`
/// `decrypt(key, nonce, aad, ciphertext || tag) -> Some(plaintext)` or `None` when authentication fails.
pub struct AeadFns<E, D> {
    encrypt: E,
    decrypt: D,
}

impl<E, D> AeadFns<E, D>
where
    E: Fn(&[u8], &[u8], &[u8], &[u8]) -> Vec<u8>,
    D: Fn(&[u8], &[u8], &[u8], &[u8]) -> Option<Vec<u8>>,
{
    /// Wraps the two closures.
    pub fn new(encrypt: E, decrypt: D) -> Self {
        Self { encrypt, decrypt }
    }
}

impl<E, D> AeadProvider for AeadFns<E, D>
where
    E: Fn(&[u8], &[u8], &[u8], &[u8]) -> Vec<u8>,
    D: Fn(&[u8], &[u8], &[u8], &[u8]) -> Option<Vec<u8>>,
{
    fn encrypt(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        pt: &[u8],
    ) -> Result<Vec<u8>, ProviderError> {
        Ok((self.encrypt)(key, nonce, aad, pt))
    }

    fn decrypt(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        ct: &[u8],
    ) -> Result<Vec<u8>, ProviderError> {
        (self.decrypt)(key, nonce, aad, ct)
            .ok_or_else(|| ProviderError::new("authentication failed"))
    }
}

/// ML-DSA-65 (FIPS 204) signature verification. This is the only capability a
/// verify-only provider (e.g. an HSM exposed through PKCS#11) needs.
pub trait MlDsa65VerifyProvider {
    /// Verifies `signature` over `message` with `context` (ML-DSA.Verify,
    /// FIPS 204 Algorithm 3, "pure" interface). `Ok(())` means accepted;
    /// any `Err` means rejected.
    fn verify(
        &self,
        public_key: &[u8],
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Result<(), ProviderError>;
}

impl<F: Fn(&[u8], &[u8], &[u8], &[u8]) -> bool> MlDsa65VerifyProvider for F {
    fn verify(&self, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), ProviderError> {
        if self(pk, msg, ctx, sig) {
            Ok(())
        } else {
            Err(ProviderError::new("signature rejected"))
        }
    }
}

/// ML-DSA-65 deterministic signing with an explicit (test) secret key.
/// Only implement this for providers that can sign with a caller-supplied
/// 4032-byte FIPS 204 secret key in deterministic mode (rnd = 0^32).
pub trait MlDsa65SignProvider {
    /// ML-DSA.Sign (FIPS 204 Algorithm 2, "pure" interface) in deterministic
    /// mode. Returns the 3309-byte signature.
    fn sign_deterministic(
        &self,
        secret_key: &[u8],
        message: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, ProviderError>;
}

impl<F: Fn(&[u8], &[u8], &[u8]) -> Vec<u8>> MlDsa65SignProvider for F {
    fn sign_deterministic(
        &self,
        sk: &[u8],
        msg: &[u8],
        ctx: &[u8],
    ) -> Result<Vec<u8>, ProviderError> {
        Ok(self(sk, msg, ctx))
    }
}

/// X25519 (RFC 7748). `scalar` is the 32-byte private key and `point` is the
/// peer's 32-byte u-coordinate. Returns the 32-byte shared secret.
pub trait X25519Provider {
    /// Computes `X25519(scalar, point)`.
    fn agree(&self, scalar: &[u8; 32], point: &[u8; 32]) -> Result<[u8; 32], ProviderError>;
}

impl<F: Fn(&[u8; 32], &[u8; 32]) -> [u8; 32]> X25519Provider for F {
    fn agree(&self, scalar: &[u8; 32], point: &[u8; 32]) -> Result<[u8; 32], ProviderError> {
        Ok(self(scalar, point))
    }
}

/// ML-KEM-768 decapsulation (FIPS 203). `dk` is the 2400-byte expanded
/// decapsulation key and `ciphertext` is 1088 bytes. A modified ciphertext
/// still returns 32 bytes: that is implicit rejection, not an error.
pub trait MlKem768DecapsProvider {
    /// ML-KEM.Decaps. Returns the 32-byte shared secret.
    fn decapsulate(
        &self,
        dk: &[u8; 2400],
        ciphertext: &[u8; 1088],
    ) -> Result<[u8; 32], ProviderError>;
}

impl<F: Fn(&[u8; 2400], &[u8; 1088]) -> [u8; 32]> MlKem768DecapsProvider for F {
    fn decapsulate(
        &self,
        dk: &[u8; 2400],
        ciphertext: &[u8; 1088],
    ) -> Result<[u8; 32], ProviderError> {
        Ok(self(dk, ciphertext))
    }
}
