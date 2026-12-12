//! The KAT runners: methods on [`KatSuite`] that call a provider with the
//! embedded official vectors and record the outcome.

#![allow(unused_imports, dead_code)]

use crate::algorithm::Algorithm;
use crate::hex;
use crate::provider::*;
use crate::report::{KatEntry, KatSuite};
use crate::vectors;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

const VALID: &str = "valid";
const REJECTED: &str = "rejected";
const ACCEPTED: &str = "accepted";

/// Compares provider output against the expected hex and records the entry.
fn compare(
    suite: &mut KatSuite,
    algo: Algorithm,
    id: String,
    result: Result<Vec<u8>, ProviderError>,
    expected_hex: &str,
) {
    let entry = match result {
        Ok(out) => KatEntry::new(algo, id, hex::encode(&out), expected_hex),
        Err(e) => KatEntry::provider_error(algo, id, expected_hex, e),
    };
    suite.record(entry);
}

/// Records a "must be rejected" check: passes only if the provider returned an error.
fn expect_rejected<T>(
    suite: &mut KatSuite,
    algo: Algorithm,
    id: String,
    result: Result<T, ProviderError>,
) {
    let computed = if result.is_ok() { ACCEPTED } else { REJECTED };
    suite.record(KatEntry::new(algo, id, computed, REJECTED));
}

/// Copies an embedded vector into a fixed array. A wrong length is a bug in
/// the generated vectors, same as malformed hex.
fn fixed<const N: usize>(bytes: Vec<u8>) -> [u8; N] {
    bytes
        .try_into()
        .expect("crypto-kat: embedded vector has the wrong length")
}

/// Flips the least significant bit of the last byte (the tag's last byte for AEAD).
fn flip_last_bit(mut v: Vec<u8>) -> Vec<u8> {
    if let Some(last) = v.last_mut() {
        *last ^= 0x01;
    }
    v
}

impl KatSuite {
    fn hash_kat<P: HashProvider + ?Sized>(
        &mut self,
        algo: Algorithm,
        p: &P,
        id: &str,
        msg: &[u8],
        expected: &str,
    ) {
        let result = p.hash(msg);
        compare(self, algo, String::from(id), result, expected);
    }

    /// SHA-256 KAT (NIST ACVP / FIPS 180-4).
    #[cfg(feature = "sha256")]
    pub fn kat_sha256<P: HashProvider + ?Sized>(&mut self, provider: &P) -> &mut Self {
        for v in vectors::SHA256_VECTORS {
            self.hash_kat(
                Algorithm::Sha256,
                provider,
                v.id,
                &hex::decode(v.msg_hex),
                v.digest_hex,
            );
        }
        self
    }

    /// SHA3-384 KAT (NIST ACVP / FIPS 202).
    #[cfg(feature = "sha3-384")]
    pub fn kat_sha3_384<P: HashProvider + ?Sized>(&mut self, provider: &P) -> &mut Self {
        for v in vectors::SHA3_384_VECTORS {
            self.hash_kat(
                Algorithm::Sha3_384,
                provider,
                v.id,
                &hex::decode(v.msg_hex),
                v.digest_hex,
            );
        }
        self
    }

    /// SHA3-512 KAT (NIST ACVP / FIPS 202).
    #[cfg(feature = "sha3-512")]
    pub fn kat_sha3_512<P: HashProvider + ?Sized>(&mut self, provider: &P) -> &mut Self {
        for v in vectors::SHA3_512_VECTORS {
            self.hash_kat(
                Algorithm::Sha3_512,
                provider,
                v.id,
                &hex::decode(v.msg_hex),
                v.digest_hex,
            );
        }
        self
    }

    /// BLAKE3 KAT (official BLAKE3 test vectors, default 32-byte output).
    #[cfg(feature = "blake3")]
    pub fn kat_blake3<P: HashProvider + ?Sized>(&mut self, provider: &P) -> &mut Self {
        for v in vectors::BLAKE3_VECTORS {
            let input: Vec<u8> = (0..v.input_len).map(|i| (i % 251) as u8).collect();
            self.hash_kat(Algorithm::Blake3, provider, v.id, &input, v.digest_hex);
        }
        self
    }

    /// SHAKE256 KAT (NIST ACVP / FIPS 202). The output length is that of the vector.
    #[cfg(feature = "shake256")]
    pub fn kat_shake256<P: XofProvider + ?Sized>(&mut self, provider: &P) -> &mut Self {
        for v in vectors::SHAKE256_VECTORS {
            let result = provider.xof(&hex::decode(v.msg_hex), v.out_hex.len() / 2);
            compare(
                self,
                Algorithm::Shake256,
                String::from(v.id),
                result,
                v.out_hex,
            );
        }
        self
    }

    /// HMAC-SHA256 KAT (RFC 4231 and the NIST HMAC-SHA-256 examples).
    #[cfg(feature = "hmac-sha256")]
    pub fn kat_hmac_sha256<P: MacProvider + ?Sized>(&mut self, provider: &P) -> &mut Self {
        self.kat_hmac_sha256_key_sizes(provider, 0, usize::MAX)
    }

    /// HMAC-SHA256 KAT restricted to keys of `min_key_len..=max_key_len` bytes.
    ///
    /// A PKCS#11 token publishes that range in `CK_MECHANISM_INFO` for
    /// `CKM_SHA256_HMAC`, in bytes. A vector outside the range is not recorded
    /// and is not a failure: the module is not required to accept that key
    /// size. If every vector falls outside the range, nothing is recorded and
    /// [`finish_requiring`](crate::KatSuite::finish_requiring) fails closed.
    #[cfg(feature = "hmac-sha256")]
    pub fn kat_hmac_sha256_key_sizes<P: MacProvider + ?Sized>(
        &mut self,
        provider: &P,
        min_key_len: usize,
        max_key_len: usize,
    ) -> &mut Self {
        for v in vectors::HMAC_SHA256_VECTORS {
            let key = hex::decode(v.key_hex);
            if key.len() < min_key_len || key.len() > max_key_len {
                continue;
            }
            let result = provider.mac(&key, &hex::decode(v.msg_hex));
            compare(
                self,
                Algorithm::HmacSha256,
                String::from(v.id),
                result,
                v.mac_hex,
            );
        }
        self
    }

    fn aead_kat<P: AeadProvider + ?Sized>(
        &mut self,
        algo: Algorithm,
        provider: &P,
        v: &vectors::AeadVector,
        tamper: bool,
    ) {
        let (key, nonce, aad) = (
            hex::decode(v.key_hex),
            hex::decode(v.nonce_hex),
            hex::decode(v.aad_hex),
        );
        let (pt, mut ct_and_tag) = (hex::decode(v.pt_hex), hex::decode(v.ct_hex));
        ct_and_tag.extend_from_slice(&hex::decode(v.tag_hex));
        let expected_ct_tag = hex::encode(&ct_and_tag);

        // 1. Encrypt KAT: ciphertext || tag must match exactly.
        let r = provider.encrypt(&key, &nonce, &aad, &pt);
        compare(self, algo, format!("{}/encrypt", v.id), r, &expected_ct_tag);

        // 2. Decrypt KAT: must authenticate and return the plaintext.
        let r = provider.decrypt(&key, &nonce, &aad, &ct_and_tag);
        compare(self, algo, format!("{}/decrypt", v.id), r, v.pt_hex);

        // 3. Negative test: one flipped tag bit MUST make decryption fail.
        if tamper {
            let bad = flip_last_bit(ct_and_tag);
            let r = provider.decrypt(&key, &nonce, &aad, &bad);
            expect_rejected(self, algo, format!("{}/tamper-tag-bit", v.id), r);
        }
    }

    /// An official AEAD vector that MUST be rejected: decryption has to return an error.
    fn aead_reject_kat<P: AeadProvider + ?Sized>(
        &mut self,
        algo: Algorithm,
        provider: &P,
        v: &vectors::AeadRejectVector,
    ) {
        let (key, nonce, aad) = (
            hex::decode(v.key_hex),
            hex::decode(v.nonce_hex),
            hex::decode(v.aad_hex),
        );
        let mut ct_and_tag = hex::decode(v.ct_hex);
        ct_and_tag.extend_from_slice(&hex::decode(v.tag_hex));
        let r = provider.decrypt(&key, &nonce, &aad, &ct_and_tag);
        expect_rejected(self, algo, format!("{}/must-reject", v.id), r);
    }

    /// AES-256-GCM KATs (NIST CAVP / SP 800-38D): encrypt, decrypt, a tampered
    /// tag bit that MUST be rejected, and an official NIST "FAIL" vector that
    /// MUST be rejected.
    #[cfg(feature = "aes-256-gcm")]
    pub fn kat_aes_256_gcm<P: AeadProvider + ?Sized>(&mut self, provider: &P) -> &mut Self {
        for v in vectors::AES_256_GCM_VECTORS {
            self.aead_kat(Algorithm::Aes256Gcm, provider, v, true);
        }
        for v in vectors::AES_256_GCM_REJECT_VECTORS {
            self.aead_reject_kat(Algorithm::Aes256Gcm, provider, v);
        }
        self
    }

    /// ChaCha20-Poly1305 KATs (RFC 8439 section 2.8.2): encrypt, decrypt and a
    /// tampered tag bit that MUST be rejected.
    #[cfg(feature = "chacha20-poly1305")]
    pub fn kat_chacha20_poly1305<P: AeadProvider + ?Sized>(&mut self, provider: &P) -> &mut Self {
        for v in vectors::CHACHA20_POLY1305_VECTORS {
            self.aead_kat(Algorithm::ChaCha20Poly1305, provider, v, true);
        }
        self
    }

    /// XChaCha20-Poly1305 KATs (24-byte / 192-bit nonce). This is **not** RFC 8439
    /// ChaCha20-Poly1305: use [`kat_chacha20_poly1305`](Self::kat_chacha20_poly1305)
    /// for the 12-byte-nonce algorithm.
    ///
    /// Runs the C2SP/wycheproof `testvectors_v1/xchacha20_poly1305_test.json`
    /// vector `tcId 1` (identical to `draft-irtf-cfrg-xchacha-03` appendix A.3.1):
    /// encrypt, decrypt and a tampered tag bit that MUST be rejected; plus the
    /// Wycheproof `tcId 146` vector (invalid, modified tag) that MUST be rejected.
    ///
    /// ```
    /// use crypto_kat::{AeadFns, KatSuite};
    ///
    /// // Deliberately broken provider (never authenticates), to show that the KAT fails closed.
    /// let broken = AeadFns::new(
    ///     |_key: &[u8], _nonce: &[u8], _aad: &[u8], pt: &[u8]| vec![0u8; pt.len() + 16],
    ///     |_key: &[u8], _nonce: &[u8], _aad: &[u8], _ct: &[u8]| None,
    /// );
    /// let mut suite = KatSuite::new();
    /// suite.kat_xchacha20_poly1305(&broken);
    /// let report = suite.finish().unwrap_err();
    /// assert!(report.to_string().contains("XChaCha20-Poly1305"));
    /// assert!(report.to_string().contains(" | NOK"));
    /// ```
    #[cfg(feature = "xchacha20-poly1305")]
    pub fn kat_xchacha20_poly1305<P: AeadProvider + ?Sized>(&mut self, provider: &P) -> &mut Self {
        for v in vectors::XCHACHA20_POLY1305_VECTORS {
            self.aead_kat(Algorithm::XChaCha20Poly1305, provider, v, true);
        }
        for v in vectors::XCHACHA20_POLY1305_REJECT_VECTORS {
            self.aead_reject_kat(Algorithm::XChaCha20Poly1305, provider, v);
        }
        self
    }

    /// ML-DSA-65 verify KAT (NIST ACVP / FIPS 204). Works for verify-only
    /// providers: the valid signature MUST be accepted; a signature with one
    /// flipped bit and a message with one flipped bit MUST be rejected.
    #[cfg(feature = "ml-dsa-65")]
    pub fn kat_ml_dsa_65_verify<P: MlDsa65VerifyProvider + ?Sized>(
        &mut self,
        provider: &P,
    ) -> &mut Self {
        for v in vectors::ML_DSA_65_VECTORS {
            let (pk, msg, ctx, sig) = (
                hex::decode(v.pk_hex),
                hex::decode(v.msg_hex),
                hex::decode(v.ctx_hex),
                hex::decode(v.sig_hex),
            );
            // Valid signature must verify.
            let entry = match provider.verify(&pk, &msg, &ctx, &sig) {
                Ok(()) => KatEntry::new(
                    Algorithm::MlDsa65,
                    format!("{}/verify-valid", v.id),
                    VALID,
                    VALID,
                ),
                Err(e) => KatEntry::provider_error(
                    Algorithm::MlDsa65,
                    format!("{}/verify-valid", v.id),
                    VALID,
                    e,
                ),
            };
            self.record(entry);

            // Mutated signature must be rejected.
            let mut bad_sig = sig.clone();
            bad_sig[0] ^= 0x01;
            let r = provider.verify(&pk, &msg, &ctx, &bad_sig);
            expect_rejected(
                self,
                Algorithm::MlDsa65,
                format!("{}/verify-mutated-signature", v.id),
                r,
            );

            // Mutated message must be rejected.
            let mut bad_msg = msg.clone();
            if bad_msg.is_empty() {
                bad_msg.push(0x01);
            } else {
                bad_msg[0] ^= 0x01;
            }
            let r = provider.verify(&pk, &bad_msg, &ctx, &sig);
            expect_rejected(
                self,
                Algorithm::MlDsa65,
                format!("{}/verify-mutated-message", v.id),
                r,
            );
        }
        self
    }

    /// ML-DSA-65 deterministic sign KAT (NIST ACVP / FIPS 204): signing with the
    /// public NIST test key must reproduce the expected signature byte for byte.
    /// Only for providers that can sign deterministically with a caller-supplied key.
    #[cfg(feature = "ml-dsa-65")]
    pub fn kat_ml_dsa_65_sign<P: MlDsa65SignProvider + ?Sized>(
        &mut self,
        provider: &P,
    ) -> &mut Self {
        for v in vectors::ML_DSA_65_VECTORS {
            let r = provider.sign_deterministic(
                &hex::decode(v.sk_hex),
                &hex::decode(v.msg_hex),
                &hex::decode(v.ctx_hex),
            );
            compare(
                self,
                Algorithm::MlDsa65,
                format!("{}/sign-deterministic", v.id),
                r,
                v.sig_hex,
            );
        }
        self
    }

    /// X25519 KAT (RFC 7748 section 6.1). Both directions of the Alice/Bob
    /// vector must produce the same 32-byte shared secret.
    #[cfg(feature = "x25519")]
    pub fn kat_x25519<P: X25519Provider + ?Sized>(&mut self, provider: &P) -> &mut Self {
        for v in vectors::X25519_VECTORS {
            let scalar: [u8; 32] = fixed(hex::decode(v.scalar_hex));
            let point: [u8; 32] = fixed(hex::decode(v.point_hex));
            let result = provider
                .agree(&scalar, &point)
                .map(|shared| shared.to_vec());
            compare(
                self,
                Algorithm::X25519,
                String::from(v.id),
                result,
                v.shared_hex,
            );
        }
        self
    }

    /// ML-KEM-768 decapsulation KAT (NIST ACVP / FIPS 203).
    ///
    /// The valid ciphertext and the modified ciphertext are both positive
    /// checks. The modified ciphertext is implicit rejection: decapsulation
    /// must return the ACVP shared secret and must not fail.
    #[cfg(feature = "ml-kem-768")]
    pub fn kat_ml_kem_768_decaps<P: MlKem768DecapsProvider + ?Sized>(
        &mut self,
        provider: &P,
    ) -> &mut Self {
        for v in vectors::ML_KEM_768_DECAPS_VECTORS {
            let dk: [u8; 2400] = fixed(hex::decode(v.dk_hex));
            let ciphertext: [u8; 1088] = fixed(hex::decode(v.ciphertext_hex));
            let result = provider
                .decapsulate(&dk, &ciphertext)
                .map(|shared| shared.to_vec());
            compare(
                self,
                Algorithm::MlKem768,
                String::from(v.id),
                result,
                v.shared_hex,
            );
        }
        self
    }
}
