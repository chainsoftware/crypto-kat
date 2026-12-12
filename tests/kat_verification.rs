//! Integration tests: every algorithm is checked against a real, independent
//! reference implementation (dev-dependencies only), and deliberately broken
//! providers are proven to be caught (fail closed).

#![allow(dead_code, unused_imports)] // helpers are feature-gated; not every combination uses all of them

use crypto_kat::*;

// ---------------------------------------------------------------- helpers

/// Asserts that the suite passed and every entry is OK; returns the report.
fn assert_all_ok(suite: KatSuite, algo: Algorithm, min_entries: usize) -> KatReport {
    let report = match suite.finish() {
        Ok(r) => r,
        Err(r) => panic!("KAT failed for {algo}:\n{r}"),
    };
    let n = report
        .entries()
        .iter()
        .filter(|e| e.algorithm == algo)
        .count();
    assert!(
        n >= min_entries,
        "expected >= {min_entries} entries for {algo}, got {n}"
    );
    for e in report.entries() {
        assert!(e.passed, "{e}");
        assert!(e.to_string().ends_with(" | OK"), "{e}");
        assert_eq!(e.computed_hex, e.expected_hex);
    }
    report
}

/// Asserts that the suite failed closed with at least one NOK line.
fn assert_fails_closed(suite: KatSuite) -> KatReport {
    let report = suite
        .finish()
        .expect_err("a broken provider must make finish() return Err");
    assert!(report.failed_count() >= 1);
    assert!(!report.is_ok());
    let nok: Vec<_> = report.failures().collect();
    assert!(!nok.is_empty());
    for e in nok {
        assert!(!e.passed);
        assert!(e.to_string().ends_with(" | NOK"), "{e}");
    }
    report
}

// ------------------------------------------------------- reference providers

#[cfg(feature = "sha256")]
fn ref_sha256(d: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    sha2::Sha256::digest(d).to_vec()
}
#[cfg(any(feature = "sha3-384", feature = "sha3-512"))]
fn ref_sha3_384(d: &[u8]) -> Vec<u8> {
    use sha3::Digest;
    sha3::Sha3_384::digest(d).to_vec()
}
#[cfg(any(feature = "sha3-384", feature = "sha3-512"))]
fn ref_sha3_512(d: &[u8]) -> Vec<u8> {
    use sha3::Digest;
    sha3::Sha3_512::digest(d).to_vec()
}
#[cfg(feature = "blake3")]
fn ref_blake3(d: &[u8]) -> Vec<u8> {
    ::blake3::hash(d).as_bytes().to_vec()
}
#[cfg(feature = "shake256")]
fn ref_shake256(d: &[u8], n: usize) -> Vec<u8> {
    use sha3::digest::{ExtendableOutput, Update, XofReader};
    let mut h = sha3::Shake256::default();
    h.update(d);
    let mut out = vec![0u8; n];
    h.finalize_xof().read(&mut out);
    out
}
#[cfg(feature = "hmac-sha256")]
fn ref_hmac_sha256(k: &[u8], d: &[u8]) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    let mut m = <Hmac<sha2::Sha256> as Mac>::new_from_slice(k).unwrap();
    m.update(d);
    m.finalize().into_bytes().to_vec()
}

#[cfg(feature = "aes-256-gcm")]
mod aes_ref {
    use aes_gcm::aead::{Aead, KeyInit, Payload};

    pub fn encrypt(key: &[u8], nonce: &[u8], aad: &[u8], pt: &[u8]) -> Vec<u8> {
        let c = aes_gcm::Aes256Gcm::new_from_slice(key).unwrap();
        c.encrypt(nonce.into(), Payload { msg: pt, aad }).unwrap()
    }
    pub fn decrypt(key: &[u8], nonce: &[u8], aad: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
        let c = aes_gcm::Aes256Gcm::new_from_slice(key).unwrap();
        c.decrypt(nonce.into(), Payload { msg: ct, aad }).ok()
    }
}

#[cfg(feature = "chacha20-poly1305")]
mod chacha_ref {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};

    pub fn encrypt(key: &[u8], nonce: &[u8], aad: &[u8], pt: &[u8]) -> Vec<u8> {
        let c = chacha20poly1305::ChaCha20Poly1305::new_from_slice(key).unwrap();
        c.encrypt(nonce.into(), Payload { msg: pt, aad }).unwrap()
    }
    pub fn decrypt(key: &[u8], nonce: &[u8], aad: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
        let c = chacha20poly1305::ChaCha20Poly1305::new_from_slice(key).unwrap();
        c.decrypt(nonce.into(), Payload { msg: ct, aad }).ok()
    }
}

#[cfg(feature = "xchacha20-poly1305")]
mod xchacha_ref {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};

    pub fn encrypt(key: &[u8], nonce: &[u8], aad: &[u8], pt: &[u8]) -> Vec<u8> {
        let c = chacha20poly1305::XChaCha20Poly1305::new_from_slice(key).unwrap();
        c.encrypt(nonce.into(), Payload { msg: pt, aad }).unwrap()
    }
    pub fn decrypt(key: &[u8], nonce: &[u8], aad: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
        let c = chacha20poly1305::XChaCha20Poly1305::new_from_slice(key).unwrap();
        c.decrypt(nonce.into(), Payload { msg: ct, aad }).ok()
    }
}

#[cfg(feature = "x25519")]
fn ref_x25519(scalar: &[u8; 32], point: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::x25519(*scalar, *point)
}

#[cfg(feature = "ml-kem-768")]
fn ref_ml_kem_768_decaps(dk: &[u8; 2400], ciphertext: &[u8; 1088]) -> [u8; 32] {
    use ml_kem::array::Array;
    use ml_kem::kem::{Decapsulate, DecapsulationKey};
    use ml_kem::{EncodedSizeUser, MlKem768Params};

    let dk_bytes = Array::try_from(dk.as_slice()).expect("dk length");
    let key = DecapsulationKey::<MlKem768Params>::from_bytes(&dk_bytes);
    let ct_bytes = Array::try_from(ciphertext.as_slice()).expect("ciphertext length");
    let shared = key.decapsulate(&ct_bytes).expect("decapsulate");
    let mut out = [0u8; 32];
    out.copy_from_slice(shared.as_slice());
    out
}

#[cfg(feature = "ml-dsa-65")]
mod mldsa_ref {
    use ml_dsa::{
        EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, ExpandedSigningKeyBytes,
        MlDsa65, Signature, VerifyingKey,
    };

    pub fn verify(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
        let Ok(pk) = EncodedVerifyingKey::<MlDsa65>::try_from(pk) else {
            return false;
        };
        let Ok(sig_enc) = EncodedSignature::<MlDsa65>::try_from(sig) else {
            return false;
        };
        let Some(sig) = Signature::<MlDsa65>::decode(&sig_enc) else {
            return false;
        };
        VerifyingKey::<MlDsa65>::decode(&pk).verify_with_context(msg, ctx, &sig)
    }

    #[allow(deprecated)] // the FIPS 204 ACVP vectors use the expanded (4032-byte) secret key form
    pub fn sign(sk: &[u8], msg: &[u8], ctx: &[u8]) -> Vec<u8> {
        let sk = ExpandedSigningKeyBytes::<MlDsa65>::try_from(sk).expect("sk length");
        let key = ExpandedSigningKey::<MlDsa65>::from_expanded(&sk);
        key.sign_deterministic(msg, ctx)
            .expect("sign")
            .encode()
            .to_vec()
    }
}

// =========================================================== positive tests

#[cfg(feature = "sha256")]
#[test]
fn sha256_passes_against_sha2_crate() {
    let mut s = KatSuite::new();
    s.kat_sha256(&ref_sha256);
    assert_all_ok(s, Algorithm::Sha256, 1);
}

#[cfg(feature = "sha3-384")]
#[test]
fn sha3_384_passes_against_sha3_crate() {
    let mut s = KatSuite::new();
    s.kat_sha3_384(&ref_sha3_384);
    assert_all_ok(s, Algorithm::Sha3_384, 1);
}

#[cfg(feature = "sha3-512")]
#[test]
fn sha3_512_passes_against_sha3_crate() {
    let mut s = KatSuite::new();
    s.kat_sha3_512(&ref_sha3_512);
    assert_all_ok(s, Algorithm::Sha3_512, 1);
}

#[cfg(feature = "blake3")]
#[test]
fn blake3_passes_against_blake3_crate() {
    let mut s = KatSuite::new();
    s.kat_blake3(&ref_blake3);
    assert_all_ok(s, Algorithm::Blake3, 4);
}

#[cfg(feature = "shake256")]
#[test]
fn shake256_passes_against_sha3_crate() {
    let mut s = KatSuite::new();
    s.kat_shake256(&ref_shake256);
    assert_all_ok(s, Algorithm::Shake256, 1);
}

#[cfg(feature = "hmac-sha256")]
#[test]
fn hmac_sha256_passes_against_hmac_crate() {
    let mut s = KatSuite::new();
    s.kat_hmac_sha256(&ref_hmac_sha256);
    assert_all_ok(s, Algorithm::HmacSha256, 5);
}

#[cfg(feature = "hmac-sha256")]
#[test]
fn hmac_key_size_window_skips_vectors_the_module_does_not_accept() {
    let mut s = KatSuite::new();
    s.kat_hmac_sha256_key_sizes(&ref_hmac_sha256, 32, 32);
    let report = assert_all_ok(s, Algorithm::HmacSha256, 1);
    assert_eq!(report.entries().len(), 1);
    assert!(report.entries()[0].vector_id.contains("keylen-32"));

    let mut s = KatSuite::new();
    s.kat_hmac_sha256_key_sizes(&ref_hmac_sha256, 10_000, 10_000);
    let report = s
        .finish_requiring(&[Algorithm::HmacSha256])
        .expect_err("a window that matches no vector must fail closed");
    assert_eq!(report.failed_count(), 1);
    assert_eq!(report.entries()[0].vector_id, "not-executed");
}

#[cfg(feature = "aes-256-gcm")]
#[test]
fn aes_256_gcm_passes_against_aes_gcm_crate() {
    let mut s = KatSuite::new();
    s.kat_aes_256_gcm(&AeadFns::new(aes_ref::encrypt, aes_ref::decrypt));
    // encrypt + decrypt + tampered tag + official NIST FAIL vector
    assert_all_ok(s, Algorithm::Aes256Gcm, 4);
}

#[cfg(feature = "chacha20-poly1305")]
#[test]
fn chacha20_poly1305_passes_against_chacha20poly1305_crate() {
    let mut s = KatSuite::new();
    s.kat_chacha20_poly1305(&AeadFns::new(chacha_ref::encrypt, chacha_ref::decrypt));
    // encrypt + decrypt + tampered tag
    assert_all_ok(s, Algorithm::ChaCha20Poly1305, 3);
}

#[cfg(feature = "x25519")]
#[test]
fn x25519_passes_against_x25519_dalek() {
    let mut s = KatSuite::new();
    s.kat_x25519(&ref_x25519);
    let report = assert_all_ok(s, Algorithm::X25519, 2);
    assert_eq!(report.entries().len(), 2);
    assert_eq!(
        report.entries()[0].expected_hex,
        report.entries()[1].expected_hex
    );
    let ids: Vec<_> = report
        .entries()
        .iter()
        .map(|e| e.vector_id.as_str())
        .collect();
    assert!(ids.iter().any(|id| id.ends_with("-alice")));
    assert!(ids.iter().any(|id| id.ends_with("-bob")));
}

#[cfg(feature = "ml-kem-768")]
#[test]
fn ml_kem_768_decaps_passes_against_ml_kem_crate() {
    let mut s = KatSuite::new();
    s.kat_ml_kem_768_decaps(&ref_ml_kem_768_decaps);
    let report = assert_all_ok(s, Algorithm::MlKem768, 2);
    assert_eq!(report.entries().len(), 2);
    assert!(report
        .entries()
        .iter()
        .any(|e| e.vector_id.contains("implicit-reject")));
    assert!(report.entries()[0].expected_hex != report.entries()[1].expected_hex);
}

#[cfg(feature = "ml-dsa-65")]
#[test]
fn ml_dsa_65_verify_passes_against_ml_dsa_crate() {
    let mut s = KatSuite::new();
    s.kat_ml_dsa_65_verify(&mldsa_ref::verify);
    // valid + mutated signature + mutated message
    assert_all_ok(s, Algorithm::MlDsa65, 3);
}

#[cfg(feature = "ml-dsa-65")]
#[test]
fn ml_dsa_65_deterministic_sign_passes_against_ml_dsa_crate() {
    let mut s = KatSuite::new();
    s.kat_ml_dsa_65_sign(&mldsa_ref::sign);
    assert_all_ok(s, Algorithm::MlDsa65, 1);
}

#[cfg(feature = "xchacha20-poly1305")]
#[test]
fn xchacha20_poly1305_passes_against_chacha20poly1305_crate() {
    let mut s = KatSuite::new();
    s.kat_xchacha20_poly1305(&AeadFns::new(xchacha_ref::encrypt, xchacha_ref::decrypt));
    // tcId 1: encrypt + decrypt + tampered tag; tcId 146: Wycheproof invalid (modified tag)
    let report = assert_all_ok(s, Algorithm::XChaCha20Poly1305, 4);
    let ids: Vec<_> = report
        .entries()
        .iter()
        .map(|e| e.vector_id.as_str())
        .collect();
    assert_eq!(
        ids,
        [
            "XChaCha20-Poly1305-Wycheproof-tc1/encrypt",
            "XChaCha20-Poly1305-Wycheproof-tc1/decrypt",
            "XChaCha20-Poly1305-Wycheproof-tc1/tamper-tag-bit",
            "XChaCha20-Poly1305-Wycheproof-FAIL-tc146/must-reject",
        ]
    );
    assert!(report
        .entries()
        .iter()
        .all(|e| e.algorithm == Algorithm::XChaCha20Poly1305));
}

/// Every algorithm in one suite, as a node would run them at startup.
#[cfg(all(
    feature = "sha256",
    feature = "blake3",
    feature = "sha3-384",
    feature = "sha3-512",
    feature = "shake256",
    feature = "hmac-sha256",
    feature = "aes-256-gcm",
    feature = "chacha20-poly1305",
    feature = "xchacha20-poly1305",
    feature = "ml-dsa-65",
    feature = "x25519",
    feature = "ml-kem-768"
))]
#[test]
fn full_startup_suite_covers_every_algorithm_and_logs_lines() {
    let aes = AeadFns::new(aes_ref::encrypt, aes_ref::decrypt);
    let chacha = AeadFns::new(chacha_ref::encrypt, chacha_ref::decrypt);
    let xchacha = AeadFns::new(xchacha_ref::encrypt, xchacha_ref::decrypt);
    let mut s = KatSuite::new();
    s.kat_sha256(&ref_sha256)
        .kat_blake3(&ref_blake3)
        .kat_sha3_384(&ref_sha3_384)
        .kat_sha3_512(&ref_sha3_512)
        .kat_shake256(&ref_shake256)
        .kat_hmac_sha256(&ref_hmac_sha256)
        .kat_aes_256_gcm(&aes)
        .kat_chacha20_poly1305(&chacha)
        .kat_xchacha20_poly1305(&xchacha)
        .kat_ml_dsa_65_verify(&mldsa_ref::verify)
        .kat_ml_dsa_65_sign(&mldsa_ref::sign)
        .kat_x25519(&ref_x25519)
        .kat_ml_kem_768_decaps(&ref_ml_kem_768_decaps);
    let report = s
        .finish_requiring(&Algorithm::ALL)
        .expect("all KATs must pass");
    for algo in Algorithm::ALL {
        assert!(
            report.entries().iter().any(|e| e.algorithm == algo),
            "no entry for {algo}"
        );
    }
    assert!(report.is_ok());
    assert_eq!(report.failed_count(), 0);
    // Shown with: cargo test --all-features full_startup -- --nocapture
    println!("{report}");
}

#[test]
fn algorithm_enum_names_every_algorithm() {
    assert_eq!(Algorithm::ALL.len(), 12);
    let names: Vec<_> = Algorithm::ALL.iter().map(|a| a.name()).collect();
    assert_eq!(
        names,
        [
            "SHA-256",
            "BLAKE3",
            "SHA3-384",
            "SHA3-512",
            "SHAKE256",
            "HMAC-SHA256",
            "AES-256-GCM",
            "ChaCha20-Poly1305",
            "XChaCha20-Poly1305",
            "ML-DSA-65",
            "X25519",
            "ML-KEM-768"
        ]
    );
    let features: Vec<_> = Algorithm::ALL.iter().map(|a| a.feature()).collect();
    assert_eq!(
        features,
        [
            "sha256",
            "blake3",
            "sha3-384",
            "sha3-512",
            "shake256",
            "hmac-sha256",
            "aes-256-gcm",
            "chacha20-poly1305",
            "xchacha20-poly1305",
            "ml-dsa-65",
            "x25519",
            "ml-kem-768"
        ]
    );
}

#[test]
fn empty_suite_with_required_algorithms_fails_closed() {
    let r = KatSuite::new()
        .finish_requiring(&Algorithm::ALL)
        .unwrap_err();
    assert_eq!(r.failed_count(), 12);
    assert!(r.to_string().contains("NOK"));
}

#[test]
fn report_converts_into_boxed_error_for_question_mark() {
    fn startup() -> Result<(), Box<dyn std::error::Error>> {
        let mut s = KatSuite::new();
        s.record(KatEntry::new(Algorithm::Sha256, "x", "00", "01"));
        s.finish()?;
        Ok(())
    }
    assert!(startup().is_err());
}

// ======================================================= failure-path tests

#[cfg(feature = "sha256")]
#[test]
fn sha256_wrong_digest_is_caught() {
    let mut s = KatSuite::new();
    s.kat_sha256(&|d: &[u8]| {
        let mut h = ref_sha256(d);
        h[0] ^= 0x80;
        h
    });
    let r = assert_fails_closed(s);
    assert!(r.entries()[0].detail.is_none());
}

#[cfg(feature = "sha256")]
#[test]
fn provider_error_is_caught_and_reported() {
    struct Broken;
    impl HashProvider for Broken {
        fn hash(&self, _: &[u8]) -> Result<Vec<u8>, ProviderError> {
            Err(ProviderError::new("PKCS#11 CKR_DEVICE_ERROR"))
        }
    }
    let mut s = KatSuite::new();
    s.kat_sha256(&Broken);
    let r = assert_fails_closed(s);
    let e = &r.entries()[0];
    assert_eq!(e.computed_hex, "error");
    assert_eq!(e.detail.as_deref(), Some("PKCS#11 CKR_DEVICE_ERROR"));
}

#[cfg(feature = "sha256")]
#[test]
fn empty_or_truncated_output_is_caught() {
    let mut s = KatSuite::new();
    s.kat_sha256(&|d: &[u8]| ref_sha256(d)[..16].to_vec());
    assert_fails_closed(s);
    let mut s = KatSuite::new();
    s.kat_sha256(&|_: &[u8]| Vec::new());
    assert_fails_closed(s);
}

#[cfg(feature = "sha3-384")]
#[test]
fn sha3_384_truncated_sha3_512_is_caught() {
    let mut s = KatSuite::new();
    s.kat_sha3_384(&|d: &[u8]| ref_sha3_512(d)[..48].to_vec());
    assert_fails_closed(s);
}

#[cfg(feature = "sha3-512")]
#[test]
fn sha3_512_wrong_digest_is_caught() {
    let mut s = KatSuite::new();
    s.kat_sha3_512(&|d: &[u8]| ref_sha3_384(d));
    assert_fails_closed(s);
}

#[cfg(all(feature = "blake3", feature = "sha256"))]
#[test]
fn blake3_miswired_provider_is_caught() {
    // A provider that is really SHA-256 (e.g. a mis-wired provider).
    let mut s = KatSuite::new();
    s.kat_blake3(&|d: &[u8]| ref_sha256(d));
    let r = assert_fails_closed(s);
    assert_eq!(r.failed_count(), 4);
}

#[cfg(feature = "shake256")]
#[test]
fn shake256_wrong_output_is_caught() {
    let mut s = KatSuite::new();
    s.kat_shake256(&|d: &[u8], n: usize| {
        let mut o = ref_shake256(d, n);
        *o.last_mut().unwrap() ^= 1; // corrupt only the final byte of the XOF output
        o
    });
    assert_fails_closed(s);
    let mut s = KatSuite::new();
    s.kat_shake256(&|d: &[u8], n: usize| ref_shake256(d, n - 1)); // short output
    assert_fails_closed(s);
}

#[cfg(all(feature = "hmac-sha256", feature = "sha256"))]
#[test]
fn hmac_sha256_wrong_mac_is_caught() {
    let mut s = KatSuite::new();
    s.kat_hmac_sha256(&|_k: &[u8], d: &[u8]| ref_sha256(d)); // plain hash, key ignored
    assert_fails_closed(s);
}

#[cfg(feature = "aes-256-gcm")]
mod aes_failures {
    use super::*;

    #[test]
    fn bad_encrypt_is_caught() {
        let p = AeadFns::new(
            |k: &[u8], n: &[u8], a: &[u8], pt: &[u8]| {
                let mut o = aes_ref::encrypt(k, n, a, pt);
                o[0] ^= 1;
                o
            },
            aes_ref::decrypt,
        );
        let mut s = KatSuite::new();
        s.kat_aes_256_gcm(&p);
        let r = assert_fails_closed(s);
        assert!(r.failures().any(|e| e.vector_id.ends_with("/encrypt")));
    }

    #[test]
    fn bad_decrypt_is_caught() {
        let p = AeadFns::new(
            aes_ref::encrypt,
            |k: &[u8], n: &[u8], a: &[u8], c: &[u8]| {
                aes_ref::decrypt(k, n, a, c).map(|mut p| {
                    p[0] ^= 1;
                    p
                })
            },
        );
        let mut s = KatSuite::new();
        s.kat_aes_256_gcm(&p);
        let r = assert_fails_closed(s);
        assert!(r.failures().any(|e| e.vector_id.ends_with("/decrypt")));
    }

    #[test]
    fn provider_accepting_tampered_tag_is_caught() {
        // Correct encrypt, correct decrypt for authentic input, but a broken
        // decrypt that never rejects: returns zeros instead of failing.
        let p = AeadFns::new(
            aes_ref::encrypt,
            |k: &[u8], n: &[u8], a: &[u8], c: &[u8]| {
                Some(aes_ref::decrypt(k, n, a, c).unwrap_or_else(|| vec![0u8; c.len() - 16]))
            },
        );
        let mut s = KatSuite::new();
        s.kat_aes_256_gcm(&p);
        let r = assert_fails_closed(s);
        let accepted: Vec<_> = r
            .failures()
            .filter(|e| e.computed_hex == "accepted")
            .collect();
        assert!(
            accepted
                .iter()
                .any(|e| e.vector_id.ends_with("/tamper-tag-bit")),
            "{r}"
        );
        assert!(
            accepted
                .iter()
                .any(|e| e.vector_id.ends_with("/must-reject")),
            "{r}"
        );
        assert!(accepted.iter().all(|e| e.expected_hex == "rejected"));
        // The positive KATs still pass for this provider: only the negatives fail.
        assert_eq!(r.failed_count(), accepted.len());
    }
}

#[cfg(feature = "chacha20-poly1305")]
mod chacha_failures {
    use super::*;

    #[test]
    fn bad_encrypt_is_caught() {
        let p = AeadFns::new(
            |_: &[u8], _: &[u8], _: &[u8], pt: &[u8]| vec![0u8; pt.len() + 16],
            chacha_ref::decrypt,
        );
        let mut s = KatSuite::new();
        s.kat_chacha20_poly1305(&p);
        assert_fails_closed(s);
    }

    #[test]
    fn bad_decrypt_is_caught() {
        let p = AeadFns::new(
            chacha_ref::encrypt,
            |_: &[u8], _: &[u8], _: &[u8], c: &[u8]| Some(vec![0u8; c.len() - 16]),
        );
        let mut s = KatSuite::new();
        s.kat_chacha20_poly1305(&p);
        let r = assert_fails_closed(s);
        assert!(r.failures().any(|e| e.vector_id.ends_with("/decrypt")));
    }

    #[test]
    fn provider_accepting_tampered_tag_is_caught() {
        let p = AeadFns::new(
            chacha_ref::encrypt,
            |k: &[u8], n: &[u8], a: &[u8], c: &[u8]| {
                Some(chacha_ref::decrypt(k, n, a, c).unwrap_or_else(|| vec![0u8; c.len() - 16]))
            },
        );
        let mut s = KatSuite::new();
        s.kat_chacha20_poly1305(&p);
        let r = assert_fails_closed(s);
        assert!(r
            .failures()
            .any(|e| e.vector_id.ends_with("/tamper-tag-bit") && e.computed_hex == "accepted"));
        assert_eq!(r.failed_count(), 1);
    }
}

#[cfg(feature = "xchacha20-poly1305")]
mod xchacha_failures {
    use super::*;

    #[test]
    fn bad_encrypt_is_caught() {
        let p = AeadFns::new(
            |_: &[u8], _: &[u8], _: &[u8], pt: &[u8]| vec![0u8; pt.len() + 16],
            xchacha_ref::decrypt,
        );
        let mut s = KatSuite::new();
        s.kat_xchacha20_poly1305(&p);
        let r = assert_fails_closed(s);
        assert!(r.failures().any(|e| e.vector_id.ends_with("/encrypt")));
    }

    #[test]
    fn bad_decrypt_is_caught() {
        let p = AeadFns::new(
            xchacha_ref::encrypt,
            |_: &[u8], _: &[u8], _: &[u8], c: &[u8]| Some(vec![0u8; c.len() - 16]),
        );
        let mut s = KatSuite::new();
        s.kat_xchacha20_poly1305(&p);
        let r = assert_fails_closed(s);
        assert!(r.failures().any(|e| e.vector_id.ends_with("/decrypt")));
    }

    #[test]
    fn provider_accepting_tampered_tag_is_caught() {
        // Authenticates correctly when it can, but "decrypts" anything else to zeros.
        let p = AeadFns::new(
            xchacha_ref::encrypt,
            |k: &[u8], n: &[u8], a: &[u8], c: &[u8]| {
                Some(xchacha_ref::decrypt(k, n, a, c).unwrap_or_else(|| vec![0u8; c.len() - 16]))
            },
        );
        let mut s = KatSuite::new();
        s.kat_xchacha20_poly1305(&p);
        let r = assert_fails_closed(s);
        // The flipped bit on tcId 1 AND the official Wycheproof invalid vector tcId 146.
        assert!(r
            .failures()
            .any(|e| e.vector_id.ends_with("/tamper-tag-bit") && e.computed_hex == "accepted"));
        assert!(r
            .failures()
            .any(|e| e.vector_id.ends_with("-FAIL-tc146/must-reject")
                && e.computed_hex == "accepted"
                && e.expected_hex == "rejected"));
        assert_eq!(r.failed_count(), 2);
    }

    #[test]
    fn provider_that_accepts_everything_is_caught() {
        let p = AeadFns::new(
            xchacha_ref::encrypt,
            |k: &[u8], n: &[u8], a: &[u8], c: &[u8]| {
                // Ignores the tag completely: strips it and decrypts the body unauthenticated.
                let body = &c[..c.len() - 16];
                let mut out = xchacha_ref::encrypt(k, n, a, &vec![0u8; body.len()]);
                out.truncate(body.len());
                for (o, b) in out.iter_mut().zip(body) {
                    *o ^= *b;
                }
                // out is now body XOR keystream, i.e. the plaintext, with no authentication.
                Some(out)
            },
        );
        let mut s = KatSuite::new();
        s.kat_xchacha20_poly1305(&p);
        let r = assert_fails_closed(s);
        assert!(r.failures().all(|e| e.computed_hex == "accepted"));
        assert_eq!(r.failed_count(), 2);
    }

    #[test]
    fn rfc8439_chacha20_poly1305_wired_into_the_xchacha_kat_is_caught() {
        // The classic mistake: a 12-byte-nonce ChaCha20-Poly1305 that silently uses only the
        // first 12 bytes of the 24-byte nonce. It is a different algorithm and MUST NOT pass.
        use chacha20poly1305::aead::{Aead, KeyInit, Payload};
        let enc = |key: &[u8], nonce: &[u8], aad: &[u8], pt: &[u8]| {
            let c = chacha20poly1305::ChaCha20Poly1305::new_from_slice(key).unwrap();
            c.encrypt((&nonce[..12]).into(), Payload { msg: pt, aad })
                .unwrap()
        };
        let dec = |key: &[u8], nonce: &[u8], aad: &[u8], ct: &[u8]| {
            let c = chacha20poly1305::ChaCha20Poly1305::new_from_slice(key).unwrap();
            c.decrypt((&nonce[..12]).into(), Payload { msg: ct, aad })
                .ok()
        };
        let mut s = KatSuite::new();
        s.kat_xchacha20_poly1305(&AeadFns::new(enc, dec));
        let r = assert_fails_closed(s);
        assert!(r.failures().any(|e| e.vector_id.ends_with("tc1/encrypt")));
        assert!(r.failures().any(|e| e.vector_id.ends_with("tc1/decrypt")));
    }

    #[test]
    fn provider_error_is_caught() {
        struct Failing;
        impl AeadProvider for Failing {
            fn encrypt(
                &self,
                _: &[u8],
                _: &[u8],
                _: &[u8],
                _: &[u8],
            ) -> Result<Vec<u8>, ProviderError> {
                Err(ProviderError::new("PKCS#11 CKR_DEVICE_ERROR"))
            }
            fn decrypt(
                &self,
                _: &[u8],
                _: &[u8],
                _: &[u8],
                _: &[u8],
            ) -> Result<Vec<u8>, ProviderError> {
                Err(ProviderError::new("PKCS#11 CKR_DEVICE_ERROR"))
            }
        }
        let mut s = KatSuite::new();
        s.kat_xchacha20_poly1305(&Failing);
        let r = assert_fails_closed(s);
        // Both positive checks (encrypt, decrypt) fail on a provider error; the negative
        // checks "pass" because an erroring provider has rejected the input.
        assert_eq!(r.failed_count(), 2);
        assert!(r.failures().all(|e| e.computed_hex == "error"));
    }

    #[test]
    fn vector_sizes_match_wycheproof_and_draft_a_3_1() {
        use crypto_kat::vectors::*;
        assert_eq!(XCHACHA20_POLY1305_VECTORS.len(), 1);
        assert_eq!(XCHACHA20_POLY1305_REJECT_VECTORS.len(), 1);
        let v = &XCHACHA20_POLY1305_VECTORS[0];
        assert_eq!(v.id, "XChaCha20-Poly1305-Wycheproof-tc1");
        assert!(v.source.contains("tcId=1,"));
        assert_eq!(v.key_hex.len(), 64); // 256-bit key
        assert_eq!(v.nonce_hex.len(), 48); // 192-bit (24-byte) nonce, NOT 12 bytes
        assert_eq!(v.tag_hex.len(), 32); // 128-bit tag
        assert_eq!(v.aad_hex, "50515253c0c1c2c3c4c5c6c7");
        assert_eq!(v.pt_hex.len(), 228); // 114-byte plaintext, non-empty
        assert_eq!(v.ct_hex.len(), v.pt_hex.len());
        // draft-irtf-cfrg-xchacha-03 appendix A.3.1
        assert_eq!(
            v.nonce_hex,
            "404142434445464748494a4b4c4d4e4f5051525354555657"
        );
        assert_eq!(v.tag_hex, "c0875924c1c7987947deafd8780acf49");
        let r = &XCHACHA20_POLY1305_REJECT_VECTORS[0];
        assert_eq!(r.id, "XChaCha20-Poly1305-Wycheproof-FAIL-tc146");
        assert!(r.source.contains("tcId=146,"));
        assert_eq!(r.key_hex.len(), 64);
        assert_eq!(r.nonce_hex.len(), 48);
        assert_eq!(r.tag_hex.len(), 32);
    }

    #[test]
    fn reference_crate_itself_rejects_the_wycheproof_invalid_vector() {
        // Sanity-check the vector against the independent implementation, outside the suite.
        let r = &crypto_kat::vectors::XCHACHA20_POLY1305_REJECT_VECTORS[0];
        let unhex = |h: &str| -> Vec<u8> {
            (0..h.len() / 2)
                .map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
                .collect()
        };
        let ct_and_tag = [unhex(r.ct_hex), unhex(r.tag_hex)].concat();
        assert!(xchacha_ref::decrypt(
            &unhex(r.key_hex),
            &unhex(r.nonce_hex),
            &unhex(r.aad_hex),
            &ct_and_tag
        )
        .is_none());
    }
}

#[cfg(feature = "ml-dsa-65")]
mod mldsa_failures {
    use super::*;

    #[test]
    fn verify_rejecting_valid_signature_is_caught() {
        let mut s = KatSuite::new();
        s.kat_ml_dsa_65_verify(&|_: &[u8], _: &[u8], _: &[u8], _: &[u8]| false);
        let r = assert_fails_closed(s);
        assert!(r.failures().any(|e| e.vector_id.ends_with("/verify-valid")));
    }

    #[test]
    fn verify_accepting_bad_signature_is_caught() {
        let mut s = KatSuite::new();
        s.kat_ml_dsa_65_verify(&|_: &[u8], _: &[u8], _: &[u8], _: &[u8]| true);
        let r = assert_fails_closed(s);
        let bad: Vec<_> = r.failures().collect();
        assert_eq!(bad.len(), 2, "{r}"); // mutated signature + mutated message
        assert!(bad
            .iter()
            .all(|e| e.computed_hex == "accepted" && e.expected_hex == "rejected"));
        assert!(bad
            .iter()
            .any(|e| e.vector_id.ends_with("/verify-mutated-signature")));
    }

    #[test]
    fn verify_that_only_checks_encoding_length_is_caught() {
        let mut s = KatSuite::new();
        s.kat_ml_dsa_65_verify(&|_: &[u8], _: &[u8], _: &[u8], sig: &[u8]| sig.len() == 3309);
        assert_fails_closed(s);
    }

    #[test]
    fn sign_with_wrong_signature_is_caught() {
        let mut s = KatSuite::new();
        s.kat_ml_dsa_65_sign(&|sk: &[u8], m: &[u8], c: &[u8]| {
            let mut sig = mldsa_ref::sign(sk, m, c);
            let n = sig.len();
            sig[n - 1] ^= 1;
            sig
        });
        assert_fails_closed(s);
    }

    #[test]
    fn sign_with_non_deterministic_looking_output_is_caught() {
        let mut s = KatSuite::new();
        s.kat_ml_dsa_65_sign(&|_: &[u8], _: &[u8], _: &[u8]| vec![0u8; 3309]);
        assert_fails_closed(s);
    }

    #[test]
    fn verify_only_provider_needs_no_sign_support() {
        // An HSM-like verify-only provider: only the verify KAT is run.
        let mut s = KatSuite::new();
        s.kat_ml_dsa_65_verify(&mldsa_ref::verify);
        assert!(s.finish().is_ok());
    }

    #[test]
    fn vector_sizes_match_fips_204() {
        for v in crypto_kat::vectors::ML_DSA_65_VECTORS {
            assert_eq!(v.pk_hex.len(), 1952 * 2);
            assert_eq!(v.sk_hex.len(), 4032 * 2);
            assert_eq!(v.sig_hex.len(), 3309 * 2);
            assert!(v.source.contains("ACVP-Server"));
        }
    }
}

#[cfg(feature = "x25519")]
mod x25519_failures {
    use super::*;

    struct FailingAgree;

    impl X25519Provider for FailingAgree {
        fn agree(&self, _: &[u8; 32], _: &[u8; 32]) -> Result<[u8; 32], ProviderError> {
            Err(ProviderError::new("device error"))
        }
    }

    #[test]
    fn wrong_shared_secret_is_caught() {
        let mut s = KatSuite::new();
        s.kat_x25519(&|_: &[u8; 32], _: &[u8; 32]| [0u8; 32]);
        let r = assert_fails_closed(s);
        assert_eq!(r.failed_count(), 2, "{r}");
    }

    #[test]
    fn provider_error_is_caught() {
        let mut s = KatSuite::new();
        s.kat_x25519(&FailingAgree);
        let r = assert_fails_closed(s);
        assert!(r.failures().all(|e| e.computed_hex == "error"));
    }

    #[test]
    fn vector_sizes_match_rfc_7748() {
        assert_eq!(crypto_kat::vectors::X25519_VECTORS.len(), 2);
        for v in crypto_kat::vectors::X25519_VECTORS {
            assert_eq!(v.scalar_hex.len(), 64);
            assert_eq!(v.point_hex.len(), 64);
            assert_eq!(v.shared_hex.len(), 64);
            assert!(v.source.contains("RFC 7748 section 6.1"));
        }
    }
}

#[cfg(feature = "ml-kem-768")]
mod ml_kem_failures {
    use super::*;

    fn hex_of(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Returns the honest shared secret, but treats implicit rejection as an error.
    struct RejectsModifiedCiphertext;

    impl MlKem768DecapsProvider for RejectsModifiedCiphertext {
        fn decapsulate(
            &self,
            dk: &[u8; 2400],
            ciphertext: &[u8; 1088],
        ) -> Result<[u8; 32], ProviderError> {
            let implicit = crypto_kat::vectors::ML_KEM_768_DECAPS_VECTORS
                .iter()
                .find(|v| v.id.contains("implicit-reject"))
                .expect("implicit-rejection vector");
            if hex_of(ciphertext) == implicit.ciphertext_hex {
                return Err(ProviderError::new("rejected modified ciphertext"));
            }
            Ok(ref_ml_kem_768_decaps(dk, ciphertext))
        }
    }

    #[test]
    fn wrong_shared_secret_is_caught() {
        let mut s = KatSuite::new();
        s.kat_ml_kem_768_decaps(&|_: &[u8; 2400], _: &[u8; 1088]| [0x11u8; 32]);
        let r = assert_fails_closed(s);
        assert_eq!(r.failed_count(), 2, "{r}");
    }

    #[test]
    fn treating_implicit_rejection_as_an_error_is_caught() {
        let mut s = KatSuite::new();
        s.kat_ml_kem_768_decaps(&RejectsModifiedCiphertext);
        let r = assert_fails_closed(s);
        let bad: Vec<_> = r.failures().collect();
        assert_eq!(bad.len(), 1, "{r}");
        assert!(bad[0].vector_id.contains("implicit-reject"));
        assert_eq!(bad[0].computed_hex, "error");
    }

    #[test]
    fn vector_sizes_match_fips_203() {
        assert_eq!(crypto_kat::vectors::ML_KEM_768_DECAPS_VECTORS.len(), 2);
        for v in crypto_kat::vectors::ML_KEM_768_DECAPS_VECTORS {
            assert_eq!(v.dk_hex.len(), 2400 * 2);
            assert_eq!(v.ciphertext_hex.len(), 1088 * 2);
            assert_eq!(v.shared_hex.len(), 64);
            assert!(v.source.contains("ML-KEM-encapDecap-FIPS203"));
        }
    }
}

// ============================================================ serde feature

#[cfg(feature = "serde")]
mod serde_support {
    use super::*;

    #[test]
    fn report_round_trips_through_json() {
        let mut s = KatSuite::new();
        s.record(KatEntry::new(Algorithm::Sha256, "v1", "abcd", "abcd"));
        s.record(KatEntry::provider_error(
            Algorithm::MlDsa65,
            "v2/verify-valid",
            "valid",
            "device error",
        ));
        let report = s.finish().expect_err("second entry fails");

        let json = serde_json::to_string(&report).expect("serialize");
        assert!(json.contains("\"algorithm\":\"MlDsa65\""), "{json}");
        let back: KatReport = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, report);
        assert_eq!(back.failed_count(), 1);
        assert_eq!(back.entries()[1].detail.as_deref(), Some("device error"));
        assert_eq!(back.to_string(), report.to_string());
    }

    #[test]
    fn entry_and_algorithm_round_trip_through_json() {
        let e = KatEntry::new(
            Algorithm::Aes256Gcm,
            "v/tamper-tag-bit",
            "rejected",
            "rejected",
        );
        let back: KatEntry = serde_json::from_str(&serde_json::to_string(&e).unwrap()).unwrap();
        assert_eq!(back, e);
        for a in Algorithm::ALL {
            let back: Algorithm =
                serde_json::from_str(&serde_json::to_string(&a).unwrap()).unwrap();
            assert_eq!(back, a);
        }
    }

    #[cfg(feature = "sha256")]
    #[test]
    fn real_kat_report_serializes() {
        let mut s = KatSuite::new();
        s.kat_sha256(&ref_sha256);
        let report = s.finish().expect("sha256 KAT passes");
        let v = serde_json::to_value(&report).unwrap();
        assert_eq!(v["entries"][0]["algorithm"], "Sha256");
        assert_eq!(v["entries"][0]["passed"], true);
    }
}
