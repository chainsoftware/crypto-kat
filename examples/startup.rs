//! Typical startup self-test: run KATs through your own providers and abort on any failure.
//!
//! Run with: cargo run --example startup
//! (Here the "providers" are the RustCrypto crates; in a real node they would be
//! your own provider layer, an HSM wrapper, etc.)

use crypto_kat::{AeadFns, Algorithm, KatReport, KatSuite};

fn startup_self_test() -> Result<KatReport, KatReport> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use sha2::Digest;

    let aes = AeadFns::new(
        |key: &[u8], nonce: &[u8], aad: &[u8], pt: &[u8]| {
            let c = aes_gcm::Aes256Gcm::new_from_slice(key).expect("key");
            c.encrypt(nonce.into(), Payload { msg: pt, aad })
                .expect("encrypt")
        },
        |key: &[u8], nonce: &[u8], aad: &[u8], ct: &[u8]| {
            let c = aes_gcm::Aes256Gcm::new_from_slice(key).expect("key");
            c.decrypt(nonce.into(), Payload { msg: ct, aad }).ok()
        },
    );

    let mut suite = KatSuite::new();
    suite
        .kat_sha256(&|data: &[u8]| sha2::Sha256::digest(data).to_vec())
        .kat_aes_256_gcm(&aes);

    // Fail closed: also fails if a required algorithm was never exercised.
    suite.finish_requiring(&[Algorithm::Sha256, Algorithm::Aes256Gcm])
}

fn main() {
    match startup_self_test() {
        Ok(report) => {
            for line in report.log_lines() {
                println!("{line}");
            }
            println!("{}", report.summary());
        }
        Err(report) => {
            // Log (or seal on your ledger) every line, then refuse to start.
            for line in report.log_lines() {
                eprintln!("{line}");
            }
            eprintln!("KAT self-test FAILED: {}", report.summary());
            std::process::exit(1);
        }
    }
}
