//! # crypto-kat
//!
//! A provider-agnostic **Known Answer Test (KAT)** self-test building block for
//! FIPS 140-3 style cryptographic algorithm self-tests (CAST) at startup.
//!
//! The crate contains **no cryptography and, by default, has zero runtime dependencies**
//! (the optional `serde` feature adds exactly one, `serde`). You
//! pass in your own providers (native Rust, OpenSSL, a PKCS#11/HSM wrapper, plain
//! closures) and it runs official NIST / RFC / BLAKE3 / C2SP Wycheproof test vectors through them,
//! recording one [`KatEntry`] per check. [`KatSuite::finish`] is fail-closed:
//! any failure returns `Err(KatReport)` that still contains every line.
//!
//! ```
//! # #[cfg(feature = "sha256")] {
//! use crypto_kat::KatSuite;
//!
//! // Deliberately broken provider, to show the failure path.
//! let mut suite = KatSuite::new();
//! suite.kat_sha256(&|_data: &[u8]| vec![0u8; 32]);
//! let report = suite.finish().unwrap_err();
//! assert!(report.to_string().contains(" | NOK"));
//! # }
//! ```
//!
//! This crate is a KAT *building block*, not a CMVP-validated cryptographic
//! module. See the README for details.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

mod algorithm;
mod hex;
mod kats;
mod provider;
mod report;
pub mod vectors;

pub use algorithm::Algorithm;
pub use provider::{
    AeadFns, AeadProvider, HashProvider, MacProvider, MlDsa65SignProvider, MlDsa65VerifyProvider,
    MlKem768DecapsProvider, ProviderError, X25519Provider, XofProvider,
};
pub use report::{KatEntry, KatReport, KatSuite};
