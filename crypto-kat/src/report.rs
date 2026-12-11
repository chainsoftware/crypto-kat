//! Structured KAT results, log-line formatting and the fail-closed collector.

use crate::algorithm::Algorithm;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

/// Longest value printed in full by the plain `Display` form. Longer values
/// (e.g. a 3309-byte ML-DSA-65 signature) are abbreviated; use the alternate
/// form `{:#}` to print everything.
const MAX_INLINE: usize = 128;

fn write_value(f: &mut fmt::Formatter<'_>, v: &str, full: bool) -> fmt::Result {
    if full || v.len() <= MAX_INLINE || !v.is_ascii() {
        f.write_str(v)
    } else {
        write!(f, "{}...{}[{}B]", &v[..32], &v[v.len() - 16..], v.len() / 2)
    }
}

/// The outcome of one known-answer check.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct KatEntry {
    /// The algorithm under test.
    pub algorithm: Algorithm,
    /// Identifier of the vector and check, e.g. `SHA3-384-ACVP-tc882`.
    /// The full provenance of each vector is in [`crate::vectors`].
    pub vector_id: String,
    /// What the provider produced, lowercase hex. For boolean checks (verify,
    /// tamper) this is `"valid"`, `"rejected"` or `"accepted"`. If the provider
    /// returned an error it is `"error"` and `detail` carries the message.
    pub computed_hex: String,
    /// What the standard says it must be (same representation).
    pub expected_hex: String,
    /// `true` iff `computed_hex == expected_hex`.
    pub passed: bool,
    /// Extra information, set for failures caused by a provider error.
    pub detail: Option<String>,
}

impl KatEntry {
    /// Builds an entry; `passed` is derived from the two values.
    pub fn new(
        algorithm: Algorithm,
        vector_id: impl Into<String>,
        computed_hex: impl Into<String>,
        expected_hex: impl Into<String>,
    ) -> Self {
        let computed_hex = computed_hex.into();
        let expected_hex = expected_hex.into();
        let passed = computed_hex == expected_hex;
        Self {
            algorithm,
            vector_id: vector_id.into(),
            computed_hex,
            expected_hex,
            passed,
            detail: None,
        }
    }

    /// An entry for a provider that returned an error: always a failure.
    pub fn provider_error(
        algorithm: Algorithm,
        vector_id: impl Into<String>,
        expected_hex: impl Into<String>,
        error: impl fmt::Display,
    ) -> Self {
        Self {
            algorithm,
            vector_id: vector_id.into(),
            computed_hex: String::from("error"),
            expected_hex: expected_hex.into(),
            passed: false,
            detail: Some(error.to_string()),
        }
    }

    /// Attaches a detail message.
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    /// The log line, identical to the `Display` form (which already contains the
    /// vector id): `<algo> [<vector_id>] | computed=<computed> | expected=<expected> | OK|NOK`.
    /// Kept as a convenience for logging code that prefers a method over `to_string()`.
    pub fn log_line(&self) -> String {
        alloc::format!("{}", self)
    }
}

/// `<algo> [<vector_id>] | computed=<computed> | expected=<expected> | OK|NOK`
///
/// Values longer than 128 characters are abbreviated (`first32...last16[NB]`);
/// format with `{:#}` for the complete values.
impl fmt::Display for KatEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let full = f.alternate();
        write!(f, "{} [{}] | computed=", self.algorithm, self.vector_id)?;
        write_value(f, &self.computed_hex, full)?;
        f.write_str(" | expected=")?;
        write_value(f, &self.expected_hex, full)?;
        f.write_str(if self.passed { " | OK" } else { " | NOK" })
    }
}

/// All entries of a completed suite.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct KatReport {
    entries: Vec<KatEntry>,
}

impl KatReport {
    /// Every entry, in execution order.
    pub fn entries(&self) -> &[KatEntry] {
        &self.entries
    }

    /// `true` if every entry passed.
    pub fn is_ok(&self) -> bool {
        self.entries.iter().all(|e| e.passed)
    }

    /// Number of passing entries.
    pub fn passed_count(&self) -> usize {
        self.entries.iter().filter(|e| e.passed).count()
    }

    /// Number of failing entries.
    pub fn failed_count(&self) -> usize {
        self.entries.iter().filter(|e| !e.passed).count()
    }

    /// The failing entries.
    pub fn failures(&self) -> impl Iterator<Item = &KatEntry> {
        self.entries.iter().filter(|e| !e.passed)
    }

    /// One log line per entry (plain `Display` form).
    pub fn log_lines(&self) -> Vec<String> {
        self.entries.iter().map(|e| e.to_string()).collect()
    }

    /// `"<n> KAT checks: <p> OK, <f> NOK"`.
    pub fn summary(&self) -> String {
        alloc::format!(
            "{} KAT checks: {} OK, {} NOK",
            self.entries.len(),
            self.passed_count(),
            self.failed_count()
        )
    }
}

/// One log line per entry, followed by the summary line.
impl fmt::Display for KatReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for e in &self.entries {
            if f.alternate() {
                writeln!(f, "{:#}", e)?;
            } else {
                writeln!(f, "{}", e)?;
            }
        }
        f.write_str(&self.summary())
    }
}

impl core::error::Error for KatReport {}

/// Collects KAT results. Run the checks for every algorithm you use, then call
/// [`finish`](KatSuite::finish) and abort startup on `Err`.
#[derive(Debug, Default)]
pub struct KatSuite {
    entries: Vec<KatEntry>,
}

impl KatSuite {
    /// An empty suite.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds an entry (used by the built-in runners; also usable for your own checks).
    pub fn record(&mut self, entry: KatEntry) -> &mut Self {
        self.entries.push(entry);
        self
    }

    /// Entries recorded so far.
    pub fn entries(&self) -> &[KatEntry] {
        &self.entries
    }

    /// `true` if nothing recorded so far has failed.
    pub fn all_passed(&self) -> bool {
        self.entries.iter().all(|e| e.passed)
    }

    /// Fail-closed end of the suite: `Ok(report)` only if every entry passed,
    /// otherwise `Err(report)`. The report is complete either way, so the caller
    /// can log or ledger every line before aborting:
    ///
    /// ```text
    /// let report = suite.finish().map_err(|r| { log_lines(&r); r })?;
    /// ```
    pub fn finish(self) -> Result<KatReport, KatReport> {
        let report = KatReport {
            entries: self.entries,
        };
        if report.is_ok() {
            Ok(report)
        } else {
            Err(report)
        }
    }

    /// Like [`finish`](KatSuite::finish), but additionally fails if any of the
    /// `required` algorithms has no entry at all (a KAT that was never run must
    /// not count as a pass). A missing algorithm is recorded as a `NOK` entry.
    pub fn finish_requiring(mut self, required: &[Algorithm]) -> Result<KatReport, KatReport> {
        for &algo in required {
            if !self.entries.iter().any(|e| e.algorithm == algo) {
                let mut e = KatEntry::new(algo, "not-executed", "none", "executed");
                e.detail = Some(alloc::format!("no KAT was executed for {}", algo));
                self.entries.push(e);
            }
        }
        self.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_ok_and_nok() {
        let ok = KatEntry::new(Algorithm::Sha256, "id", "abcd", "abcd");
        assert!(ok.passed);
        assert_eq!(
            ok.to_string(),
            "SHA-256 [id] | computed=abcd | expected=abcd | OK"
        );
        let bad = KatEntry::new(Algorithm::Sha256, "id", "abcd", "abce");
        assert!(!bad.passed);
        assert_eq!(
            bad.to_string(),
            "SHA-256 [id] | computed=abcd | expected=abce | NOK"
        );
        assert_eq!(bad.log_line(), bad.to_string());
    }

    #[test]
    fn long_values_are_abbreviated_unless_alternate() {
        let long = "ab".repeat(3309);
        let e = KatEntry::new(Algorithm::MlDsa65, "id", long.clone(), long.clone());
        let short = e.to_string();
        assert!(short.len() < 200, "{}", short.len());
        assert!(short.contains("[3309B]"));
        assert!(short.ends_with(" | OK"));
        assert!(short.starts_with("ML-DSA-65 [id] | computed="));
        let full = alloc::format!("{:#}", e);
        assert!(full.len() > 2 * long.len());
    }

    #[test]
    fn finish_is_fail_closed() {
        let mut s = KatSuite::new();
        s.record(KatEntry::new(Algorithm::Sha256, "a", "1", "1"));
        assert!(s.all_passed());
        s.record(KatEntry::new(Algorithm::Blake3, "b", "1", "2"));
        assert!(!s.all_passed());
        let r = s.finish().unwrap_err();
        assert_eq!((r.passed_count(), r.failed_count()), (1, 1));
        assert_eq!(r.failures().count(), 1);
        assert_eq!(r.summary(), "2 KAT checks: 1 OK, 1 NOK");
    }

    #[test]
    fn finish_requiring_flags_missing_algorithms() {
        let mut s = KatSuite::new();
        s.record(KatEntry::new(Algorithm::Sha256, "a", "1", "1"));
        assert!(s.finish_requiring(&[Algorithm::Sha256]).is_ok());
        let mut s = KatSuite::new();
        s.record(KatEntry::new(Algorithm::Sha256, "a", "1", "1"));
        let r = s
            .finish_requiring(&[Algorithm::Sha256, Algorithm::MlDsa65])
            .unwrap_err();
        assert_eq!(r.failed_count(), 1);
        assert_eq!(r.entries()[1].algorithm, Algorithm::MlDsa65);
    }
}
