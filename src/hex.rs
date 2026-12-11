//! Minimal lowercase hex helpers (no dependencies).

use alloc::string::String;
use alloc::vec::Vec;

const DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Encodes bytes as lowercase hex.
pub(crate) fn encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    s
}

#[allow(dead_code)] // unused when no algorithm feature is enabled
fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => panic!("crypto-kat: invalid hex digit in embedded test vector"),
    }
}

/// Decodes a hex string that is compiled into this crate.
///
/// Only ever called on the embedded vector constants (every one of which is
/// exercised by this crate's own tests), so malformed input is a programming
/// error and panics.
#[allow(dead_code)] // unused when no algorithm feature is enabled
pub(crate) fn decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    assert!(
        b.len() & 1 == 0,
        "crypto-kat: odd-length hex in embedded test vector"
    );
    b.chunks(2)
        .map(|p| (nibble(p[0]) << 4) | nibble(p[1]))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let data = [0x00, 0x01, 0x7f, 0x80, 0xab, 0xff];
        assert_eq!(encode(&data), "00017f80abff");
        assert_eq!(decode("00017F80abFF"), data);
        assert_eq!(decode(""), Vec::<u8>::new());
    }
}
