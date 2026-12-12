#!/usr/bin/env bash
# Builds, lints and tests every feature combination: none, each algorithm alone, serde, all.
set -euo pipefail
cd "$(dirname "$0")/.."
export RUSTFLAGS="${RUSTFLAGS:-} -D warnings"
FEATURES=(sha256 blake3 sha3-384 sha3-512 shake256 hmac-sha256 aes-256-gcm chacha20-poly1305 xchacha20-poly1305 ml-dsa-65 x25519 ml-kem-768)

run() {
  echo "=== $*"
  cargo test --quiet --no-default-features "$@" 2>&1 | grep -E '^(test result|error|warning)' || true
  cargo test --quiet --no-default-features "$@" >/dev/null
  if cargo clippy --version >/dev/null 2>&1; then
    cargo clippy --quiet --all-targets --no-default-features "$@" -- -D warnings
  fi
}

run                                   # --no-default-features
for f in "${FEATURES[@]}"; do run --features "$f"; done
echo "=== --all-features";   cargo test --quiet --all-features 2>&1 | grep -E '^(test result|error|warning)'
echo "=== default features"; cargo test --quiet 2>&1 | grep -E '^(test result|error|warning)'
echo "=== --features serde"; cargo test --quiet --features serde 2>&1 | grep -E '^(test result|error|warning)'
cargo clippy --quiet --all-targets --all-features -- -D warnings
echo "ALL FEATURE COMBINATIONS OK"
