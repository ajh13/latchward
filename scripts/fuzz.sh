#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
cargo fetch --locked
mkdir -p fuzz/corpus/ingress
# Keep generated inputs separate from the small reviewed seed set.
CARGO_NET_OFFLINE=true cargo +nightly-2026-12-15 fuzz run --dev ingress fuzz/corpus/ingress fuzz/seeds -- \
  -max_total_time="${1:-20}" -max_len=8193 -timeout=5 -seed=13
git diff --exit-code -- Cargo.lock
