#!/bin/bash
cd "$(dirname "$0")/../console/server" || exit 1
export CARGO_NET_OFFLINE=true CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-${TMPDIR:-/tmp}/rgtarget}
cargo fmt --check || { echo "cargo fmt 필요"; exit 1; }
cargo clippy --offline --all-targets -- -D warnings || exit 1
cargo test --offline || exit 1
cargo build --offline --release || exit 1
cargo build --offline --release --target x86_64-pc-windows-gnu || exit 1
timeout 240 python3 ../../gates/lib/w2_06_e2e.py "$CARGO_TARGET_DIR/release/rg-console"
