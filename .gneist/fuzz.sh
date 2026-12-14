#!/bin/sh
# fuzz.yml for one target: fuzz.sh <target> [seconds, default 300].
# libFuzzer prints a crashing input in the job log.
set -eu
cd /work
. .gneist/env.sh
rustup toolchain install nightly --profile minimal
# A pinned cargo-fuzz release (GitHub's install-action took the latest).
v=0.13.2
mkdir -p "$CARGO_HOME/bin"
curl -fsSL "https://github.com/rust-fuzz/cargo-fuzz/releases/download/$v/cargo-fuzz-$v-x86_64-unknown-linux-musl.tar.gz" \
    | tar -xz --no-same-owner -C "$CARGO_HOME/bin"
cargo +nightly fuzz run --target x86_64-unknown-linux-gnu "$1" -- -max_total_time="${2:-300}"
