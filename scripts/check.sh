#!/usr/bin/env bash
# Full gate for the host this runs on; the drop-in API check is
# scripts/api-compat.sh.
#   --quick  formatting, then clippy and tests on the default features and
#            on every feature; scripts/status.sh shows what is stale.
# Tests build with the `checked` profile: optimised, with debug assertions
# and overflow checks.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib.sh

quick=false
[[ ${1:-} == --quick ]] && quick=true
state="$(tree_state)"
target="$(target_dir)"

cargo fmt --all --check
cargo clippy -q --all-targets
cargo clippy -q --all-targets --all-features
cargo test -q --profile checked
cargo test -q --profile checked --features blocking,json,form,query,http2,stream

if $quick; then
    record_pass check-quick "$state"
    echo "check: quick ok"
    exit
fi

# Every other path through the cfgs: no TLS, TLS on the process-default
# provider, and each backend alone.
for features in "" rustls-no-provider glomar aws-lc-rs ring fips; do
    cargo clippy -q --all-targets --no-default-features ${features:+--features "$features"}
done
cargo test -q --profile checked --no-default-features
# Intra-doc links must resolve with and without the optional items.
cargo doc -q --no-deps --no-default-features
RUSTDOCFLAGS="--cfg docsrs" cargo +nightly doc -q --no-deps --all-features
cargo audit -q
# The crate's rust-version.
msrv="$(rg -o '^rust-version = "\K[^"]+' -P Cargo.toml)"
CARGO_TARGET_DIR="$target/msrv" cargo "+$msrv" check -q --lib --all-features

record_pass check "$state"
record_pass check-quick "$state"
echo "check: ok"
