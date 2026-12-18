#!/usr/bin/env bash
# Drop-in API check (nightly rustdoc JSON): smolrequest against reqwest, with
# the features both have. Arguments go to `tools/gate api-compat`.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib.sh
state="$(tree_state)"

# The reqwest release smolrequest mirrors.
reqwest=0.13.5
features='"json", "form", "query", "blocking", "stream", "http2"'

target="$(target_dir)/api-compat"
refs="$target/refs"
mkdir -p "$refs/src"
# Cargo cannot document a crate it does not depend on, so a stub crate does.
cat >"$refs/Cargo.toml" <<TOML
[package]
name = "api-compat-refs"
version = "0.0.0"
edition = "2024"
publish = false

[dependencies]
reqwest = { version = "=$reqwest", default-features = false, features = ["rustls-no-provider", $features] }

[workspace]
TOML
: >"$refs/src/lib.rs"

# Not exported: record_pass finds the stamps through the default target dir.
doc() {
    CARGO_TARGET_DIR="$target" RUSTDOCFLAGS="-Z unstable-options --output-format json" \
        cargo +nightly doc -q --no-deps "$@"
}
doc --no-default-features --features "rustls-no-provider,${features//\"/}"
doc --manifest-path "$refs/Cargo.toml" -p reqwest

doc="$target/doc"
status=0
gate api-compat --allow tools/allow/api-compat.allow "$@" \
    "$doc/smolrequest.json" "$doc/reqwest.json" || status=1
# Only a run with the default checks counts as a pass.
((status == 0 && $# == 0)) && record_pass api-compat "$state"
exit "$status"
