#!/bin/sh
# everything a milestone has to pass: fmt, clippy, tests, the dependency list, the composite vector and the table chain read by the python checkers
# cargo-fmt and cargo-clippy are called by name: `cargo fmt` finds a rustup proxy in $CARGO_HOME/bin that has nothing behind it
set -e
cd "$(dirname "$0")/.."
cargo-fmt --all --check
cargo-clippy clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python3 tools/check_deps.py
python3 -I docs/spec/vectors/check_composite.py
python3 -I docs/spec/vectors/check_chain.py
