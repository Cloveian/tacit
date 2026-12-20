#!/bin/sh
# builds tacit-wasm into web/pkg for the flow chart page
# usage: sh tools/build-web.sh, then python3 -m http.server 8417 -d web and open localhost:8417
# needs the wasm32 target and the wasm-bindgen cli (pacman: rust-wasm wasm-bindgen)
set -e
cd "$(dirname "$0")/.."
cargo build --release -p tacit-wasm --target wasm32-unknown-unknown
wasm-bindgen --target web --no-typescript --out-dir web/pkg target/wasm32-unknown-unknown/release/tacit_wasm.wasm
ls -l web/pkg
