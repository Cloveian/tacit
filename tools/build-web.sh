#!/bin/sh
# builds tacit-wasm into web/pkg for the flow chart page
# usage: sh tools/build-web.sh, then python3 -m http.server 8417 -d web and open localhost:8417
# needs the wasm32 target and the wasm-bindgen cli (pacman: rust-wasm wasm-bindgen), wasm-opt (binaryen) if it's there
set -e
cd "$(dirname "$0")/.."
cargo build --release -p tacit-wasm --target wasm32-unknown-unknown
wasm-bindgen --target web --no-typescript --out-dir web/pkg target/wasm32-unknown-unknown/release/tacit_wasm.wasm
# down to 1.32 MB (383 KB gzipped), Argon2id the same speed. -Os and -Oz came out no smaller
if command -v wasm-opt >/dev/null; then
    wasm-opt -O3 --strip-debug --strip-producers web/pkg/tacit_wasm_bg.wasm -o web/pkg/tacit_wasm_bg.wasm
else
    echo "no wasm-opt, the core is left bigger (it works the same)"
fi
ls -l web/pkg
