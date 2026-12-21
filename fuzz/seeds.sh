#!/bin/sh
# seeds fuzz/corpus/decode from the published vectors, each file behind the byte that picks its decoder
set -e
cd "$(dirname "$0")/.."
out=fuzz/corpus/decode
mkdir -p "$out"
seed() { # pick-byte dir...
    p=$1; shift
    for f in $(find "$@" -type f ! -name '*.diag' ! -name '*.txt'); do
        { printf "\\$(printf %o "$p")"; cat "$f"; } > "$out/$(basename "$f")-$p"
    done
}
v=docs/spec/vectors
seed 1 $v/composite/seals
seed 2 $v/composite/entries
seed 3 $v/composite/tables
seed 4 $v/composite/summaries
seed 6 $v/composite/manifests
seed 131 $v/chain/tables
seed 133 $v/chain/sigs
# the cbor reader gets everything
seed 0 $v/composite $v/chain
ls "$out" | wc -l
