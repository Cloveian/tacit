#!/bin/sh
# seeds fuzz/corpus from the published vectors: decode gets each file behind the byte that picks its decoder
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
# the chain target: the chain vector past its first table as one input, in order and with the fork last, each table with its signatures
mkdir -p fuzz/corpus/chain
python3 -I - "$v/chain" fuzz/corpus/chain/whole <<'PY'
import os, sys
d, out = sys.argv[1], sys.argv[2]
words = dict(l.split(" ", 1) for l in open(os.path.join(d, "expect.txt")).read().splitlines())
rec = b""
for h in words["chain"].split()[1:] + [words["fork"]]:
    t = open(os.path.join(d, "tables", h), "rb").read()
    sd = os.path.join(d, "sigs", h)
    sigs = [open(os.path.join(sd, f), "rb").read() for f in sorted(os.listdir(sd))] if os.path.isdir(sd) else []
    rec += len(t).to_bytes(2, "big") + t + bytes([len(sigs)]) + b"".join(len(s).to_bytes(2, "big") + s for s in sigs)
open(out, "wb").write(rec)
PY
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
