#!/bin/sh
# the quick check after a commit: fmt and clippy on everything, tests only for the crates changed since BASE and the ones built on them. tools/check.sh is the full one, what CI runs
# usage: tools/check-changed.sh [BASE]   (default HEAD, the working tree. HEAD~1 covers the commit just made)
set -e
cd "$(dirname "$0")/.."
base=${1:-HEAD}
git rev-parse -q --verify "$base^{commit}" >/dev/null || { echo "no commit $base" >&2; exit 2; }
changed=$( { git diff --name-only "$base"; git ls-files --others --exclude-standard; } | sort -u)
dirs=$(printf '%s\n' "$changed" | sed -n 's#^crates/\([^/]*\)/.*#\1#p' | sort -u)
# the workspace manifest and lock touch every crate
if printf '%s\n' "$changed" | grep -qx 'Cargo\.toml\|Cargo\.lock'; then
    dirs=$(ls crates)
fi
crates=
for d in $dirs; do
    # gone in this change
    [ -f "crates/$d/Cargo.toml" ] || continue
    name=$(sed -n 's/^name *= *"\(.*\)"/\1/p' "crates/$d/Cargo.toml" | head -n 1)
    # it and everything that depends on it, dev deps included
    users=$(cargo tree -q -i "$name" --workspace --all-features --prefix none -f '{p}')
    crates="$crates $(printf '%s\n' "$users" | cut -d' ' -f1)"
done
# package names, no spaces in them
crates=$(printf '%s\n' $crates | sort -u)
cargo-fmt --all --check
cargo-clippy clippy --workspace --all-targets --all-features -- -D warnings
if printf '%s\n' "$crates" | grep -qx 'tacitctl\|tacitd'; then
    CARGO_TARGET_DIR=target/no-tpm cargo-clippy clippy -q -p tacitctl -p tacitd --all-targets -- -D warnings
fi
if [ -n "$crates" ]; then
    # shellcheck disable=SC2046
    cargo test --all-features $(printf -- '-p %s ' $crates)
fi
if printf '%s\n' "$changed" | grep -q '^docs/spec/vectors/\|^crates/tacit-core/'; then
    python3 -I docs/spec/vectors/check_composite.py
    python3 -I docs/spec/vectors/check_chain.py
    python3 -I docs/spec/vectors/check_fido.py
fi
# the licence rule covers every crate's tree, so any crate or the lockfile can change it
if [ -n "$crates" ] || printf '%s\n' "$changed" | grep -qx 'Cargo.lock'; then
    python3 tools/check_deps.py
fi
if printf '%s\n' "$crates" | grep -qx 'tacit-core' || printf '%s\n' "$changed" | grep -q '^fuzz/'; then
    cargo-fmt --manifest-path fuzz/Cargo.toml --check
    cargo check --quiet --manifest-path fuzz/Cargo.toml
fi
echo "tested: $(echo ${crates:-none})"
