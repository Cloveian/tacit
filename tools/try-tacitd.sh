#!/bin/sh
# tacitd and its virtual key straight from the repo, nothing installed. tacit-uhid runs as you here, so /dev/uhid has to open for your user already (installed, it runs as root)
# usage: tools/try-tacitd.sh [VAULT_DIR]   (default ~/.local/share/tacit/try, made on the first run)
# TACIT_TPM=device:/dev/tpmrm0 on the first run seals this device's key to the TPM. Ctrl-C stops both
set -e
cd "$(dirname "$0")/.."
vault=${1:-$HOME/.local/share/tacit/try}
run=${XDG_RUNTIME_DIR:?needs XDG_RUNTIME_DIR}/tacit
if [ ! -w /dev/uhid ]; then
    echo "your user can't open /dev/uhid, see docs/linux-setup.md for the root-run tacit-uhid" >&2
    exit 1
fi
features=
if pkg-config --exists tss2-esys 2>/dev/null; then
    features="--features tacitd/tpm,tacitctl/tpm"
fi
# shellcheck disable=SC2086
cargo build --release -p tacitd -p tacitctl -p tacit-uhid $features
bin=$PWD/target/release
if [ ! -d "$vault/local" ]; then
    mkdir -p "$(dirname "$vault")"
    "$bin/tacitctl" init "$vault"
fi
mkdir -p "$run"
chmod 700 "$run"
rm -f "$run/uhid.sock"
"$bin/tacit-uhid" --socket "$run/uhid.sock" &
uhid=$!
trap 'kill $uhid 2>/dev/null' EXIT HUP INT TERM
# tacit-uhid dies here if it cant bind, tacitd would just retry every 5 s
while [ ! -S "$run/uhid.sock" ]; do
    kill -0 $uhid 2>/dev/null || exit 1
    sleep 0.1
done
echo "tacitd is up: in a browser, add a passkey and pick a security key. tacitctl list $vault in another terminal"
TACIT_UHID="$run/uhid.sock" "$bin/tacitd" "$vault"
