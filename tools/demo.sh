#!/bin/sh
# the terminal demo, one canned session: make a vault, use it, then open it with only the password and the two printed keys
# usage: sh tools/demo.sh        (takes about 20 s, Argon2id asks for 256 MiB each time a secret is stretched)
# the PIN and password are in the environment so it doesn't stop to ask, the real tool prompts with echo off
set -e
cd "$(dirname "$0")/.."
cargo build -q -p tacitctl
T=target/debug/tacitctl
DIR=$(mktemp -d)/vault
export TACIT_PIN=2468 TACIT_PASSWORD="correct horse battery"

note() { printf '\n\033[2m# %s\033[0m\n' "$*"; }
say() { printf '\n\033[1m$ tacitctl %s\033[0m\n' "$*"; }

say init
$T init "$DIR" --no-confirm-recovery | tee "$DIR.init"
K1=$(sed -n '/Recovery key 1/,/^$/p' "$DIR.init" | tail -n +2 | grep -o '[a-z]\+' | tr '\n' ' ')
K2=$(sed -n '/Recovery key 2/,/^$/p' "$DIR.init" | tail -n +2 | grep -o '[a-z]\+' | tr '\n' ' ')

say add bank
$T add "$DIR" --title bank --username me@example.com --url https://bank.example --password hunter2 \
  --totp "GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ" --notes "branch 12"
say add mail --generate
$T add "$DIR" --title mail --username me --generate
say list
$T list "$DIR"
say get bank
$T get "$DIR" bank
say totp bank
$T totp "$DIR" bank
say edit bank --password hunter3
$T edit "$DIR" bank --password hunter3
say rm mail
$T rm "$DIR" mail

note "a phone joins (password and both paper keys sign the change), then it is stolen and revoked"
say enroll
PHONE="$DIR-phone"
env TACIT_RECOVERY_1="$K1" TACIT_RECOVERY_2="$K2" TACIT_NEW_PIN=1357 $T enroll "$DIR" "$PHONE" | tee "$DIR.enrolled"
ID=$(sed 's/enrolled device \([0-9a-f]\{8\}\).*/\1/' "$DIR.enrolled" | head -1)
TACIT_PIN=1357 $T list "$PHONE"
say revoke
env TACIT_RECOVERY_1="$K1" TACIT_RECOVERY_2="$K2" $T revoke "$DIR" "$ID"
$T list "$DIR" >/dev/null
say commit
env TACIT_RECOVERY_1="$K1" TACIT_RECOVERY_2="$K2" $T commit "$DIR"

note "what is on disk (nothing readable)"
find "$DIR" -type f | sed "s#$DIR/##" | sort | head -12
if grep -rqa -e hunter -e bank -e branch "$DIR"; then echo "plaintext found"; exit 1; fi
echo "no title, password or note in any file"

note "wrong PIN"
TACIT_PIN=0000 $T list "$DIR" || true

note "recover, no device key and no PIN, only the password and the two printed keys"
env -u TACIT_PIN TACIT_RECOVERY_1="$K1" TACIT_RECOVERY_2="$K2" $T recover "$DIR"

note "recover with one key twice"
env -u TACIT_PIN TACIT_RECOVERY_1="$K1" TACIT_RECOVERY_2="$K1" $T recover "$DIR" || true
rm -rf "$(dirname "$DIR")" "$DIR.init" "$DIR.enrolled" "$PHONE"
