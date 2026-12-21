#!/bin/sh
# the dictionary-attack lockout on a PIN-sealed object, on swtpm so it can be tripped freely
set -u
W=$(mktemp -d)
trap 'kill $SW 2>/dev/null; rm -rf "$W"' EXIT
swtpm socket --tpm2 --tpmstate dir="$W" --server type=tcp,port=23210 --ctrl type=tcp,port=23211 --flags not-need-init,startup-clear &
SW=$!
sleep 0.5
export TPM2TOOLS_TCTI=swtpm:host=127.0.0.1,port=23210
cd "$W"
say() { printf '\n== %s\n' "$*"; }
# swtpm has no resource manager, so every tool's leftovers get flushed or the object slots fill up
fl() { tpm2_flushcontext -t >/dev/null 2>&1; tpm2_flushcontext -l >/dev/null 2>&1; }
t() { "$@"; r=$?; fl; return $r; }
counter() { tpm2_getcap properties-variable | grep -E 'LOCKOUT_COUNTER|inLockout' | tr -s ' ' | tr '\n' ' '; echo; }

say "fresh swtpm"
tpm2_getcap properties-variable | grep -E 'lockoutAuthSet|MAX_AUTH_FAIL|LOCKOUT_INTERVAL|LOCKOUT_RECOVERY'
tpm2_dictionarylockout -s -n 4 -t 5 -l 10 && echo "max-tries 4, one try back every 5 s, lockout auth retry 10 s"

say "seal a secret with PIN 2468 as authValue, no noDA"
head -c 32 /dev/urandom > secret
t tpm2_createprimary -Q -C o -g sha256 -G ecc256 -c prim.ctx
t tpm2_create -Q -C prim.ctx -i secret -p 2468 -a "fixedtpm|fixedparent|userwithauth" -u seal.pub -r seal.priv
t tpm2_load -Q -C prim.ctx -u seal.pub -r seal.priv -c seal.ctx
t tpm2_readpublic -c seal.ctx | grep -A1 attributes
t tpm2_unseal -c seal.ctx -p 2468 | cmp - secret && echo "right PIN unseals"

say "wrong PINs"
for i in 1 2 3 4 5; do
  printf 'try %s: ' $i; t tpm2_unseal -c seal.ctx -p 1111 >/dev/null 2>err; grep -o 'TPM_RC_[A-Z_]*\|0x[0-9a-fA-F]*' err | head -2 | tr '\n' ' '; counter
done
printf 'right PIN while locked: '; t tpm2_unseal -c seal.ctx -p 2468 >/dev/null 2>err && echo opened || grep -o 'lockout\|TPM_RC_[A-Z_]*' err | head -1
sleep 6
printf 'after 6 s: '; counter
t tpm2_unseal -c seal.ctx -p 2468 | cmp - secret && echo "right PIN unseals again (a right PIN doesn't reset the counter: $(counter))"

say "empty lockout auth: anyone with TPM access clears the counter"
for i in 1 2; do t tpm2_unseal -c seal.ctx -p 1111 >/dev/null 2>&1; done; counter
tpm2_dictionarylockout -c && printf 'cleared with no auth: ' && counter

say "set a lockout auth"
tpm2_changeauth -c lockout lockpass
tpm2_getcap properties-variable | grep lockoutAuthSet
for i in 1 2; do t tpm2_unseal -c seal.ctx -p 1111 >/dev/null 2>&1; done; counter
tpm2_dictionarylockout -c 2>/dev/null && echo "cleared?!" || echo "clear with no auth refused"
tpm2_dictionarylockout -c -p wrong 2>/dev/null && echo "cleared?!" || echo "clear with a wrong lockout auth refused"
tpm2_dictionarylockout -c -p lockpass 2>/dev/null && echo "right lockout auth cleared right after a wrong one" || echo "right lockout auth refused right after a wrong one (lockout recovery)"
sleep 11
tpm2_dictionarylockout -c -p lockpass && printf 'right lockout auth after 11 s clears: ' && counter

say "noDA object for contrast"
t tpm2_create -Q -C prim.ctx -i secret -p 2468 -a "fixedtpm|fixedparent|userwithauth|noda" -u noda.pub -r noda.priv
t tpm2_load -Q -C prim.ctx -u noda.pub -r noda.priv -c noda.ctx
for i in 1 2 3 4 5 6; do t tpm2_unseal -c noda.ctx -p 1111 >/dev/null 2>&1; done
printf 'six wrong PINs on a noDA object: '; counter
