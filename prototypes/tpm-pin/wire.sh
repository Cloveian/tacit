#!/bin/sh
# what a bus sniffer gets when a PIN unseals, with and without a salted session. swtpm, captured with the tpm2-tss pcap tcti
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d)
trap 'kill $SW 2>/dev/null; rm -rf "$W"' EXIT
swtpm socket --tpm2 --tpmstate dir="$W" --server type=tcp,port=23220 --ctrl type=tcp,port=23221 --flags not-need-init,startup-clear &
SW=$!
sleep 0.5
SWT=swtpm:host=127.0.0.1,port=23220
export TPM2TOOLS_TCTI=$SWT
cd "$W"
# no resource manager on swtpm
fl() { tpm2_flushcontext -t >/dev/null 2>&1; tpm2_flushcontext -l >/dev/null 2>&1; }
sniff() { python3 -I "$HERE/look.py" "$1"; python3 -I "$HERE/crack.py" "$1"; }

printf 'unsealable-secret-%s' "$(head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n')" > secret
tpm2_createprimary -Q -C o -g sha256 -G ecc256 -c prim.ctx; fl
tpm2_create -Q -C prim.ctx -i secret -p 2468 -a "fixedtpm|fixedparent|userwithauth" -u seal.pub -r seal.priv; fl

echo "== tpm2_unseal -p 2468 (tpm2-tools starts an unsalted, unbound HMAC session for it)"
tpm2_load -Q -C prim.ctx -u seal.pub -r seal.priv -c seal.ctx; fl
TCTI_PCAP_FILE=plain.pcap TPM2TOOLS_TCTI="pcap:$SWT" tpm2_unseal -c seal.ctx -p 2468 | cmp -s - secret && echo "  unsealed"; fl
sniff plain.pcap

echo "== HMAC session salted and bound to the primary, encrypt + decrypt on"
tpm2_load -Q -C prim.ctx -u seal.pub -r seal.priv -c seal.ctx; fl
TCTI_PCAP_FILE=salted.pcap TPM2TOOLS_TCTI="pcap:$SWT" tpm2_startauthsession -Q --hmac-session -c prim.ctx -S s.ctx; fl
tpm2_sessionconfig s.ctx | sed 's/^/  /'
TCTI_PCAP_FILE=salted.pcap TPM2TOOLS_TCTI="pcap:$SWT" tpm2_unseal -c seal.ctx -p session:s.ctx+2468 | cmp -s - secret && echo "  unsealed"
tpm2_flushcontext s.ctx 2>/dev/null; fl
sniff salted.pcap

echo "== a wrong PIN through the salted session still counts"
tpm2_load -Q -C prim.ctx -u seal.pub -r seal.priv -c seal.ctx; fl
tpm2_startauthsession -Q --hmac-session -c prim.ctx -S s.ctx; fl
tpm2_unseal -c seal.ctx -p session:s.ctx+1111 >/dev/null 2>err; grep -o 'tpm:[^ ]*.*' err | head -1 | sed 's/^/  /'
tpm2_getcap properties-variable | grep LOCKOUT_COUNTER | sed 's/^/  /'
