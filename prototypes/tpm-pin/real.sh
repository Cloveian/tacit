#!/bin/sh
# the real TPM, nothing that can count against its lockout: reads the DA settings, then seals and unseals once with the right PIN through a salted session
# needs read/write on /dev/tpmrm0 (the tss group, or a setfacl for the user)
set -eu
W=$(mktemp -d)
trap 'tpm2_flushcontext -t 2>/dev/null; rm -rf "$W"' EXIT
cd "$W"
tpm2_getcap properties-fixed | grep -A2 MANUFACTURER | grep value
tpm2_getcap properties-variable | grep -E 'lockoutAuthSet|inLockout|LOCKOUT_COUNTER|MAX_AUTH_FAIL|LOCKOUT_INTERVAL|LOCKOUT_RECOVERY'
printf 'real-tpm-test' > secret
ms() { echo $(( ($(date +%s%N) - $1) / 1000000 )); }
s=$(date +%s%N)
tpm2_createprimary -Q -C o -g sha256 -G ecc256 -c prim.ctx
tpm2_create -Q -C prim.ctx -i secret -p 8642 -a "fixedtpm|fixedparent|userwithauth" -u s.pub -r s.priv
tpm2_load -Q -C prim.ctx -u s.pub -r s.priv -c s.ctx
echo "primary, seal and load: $(ms "$s") ms"
s=$(date +%s%N)
tpm2_startauthsession -Q --hmac-session -c prim.ctx -S ss.ctx
tpm2_unseal -c s.ctx -p session:ss.ctx+8642 | cmp - secret
echo "salted session and unseal with the right PIN: $(ms "$s") ms"
tpm2_flushcontext ss.ctx
# systemd's SRK as the salt key, instead of a fresh primary
tpm2_startauthsession -Q --hmac-session -c 0x81000001 -S srk.ctx
tpm2_unseal -c s.ctx -p session:srk.ctx+8642 | cmp - secret
echo "the same, salted to systemd's SRK at 0x81000001: unsealed"
tpm2_flushcontext srk.ctx
tpm2_getcap properties-variable | grep LOCKOUT_COUNTER
