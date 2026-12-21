# Prototypes

Step 1 of the [roadmap](../docs/roadmap.md): throwaway code that checks an assumption before the design leans on it. Nothing here becomes `tacit-core` or `tacitd`. Each folder has its scripts, and the results are below with the date they were run.

## TPM PIN path on Linux (`tpm-pin/`), 2026-12-20

Tried on swtpm 0.10.2 (so the lockout could be tripped freely) and, for the harmless parts only, on an AMD firmware TPM. tpm2-tools 5.8, tpm2-tss 4.2.

- `lockout.sh`: a sealed object with the PIN as its `authValue` and no `noDA` counts every wrong PIN. At the maximum the TPM refuses even the right PIN until one try comes back after the recovery interval. A right PIN doesn't lower the count, only time does. With an empty lockout authorisation anyone who can reach the TPM clears the count with no password, once it's set that needs the password, and a wrong one blocks clearing for the lockout recovery time. A `noDA` object counts nothing.
- `wire.sh`: what a bus sniffer gets. `tpm2_unseal -p <PIN>` doesn't send the PIN, it starts an unsalted HMAC session, but that HMAC is keyed with the PIN alone, so `crack.py` gets a 4-digit PIN back from the recording in well under a second, with no TPM and nothing counted. The unsealed secret also crosses in the clear. Through a session salted and bound to a primary key with encryption both ways, neither the PIN nor the secret can be found in the recording, and a wrong PIN through it is still counted.
- `real.sh` on the firmware TPM: 32 tries, then one back every 2 hours, 24 hours after a wrong lockout password. Lockout authorisation was already set on this machine, by whom isn't known (todo). Reading these needs only access to the TPM. A primary, a seal and a load took about 0.8 s through the command line tools, a salted session and an unseal about 0.6 s. Both a fresh primary and systemd's SRK (`0x81000001`) work as the salt key.
- With those numbers a guesser gets 32 + 4,380 PINs in the first year, so 4 digits are all tried in about 2.3 years and 6 digits in about 228.
- `/dev/tpmrm0` is `root:tss`, mode 0660, and nothing gives it to the logged-in user (no `uaccess` rule), so a `tacitd` running as you needs the `tss` group or a rule of its own.

Not tried: the same on Windows (TBS, whether a normal process can make DA-protected objects, whether Hello and BitLocker share the counter). The calls from Rust are in `crates/tacit-tpm`, with the same checks as tests on swtpm (the bus one through a TCP relay, since `tss-esapi` can't load the pcap tcti).

## A virtual security key on Linux (`uhid/`), 2026-12-20

`vkey.py` creates a FIDO HID device on `/dev/uhid` and answers CTAPHID and CTAP2 (GetInfo, MakeCredential, GetAssertion, ES256, "none" attestation). User presence is granted on the spot, credentials stay in memory.

- systemd's `fido_id` recognises the device from its report descriptor and `uaccess` gives its hidraw node to the logged-in user, the same as a real key: no setup for browsers or libfido2.
- `fido2-token -I` reads its info. `client.py` (python-fido2's CTAP2 layer) registers a discoverable credential, signs in with an allow list and without one, and the signatures check. An unknown site gets `NO_CREDENTIALS`.
- Chromium (headless, through `drive.py` and chromedriver) finds the key and first sends a MakeCredential for the relying party `.dummy`, its "touch the key you want to use" request. Then it waits on its own dialog, which can't be clicked in headless mode.
- By hand in Firefox on 2026-12-21, `page.html` on `localhost` registers a discoverable credential (reported as cross-platform over USB) and signs in with it through an allow list, and after a reload with an empty one, the usual passkey sign-in, where the key finds the passkey itself and returns its user handle.
- Chromium refuses the same key with "Your device can't be used with this site, localhost may require a newer or different kind of device": it won't make a discoverable credential on a security key that reports no user verification (no `uv` and no `clientPin` in getInfo). With `vkey.py --uv`, which reports built-in verification and sets the UV flag whenever asked without checking anything, Chromium registers, signs in with an allow list, and after a reload signs in with an empty one through its "Use a saved passkey" picker (showing the user name and "USB security key").
- What each browser sent (vkey.py's log, the page asking with UV `discouraged`): Firefox sends no `.dummy` request, and before a sign-in with an allow list it sends a silent GetAssertion (`up: false`) to see whether the key holds a listed credential, then the real one. Chromium with `--uv` sends no `.dummy` and asks for UV when making the discoverable credential and on both sign-ins with an empty allow list, not on the one with an allow list. Without `--uv` it sends `.dummy`, gets a touch, and only then says the key can't be used.
- `/dev/uhid` was open to the user on this machine only because a game streaming app's udev rule (Sunshine) opens it to the `input` group and tags it `uaccess`, so whoever is logged in gets it too. That's the access design.md keeps from your user by putting it behind `tacit-uhid`.

To try it in a browser (needs read and write on `/dev/uhid`): run `python3 prototypes/uhid/vkey.py` in one terminal and `python3 -m http.server 8418 -b localhost -d prototypes/uhid` in another, open `http://localhost:8418/page.html` in Firefox or Chromium (the page leaves the relying party to its host, and an IP address like `127.0.0.1` can't be one), press Register, then Sign in (Chromium needs `vkey.py --uv`). `vkey.py` prints each request it answers, and Ctrl-C removes the device.
