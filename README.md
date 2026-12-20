# Tacit

Tacit is an end-to-end encrypted vault for passkeys, TOTP and passwords. It syncs between your devices and unlocks with what you already have, like a TPM, a PIN or a hardware security key.

> Status: early development, unaudited. Do not trust it with accounts you can't recover another way.

## What it is, in a minute

Your logins, 2FA codes and passkeys are encrypted on your own device before they are saved or synced. Whoever holds the files (a thief, a cloud drive, a relay server) sees noise: no titles, no usernames, no sites. Change one byte of a file and the vault refuses it. You open it with the device and a PIN, and if every device is lost, with a password and two paper recovery keys (24 words each).

## Try it

```
cargo run -p tacitctl -- demo
```

A guided four-minute run of the real code on a throwaway vault (Enter moves on): make a vault, save logins, look at what a thief would get, use a 2FA code, add a second device and change one password on both while apart, have the phone stolen and revoked, tamper with a file, lose the device, and get everything back from the password and the paper keys. `--auto` runs it on a timer for recording, `--keep` leaves the vault in `/tmp` to poke at. `tools/demo.sh` is the same story as a script of plain `tacitctl` commands.

[docs/how-it-works.md](docs/how-it-works.md) goes through the same acts in plain words, one at a time.

Or see it as a flow chart: type a test login and follow it from a laptop, through the relay, to a phone, with the real value at every step computed by the core running in your browser (needs the wasm32 target and `wasm-bindgen`, `rust-wasm wasm-bindgen` on Arch):

```
sh tools/build-web.sh
python3 -m http.server 8417 -d web
```

Under the demo the same pieces are plain commands, and `sh tools/demo.sh` runs a scripted session of them. A vault is a directory. `init`, `add`, `edit`, `rm`, `list`, `get`, `totp` and `export` are the everyday ones. `enroll DIR NEWDIR` adds a device, `sync DIR OTHER` copies what one directory has that the other lacks (a shared folder does the same job), and `recover` opens a vault from the password and both paper keys. `revoke DIR DEVICE`, `passwd DIR`, `checkpoint DIR` and `commit DIR` are the admin ones, and each asks for the password and both paper keys (so does `enroll`).

## Components

| Component | What it is | Status |
|---|---|---|
| `tacit-core` | Shared Rust core: vault format, unlock policies, sync | Working, unaudited (format, merge rules, recovery, TOTP, a second device, revocation, checkpoints; sync here is copying files, no relay yet) |
| `tacit-wasm` | `tacit-core` compiled for the browser, for the flow chart page in `web/` | Working (create a vault, save a login, what the relay sees, add a phone, open it there, TOTP) |
| `tacitd` | Desktop daemon for Linux and Windows: vault, passkeys for sites (a virtual security key on Linux, a passkey provider on Windows), NFC bridge for security keys on Linux | Planned |
| `tacit-uhid` | Small root-owned Linux helper that creates only the virtual security key, so `tacitd` doesn't need access to `/dev/uhid` | Planned |
| `tacitctl` | Command-line client for everything `tacitd` does, over the same documented socket API any frontend (a Quickshell panel, a GUI) can use | Terminal demo works (two devices, revoke and commit, vault in a directory, no daemon yet) |
| `tacit-relay` | Optional, self-hostable relay that stores and forwards ciphertext between devices | Planned |
| Tacit for Android | TOTP, passkey provider, credential management | Planned |
| Tacit Key for Wear OS | Turns a watch into a FIDO2 security key over NFC and Bluetooth, based on [WearAuthn](https://github.com/fmeum/WearAuthn) | Working, being reworked |

## Licence

Tacit is under the [GNU GPL, version 3 or later](LICENSE), with one additional term under section 7(b), set out in [NOTICE](NOTICE): every copy or derivative keeps the attribution "Based on Tacit by Clover", and any version with a user interface shows it with its legal notices.

In plain terms, you can use, change and sell it. Whatever you distribute stays open source under the same licence and credits Tacit where users can see it.

If you want to ship Tacit, or something built on it, under other terms, for example closed-source, open an issue and we can work something out.

## Credits

Tacit Key for Wear OS started as a fork of [WearAuthn](https://github.com/fmeum/WearAuthn) by Fabian Meumertzheim.
