# Tacit

Tacit is an end-to-end encrypted vault for passkeys, TOTP codes and passwords. It syncs between your devices and unlocks with things you already have, like your device's TPM, a PIN or a hardware security key.

> Status: early development, unaudited. Don't trust it with accounts you can't recover another way.

## What it does

Everything in the vault is encrypted on your device before it's saved or synced. Whoever holds the files, whether that's a cloud drive, a relay server or someone who stole your laptop, can tell there are logins, which device wrote them and roughly when, but not what's in them. A file that's been tampered with is ignored, never shown. You open the vault with your device and a PIN, and if every device is lost, your password and two printed recovery keys (24 words each) bring everything back.

## Try it

### In your browser

[cloveian.github.io/tacit](https://cloveian.github.io/tacit/) runs the real core in the page and follows a made-up login from a laptop, through the relay, to a phone, showing the actual value at every step.

### In a terminal

```
cargo run -p tacitctl -- demo
```

A guided run on a throwaway vault, about four minutes, Enter moves on. It makes a vault, saves logins, shows what a thief would get, adds a second device, revokes a stolen phone, tampers with a file, and gets everything back from the password and the paper keys. `--auto` plays it on a timer, `--keep` leaves the vault in `/tmp` afterwards. [docs/how-it-works.md](docs/how-it-works.md) goes through the same steps in words.

### On your desktop, or a VM

The [releases](https://github.com/Cloveian/tacit/releases) have it built for x86_64 Linux: download the release's `install.sh` and run `sh install.sh`. It fetches the rest of the release, and sets up `tacitd`, the virtual security key for passkeys in your browser, `tacitctl` and the panel, and makes a vault. `sh install.sh --uninstall` takes it away again. [docs/linux-setup.md](docs/linux-setup.md) has the details, and how to build it yourself.

### The commands

A vault is a directory. The everyday commands are `init`, `add`, `edit`, `rm`, `list`, `get` and `totp`, and while `tacitd` runs for the vault, all but `init` go through it ([setting it up](docs/linux-setup.md)). `status`, `lock` and `log` ask the running `tacitd` what it has open, drop its keys, and show its request log. `export` writes everything, age-encrypted unless `--plain`, once it has the PIN, the password and both paper keys, and goes through `tacitd` too when it runs. `enroll DIR NEWDIR` adds a device on the same machine, `join DIR` makes a folder synced onto a new computer into that computer's device, `sync DIR OTHER` copies whatever each directory has that the other doesn't (a shared folder does the same job), and `recover` opens a vault with the password and both paper keys. The admin commands, `revoke DIR DEVICE` and `passwd DIR`, plus `checkpoint DIR` and `commit DIR` for the clean-up that follows them, ask for the password and both paper keys, like `enroll` does. `sh tools/demo.sh` runs a scripted session of them.

By default a device's key is a file in the vault directory, protected by the PIN through Argon2, which is only a stand-in. Built with `--features tpm` (needs tpm2-tss) and with `TACIT_TPM=device:/dev/tpmrm0` set when `init`, `enroll` or `join` makes the device, the key is sealed to the TPM instead: the PIN goes only to the TPM, which counts wrong ones and locks out after too many. All three read the TPM's lockout settings and refuse a PIN short enough that every one like it could be tried within 10 years, or one shorter than 12 characters if the TPM has no lockout password (then anyone who reaches it can reset the count). Later commands find the TPM through the same `TACIT_TPM`, or `/dev/tpmrm0` without it. You need read and write access to `/dev/tpmrm0`: `dist/udev/70-tacit-tpm.rules` gives it to whoever is at the seat, or use the `tss` group.

### Building the browser demo

```
sh tools/build-web.sh
python3 -m http.server 8417 -d web
```

It needs the `wasm32-unknown-unknown` Rust target and `wasm-bindgen-cli` at the exact version `crates/tacit-wasm` pins (on Arch, `rust-wasm` and `wasm-bindgen`). `wasm-opt` from binaryen makes the core smaller if it's installed. Then open `localhost:8417`.

## Components

| Component | What it is | Status |
|---|---|---|
| `tacit-core` | The shared Rust core: vault format, unlocking, sync and recovery | Works, unaudited. Sync is copying files for now, there's no relay yet |
| `tacit-wasm` | `tacit-core` built for the browser, used by the demo site in `web/` | Works |
| `tacit-tpm` | Seals a device's key to its TPM behind a PIN, on Linux | Works on swtpm and one firmware TPM, used by `tacitd` and `tacitctl` with `--features tpm` |
| `tacitd` | Desktop daemon for Linux and Windows: the vault, passkeys for sites (a virtual security key on Linux, a passkey provider on Windows), and an NFC bridge for security keys on Linux | Works on Linux, unaudited: the vault, its socket and the virtual key. [Setting it up](docs/linux-setup.md) |
| `tacit-uhid` | A small root-owned Linux helper that only creates the virtual security key, so `tacitd` doesn't need access to `/dev/uhid` | Works |
| `tacit-panel` | The desktop window over `tacitd`'s socket, Qt Quick in Material 3 Expressive: your logins, copying and showing passwords, TOTP codes, adding and editing | Works on Linux, unaudited. Builds against Qt 6.5 or newer |
| `tacitctl` | Command-line client. Everyday commands go through `tacitd` over the same socket API any other frontend can use, admin ceremonies still work on the vault folder directly | Works |
| `tacit-relay` | An optional, self-hostable relay that stores and forwards ciphertext between devices | Planned |
| Tacit for Android | TOTP, a passkey provider, managing your logins | Planned |
| Tacit Key for Wear OS | Turns a watch into a FIDO2 security key over NFC and Bluetooth, based on [WearAuthn](https://github.com/fmeum/WearAuthn) | Works, being reworked |

Three of the step 1 prototypes from the [roadmap](docs/roadmap.md) have run so far, all on Linux: the TPM PIN path, a virtual security key (now `tacit-uhid` and `tacitd`) and a real security key over raw CTAP2. Their scripts and results are in [prototypes/](prototypes/README.md).

## Licence

Tacit is under the [GNU GPL, version 3 or later](LICENSE), with one additional term under section 7(b), set out in [NOTICE](NOTICE): every copy or derivative keeps the attribution "Based on Tacit by Clover", and any version with a user interface shows it with its legal notices.

`tacit-panel` also holds code from others, each kept under its own licence in its own folder: components adapted from end-4's illogical-impulse under the GNU GPL version 3 (`crates/tacit-panel/qml/from-ii`, so a built panel is conveyed under version 3), end-4's rounded-polygon-qmljs shapes under the Apache License 2.0 (`crates/tacit-panel/qml/shapes`), and a subset of Google's Material Symbols Rounded icon font under the Apache License 2.0 (`crates/tacit-panel/fonts`).

So you can use, change and sell it, as long as whatever you distribute stays open source under the same licence and credits Tacit where users can see it.

If you want to ship Tacit, or something built on it, under other terms, for example closed-source, open an issue and we can work something out.

## Credits

Tacit Key for Wear OS started as a fork of [WearAuthn](https://github.com/fmeum/WearAuthn) by Fabian Meumertzheim.
