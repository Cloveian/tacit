# Tacit

Tacit is an end-to-end encrypted vault for passkeys, TOTP and passwords. It syncs between your devices and unlocks with what you already have, like a TPM, a PIN or a hardware security key.

> Status: early development, unaudited. Do not trust it with accounts you can't recover another way.

## Components

| Component | What it is | Status |
|---|---|---|
| `tacit-core` | Shared Rust core: vault format, unlock policies, sync | Planned |
| `tacitd` | Desktop daemon for Linux and Windows: vault, passkeys for sites (a virtual security key on Linux, a passkey provider on Windows), NFC bridge for security keys on Linux | Planned |
| `tacit-uhid` | Small root-owned Linux helper that creates only the virtual security key, so `tacitd` doesn't need access to `/dev/uhid` | Planned |
| `tacitctl` | Command-line client for everything `tacitd` does, over the same documented socket API any frontend (a Quickshell panel, a GUI) can use | Planned |
| `tacit-relay` | Optional, self-hostable relay that stores and forwards ciphertext between devices | Planned |
| Tacit for Android | TOTP, passkey provider, credential management | Planned |
| Tacit Key for Wear OS | Turns a watch into a FIDO2 security key over NFC and Bluetooth, based on [WearAuthn](https://github.com/fmeum/WearAuthn) | Working, being reworked |

## Licence

Tacit is under the [GNU GPL, version 3 or later](LICENSE), with one additional term under section 7(b), set out in [NOTICE](NOTICE): every copy or derivative keeps the attribution "Based on Tacit by Clover", and any version with a user interface shows it with its legal notices.

In plain terms, you can use, change and sell it. Whatever you distribute stays open source under the same licence and credits Tacit where users can see it.

If you want to ship Tacit, or something built on it, under other terms, for example closed-source, open an issue and we can work something out.

## Credits

Tacit Key for Wear OS started as a fork of [WearAuthn](https://github.com/fmeum/WearAuthn) by Fabian Meumertzheim.
