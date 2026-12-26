# Roadmap

Each step leaves something usable, and the assumptions the design rests on are tested before anything platform-specific is built on them. See [design.md](design.md) for the design itself.

| Step | What | Why then |
|---|---|---|
| 0 | Written spec of the vault format, slots, recovery split, admin signatures and sync objects | Principle 9: the novel composition gets a spec before code, and it says exactly what the prototypes have to test |
| 1 | Prototypes: hmac-secret/PRF with own salts through `webauthn.dll`; `tacit-uhid` with Firefox and Chromium; Windows' passkey provider plugin API; an Android Credential Manager provider | The spec and the design depend on each of these; if one fails, they change before any platform code that depends on it is written |
| 2 | `tacit-core`, with whatever unlocks it behind a small interface, and Linux `tacitd` on one device with its socket API, `tacitctl` and `tacit-panel` (a desktop window over the socket): index, session and UV keys, TOTP, passwords, and export | The core takes factors as plain bytes and never sees a TPM, a PIN or a security key, so it starts once the parts of the spec it needs are settled, and unlock methods are added as the prototypes come back. Export comes first, so nothing is ever stored that can't get out (principle 4); the API is what frontends build on |
| 3 | Admin signatures, the recovery split, and the setup minimum | Recovery has to exist before anyone keeps real accounts in Tacit |
| 4 | A second device: enrolment, and sync over Syncthing and the local network | Sync works without a relay (principle 12) |
| 5 | Tacit for Android, and passkeys for sites on Linux through `tacit-uhid` | The first real daily use |
| 6 | Windows, `tacit-relay`, the Tacit Key rework, and the trusted-display protocol | The remaining platforms and pieces, once the core works on Linux and Android |
| 7 | Outside review, then 1.0 | Before the "unaudited" warning comes off |
| Later | Hardened mode; a credentialsd provider once its provider interface exists | Optional, or waiting on outside work |

Alongside step 2 there's a [browser demo](https://cloveian.github.io/tacit/) (`tacit-wasm` and `web/`) that runs the real core on made-up data, to show how a login travels between devices. It isn't a web vault, and won't become one (principle 8): its vault only lives in the page and is gone when the tab closes.
