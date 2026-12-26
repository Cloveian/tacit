# `tacitd` on Linux: the session, the socket API and the virtual security key

Draft, the first piece of part 3 (platform bindings). It covers `tacitd` on one Linux device, the `tacit-uhid` helper and what the virtual key answers browsers. [design.md](../design.md) says why, and the prototypes in `prototypes/uhid` and `prototypes/seckey` are what this rests on. The vault folder, its objects and how they merge are [part 2](vault-format-2.md).

Anything not settled says (todo). What this version leaves out is listed at the end.

## Processes

- `tacitd` runs as you, one per user on one vault folder, and owns the folder while it runs. Its socket and its `tacit-uhid` connection are per user, so a second `tacitd` refuses to start while one answers on the socket. It takes an exclusive `flock` on `local/lock` and keeps it until it exits. `tacitctl` commands that open the folder themselves take the same lock and refuse while `tacitd` holds it, since two writers would reuse the device counter. The commands that go through the socket are listed under Socket API.
- `tacit-uhid` runs as root, one instance per user (`tacit-uhid@<user>`). It holds `/dev/uhid` and nothing else, and never reads CTAP.
- The first call `tacitd` makes is `prctl(PR_SET_DUMPABLE, 0)` (design.md, Memory).

## Session

`tacitd` starts with no content key open, then opens the index from its index slot. `status` says `locked` while the index isn't open, so a device with an index slot is unlocked from the start.

- Unlock is the device's PIN, asked through the prompt below, which opens the device's slot as `tacitctl` does: the index, session and UV keys, and the device's entry-signing key. The UV key is wiped at once unless the request that asked for the PIN uses it.
- The index key opens at start from the device's own `device` slot, which needs no PIN (design.md, Keys and slots), and stays open until `tacitd` stops. Its private key is `local/index.tpm`, sealed to the TPM with no PIN and `noDA` so a lockout from wrong PINs doesn't close it, or `local/index.key` next to a device key kept in a file. Its X25519 key is HKDF-SHA256 of that 32-byte secret with the info `tacit device index slot`, a device-local derivation like the stand-in's (part 3's platform bindings will settle those labels, todo). `init`, `enroll` and `join` make it. A device made before index slots has none, and its index opens with the first PIN instead.
- The session key and the entry-signing key are dropped together after 5 minutes without a request that used them, or 1 hour after the unlock, whichever comes first. Those are design.md's defaults, and setting them isn't in this version (todo). A later request that needs them asks for the PIN again.
- The UV key is only ever open for the one request that asked for a fresh PIN, and wiped when that request has its answer.
- A fresh factor is the PIN again. It opens the slot again, so it also counts as an unlock and restarts both session timeouts.
- A synced file is read without following a link, without waiting on a fifo, and never past 1 MiB, the most an object can be, so a carrier can't plant a link to an endless file, a fifo or a huge one to wedge every request. `local/` is made private (`0700`) on every open, since the request log and the counters are no one else's to read. One that belongs to another user is refused, and on a filesystem with no modes (FAT) it's only a warning.
- Before each request `tacitd` reads the folder again with the keys it holds, so what Syncthing brought in since is there. A request that has the signing key (the session is open, or it asked for the PIN) then does what `tacitctl` does on every open: the floor, re-sealing into an open checkpoint, its summary. One with only the index reads and signs nothing.

A lock or sleep also closes the prompt that is up, and any that would open before `tacitd` has dropped the keys for it, so a click prompt can't be answered after the lock with the old session. Its request ends as a no. The session key and the signing key are also dropped when the screen locks or the machine goes to sleep or hibernates (design.md, Invariants; the UV key is never held between requests anyway). `tacitd` reads logind's signals through `gdbus monitor --system --dest org.freedesktop.login1`, since watching the system bus with `busctl` or `dbus-monitor` needs root. A `Lock` from any session, a `LockedHint` turning true on any session, and `PrepareForSleep(true)` all count, so a lock is never missed by picking the wrong session, at the cost of a PIN, and a closed prompt, after another session on the machine locks. When `gdbus` can't start, or stops, the keys are dropped every time it is tried again (every 5 seconds), so without it anything that would only need a click asks for the PIN. The index key stays, as design.md's Keys table has it open whenever the device runs.

## Prompts

`tacitd` asks through `pinentry`, the Assuan program GnuPG uses: the one on `PATH`, or `TACIT_PINENTRY`. Each prompt sets a title (`Tacit`), a description naming the request and, for a site, the relying party ID from the request (never from the index, design.md's Invariants), and then `GETPIN` for a PIN or `CONFIRM` for a click. Cancel, closing the window or a pinentry that fails all count as no.

`pinentry` is on every desktop that has GnuPG, in the desktop's own toolkit, it grabs the keyboard on X11 where it can, and `tacitd` needs no GUI library. A window of its own would need a toolkit in a daemon that holds keys. Waiting for a frontend would leave a sign-in hanging when none is running, which design.md's Frontends section rules out. None of them is a trusted path, and design.md's malware row already says what that means.

| Request | Nothing open | Index open, session dropped | Session open |
|---|---|---|---|
| List, a silent check | PIN | Nothing | Nothing |
| A password, TOTP code, write or delete | PIN | PIN | Click |
| A sign-in where no candidate is marked UV and the browser doesn't ask UV | PIN | PIN | Click |
| A sign-in where any candidate is marked UV or the browser asks UV, making a passkey | PIN | PIN | PIN |
| An export, once the password and both recovery keys open the recovery slot | PIN | PIN | PIN |

A socket request names in its prompt the item it resolved from the index (its title and user name) and the program that asked (its name from `/proc`, a hint), never just what was typed, and an `edit` lists the fields it changes. A site's name and a user name in a prompt lose their control characters and bidi overrides, and a site's user name and display name are cut to 64 bytes when a passkey is made, as CTAP allows. Nothing open is only a device with no index slot, or one whose index slot didn't open. A PIN prompt is also the click. Every candidate of a sign-in is signed under one prompt, so one passkey marked UV among them makes it a PIN. A wrong PIN is asked again up to three times per request, then the request ends (`ERR_OTHER`, `0x7F`, to a browser), and each try is counted by the TPM (design.md, TPM lockout policy) or, for the demo stand-in that keeps the device key in a file, only slowed by Argon2id.

## Socket API

`$XDG_RUNTIME_DIR/tacit/tacitd.sock`, in a directory made with mode `0700`. A client whose `SO_PEERCRED` user isn't the one `tacitd` runs as is closed straight away. `tacitctl` checks the other way too, and won't send anything to a socket whose `SO_PEERCRED` user isn't you.

Each message is a 4-byte big-endian length, then that many bytes of CBOR (part 1's encoding): a request map, then the reply map. A connection can carry several in turn. A message over 1 MiB closes the connection. A reply that won't fit in one (an `export` or `list` of a big vault) comes in parts cut from its `items`: each part `{ "ok": true, "items": [...], "more": true }`, the last one the rest of the reply with `"more": false`, and the client puts `items` back together in order. A reply that still won't fit (no `items`, or one item near 1 MiB) is answered with an `"err"` instead. A client stops reading a reply past 64 MiB.

```
request = { "op": text, ... }
reply   = { "ok": true, ... } | { "ok": false, "err": text }
```

| `op` | Takes | Gives | Needs |
|---|---|---|---|
| `status` | | `locked` bool, `vault` and `device` IDs, `session_left` seconds or null, `paused` bool | Nothing |
| `lock` | | | Nothing, drops every key. The index slot opens the index again on the next list or sign-in |
| `log` | | `lines`: the last 200 of the request log, each `{ time, request, client, outcome, detail }`, `detail` null when its index key isn't held | Nothing |
| `list` | | `items`: `[ { "id", "kind": "login" \| "passkey", "title", "username" } ]`, a passkey's title being its `rp` | Index |
| `get` | `name` | `fields`: `{ f: text }` of one item, only the fields part 2 gives its kind (so not a passkey's `key`, or a field only a newer version knows), one value per field; `conflicts`: the names of fields with concurrent values | Session, click |
| `totp` | `name` | `code`, `left` seconds | Session, click |
| `add` | `fields`: `{ f: text }` | `id` | Session, click |
| `edit` | `name`, `fields` | | Session, click |
| `rm` | `name` | | Session, click |
| `export` | `password` text, `printed`: the two recovery keys as 32 bytes each | `vault` ID, `items`: `[ { "id", "fields": [[name, bytes]], "conflicts", "delete_vs_edit", "unreadable", "reused": [[name, device]] } ]`, every value of every field, a passkey's `key` included | The password and both keys open the recovery slot, then a fresh PIN |
| `pause` | | | Nothing. The folder is an admin command's for as long as this connection stays open, see below |

`name` is an item's ID, an ID prefix of at least 4 hex digits, or a title (ASCII case ignored), and has to match exactly one item. Byte fields (a passkey's `cred` and `user`) are given as lowercase hex. `add` and `edit` take login fields only (part 2, What an entry holds). Passkeys are only made through the virtual key.

`export` is the admin action of `tacitctl export` (Not in this version, below), and `tacitctl` sends it when `tacitd` serves the folder. The password and recovery keys come from `tacitctl`'s terminal, since a prompt can't comfartably take 48 words, and are checked against the recovery slot before anything is asked, so a program without them can't make a prompt appear. Then comes the PIN even with the session open, never a click (todo, design.md's Export has it confirmed on the trusted *dih*splay, which the socket will carry), and `tacitctl` writes the CXF file and encrypts it as it does on the folder directly. Enrolment, revocation and every other admin ceremony aren't on the socket in this version. `tacitctl` does them on the folder directly, and when `tacitd` serves it, asks it to `pause` once every secret the command needs is typed and its arguments are checked: `tacitd` logs the pause, drops every key and lets go of the folder's lock, answers every other request (but `status`) and every browser with an error, and refuses a second pause (`tacitctl` asks again for up to 10 s, since the command before it can still be handing the folder back). Anything more on the pausing connection is refused too. When that connection closes, because the command is done or died, `tacitd` takes the lock back (waiting up to 10 s for the command to let go of it, and exiting if it can't) and opens the index from its slot again, since the command may have changed the epoch. No prompt asks before a pause: the command itself asks for the password and both recovery keys, and a program running as you could stop `tacitd` outright anyway.

## Request log

Every socket request but `status` and `log`, and every MakeCredential, GetAssertion and Reset from the browsers, gets a line in `local/log` (GetInfo and GetNextAssertion don't, the first says nothing and the second rides on its GetAssertion's line): `time request client outcome epoch detail`, the time in unix seconds. `request` is the socket op, or `make`, `sign-in`, `silent` or `reset` from the browsers. `client` is `virtual-key` for the browsers, or the name the other end of the socket gives itself in `/proc/<pid>/comm`, which a program can set to anything, so it's a hint. `outcome` is `ok`, `no`, `cancelled`, `none` (no passkey for the site), `excluded`, `limited` (the rate limit below) or `error`. `detail` is the site (and the user name, for a new passkey) or the item, sealed under the index key of the newest epoch held (`request log` label, part 1, with the rest of the line in the AAD, so a detail can't be moved to another line and a line edited around one stops opening it), as hex, or `-` with epoch 0 when no index key was open. Nothing is padded, so the hex still gives the detail's length away. A detail is cut to 256 characters and loses its control characters first, so one line can't be made to fill the file or the `log` reply. The file keeps the last 1000 lines, trimmed back to them once it reaches 1200, so it never grows past that.

Prompts are rate-limited: at most 20 in any minute from the browsers, and 20 from programs on the socket, each budget on its own so a web page can't use up the socket's. A request counts when a prompt is about to open (a PIN or a click, `.dummy`'s touch and the PIN for a closed index included), so one that ends without a prompt (no passkey for the site, a silent check) doesn't, and one over the limit is refused before the prompt and logged as `limited`. An `export` also counts once before its password check, since each try is an Argon2 run that holds up every other request. 20 is probably enough for a person, but not sure (todo). A program running as you can talk to the virtual key as directly as to the socket, which is why the browsers have a budget at all.

The log is a record, not a defence: a program running as you can push the last 1000 lines out by sending requests that aren't limited (`list`, `lock`), and design.md's malware row already gives it that much. What it can't do is make a line say something else, since the AAD binds each detail to its line.

## The uhid relay

`tacit-uhid@<user>` listens on `/run/tacit-uhid/<user>.sock`, owned by that user with mode `0600`, and takes one connection at a time. On a connection it creates the device, and when the connection closes it destroys it, so the key is there only while that user's `tacitd` is.

- Another user at the same seat (fast user switching, a guest session) gets the virtual key's hidraw node too while theirs is the active session, since systemd hands any FIDO device to whoever is at the seat (`fido_id`, then `uaccess`). They could ask its silent checks and read its reports, and prompt you as one of your sites. Until the helper takes that node for its user alone (todo), the virtual key is for a machine one person logs in to. The same goes for the TPM rule.
- The device: `UHID_CREATE2` with bus USB, the FIDO report descriptor below, name `Tacit`, vendor `0x1209` and product `0x7ac1` (the prototype's, not allocated, todo: a pid.codes product ID).
- Between the helper and `tacitd`, every message is one 64-byte HID report, both ways, with nothing around it. An output report of 65 bytes from the kernel has its leading report number (0) dropped.
- The helper never looks inside a report.

The descriptor is the FIDO usage page `0xF1D0` with 64-byte input and output reports and no report IDs, which systemd's `fido_id` recognises, so the device is tagged as a security key and handed to the user at the seat:

```
06 d0 f1 09 01 a1 01 09 20 15 00 26 ff 00 75 08 95 40 81 02 09 21 15 00 26 ff 00 75 08 95 40 91 02 c0
```

## The virtual key

### CTAPHID

FIDO CTAP 2.1, section 11.2, as a full-speed USB key with 64-byte reports.

- `INIT` on the broadcast channel gives a new random channel, on a channel it resyncs it. Capabilities: `WINK` and `CBOR`, with `NMSG` (no U2F).
- `PING` echoes, `WINK` answers empty, `CBOR` carries CTAP2, `CANCEL` cancels the open request on that channel.
- `MSG` (U2F) answers `ERROR` `INVALID_CMD`.
- While one channel's request is open, any other message but `INIT` and `CANCEL` gets `ERROR` `CHANNEL_BUSY`, on that channel too.
- While a request is open, a `KEEPALIVE` goes out every 100 ms: status 2 (waiting for the user) while its prompt is up, status 1 (processing) otherwise, also while it waits behind a socket request's prompt. A `CANCEL` on that channel closes the prompt and the request answers `KEEPALIVE_CANCEL` (`0x2D`). An `INIT` on that channel drops the request and its answer. A link to `tacit-uhid` that goes closes the prompt too.
- A message that isn't whole 500 ms after its init packet is dropped and its channel gets `ERROR` `MSG_TIMEOUT`, so other channels aren't kept `BUSY`.

### authenticatorGetInfo

```
{ 1: ["FIDO_2_0"], 3: 16 zero bytes, 4: { "rk": true, "up": true, "uv": true, "plat": false },
  5: 1200, 9: ["usb"], 10: [ { "type": "public-key", "alg": -7 } ] }
```

Built-in UV is advertised because Chromium refuses a key without it (design.md, Passkeys for sites on Linux). The AAGUID is all zeros until Tacit has its own (design.md, Passkey flags; todo).

### authenticatorMakeCredential

1. No ES256 in `pubKeyCredParams`: `UNSUPPORTED_ALGORITHM` (`0x26`).
2. A `pinUvAuthParam` of zero length (a probe for a PIN): `PIN_NOT_SET` (`0x35`).
3. Relying party `.dummy` (Chromium wanting a touch): a click prompt, then an answer for a key pair made on the spot and thrown away, with nothing written. Its flags are UP and AT only, since no PIN was asked, and its credential ID is 16 zero bytes.
4. A credential in `excludeList` that the index has for this relying party: a click prompt, then `CREDENTIAL_EXCLUDED` (`0x19`). With the index not open, the PIN comes first, then the check.
5. Otherwise a PIN prompt (a new passkey is marked UV, and sealing its key needs the UV key), then a new entry with the passkey fields, signed and written to the folder before the answer goes out.

The answer has `fmt` `none`, an empty `attStmt`, and authenticator data with UP, UV, BE and AT set, BS as below, counter 0 and the attested credential: the zero AAGUID, the 16-byte credential ID and the COSE ES256 public key `{1: 2, 3: -7, -1: 1, -2: x, -3: y}`.

BS is set when the current table seals the kind the passkey's `key` sits under to a slot that isn't this device's: another device's, or the recovery slot (design.md, Passkey flags). At default settings that is always, since the recovery slot holds every kind, so a new passkey answers `0x5D`.

Extensions are ignored and none are advertised (todo: `credProtect`, `hmac-secret` and the PRF behind it).

### authenticatorGetAssertion

The candidates are the vault's passkeys whose `rp` is the request's relying party ID, filtered to the `allowList` when there is one.

- A `pinUvAuthParam` of zero length: `PIN_NOT_SET` (`0x35`), as for MakeCredential.
- A silent check (`options.up` false) is answered from the index alone, with the presence flag off, for the first candidate, and its signeture is always 64 random bytes in DER form. So nothing is ever signed without a click, and a silent check never keeps the session going. Firefox only reads which credential answered (the `--junk-silent` prototype). No candidate: `NO_CREDENTIALS` (`0x2E`). With the index not open (a device with no index slot, before its first PIN), it asks for the PIN first. Answering blind for the first listed credential would need no prompt, but when the allow list also has a credential of a hardware key, or of another passkey, Firefox would narrow the real request to the wrong one and the sign-in would fail.
- No candidates gives `NO_CREDENTIALS`.
- Otherwise the prompt in the table under Prompts comes up, naming the relying party and, for one candidate, its `username`. Every candidate is signed under that one prompt. The first goes back with `numberOfCredentials` (5) when there is more than one, and the rest are kept for GetNextAssertion.

Authenticator data: SHA-256 of the relying party ID, flags UP and BE, BS as for MakeCredential, plus UV when a PIN was asked for this request (`0x19` or `0x1D` at default settings), counter 0. The signature is ES256 over authenticator data followed by `clientDataHash`, DER-encoded. With an empty allow list the answer carries `user` (4) with its `id`, and `name` and `displayName` too when a PIN was asked and they aren't empty: CTAP 2.1 (6.2.2) keeps what identifies the user out of an answer made without UV.

### authenticatorGetNextAssertion

Gives the next kept assertion. Only straight after the GetAssertion or GetNextAssertion it follows, on any channel, and within 30 seconds of the GetAssertion (CTAP 2.1, 6.3). Any other command in between, or the time running out, throws the rest away. Nothing kept: `NOT_ALLOWED` (`0x30`).

### Everything else

`authenticatorReset` answers `OPERATION_DENIED` (`0x27`), since a browser's "reset this key" must never touch the vault. Any other command, `authenticatorClientPIN` included, answers `INVALID_COMMAND` (`0x01`). A body that isn't a CBOR map, or a missing required parameter, answers `INVALID_CBOR` (`0x12`) or `MISSING_PARAMETER` (`0x14`).

## Not in this version

- The trusted *dih*splay.
- Keys in `memfd_secret` or `mlock`ed memory (design.md, Memory): they're zeroized after use and the process is undumpable, but can be swapped (todo, `mlockall` doesn't fit the stand-in's 256 MiB Argon2). Socket messages are wiped on both ends once answered, the bytes and every string in the decoded request and reply, and `tacitctl` reads a typed secret a byte at a time, past stdin's buffer. Not wiped: what the CBOR decoder and the stdout buffer in `tacitctl` keep in their own memory for a moment, what age keeps while it encrypts an export, and the site and user names that go into a prompt's text or an answer to the browser, which the index holds anyway.
- Export as design.md describes it in full. `tacitctl export` writes the Credential Exchange Format (FIDO CXF, the review draft of 2025-03-13, which may still change): a Header with one Account, an Item per entry titled like `list` shows it (a passkey by its first `rp`, conflicted or not), a login as `basic-auth`, `totp` and `note` credentials with its `url` as the item's scope, a passkey as a `passkey` credential with its private key as PKCS#8, bytes as unpaded base64url, the TOTP seed as unpadded uppercase base32. Whatever an entry holds that CXF has no place for (a field it doesn't know, every value of a conflict, a login field that isn't UTF-8 or a seed that isn't base32, a passkey whose `rp`, `cred` or `user` is conflicted or that has no usable key, and the flags for an entry deleted on one device and edited on another or a field written twice under one counter) goes in a `tacit` extension on the item, as base64url. Past its `name` that extension's layout is a guess, probably fine since CXF leaves an extension's contents to whoever defines it, but not sure (todo). `exporterRpId` stays empty for now: probably `tacitauth.com`, the provider's own domain, rather than the security keys' `vault.tacitauth.com` (design.md, Relying party ID), but not sure (todo). It is encrypted with age, ASCII-armored, to a passphrase it asks for twice, or with `--to` to an age recipient (X25519 or post-quantum); `--plain` prints the JSON itself, with a warning, and is refused next to `--to`. A passphrase left empty is made up: eight words from the recovery keys' list (88 bits), shown once on stderr, and only when stderr is a terminal. It asks for the PIN and then, as an admin action, the vault password and both recovery keys, which have to open this vault's recovery slot before anything is written. That is design.md's recovery path 1, an admin signer set that asks for more than the everyday one (the password and a security key with its PIN, which waits for security key support, todo), and `recover --export` asks for the same password and keys without a device. Like design.md says, it's a gate and not cryptography: the PIN already opens every key the export reads, so a watched PIN still gets each login through `get`, one at a time. It isn't confirmed on a trusted *dih*splay, passkeys marked UV go out under that unlock rather than a fresh UV unlock of their own, and passkeys on hardware security keys aren't listed, since nothing about them is stored yet (todo).
- Admin ceremonies other than export over the socket, and approvals through a frontend: every prompt is `pinentry`, standing in for the minimal prompt `tacitd` falls back to (design.md, Frontends).
- Extensions, attestation other than `none`, Tacit's AAGUID and a product ID of its own.
