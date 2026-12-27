# Design and threat model

Draft. Everything here is open to change until the first release.

## Philosophy

1. Setup can be demanding, but daily use should only take a PIN or a tap on a key you carry, at most every few minutes, plus a tap per sign-in. Ceremony is for rare actions: enrolling devices, changing policies, recovery.
2. Keys decide what a given unlock can reach, so convenience in one place never weakens another.
3. Defaults are good, and users may still choose weaker settings than recommended. Each setting says in one line what it gives up, once, without nagging.
4. Losing access is as bad as leaking. Recovery is redundancy built in at setup, and there is always a working export.
5. Keys on a hardware security key stay on it. The vault syncs, but its most sensitive keys stay sealed until a fresh verification.
6. User verification (UV) is reported only after a real, fresh verification, at every setting. Presence is only claimed after a deliberate action, except at levels explicitly labelled otherwise.
7. Nothing signs without a click or tap, except at settings explicitly labelled otherwise and for a browser's silent check (`up: false`), which is answered with the presence flag off (see Passkeys for sites on Linux).
8. Sync and relay servers only ever hold ciphertext, and learn as little as practical about when and how you use it. The threat model states what they can still see. There is no web vault.
9. Only established primitives and libraries are used. The novel part is how they fit together, so that part gets a written spec and outside review.
10. Vault format, policies and crypto live in one Rust crate shared by every platform, so they are written and reviewed once.
11. The threat model says what an attacker actually gets, including where the design is weaker.
12. There is no account and no required server. Sync runs over Syncthing or the local network, and the relay can be self-hosted. If the project disappeared, nobody would be stranded.
13. Every supported platform gets the full feature set. Where a platform's hardware or isolation guarantees less, that is labelled, and features aren't cut to hide it.
14. Authority over the vault lives inside the factors, and no device holds a secret that could leak it. Losing or compromising a device or a key then costs as little as possible.
15. Forks, rollbacks, mismatched codes and stale sync are shown to you, and aren't settled automatically in a way that coild hide an attack.
16. The source is open and builds are reproducible, so anyone can check that a release was built from the published source.

## Structure

### Keys and slots

Every factor, or combination of factors, is a slot holding an X25519 key pair. The factors only unwrap the slot's private key, and content keys are sealed to slot public keys with HPKE.

Because sealing needs only public keys, any admin-authorised device can rotate keys, enrol a device or add a factor without the other factors being present. A device's TPM slot can be resealed to from anywhere, and only that device can open it.

There are three independent content keys, and a fourth secret that only the password signer uses (the vault secret, see Admin signatures). "Layers" describe how they're used day to day; there is no cryptographic nesting.

| Key | Opens | Sealed to (default) | Floor |
|---|---|---|---|
| Index | Which entries exist (sites, account names, credential IDs, labels). No secrets. | Each device's TPM or Android Keystore slot, open whenever the device is running, so entry lists and passkey pickers need no unlock | Each device's OS-keyring slot |
| Session | TOTP secrets, passwords, passkeys not marked UV | Slots combining a device with its PIN or a security key tap; stays open until 5 minutes pass without use or 1 hour passes since unlock, whichever comes first (both user-set) | Each device's slot alone, labelled as no verification |
| UV | Passkeys marked UV (the default for synced passkeys) | Slots needing a fresh factor per use; the key is wiped after each use | The session slots, but then UV is never reported (see Invariants) |
| Vault secret | Nothing. It is an input to the password admin signer. | The slots that need the device and a security key with its PIN, and the recovery slot; wiped after each admin action | None |

Changes to the slot table are approved by signatures made inside the admin factors (see Admin signatures), so admin has no key of its own and no device holds a secret that can approve one.

### Factors

| Category | Factors | Notes |
|---|---|---|
| Knowledge | Password; PIN | A PIN only exists as a TPM `authValue` or, on Android, as the phone's lock screen credential, so it is bound to one device. |
| Portable possession | Hardware security keys (FIDO hmac-secret); printed recovery key | The recovery key is copyable (a photo is enough), so it counts as possession only while it is stored offline and apart from the other factors. A security key counts as portable possession only through its key PIN, and the same PIN-protected credential makes its admin signatures (see below). Keys without hmac-secret or a PIN can't hold slots; setup sets a PIN on keys that have none. Each portable factor has a factor key (see How factors combine). |
| Device | A device's TPM; a phone's Android Keystore, optionally behind its biometrics | Bound to one device. Counts as possession of that device, not as a portable factor. Phone biometrics only gate the phone's key; they are not a knowledge factor. |
| Weak | Face (IR, e.g. Howdy); an unlocked session | Session key only: no UV, no admin. |

TOTP is content and can't be a factor: verifying a code needs the secret, so it cannot protect anything.

Everyday admin needs the password plus a portable factor, a security key with its PIN, used on a device that has a slot for that key (see Admin signatures). A device plus its PIN is enough for session and UV, but not for admin, so a stolen device with a shoulder-surfed PIN can't take over the vault.

A slot or admin signer set that includes the printed recovery key always needs a second portable possession factor as well. The recovery key has no PIN of its own, and a photo of it is enough to use it. It is printed as 24 words from the BIP-39 list (256 bits plus the checksum that format has), and setup has you type it back before it counts as saved. A vault has at most two printed recovery keys, so photos of them alone never reach the recovery threshold.

### How factors combine

How a combination is built decides whether guessing is limited by hardware or possible offline.

#### Device + PIN

The PIN is the `authValue` of the sealed TPM object, so every guess is counted by the TPM's dictionary-attack lockout. The object must not have the `noDA` attribute.

The PIN is never mixed with a TPM-released secret through a KDF. The secret would then unseal freely, and the PIN would fall to offline guessing.

PIN entry uses salted, parameter-encrypted TPM sessions, because sniffing the bus of a *dih*screte TPM is a cheap interposer attack. An unsalted HMAC session isn't enough: its HMAC is keyed with the PIN alone, so one recorded unseal gives the PIN to offline guessing (a 4-digit PIN in under a second in the prototype). The salt is encrypted to a primary key whose name `tacitd` records at setup and checks on every session, so an interposer can't swap in its own key.

#### TPM lockout policy

The lockout policy belongs to the OS. It is TPM-wide and controlled by whoever holds lockout authorisation. Setup reads the maximum tries and recovery time, and sets the minimum PIN length so that exhausting the PIN space takes years, probably 10, but not sure (todo). On the firmware TPM tried (32 tries, then one every 2 hours) that's 4,412 guesses in the first year, so 4 *dih*gits last about 2.3 years and 6 *dih*gits about 228.

A wrong PIN is only forgiven with time, not by a right one, and while the TPM is locked out the right PIN fails too, so the device + PIN slot is out until a try comes back and the other slots have to do. The count is TPM-wide, so any program that can reach the TPM can also use the tries up on purpose and lock out every PIN on the machine, Tacit's and any disk-unlock PIN alike.

If lockout authorisation is empty, which is common on Linux (though it was set on the one Linux machine tried), anyone with TPM access can reset the lockout. The same goes for a lockout interval of 0, which turns the protection off. Setup then treats guessing as unlimited and requires a password-strength PIN or a security key instead. Password strength there is probably 12 characters, but not sure (todo).

#### Device + PIN on Android

The PIN is the phone's lock screen credential. The slot is a Keystore key that needs user authentication (`setUserAuthenticationParameters`) and an unlocked device (`setUnlockedDeviceRequired`). Wrong guesses are limited by Gatekeeper, or by Weaver on phones with a secure element.

The key's authentication timeout is the session's 1-hour cap. The session key is unwrapped through Keystore for each use and isn't kept in memory, so the phone's hardware enforces the cap. The app enforces the 5-minute idle timeout.

This PIN is the one you type to unlock the phone many times a day, often in public, which a TPM PIN is not. Setup labels the slot that way.

#### Factor keys

Each portable factor has an X25519 factor key. Its public half is in the slot table, and the factor unwraps the private half: a security key from its PIN-verified hmac-secret output, the printed recovery key by derivation from the printed secret.

Sealing to a factor needs only its public key, so the factor doesn't have to be present.

#### Recovery secret, 3 of n

A recovery secret opens the content keys and the vault secret. It is split with Shamir's scheme so that any three shares rebuild it, and each portable factor's share is sealed to its factor key.

The password's share is encrypted under Argon2id(password) with no integrity check. A wrong password simply yields a wrong share, and a guess can't be checked without two more shares, so offline guessing needs two other factors first.

"Any three shares" is exactly the two recovery paths: the password and two portable factors, or three portable factors.

#### Re-splitting

Re-splitting makes a fresh recovery secret, splits it, seals the shares to the factor keys and seals the content keys to it. It runs whenever a factor is added or removed and whenever the password changes.

It needs an unlocked device, an admin signature and the password, since every share is new, the password's included. The everyday admin signature asks for the password anyway.

A removed factor or an old password stops working for everything written afterwards, because its share is a point on a split that no longer protects anything new.

A re-split also rotates all keys, which remakes the vault secret and with it the password signer (see Admin signatures), so it signs with the new password.

#### Security keys, two credentials each

CTAP 2.1 hmac-secret returns a different output depending on whether the key verified its PIN.

Every factor key, and every admin signature, uses a credential created with `credProtect = userVerificationRequired` and only its PIN-verified output. A stolen key is useless without its PIN, which the key blocks after 8 wrong tries.

Slots that also include a device factor use a separate credential without that requirement, so the daily path stays a tap. The device already rules out a thief who has only the key.

### Slot matrix

The default slots, and the smallest set of things an attacker needs to open each. Every claim in the threat model has to follow from this table.

| Slot | Opens | Smallest set that opens it |
|---|---|---|
| Device (TPM or Android Keystore) | Index | Code running as you on that device |
| Device + PIN (TPM PIN, or the phone's lock screen) | Index, session; UV per use | That device and its PIN |
| Device + security key tap | Index, session | That device and the key |
| Device + security key with its PIN | UV per use, and the vault secret for each admin action | That device, the key and the key's PIN |
| Recovery secret: any three shares (the password, each portable factor) | Index, session, UV, vault secret | The password and two portable factors, or three portable factors, with each key's PIN |

`tacit-core` checks these claims in its tests. They build the slot table each policy produces and assert, for example:

- that the password and one portable factor never reach a slot or the recovery threshold;
- that no admin signer set is made of device factors;
- that every slot and signer set containing the recovery key has another portable factor;
- that only the device + key-with-PIN slots and the recovery slot hold the vault secret;
- that a vault has at most two printed recovery keys, so photos of them alone never reach the recovery threshold.

A policy change that breaks a row of the threat model then fails the build.

### Admin signatures

The slot table lists admin signers: public keys whose private halves never leave the factor that holds them. A slot table is valid only if it carries signatures from a set of signers that meets the admin rule, and each device checks this before accepting a table.

| Signer | How it signs |
|---|---|
| Security key | A FIDO assertion from its PIN-protected credential, with the hash of the new slot table as the challenge. Devices check the relying party ID, that the PIN-verified (UV) flag is set, that the challenge is the table hash, and the signature. |
| Password | An Ed25519 key *dih*rived from Argon2id(password) together with the vault secret, a fourth key made with every epoch and sealed only to the slots that need the device and a security key with its PIN, and to the recovery slot. A key from the password alone would put its public key in the synced slot table, open to offline guessing. With the vault secret, guessing needs one of those slots (the device, a security key and its PIN) or three recovery shares. Every rotation makes a new vault secret, so it replaces this signer, and the new one signs that table. |
| Printed recovery key | An Ed25519 key *dih*rived from the recovery key. It is exposed on the device that uses it, which is acceptable because recovery is rare and it doesn't count alone. |

| Signer set (default) | Used for |
|---|---|
| Password + one security key (with its PIN) | Everyday admin: enrolment, revocation, policy changes |
| Password + any two portable factors | Recovery path 1 |
| Any three portable factors | Recovery path 2 |

The floor is one security key with its PIN, without the password, labelled. A rotation signed without the password, by the floor or by recovery path 2, can't make a password signer, so it lists none until a table signed without the password adds one. Path 2 sets a new password anyway.

A table is checked against the signers and the rule of the table it replaces, never its own, so a table can't vouch for itself. Which combinations of signers satisfy it is the rule in the table, and the sets above are its default elements.

Platforms *dih*fer in who builds the signed client data (Windows and iOS build it themselves), so each signature is stored together with its client data. Devices verify both ES256 and EdDSA, since keys differ.

Admin never unwraps content keys, devices that already hold them do. Sealing to slots needs only public keys, so enrolment and rotation need the approving device's index, session and UV keys open, plus admin signatures. The UV key is wiped after each use, so they include a fresh UV unlock, and anything signed with the password also needs the vault secret open, which comes from a slot that needs the device and a security key with its PIN (or from the recovery slot).

The confirmation in front of an export is a policy and audit gate in `tacitd`, and is described that way: exports need the content keys, which an unlocked device already holds.

Without a trusted display, malware can still show you one change and have the key sign another, because a plain security key sees only a hash. A trusted display shows the actual change; Tacit Key on a watch can be one.

### Process isolation and trusted confirmation

Desktop Linux has no trusted path. Malware running as you can read keystrokes on X11, draw a convincing fake prompt, and send its own sign-in request with any site. It can also read the memory of your processes through ptrace or `/proc/<pid>/mem` unless Yama restricts it.

#### `tacitd` runs as you

In v1, `tacitd` runs as you, like ssh-agent and gpg-agent. Yama's default `ptrace_scope=1` is then the only thing between its memory and other programs running as you.

It reaches the TPM through `/dev/tpmrm0`, which *dih*stributions give to the `tss` group and not to the logged-in user. The package adds a `uaccess` udev rule for it, so whoever is logged in at the seat gets it, with no admin step and no fresh login. The `tss` group stays the way for a machine used without a seat (over ssh only). Either way every program running as you can use the TPM too. The PIN is still counted by the lockout and the device slot already opens for code running as you, so the one new thing it gets is using up the TPM-wide tries on purpose.

To limit what malware can get by asking, exports and bulk requests need confirmation on the trusted display, and requests are rate-limited and logged. What each log line is about (the site or the item) is sealed with the index key, since the sites in it are index data. Only the time, request type, client, outcome and the key's epoch stay readable without unlocking.

#### Frontends

Everything `tacitd` does is available over its documented socket API, which `tacitctl` and any frontend (a Quickshell panel, a GUI) use. That includes approvals: consent clicks, enrolment codes, the review screen.

Any program running as you can send those too, so an approval given on the same computer is only as strong as that session, which the malware row already states. Approvals that matter come from the trusted display.

When no frontend is running, `tacitd` falls back to a minimal prompt of its own, so requests don't hang waiting for one.

On the desktop the frontend is `tacit-panel`, a Qt Quick window over the socket API, with its Rust side in the same workspace through cxx-qt. Its look is Material 3 Expressive, with the same roles, shapes and type as the Android and Wear OS apps (Jetpack Compose there), so every device looks like one product without sharing UI code. Its colours follow the desktop the way Android's dynamic colour follows the wallpaper: the Material scheme illogical-impulse makes from the wallpaper if there is one, else a scheme from the accent colour GNOME and Plasma give through the settings portal, else one from Tacit's seed (the web demo's pastel blue), those last two light or dark as the portal says. It renders in software, which keeps its own memory to about 20 MB (a release build, measured off-screen), and about 64 MB with the Qt libraries it shares with any other Qt program.

No GUI toolkit can wipe text it has drawn, Qt's strings and QML's JavaScript heap included, so the panel keeps secrets out of Qt. The PIN and the vault password never go through it (`tacitd` asks for them with its own prompts), its list holds index-level names only, a copied password goes from the Rust side to the clipboard and is cleared from there after 30 seconds (a clipboard manager can still keep its own copy), and new passwords are generated, never typed into it. A password is shown only when asked for and hidden again after 30 seconds, and what was shown stays in the panel's memory until that memory is reused. TOTP codes are shown the same way, since one is worth nothing once its 30 seconds, plus whatever drift the site allows, are up. The panel is undumpable, like `tacitd`.

#### Memory

The first call `tacitd` makes is `prctl(PR_SET_DUMPABLE, 0)`. No process running as you can then attach with ptrace or read `/proc/<pid>/mem`, even one that started it, and no core dumps are written.

Key material lives in `memfd_secret` memory where the kernel offers it (Linux 5.14+), which is removed from the kernel's direct map. Otherwise it lives in `mlock`ed memory. Either way it is wiped after use.

Malware can still replace or inject into `tacitd` before it starts (through user unit overrides or `LD_PRELOAD`), which only hardened mode prevents.

#### Hardened mode (future)

`tacitd` runs as its own system user. Decrypted secrets then live only in memory that malware running as you can't read, and malware can't stop the daemon and start a fake one in its place.

Clients still talk to it over the same socket, identified by `SO_PEERCRED`, so the protocol doesn't change between modes. It costs a system service, per-user sockets, TPM access via the `tss` group, lock state from logind, and access to the sync folder.

#### Trusted display

Confirmations that matter go to a trusted display where one is enrolled. That is any other enrolled device (the Tacit phone app, another computer) or a security key with a screen (e.g. Tacit Key on a watch), chosen per request.

Malware on one device can't draw on another, so a user with two computers has a trusted display without a phone. Only a user with a single device has none, and setup labels that.

The trusted display shows the actual site or change before you approve it. This covers UV sign-ins and every admin action. Security keys are only asked for an admin signature once the trusted display has confirmed.

Without a trusted display, the same-user malware row of the threat model applies in full. X11 sessions are labelled as weaker for UV and admin.

#### Windows

On Windows the same design maps as follows:

| Linux | Windows |
|---|---|
| Unix socket, client identified by `SO_PEERCRED` | Named pipe restricted to your account, client identified by `GetNamedPipeClientProcessId` |
| Lock state from logind | `WTSRegisterSessionNotification` for lock, unlock and logoff, and power notifications for suspend |
| `PR_SET_DUMPABLE` and `memfd_secret` | A process DACL denying memory access to your own account, with an OWNER RIGHTS entry so the owner can't grant it back; needs testing to confirm it closes every path for malware without admin rights |
| Hardened mode: a system user, TPM via the `tss` group | Hardened mode: a service under its own virtual account (`NT SERVICE\Tacit`), TPM via TBS, one pipe per user |
| No trusted path | No trusted path that third-party apps can use (the secure desktop is reserved for Windows' own prompts), so without another device UV and admin are labelled weaker, as on X11 |

### Invariants

These hold at every setting.

- The vault is always encrypted, and sync is always end-to-end encrypted.
- The slot table is signed by a valid set of the admin signers of the table it replaces, and carries a version number that only goes up. Each device remembers the highest version it has seen and rejects older or unsigned tables.
- Every entry is signed by the device that wrote it, with a signing key listed in the slot table, and records the key epoch it was written under.
- Devices accept no entry from a revoked device that they haven't already merged. An entry from a device that is still enrolled is accepted even under a retired epoch, as long as that epoch is at or above the floor (see Checkpoints under Sync), and the first device that holds the current epoch re-seals it.
- Secrets never enter the index.
- The site shown in a sign-in prompt comes from the request, never from the index.
- UV is reported only after a fresh verification by a non-weak factor, whatever the settings.
- If a site requires UV for a passkey not marked UV, Tacit asks for a fresh factor and only then signs, with UV set. It never signs with UV unverified.
- A password is never a slot on its own.
- `tacitd` drops the session key from memory when either session timeout runs out, and drops the session and UV keys when the device locks, suspends or hibernates. The vault secret is dropped after each admin action. The daemon enforces this; the TPM knows nothing about screen locks.

### Changing security settings

A change counts as **lowering** if it weakens any requirement or reduces the ways back in: removing a factor, removing a recovery path, or requiring a factor that isn't enrolled.

A change counts as **raising** only if it adds requirements which currently enrolled factors already satisfy, without removing any path. Raising is immediate.

Lowering, including choosing anything below default during setup, is an admin action. It goes through a single review screen covering everything being lowered at once, in place of a chain of dialogs:

- one checkbox per change, each stating its consequence in one line; the confirm button stays *dih*sabled until all are ticked;
- admin authentication once, after the review, confirmed on the trusted display where there is one.

The admin authentication is the security control. On top of it, high-risk changes show a comprehension aid: a yes/no question about what the setting does, from a small pool for that setting and answerable from the consequence shown above it.

A wrong answer explains why and asks another. The aid exists to make sure the consequence was read. It doesn't stop anyone, and is labelled that way in the code.

Platform conventions stay intact: the safe choice is the highlighted default, and buttons say exactly what they do.

### Enrolment

A new device asks to join, and an enrolled device approves it. Nothing vouches for the new device's keys except you.

The approving device must be sure the request it approves came from the device in your hand. An attacker could send their own request at the same time, or keep sending requests until one is approved by mistake.

1. You start enrolment on an existing device, which then accepts one request for a few minutes. Requests at any other time are dropped without a prompt.
2. The new device creates its keys (slot key pairs and an entry-signing key) and sends a request over the relay or local network.
3. Both devices show a six-digit code, and you approve on the existing device only if they match. A mismatch aborts enrolment and warns that someone may be interfering.
4. Approving is an admin action. The exsting device adds the new device to the slot table, you sign it with the admin factors, and the existing device seals the index, session and UV keys to the new device's slots. Any slot that needs the device and a security key with its PIN gets the vault secret as well.

The code is derived with a commitment, as in Bluetooth's numeric comparison. The new device first sends a hash of its public keys and a random value. The existing device replies with its own random value, and only then does the new device reveal its keys and value.

The code comes from both keys and both values. Without the commitment, an attacker controlling the relay could search offline for keys that give the same six *dih*gits. With it, each attempt is a single one-in-a-million guess, and failures show up as mismatched codes.

Where the existing device has a camera, it can scan a QR code on the new device instead, which carries the keys directly and needs no code comparison.

Where only the new device has one, as when a phone joins a desktop, it scans a QR code on the existing device carrying a one-time secret, and authenticates its request with that secret.

### Recovery

There are no one-time backup codes. The vault is decrypted offline, so a code that can open it once can open every copy of it (sync history, backups) forever. A printed recovery key is simply another long-lived possession factor.

Recovery is redundancy instead: at least two independent factors in each category, so losing any single thing doesn't lock you out.

| Category | Minimum | Works on a new device |
|---|---|---|
| Knowledge | Password, plus a PIN on each device | Only the password |
| Portable possession | Two hardware security keys and the printed recovery key, stored apart; four recommended, and never more than two printed recovery keys | All of them |
| Device | Two enrolled devices, each with a slot for a security key | Neither, by definition |

A new device can recover by either path:

1. the password and two portable possession factors, or
2. any three portable possession factors (e.g. both security keys and the recovery key), for when the password is forgotten.

One stolen key plus a phished password opens nothing: the key is useless without its own PIN, and two shares are below the threshold. Forgetting the password while losing every device still leaves path 2.

At the minimum of three portable factors, path 2 needs all of them. Forgetting the password and losing any one of them then locks you out, and setup says so. The recommended setup has four, for example a second printed recovery key kept in another place, so path 2 survives one loss.

Recovery runs in this order:

1. the new device creates its own keys;
2. three shares rebuild the recovery secret, which releases the content keys to it;
3. the same factors sign a slot table that adds the new device;
4. the device seals the content keys to its new slots, and normal use resumes.

A recovering device can't tell whether the slot table it receives is current, because a malicious relay could serve an old one that still includes a revoked device. So:

- if any enrolled device is reachable, the recovering device asks it to co-sign the table, and treats the table as provisional until it has;
- if none is, recovery suspends every other device and rotates all keys. Suspended devices get nothing until you re-admit each one by name, with its last-seen time shown.

A suspended or missing device can't acknowledge a checkpoint (see Sync), so it blocks cleanup until you re-admit or revoke it.

By default setup doesn't finish until this minimum is met, and dropping below it asks for a replacement. The floor is a warning only.

### Revocation

Revocation only protects what is written afterwards. A revoked device or lost key still opens every earlier copy of the vault in sync history and backups, and the relay is untrusted, so that history can't be assumed deleted.

After losing a device or key:

1. revoke it and rotate the keys, protecting everything written from now on; a device that has accepted the revoking table rejects every entry signed by the revoked device that it hasn't already merged, and the revoked device leaves the table at the next checkpoint;
2. rotate the secrets themselves at the sites (passwords, TOTP seeds, synced passkeys). The app gives a checklist of entries the lost item could reach.

A relay can delay a revocation by withholding the new slot table, so other devices keep writing under old keys until they see it. Those entries aren't lost: they are re-sealed under the new epoch once it reaches them, but the revoked device can read them until then.

Syncing over more than one path (e.g. Syncthing alongside the relay) limits this, and devices warn when they haven't seen a slot table or peer update for a while.

A lost or compromised security key or recovery key is removed from the admin signers, along with its slots and factor key, by a table signed with the remaining factors. The recovery secret is then re-split without it. No device needs re-enrolling, because no admin secret ever left the factors.

Changing a compromised password re-splits the recovery secret, rotates the keys and replaces the password signer. It needs the old password, one security key with its PIN, and the new password, and no other factor.

### Sync

Every device keeps a full copy of the vault, and sync runs peer-to-peer. Validity comes from signatures: the slot table is signed by admin signers, entries by the device that wrote them. No server decides it.

The relay, a Syncthing folder and direct connections on the local network are interchangeable carriers of the same signed objects. Objects are named by their hash, so combining what arrives over several paths is a plain union.

Nothing orders writes centrally, so devices must handle concurrent changes themselves.

#### Entries

Each entry carries a version vector, one counter per device, inside its signed data. On receiving a version of an entry, a device compares vectors:

- newer than what it has: it replaces it;
- older than, or equal to, something it has already seen: it is a rollback or a duplicate and is dropped, which is how rolled-back entries are detected without a server;
- concurrent (each side has changes the other lacks): fields changed on only one side are merged, and a field changed on both sides keeps both values and is shown to you as a conflict to pick from.

#### Deletes

Deletes leave a signed tombstone with its own version vector, so a device that was offline can't sync the entry back in.

A tombstone is kept until a checkpoint retires it (see Checkpoints). Dropping one because every device's summary of the highest counters covers it isn't safe: a device that missed the delete can re-seal the value under a new epoch, and once the tombstone is gone the re-seal brings the entry back.

#### Checkpoints

Everything that would otherwise only ever grow is retired together by a checkpoint: tombstones, old key epochs, old slot tables and revoked devices.

An admin table opens one by recording a cut, the highest counter it has merged from each device. Every device then works out what is still live below the cut and acknowledges it in its summary (a signed note each device publishes now and then, with the hash of the table it is on), and a table commits it only when every device that isn't revoked has acknowledged the same thing. After a commit, nothing below the cut that wasn't in what was acknowledged is accepted, so a relay replaying an old value, or a device that missed a delete, can't bring an entry back. The keys of epochs below the new floor are wiped.

A suspended or missing device can't acknewledge, so it blocks the commit until you re-admit or revoke it, and the screen names it. A checkpoint is an ordinary admin table and doesn't rotate keys, and the app prompts for one when what it would retire (tombstones, old tables, retired devices) passes a size, so growth is bounded by that size and not by a calendar. It is signed like any other admin change, by the current admin rule, and devices don't sign it for themselves.

#### Slot table forks

Each slot table names the hash of the table it replaces, and its version is that table's plus one. Two devices making admin changes offline can both publish valid tables with the same parent. When a device sees such a fork:

- revocations from either branch take effect at once, since applying a revocation early is safe, as long as the branch's signatures also satisfy the current admin rule with a security key among them (otherwise a removed quorum could revoke everyone, and it would stick);
- everything else waits, and the fork is shown to you. Resolving it is an admin action that signs a new table naming the branch you chose.

If both branches rotated keys, the resolution keeps both key sets until it has rotated again, so nothing written under either becomes unreadable, and entries written under them by enrolled devices are re-sealed as described in Invariants.

A fork that branched before the last checkpoint can't be compared with the current chain any more, because the old tables are gone. It is dropped, and every device shows a warning that stays up, names each change on the dropped branch, lists any revocation that wasn't applied and offers to redo it all as one table. A revocation on it applies only if its signatures satisfy the current admin rule with current signers and a security key among them. That is rare (a device restored from backup that signs before it syncs, a stale table served to a recovering device, an old quorum building one on purpose), and nothing is hidden: it is dropped in view.

### Passkey flags

Sites read flags in the authenticator data to decide how much to trust a passkey, so they follow principle 6.

- Backup eligible (BE) is set on every passkey in the vault, since all of them sync. It is fixed when the passkey is created.
- Backup state (BS) is set once the passkey is sealed somewhere besides the device that created it: another enrolled device or the recovery secret. At default settings that is immediate.
- Passkeys on Tacit Key and other hardware security keys set neither, since they can't leave the key.
- Vault passkeys use no attestation, under Tacit's own AAGUID (all zeros until Tacit has one, todo), listed in the community passkey provider list so sites can show its name. They don't claim a hardware key's AAGUID.

### Export

Principle 4 promises a working export, so leaving Tacit doesn't depend on Tacit.

- The format is the FIDO Alliance Credential Exchange Format, which covers passkeys, TOTP and passwords, so other managers can import it.
- Where the other side supports the Credential Exchange Protocol, the transfer goes directly, encrypted to the receiving app.
- File exports are encrypted by default with age, to a passphrase or to an age recipient. A plaintext file is a labelled choice.
- Exporting is an admin action, confirmed on the trusted display where there is one. As noted under Admin signatures, this is a gate in `tacitd`.
- Exporting passkeys marked UV needs a fresh UV unlock, like any use of the UV key.
- Passkeys on hardware security keys can't be exported. The export lists them so you know which accounts need another way in.

## Platforms

Linux, Windows and Android are supported in full, with the same features on each. What *dih*fers is what each platform's hardware and isolation can guarantee, and that is labelled.

Wear OS supports as much as is reasonable and usable on a watch, starting with Tacit Key: a portable factor and a trusted display. macOS and iOS are not planned, but nothing may rule them out (see Relying party ID).

| | Linux | Windows | Android |
|---|---|---|---|
| Device slot | TPM | TPM | Android Keystore |
| Device + PIN | TPM object with the PIN as `authValue` | TPM object with the PIN as `authValue` | Keystore key behind the lock screen |
| Passkeys for sites | A virtual FIDO security key, through the `tacit-uhid` helper; later a credentialsd provider | Windows' passkey provider plugin API | Credential Manager provider |
| Security keys | Direct over USB and NFC | Through `webauthn.dll` only: Windows blocks direct access for normal apps | Raw NFC and USB |
| Isolation from malware running as you | Yama `ptrace_scope=1` | None by default: any process running as you can read another's memory. A restrictive process DACL may close this (see Process isolation); until that is confirmed, the per-user mode is labelled weaker than on Linux and the hardened mode (a service under its own account) matters more | App sandbox |

A machine without a TPM has no device + PIN slot. It uses a security key tap, or the device slot alone, labelled.

### Passkeys for sites on Linux

Linux has no system passkey provider API yet, so v1 presents a virtual FIDO security key, which every browser already supports.

Creating it needs `/dev/uhid`. Giving your user access to that would let any program running as you create any HID device, including a keyboard that types into other windows, which Wayland otherwise prevents.

A small root-owned helper, `tacit-uhid`, holds `/dev/uhid` instead. It only ever creates a device with a fixed FIDO descriptor, and relays its reports over a socket to your `tacitd`. Malware can then reach only that fake security key, which it could already reach by asking `tacitd`. Hardened mode can absorb the helper later.

systemd's `fido_id` recognises the device by its FIDO descriptor and gives it to the logged-in user like a real key, so browsers need no setup. Chromium sends a MakeCredential for the relying party `.dummy` when all it wants is a touch, before it refuses a key and probably to pick between several (todo), which `tacitd` answers like any other touch.

Chromium won't make a passkey on a security key that can't verify the user, so the virtual key advertises built-in user verification, as a fingerprint key does. When a request asks for it, `tacitd` sets the UV flag only after a fresh verification (see Invariants), the same as for a site that requires UV. Chromium asks for UV when it makes a *dih*scoverable passkey and when it signs in with an empty allow list (no username given), even when the site says UV is `discouraged`, and not when it signs in with an allow list. So in Chromium, making a passkey and a sign-in without a username always need a fresh factor, and a device with no non-weak factor can't answer them. Firefox, with the site saying `discouraged`, asks for UV only when it makes a passkey. With the site saying `preferred` (the WebAuthn default, what most sites send), both browsers ask for UV on every register and sign-in, sign-ins with an allow list included, and CTAP's `uv` option doesn't tell the key whether the site requires UV or only prefers it. So a key that advertises UV is asked for a fresh factor on nearly every passkey sign-in, where principle 1 asks for a PIN at most every few minutes.

Answering a UV request without the flag, for a passkey not marked UV (`--uv-skip` in the prototype), gets round that in part: a site at `preferred` accepts it, Firefox passes it on everywhere, and Chromium everywhere except a sign-in with an empty allow list, which it fails. CTAP says a key with built-in UV performs it when asked, so this bends the protocol (never principle 6, since the flag stays off), and the key couldn't tell a site that requires UV, which would then refuse the sign-in. Advertising UV as not set up (`uv: false`) doesn't work: Chromium refuses the key as it does one with no UV, and only Firefox takes it.

So `tacitd` verifies whenever a browser asks, like any security key with built-in UV. Both browsers work, it keeps to CTAP, and a site that requires UV gets it, as the Invariants say. A passkey marked UV (the default for synced ones) needs a fresh factor on every use anyway. One not marked UV gets one too whenever the browser asks, which on Linux is nearly every sign-in, so the setting probably matters mostly on Android and Windows, where the provider APIs pass on what the site asked, but not sure (todo).

Firefox checks an allow list first with a silent request (`up: false`), which a key answers with a signature whose presence flag is off. A relying party that follows WebAuthn refuses such a signature, and one that skips the presence check gives malware running as you nothing it couldn't get by faking the click on a non-UV sign-in, but it is still a signature made without a click. Answering it also tells any local program, without a click, whether the key holds one of the listed credentials, which is index-level information. `tacitd` answers it anyway, as the exception principle 7 names: Firefox probably needs the answer for sign-ins with an allow list (refusing it isn't tried), and the index-level information is what any local program could already get by asking `tacitd`. With random bytes for a signature (`--junk-silent` in the prototype) Firefox still goes on to the real sign-in, so it only reads which credential answered, and `tacitd` answers every silent check that way, from the index. Nothing is then signed without a click, and the private keys aren't needed for it.

With two passkeys for one site, a sign-in with an empty allow list gets the first one and a count, and the browser fetches the rest with GetNextAssertion to show a picker. `tacitd` answers that under the same touch, only straight after the GetAssertion or GetNextAssertion it follows and within CTAP's 30 seconds. Without it Firefox fails the sign-in.

Browsers treat the virtual key as an external security key, so Tacit's passkeys don't appear in passkey autofill and sign-ins go through "use a security key".

[credentialsd](https://github.com/linux-credentials/credentialsd) would fix that. It is a proposed xdg portal for credentials that aims to let passkey providers plug in, as on Android and Windows. Its provider interface doesn't exist yet, and it currently needs a browser extension and a patched portal. Tacit adds a credentialsd provider once that interface exists, and the virtual key stays as the fallback.

### Relying party ID

Security-key credentials for slots and admin signatures are created under one relying party ID. It can't change later, because the credentials live on users' keys.

It is `vault.tacitauth.com`, on the project's domain. Apple's API only accepts IDs listed in the app's associated domains, and Android's Credential Manager requires Digital Asset Links, so a scheme like `tacit:` would rule both out. The association files only need hosting once a platform uses them.

Any page served from the ID or a subdomain of it can ask a security key for a signature under it, and an admin signature is exactly that, over a table hash. A page there with a script bug, or hosting someone else took over, could get a user to sign a table that adds a device, behind an ordinary touch and PIN. So `vault.tacitauth.com` serves only the static association files and nothing that runs scripts, and never publishes WebAuthn's related-origins file (`/.well-known/webauthn`), which would let other sites use the ID. The project's site can live on `tacitauth.com`, since a page can only claim its own domain or a parent of it, never a subdomain.

The domain must never lapse and never point at anything the project doesn't control: it renews automatically, well before it runs out, with registrar lock and DNSSEC on and no wildcard records. Whoever held it after a lapse could publish association files and act as the ID for their own apps and pages.

## Threat model

### Assets

- Secrets in the vault: TOTP secrets, passwords, synced passkeys
- Passkeys bound to hardware security keys
- The index (a list of where you have accounts)
- The release signing keys

### Scenarios

| Attacker | Gets, at default settings |
|---|---|
| Steals a powered-off device or its disk | Nothing, assuming full-disk encryption unlocked by a passphrase or TPM + PIN; TPM-only auto-unlock is weaker, and setup labels it. Keys are sealed to the TPM and the PIN is guess-limited by it (given non-empty lockout authorisation). Without full-disk encryption, the index. A hibernated device counts as powered off only because the vault is locked before hibernation and swap is encrypted. |
| Steals an unlocked phone, or a phone after watching its PIN | Session and UV: TOTP codes, passwords and every synced passkey, until the phone is revoked. Never admin, which needs a portable factor. The phone's PIN is typed often and in public, so this is likelier than the desktop equivalent. |
| Steals a hardware security key | Nothing from the vault: every slot it is part of also needs its PIN, which the key blocks after 8 wrong tries, or an enrolled device, and admin and the recovery secret need further factors besides (see Slot matrix). Exception: Tacit Key on a watch taken while its PIN mode is active counts as the key with its PIN, for one use within 5 minutes of activation. The key's own passkeys are as safe as the key's protections (PIN, touch, lock state). With its PIN and a photo of a printed recovery key, or both printed keys, an offline guess at the password becomes possible, limited only by Argon2id (see Admin signatures). |
| Copies the vault file from sync or the relay | Ciphertext only. |
| Phishing site | Nothing from passkeys (bound to the real site). TOTP codes can be relayed in real time; this is a known limit of TOTP. |
| Takes over `vault.tacitauth.com` (a lapsed domain, its hosting) or plants a script on it | At most one security key's signature over a slot table of their choosing, from a page you visit or an app their association files let in, if you give it the touch and PIN, and that skips the trusted display. Alone it changes nothing: everyday admin also needs the password signer, and the table still has to reach your devices through sync. Malware running as you can ask the key directly without any page (the malware row). The rules under Relying party ID keep this unlikely. |
| NFC reader hidden near a security key you carry | Depends on the key: nothing from keys that need a touch or an explicit sign-in step; a sign-in, for someone who also has your password, from keys that answer any reader. |
| Malware in your unlocked session (your user) | Whatever the open session key allows. By sending requests it can keep the session open up to the 1-hour cap, after which you have to unlock again. It can ask `tacitd` for TOTP codes, passwords and non-UV sign-ins (faking the sign-in click), one at a time and rate-limited, and replace or inject into `tacitd` before its next start. It can't read the memory of a running `tacitd` on Linux. With a trusted display, UV sign-ins, exports and admin changes need your approval there; without one, it can trick you into approving them. It gets nothing that lets it make admin changes later, since admin signatures are made inside the factors. On X11 it can capture what you type. Hardened mode (future) removes the daemon replacement. |
| Malicious or compromised relay server | Can withhold or delay sync, including revocations, and serve old versions. Cannot read or forge anything. Sees metadata: IP addresses, how many devices you have, when each syncs, and how many objects change and roughly how large they are, from which it can infer when you are active and when devices are added or revoked. It also sees which device signed which entry and how often each entry changes, which entries were deleted, the table hash and checkpoint acknowledgements in each device's summary, and in a checkpoint manifest the live entry IDs, field names and version vectors below the cut. Old slot tables, rolled-back entries and new entries from revoked devices are rejected (see Sync). |
| A stolen enrolled device | That device's slots, and with them every vault copy it could already read. Revocation and rotation protect later writes only (see Revocation), and keys rotate only on a revocation, a re-split or a recovery, so a theft nobody notices reads every later write until one of them. Combined with a relay that withholds the revocation, later writes from devices that haven't seen it yet. With a security key and its PIN as well, an offline guess at the password signer, limited only by Argon2id; a device that once opened the vault secret keeps its copy until the password changes. |
| Compromised release signing key | Could ship a malicious update. Mitigated by an offline release key and reproducible builds on every platform, with release hashes published and compared against independent builds (F-Droid for Android, distribution packages for Linux) by an automated check. Windows has no independent build service (winget and similar repackage the project's own binaries), so there the check relies on reproducible builds being repeated by others. |

### Non-goals

- Root or kernel compromise of an unlocked device.
- Physical attacks on TPM or TEE hardware beyond bus sniffing, which is covered by encrypted sessions.
- Coercion.
- Web access to the vault.

## Open questions

- Tacit Key for Wear OS gives its PIN-verified hmac-secret output in a mode activated beforehand with a PIN on the watch, which lasts 5 minutes and ends after one use. Should it also end when the watch leaves the wrist? Should the one use need a tap on the watch, so a nearby NFC reader can't take it first?
- The prptocol for using the phone (Android Keystore) as a factor on the desktop. Keys can't leave the phone, so this is a request/response protocol of its own and needs its own spec.
- The trusted-display protocol: how a confirmation request reaches the phone or a security key with a screen, and how the reply is bound to that exact request. For Tacit Key, this includes receiving the slot table along with its hash, so the watch can show the change it signs.
- Hardened mode (future): how `tacitd` running as its own user reaches the TPM, the session's lock state and the user's sync folder without widening its privileges.
- "Independent" can't be checked: two security keys kept in the same bag are one loss. Setup can only advise.
- How much metadata to hide from the relay (padding object sizes, batching uploads), and at what cost in sync delay.
- What the credentialsd provider interface should carry for Tacit: honest UV and backup flags, and consent per sign-in. To raise with its maintainers while the interface is being designed.
- Exact Android Keystore and StrongBox behaviour for the phone-side factors.
- Whether a Class 3 biometric on Android counts as a fresh factor for UV. Android's own passkeys accept it, but the design says phone biometrics only gate the phone's key. If it doesn't count, every UV sign-in on the phone needs the PIN. If it does, Keystore keys for UV accept either, and the biometric becomes a factor in its own right.
