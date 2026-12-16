# Vault format, part 2: slot table, entries and sync

Draft. Continues [part 1](vault-format.md), whose encoding, labels and object rules all apply here. Part 2 covers the signed slot table, admin signatures, entries and how they merge, tombstones, epochs after rotation and the layout carriers use. [design.md](../design.md) says why; this says exactly what bytes.

Anything not settled says (todo). The password signer changes what design.md says today, and the edits are listed under "Changes to design.md".

## Scope

Still a pure function of its inputs plus a CSPRNG. The core never talks to a carrier, a TPM or an authenticator. FIDO assertions arrive as bytes, and a clock is only ever advisory (see Summaries).

## Objects

| `t` | What | Named by |
|---|---|---|
| `slot-table` | The signed body: slots, factors, devices, signers, rule, recovery | SHA-256 of its encoding (the **table hash**) |
| `table-sig` | One signature over a table hash | its own hash |
| `key-seal` | Part 1, one per slot, kind and epoch | its own hash |
| `entry` | One signed write by a device | its own hash |
| `summary` | What a device has seen and holds | its own hash |

A table's signatures are separate objects so they can arrive in any order over any carrier and the table keeps one name. Everything else about "named by hash" is part 1.

Objects signed with a device key or an admin signer leave `sig` out when they're hashed for signing. Every Ed25519 signature below is over the CBOR encoding of `["tacit v1 <purpose>", vault, SHA-256(object without sig)]`, with these purposes added to part 1's labels:

| Purpose string | Used for |
|---|---|
| `table signature` | `table-sig` from a password or recovery key signer |
| `table cosign` | `table-sig` from a device |
| `entry signature` | `entry` |
| `summary signature` | `summary` |
| `vault secret seal` | HPKE seal of the vault secret (context: vault ID, password generation, factor ID) |

## Slot table

```
slot-table = {
  "t": "slot-table", "v": 1, "vault": ...,
  "ver":     u64,                 ; parent's plus one, 1 for the first
  "parent":  32 bytes | null,     ; null only at ver 1
  "merged":  32 bytes | null,     ; the other branch, only in a fork resolution
  "epoch":   u64,                 ; current key epoch
  "epochs":  [ { "n": u64, "ck": [32 bytes, 32 bytes, 32 bytes] } ],
  "devices": [ device ],
  "slots":   [ slot ],            ; part 1
  "factors": [ factor ],
  "signers": [ signer ],
  "rule":    [ { "pw": 0|1, "sk": u8, "port": u8 } ],
  "pwd":     { "gen": u64, "salt": 16 bytes, "argon": [m, t, p], "vs": [ { "factor": id, "enc": 32 bytes, "ct": 48 bytes } ] },
  "recovery": { "gen": u64, "k": u8, "slot": slot ID,
                "sealed": [ { "factor": id, "seal": share-seal } ], "pw": password-share }
}
```

Every array is sorted by the bytes of its ID (by `n` for `epochs`), so one table has one encoding. The table holds public keys and random IDs only, and no names or labels: those live in the index, since the table is plaintext on every carrier.

```
device = { "id": 16 bytes, "sign": 32 bytes,       ; Ed25519, signs entries and summaries
           "slots": [slot IDs], "state": "active" | "suspended" | "revoked",
           "last": u64 }                           ; only when revoked, see Revocation
factor = { "id": 16 bytes, "kind": "security-key" | "recovery-key", "pub": 32 bytes }   ; X25519, part 1
signer = { "id": 16 bytes, "kind": "fido" | "password" | "recovery-key", "pub": bytes,
           "factor": id,                           ; not for password
           "alg": -7 | -8, "cred": bytes, "rp": text }   ; only for fido
```

- `epochs[].ck` is `SHA-256(HKDF(content key, "content commit", 32 bytes))` per key kind. A `key-seal` is only accepted if the key it opens to hashes to the table's `ck`. HPKE base mode doesn't authenticate the sender, so without this anyone, a relay included, could seal an attacker's key to a slot.
- A fido signer's `pub` is the raw public key: 64 bytes `x || y` for ES256, 32 bytes for EdDSA. One security key can have two credentials, so signers are counted by `factor`, never by signer.
- The recovery section is part 1's. `recovery.slot` names the recovery slot in `slots`.
- A table over 1 MiB is rejected like any object. That is thousands of slots, so it isn't a limit anyone meets.

### Table signatures

```
table-sig = { "t": "table-sig", "v": 1, "vault": ..., "table": 32 bytes, "signer": id,
              "kind": "fido" | "ed25519" | "device", "sig": bytes,
              "ad": bytes, "cd": bytes }      ; only when kind is fido: authenticatorData and clientDataJSON
```

- A `table-sig` signs the table hash in `table`, not itself, so the rule above about hashing without `sig` doesn't apply to it. `ed25519`: a password or recovery key signer, over `["tacit v1 table signature", vault, table hash]`. `device`: a device's `sign` key, the same with `table cosign`.
- `fido`: the assertion's challenge is the table hash itself, as in design.md. Verification checks that `SHA-256(rp)` equals the `rpIdHash` in `ad`, that the UP and UV flags are both set, that `cd` is `webauthn.get` with the table hash as its challenge, and the signature over `ad || SHA-256(cd)`. The origin isn't checked, since Windows and Android build it *dih*ferently and the RP ID hash is what binds the credential.
- A signer added to the signer list by a table must also sign that table, so a key nobody holds can't be put in the list.

### The admin rule

Each element of `rule` is one way to be allowed to change the table. A set of signatures satisfies an element when it has:

1. a password signature, if `pw` is 1;
2. at least `sk` distinct security-key factors;
3. at least `port` distinct portable factors in all (security keys and recovery keys together).

Take the distinct portable factors with a valid signature. If the only one is a recovery key, it counts as none, so a set made of one printed key never satisfies anything. That is design.md's "a signer set with the recovery key needs a second portable possession factor", built into the check.

A table is only well-formed if every element has `port >= 1` and `sk <= port`, so the empty set satisfies nothing. Elements are sorted by `(pw, sk, port)` so the encoding is unique.

| Element | Meaning |
|---|---|
| `{pw: 1, sk: 1, port: 1}` | everyday admin: password and one security key |
| `{pw: 1, sk: 0, port: 2}` | recovery path 1 |
| `{pw: 0, sk: 0, port: 3}` | recovery path 2 |
| `{pw: 0, sk: 1, port: 1}` | the labelled floor, only when setup was told so |

Two printed recovery keys are two factors, as design.md's four-factor setup assumes. A photo of one is a copy of the other, though, so `sk: 1` on path 2 would stop any set of printed keys alone from satisfying it. Probably leave it as design.md has it, but not sure (todo).

### Accepting a table

A device keeps every table it has accepted, back to its **anchor**, and one of them is the **current** table. The anchor is the first table it ever held, and it got it from a trusted path rather than from sync: it made it itself at creation, the device that approved its enrolment handed over the hash of the current table (design.md, Enrolment), or it is recovering and holds the table as provisional until an enrolled device co-signs it (a `device` signature) or everything is rotated (design.md, Recovery). A recovering device can't check by itself that the co-signing key belongs to a current device, since an old table could list a revoked one. It shows the co-signer's device ID and when it was last seen, and you confirm it against a device you recognise. Probably enough, but it leans on you (todo). The anchor can have any `ver`. After that, a table `T` is accepted only if:

1. `T` decodes, and `vault` is its own.
2. `T` is well-formed (below).
3. `T.parent`, and `T.merged` if set, name tables the device has accepted, or can fetch and accept by these same rules. Otherwise `T` waits. Nothing that fails this is ever counted as seen.
4. `T.ver` is the parent's plus one, or the larger of the two parents' plus one when `merged` is set.
5. The `table-sig` objects for `T` come from signers in the **parent's** `signers` and satisfy an element of the **parent's** `rule`, with every signature valid. A table never vouches for itself.
6. Signers new in `T` have signed it too.
7. Every device that either parent has as `revoked` is `revoked` in `T`, with the same or a lower `last`. A device never comes back from revoked, so a re-enrolled device gets a new ID. A lower `last` doesn't undo anything: objects the device already merged stay merged.

An accepted table that descends from the current one becomes current. One that is an ancestor of the current table is old and is ignored, which is how a relay serving old tables gets caught. Any other accepted table is on a different branch. That is a fork, whether it forked one version back or ten.

**Well-formed:** IDs are unique within their section, and every ID a table refers to (a signer's `factor`, a device's `slots`, `recovery.slot`) is in it, and a fido or recovery-key signer's factor has the matching kind. `epoch` is the parent's, or the parent's plus one with a matching entry added to `epochs`, and `epochs` only ever grows. `pwd.gen` and `recovery.gen` stay or go up by one, and a recovery `gen` increase comes with an `epoch` increase (part 1, re-splitting). The Argon2id parameters in `pwd` and `recovery.pw` are between part 1's floor and cap. `rule` is valid as under the admin rule above, and all arrays are sorted.

### Forks

- A device marked `revoked` on a branch other than the current one is revoked at once, if the branch's signatures also satisfy an element of the **current** table's `rule` using signers still listed in the current table. Revoking early is safe, and rule 7 keeps it from being undone. Without the second condition, an admin quorum that was removed could sign a sibling of an old table that revokes everybody, and it would stick for good. A branch that fails the condition just waits like everything else.
- Everything else on either branch waits. The device keeps using the table it already accepted, shows the fork, and doesn't adopt either side.
- Resolving is an admin action: a table with `parent` set to the branch you chose, `merged` set to the other, and `ver` the larger of the two plus one. Rule 7 makes it keep every revocation from both, and it is signed by the chosen parent's rule.
- If both branches rotated, so both are at epoch `n + 1`, the two key sets share a number. The resolution lists both in `epochs` (two entries with the same `n` and different `ck`, sorted by `n` then `ck`), a value tries each key it holds for that number (the commitment in part 1 makes the wrong one fail closed), and the resolution itself rotates to a fresh epoch so everything gets re-sealed. Probably right, but not sure it's the simplest way to do it (todo).

## Epochs after rotation

- A device keeps the keys of every epoch it was sealed. It keeps a retired epoch only while some value it holds still names it, and wipes it after.
- Enrolment seals only the current epoch to the new device. Values still under an older epoch show as waiting until a device that holds both re-seals them (below).
- Rotation is a table with a higher `epoch`, `epochs` extended, `key-seal` objects for every slot that lists a kind, and nothing else changed unless the rotation comes with other changes (a revocation, say).
- A **suspended** device (design.md, Recovery) is left out of every seal from the rotation on, and its entries are held, not merged, until it is re-admitted by name or revoked.

## Layout on carriers

Objects live in per-type directories, so a device can find what it needs without reading everything.

| Path | Holds |
|---|---|
| `tables/<hash>` | `slot-table` |
| `sigs/<table hash>/<hash>` | `table-sig` for that table |
| `seals/<slot ID>/<epoch>-<kind>.<hash>` | `key-seal` |
| `entries/<entry ID>/<hash>` | `entry` |
| `summaries/<device ID>/<hash>` | `summary` |

IDs and hashes are lowercase hex. The relay and Syncthing both carry these as plain files or key-value pairs. Entry IDs, slot IDs and device IDs are visible to a carrier, and so are `dev`, `n`, `vv` and `del` in an entry. They are random, so a carrier learns when an entry changes, which device changed it, how often, and which entries were deleted, not what an entry is. That is more than design.md's relay row lists. Hiding it (padding, batching, encrypting those fields) is the open question about metadata in design.md.

## Entries

```
entry = {
  "t": "entry", "v": 1, "vault": ...,
  "id":   16 bytes,                       ; random, made when the entry is created
  "dev":  device ID,                      ; who signed this object
  "n":    u64,                            ; that device's object counter
  "vals": [ value ],                      ; may be empty
  "del":  vv | null,                      ; tombstone
  "sig":  64 bytes
}
value = { "f": text, "k": 0|1|2, "ep": u64, "vv": vv, "ct": ciphertext }   ; ct is part 1's
vv    = [ [device ID, u64], ... ]       ; sorted by device ID, zero counters left out
```

- A **write** gives each changed field a new `value` whose `vv` is the join of the `vv`s it replaces, plus the writer's own counter bumped. The field name `f` and the kind `k` are in the AAD already (part 1, `content`), so a value can't be moved to another field or kind.
- A **device counter** `n` goes up by one for every object the device signs, entries and summaries both, and is never reused. It is stored durably before the object is published.
- A **re-seal** is an entry whose values keep their original `vv` but have a new `ep` and `ct`, signed by the device that did it. It still takes a fresh `n`.
- A **delete** is an entry with no values and `del` set to the join of the `vv`s of everything it removes, plus the writer's counter.

A counter in a `vv` is the `n` of the object that bumped it, so a device's own entry in a `vv` is at most its latest `n`. An entry is accepted if its device is in the accepted table and not revoked (or revoked with `n <= last`), its signature checks, each value's `ep` is an epoch in the table, and every counter in the entry's `vv`s is at most the highest `n` this device has seen from that device. Otherwise it waits. Without the last check, an enrolled device could write counters far ahead for another device, and that device's real edits would look older than the poisoned value and be dropped. An entry from a device the table doesn't list yet waits for the table.

### Merge

An entry ID's state is built from every object a device holds for it, and doesn't depend on the order they arrive. `a >= b` means every counter in `a` is at least the same counter in `b`.

1. Per field, collect every value. Drop a value if another for the field has a `vv` strictly greater. Two values with equal `vv` are the same value: keep the one with the higher `ep`.
2. What is left for a field is one value, or several that are concurrent. Several is a conflict: the device keeps all of them and shows them to you, and you pick one by writing a new value whose `vv` is above all of them.
3. A tombstone with `del = d` removes every value with `vv <= d`, and every tombstone with `del <= d`. Values it doesn't cover (concurrent with the delete) stay, and the entry is shown as deleted on one side and edited on the other, until you resolve it.
4. If nothing is left, the entry is deleted and only the tombstone is kept.

Equal `vv` with a different `ct` at the same `ep` means a device reused a counter, most likely a restore from backup. Both are kept, the entry is flagged, and the device is named in the warning.

A value whose `vv` is below somthing the device already holds is a rollback or a duplicate. It is dropped, which is how a relay serving old versions gets caught.

Merge is a function of the set of objects, so the tests check the CRDT laws: merging is commutative, associative and idempotent over random sequences of writes, deletes, re-seals and arrival orders. Cheap, and it catches most sync bugs before a second device exists.

### Re-sealing

A device that holds both a value's epoch and the current one re-seals it as soon as it can, when the entry's device is still enrolled. Entries from devices that were never revoked are accepted under any retired epoch, as in design.md's Invariants, and entries from revoked devices past `last` are dropped without being read.

A re-seal keeps the original `vv`, so a device that alters the plaintext while re-sealing doesn't show up as an edit. Every enrolled device can already write anything with a fresh `vv`, so this isn't new power, only less visible. The re-sealing device's signature stays on the object, so history shows who did it. Same `vv` and a different `ct` at a higher `ep` is not flagged as a reused counter. Not sure that's right (todo).

### Revocation

Revoking a device sets `state: "revoked"` and `last` to the highest `n` of that device's objects the admin's device has merged. Objects from it with a higher `n` are rejected, and so is anything else it signs that a device hasn't merged yet. Objects a device already merged stay. Anything the revoked device wrote offline that nobody had seen yet is lost. The revoke screen can show how many objects that device has had since its last sync, if it's reachable.

A counter cutoff is weaker than design.md's "nothing from a revoked device that wasn't already merged": someone holding the device's signing key can sign a back-dated object with an `n` at or below `last`, and a device that never saw the real one with that `n` can't tell. One that did see it notices two objects with the same `n` and flags them. A list of kept object hashes in the revoking table would close this, at a size cost. Probably worth it, but not sure how big it gets (todo).

## Summaries

```
summary = { "t": "summary", "v": 1, "vault": ..., "dev": device ID, "n": u64,
            "ver": u64,                  ; highest table version accepted
            "ts": u64,                   ; unix seconds, advisory
            "sig": 64 bytes }
```

A device publishes one now and then, and the one with the highest `n` from a device is that device's latest. Its `n` also tells everyone how far that device's counters have got (see Entries).

`ts` is the signer's own clock and nothing is ever decided on it. It only drives the warning in design.md's Revocation, that no table or peer update has been seen for a while.

### Tombstones

Tombstones are kept and never dropped. A tombstone is the entry ID plus a version vector and a signature, a hundred bytes or so, so ten thousand deletes cost about a megabyte.

design.md drops them once every device's summary covers them. Once one is gone, nothing marks an old pre-delete value as old, so a relay can replay it and every device accepts it. Working out when it is safe needs each device to know it has seen every one of another device's objects, and a device can't tell a gap in someone's counters from a version that was legitimately replaced. Probably fine to keep them all, but not sure it holds up for a vault with years of deletes (todo).

## Password signer

This replaces design.md's version, which keeps `VS` under the UV key (todo, see the changes at the end). The vault secret `VS` is 32 random bytes, made fresh whenever the password changes or a security key is removed.

- The signer's seed is `HKDF(Argon2id(password, salt, params) || VS, "password signer", vault, 32 bytes)`, and its public half is in `signers` as `kind: "password"`. The salt and parameters are in `pwd`, new every time.
- `VS` is sealed to each security-key factor key (HPKE, label `vault secret seal`) and listed in `pwd.vs`. It is not sealed to the recovery key factor, and not stored under any content key.
- Signing needs the password, and a security key with its PIN to open `VS`. Everyday admin needs both anyway (`{pw: 1, sk: 1}`).
- Nobody can test a password guess against the public key without `VS`. Under design.md's version anyone holding the UV key could do that offline, including a phone thief who watched the PIN and a revoked device with an old epoch. Here they also need a security key with its PIN (or a copy of `VS` that left the key some other way).
- Adding a security key seals `VS` to its factor key in the same table. Removing one replaces `VS`, so the password signer and the recovery split change in that same table. The removed key's copy of `VS` would otherwise still be useful.
- A password with two printed recovery keys and no security key can't sign the password signer, so recovery path 1 needs a security key. Path 2 doesn't use the password signer, so it still works (see the changes list below).
- A stolen security key with its PIN is a guessing oracle for the password: `VS` plus the public half of the signer is enough to test guesses offline, and only Argon2id slows that down. That is the trade for closing the same hole for a device holder.

## Recovery key, printed form

The recovery key's 32-byte secret is written as 24 words from the BIP-39 English list, which is 256 bits plus the 8-bit checksum that format already has. Established encoding, no new one. Probably fine, but not sure that list suits a printed key (todo). Setup verifies the save by having you type the whole thing back, and the checksum catches a single wrong or misordered word before it is accepted. The words encode the secret only. The factor key and the signer are derived from it (part 1, and `recovery key signer`).

## Test vectors

Added to `docs/spec/vectors/`, on top of part 1's composite vault.

- A chain of tables: creation, enrolling a device, adding a security key, rotation, revoking a device, a fork with both branches rotating and its resolution. Every table, signature and seal listed by name, and the whole chain accepted in order, in a shuffled order, and with one signature missing (rejected at the right rule).
- FIDO assertions: ES256 and EdDSA, one with UV clear, one with a wrong challenge, one with a wrong RP ID, from a real authenticator and a software one.
- Merge: scripted histories (concurrent field edits, delete against edit, re-seal, counter reuse) with the expected state, and the random-order property test.
- Tombstones: an old pre-delete value replayed after the delete, to a device that has the tombstone and to a new one that got it in its first sync.

## Left for part 3

- How a device unwraps a slot's private key: the device + key combination (TPM wrap secret and hmac-secret output through a KDF), the TPM sealed object layout, and how Keystore wraps the X25519 key. The platform bindings. Part 1 and this part assume them and the prototypes check them.
- What a relay speaks: authentication, how it names things, how big a request can be. Carriers here are only layouts.
- Credential creation parameters on security keys (`credProtect`, which credential makes which signer or factor key).
- Trusted-display protocol, and the phone as a factor on the desktop.

## Changes to design.md (todo)

- The Password row of the admin signer table: `VS` is sealed to the security keys' factor keys instead of stored under the UV key, so guessing needs a key and its PIN, not just a device.
- Recovery path 1 then needs a security key. With both security keys lost, the password and two printed keys can still rebuild the recovery secret but can't sign a table, so design.md's path 1 and its four-factor setup stop working without one. Sealing `VS` to the printed keys too would fix that and bring the guessing oracle back for anyone who has a photo of one. Probably sealing to security keys only, but not sure (todo).
- The threat model's stolen security key row says "nothing from the vault". With a key and its PIN, offline guesses at the password signer's public key become possible, limited only by Argon2id. That row needs a line.
- The Admin signatures section gains the rule format, and says the parent table is what checks a new one.
- The Sync section's Deletes paragraph says tombstones are dropped once every device's summary of the highest counters covers them. Part 2 has no counter summaries and keeps tombstones (see Tombstones).
- The relay row of the threat model lists device count, sync times and object counts and sizes. Carriers also see which device signed which entry and how often each entry changes (`dev`, `n` and `vv` are plaintext), and which entries were deleted.
- The password-share sentence in the recovery section (a guess can't be checked without two more shares) is about the recovery slot only and already says so.
- The 24-word printed form fills in what design.md lists as open.
