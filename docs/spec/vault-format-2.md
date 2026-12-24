# Vault format, part 2: slot table, entries and sync

Draft. Continues [part 1](vault-format.md), whose encoding, labels and object rules all apply here. Part 2 covers the signed slot table, admin signatures, entries and how they merge, checkpoints (what retires tombstones, old epochs and old tables), epochs after rotation and the layout carriers use. [design.md](../design.md) says why; this says exactly what bytes.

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
| `summary` | Where a device is, and its checkpoint ack | its own hash |
| `manifest` | A chunk of the live state below a checkpoint cut | its own hash |

A table's signatures are separate objects so they can arrive in any order over any carrier and the table keeps one name. Everything else about "named by hash" is part 1.

Objects signed with a device key or an admin signer leave `sig` out when they're hashed for signing. Every Ed25519 signature below is over the CBOR encoding of `["tacit v1 <purpose>", vault, SHA-256(object without sig)]`, with these purposes added to part 1's labels:

| Purpose string | Used for |
|---|---|
| `table signature` | `table-sig` from a password or recovery key signer |
| `table cosign` | `table-sig` from a device |
| `entry signature` | `entry` |
| `summary signature` | `summary` |

## Slot table

```
slot-table = {
  "t": "slot-table", "v": 1, "vault": ...,
  "ver":     u64,                 ; parent's plus one, 1 for the first
  "parent":  32 bytes | null,     ; null only at ver 1
  "merged":  32 bytes | null,     ; the other branch, only in a fork resolution
  "epoch":   u64,                 ; current key epoch
  "epochs":  [ { "n": u64, "ck": [32 bytes, 32 bytes, 32 bytes, 32 bytes] } ],   ; one per key kind, only epochs at or above floor.ep
  "floor":   { "ep": u64, "cut": vv, "live": [32 bytes] },   ; last committed checkpoint, see Checkpoints
  "next":    { "ep": u64, "cut": vv } | null,                ; an open checkpoint
  "devices": [ device ],
  "retired": [16 bytes],           ; IDs of revoked devices a commit has left out of devices
  "slots":   [ slot ],            ; part 1
  "factors": [ factor ],
  "signers": [ signer ],
  "rule":    [ { "pw": 0|1, "sk": u8, "port": u8 } ],
  "pwd":     { "salt": 16 bytes, "argon": [m, t, p] },   ; the password signer's salt and parameters
  "recovery": { "gen": u64, "k": u8, "slot": slot ID,
                "sealed": [ { "factor": id, "seal": share-seal } ], "pw": password-share }
}
```

Every array is sorted by the bytes of its ID (by `n` for `epochs`), so one table has one encoding. The table holds public keys and random IDs only, and no names or labels: those live in the index, since the table is plaintext on every carrier.

```
device = { "id": 16 bytes, "sign": 32 bytes,       ; Ed25519, signs entries and summaries
           "slots": [slot IDs], "state": "active" | "suspended" | "revoked" }
factor = { "id": 16 bytes, "kind": "security-key" | "recovery-key", "pub": 32 bytes }   ; X25519, part 1
signer = { "id": 16 bytes, "kind": "fido" | "password" | "recovery-key", "pub": bytes,
           "factor": id,                           ; not for password
           "alg": -7 | -8, "cred": bytes, "rp": text }   ; only for fido
```

- `epochs[].ck` is `SHA-256(HKDF(content key, "content commit", 32 bytes))` per key kind. A `key-seal` is only accepted if the key it opens to hashes to the table's `ck`. HPKE base mode doesn't authenticate the sender, so without this anyone, a relay included, could seal an attacker's key to a slot.
- A fido signer's `pub` is the raw public key: 64 bytes `x || y` for ES256, 32 bytes for EdDSA. One security key can have two credentials, so signers are counted by `factor`, never by signer.
- The recovery section is part 1's. `recovery.slot` names the recovery slot in `slots`.
- A table over 1 MiB is rejected like any object. That is thousands of slots, so it isn't a limit anyone meets.
- A new vault starts with `floor = {ep: 1, cut: [], live: []}` and `next = null`. Nothing is `<= []`, so merge and acceptance behave as if the field wasn't there until checkpoints exist. It is in the format from the start so they can slot in later without a new table version.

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

Two printed recovery keys are two factors, as design.md's four-factor setup assumes. A table lists at most `k - 1` recovery-key factors (the threshold `k` from part 1 is 3 in v1), so photos of printed keys alone never reach `k` shares: they can't rebuild the recovery secret, and they never satisfy path 2, which needs a security key with its PIN. That is a rule on the table and not only something setup does, so an admin's re-split can't add a third. The path 1 and path 2 elements have `port` of `k - 1` and `k`. Path 1 has no such floor: the password and photos of both printed keys satisfy `{pw: 1, sk: 0, port: 2}` with no security key, so a phished password is then enough to administer. Anyone holding two portable factors and a guessed password share can already rebuild the recovery secret, which opens everything, so adding `sk: 1` there would only stop administering, not reading, and it would break design.md's path 1 when both security keys are lost. The rule stays as design.md has it.

### Accepting a table

A device keeps the tables it has accepted from its **prune point** on (see Checkpoints), and one of them is the **current** table. Its **anchor** is the first table it ever held, and it got it from a trusted path rather than from sync: it made it itself at creation, the device that approved its enrolment handed over the hash of the current table (design.md, Enrolment), or it is recovering and holds the table as provisional until an enrolled device co-signs it (a `device` signature) or everything is rotated (design.md, Recovery). A recovering device can't check by itself that the co-signing key belongs to a current device, since an old table could list a revoked one. It shows the co-signer's device ID and when it was last seen, and you confirm it against a device you recognise. That leans on you, and nothing lighter exists: the recovering device has no other way to tell a current device from a revoked one that signed an old table. Asking for two co-signers would only help if two enrolled devices are reachable, and the other branch (nobody reachable, so everything rotates) already covers when they aren't. Recovery in tacitctl only reads and takes the newest table it finds without the co-signing step, so a table planted in the sync folder could show a wrong view, never a readable value since it has no content keys (todo, the co-sign comes with the relay). The anchor can have any `ver`. After that, a table `T` is accepted only if:

1. `T` decodes, and `vault` is its own.
2. `T` is well-formed (below).
3. `T.parent`, and `T.merged` if set, name tables the device has accepted, or can fetch and accept by these same rules. Otherwise `T` waits. Nothing that fails this is ever counted as seen. A table whose parent is below the prune point is recognised and shown, not just waited on (see Pruning).
4. `T.ver` is the parent's plus one, or the larger of the two parents' plus one when `merged` is set.
5. The `table-sig` objects for `T` come from signers in the **parent's** `signers` and satisfy an element of the **parent's** `rule`. A `table-sig` that doesn't verify, names no signer in the parent's list or is for another table is ignored, so a carrier adding junk next to a good set can't block `T`. A table never vouches for itself.
6. Signers new in `T` have signed it too.
7. Every device that either parent has as `revoked` is `revoked` in `T`, unless `T` commits a checkpoint that retires it (see Checkpoints). A device never comes back from revoked, so a re-enrolled device gets a new ID.
8. If `T` commits a checkpoint, this device's own latest `ack` matches it (see Checkpoints). Otherwise `T` waits and is shown, like a fork. This is checked when the device first takes `T`. It keeps the hashes of the commits it has taken above its prune point in its own local state, which no carrier writes to, and a commit in that list passes again when the device reads the chain from an anchor below it, so a later ack can't undo it.

An accepted table that descends from the current one becomes current. One that is an ancestor of the current table is old and is ignored, which is how a relay serving old tables gets caught. Any other accepted table is on a different branch. That is a fork, whether it forked one version back or ten.

**Well-formed:** IDs are unique within their section, and every ID a table refers to (a signer's `factor`, a device's `slots`, `recovery.slot`) is in it, and a fido or recovery-key signer's factor has the matching kind. At most `k - 1` factors are `recovery-key`. An ID in `retired` isn't in `devices`, and `retired` only grows, and only in a commit, by exactly the devices that were revoked in the table that opened the checkpoint (the oldest table up the parent line that carryed that `next` unchanged under the same floor). A device revoked after that stays in `devices` until the next commit. `epoch` is the larger of the parents' (a fork resolution has two), or that plus one with a matching entry added to `epochs`, which is a rotation. `floor` is the parent's, or in a commit the parent's `next` with the `live` its acks name, never lower, and `floor.ep <= epoch`. `epochs` holds exactly the epochs from `floor.ep` up. `next` is the parent's carried along unchanged, or null, or new with `ep` equal to the table's own `epoch` and `cut` at least `floor.cut`. A table that raises `epoch` always has a new one. At most one password signer is listed. A table that raises `epoch` replaces it with a new one, since `VS` is new, or lists none if every signature on it is from an element with `pw: 0` (see Password signer). Any other table carries the parent's password signer and `pwd` unchanged, except when it adds one after none (signed by a `pw: 0` element, and the new signer signs it too, rule 6). `recovery.gen` stays or goes up by one, and a recovery `gen` increase comes with an `epoch` increase (part 1, re-splitting). The Argon2id parameters in `pwd` and `recovery.pw` are between part 1's floor and cap. `rule` is valid as under the admin rule above, is never empty and has no repeats, and all arrays are sorted. `epoch` and `recovery.gen` start at 1. `recovery.slot` is a slot of kind `recovery`. Each `ck` lists the four hashes in key kind order. A password, recovery-key or EdDSA signer's `pub` is 32 bytes.

### Forks

- A device marked `revoked` on a branch other than the current one is revoked at once, if the branch's signatures also satisfy an element of the **current** table's `rule` using signers still listed in the current table, with the password counted as met and at least one of the signatures from a security key still listed. Revoking early is safe, and rule 7 keeps it from being undone. Without the second condition, an admin quorum that was removed could sign a sibling of an old table that revokes everybody, and it would stick for good. The password is counted as met because every rotation replaces the password signer, so a sibling branch that rotated never carries the current one. The security key is needed because with the password counted as met, photos of both printed keys would satisfy `{pw: 1, sk: 0, port: 2}` and forge a revocation of every device with no password. A removed security key alone can't pass either. A branch that fails the condition just waits like everything else, and the device shows what it holds back.
- Everything else on either branch waits. The device keeps using the table it already accepted, shows the fork, and doesn't adopt either side.
- Resolving is an admin action: a table with `parent` set to the branch you chose, `merged` set to the other, and `ver` the larger of the two plus one. Rule 7 makes it keep every revocation from both, and it is signed by the chosen parent's rule. A device holds the table of every valid branch it has seen, so it can open that branch's seals of `VS` if it has a `device-key-pin` slot there, and signs with that branch's password signer. A resolution that rotates then lists a new one like any other rotation.
- If both branches rotated, so both are at epoch `n + 1`, the two key sets share a number. The resolution lists both in `epochs` (two entries with the same `n` and different `ck`, sorted by `n` then `ck`), a value tries each key it holds for that number (the commitment in part 1 makes the wrong one fail closed), and the resolution itself rotates to a fresh epoch so everything gets re-sealed. The simpler-looking alternative, throwing away the losing branch's keys, would make every value written under them unreadable for good, which is the loss this design avoids everywhere else. A resolution rotates whenever the other branch is ahead of its parent, with an epoch or a recovery generation the parent lacks, since the parent's seals, password signer and recovery section don't cover those.

## Epochs after rotation

- A device keeps the keys of every epoch it was sealed until a checkpoint commit retires them (see Checkpoints), and wipes them then.
- Enrolment seals only the current epoch to the new device. Values still under an older epoch show as waiting until a device that holds both re-seals them (below).
- Rotation is a table with a higher `epoch`, `epochs` extanded, `key-seal` objects for every slot that lists a kind, and nothing else changed unless the rotation comes with other changes (a revocation, say). A rotation only comes with a revocation, a re-split or a recovery. There is no scheduled one, since a checkpoint doesn't need it (see Checkpoints).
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
| `manifests/<hash>` | `manifest` |

IDs and hashes are lowercase hex. The relay and Syncthing both carry these as plain files or key-value pairs. Entry IDs, slot IDs and device IDs are visible to a carrier, and so are `dev`, `n`, `vv` and `del` in an entry. A manifest also lists every live entry ID, field name and `vv` below a cut in one file. They are random, so a carrier learns when an entry changes, which device changed it, how often, and which entries were deleted, not what an entry is. That is more than design.md's relay row lists. Hiding it (padding, batching, encrypting those fields) is the open question about metadata in design.md.

## Entries

```
entry = {
  "t": "entry", "v": 1, "vault": ...,
  "id":   16 bytes,                       ; random, made when the entry is created
  "dev":  device ID,                      ; who signed this object
  "n":    u64,                            ; that device's object counter
  "vals": [ value ],                      ; may be empty, sorted by encoding, no repeats
  "del":  vv | null,                      ; tombstone
  "sig":  64 bytes
}
value = { "f": text, "k": 0|1|2, "ep": u64, "vv": vv, "ct": ciphertext }   ; ct is part 1's, kind 3 is never used for content
vv    = [ [device ID, u64], ... ]       ; sorted by device ID, zero counters left out
```

- A **write** gives each changed field a new `value` whose `vv` is the join of the `vv`s it replaces, plus the writer's own counter bumped. The field name `f` and the kind `k` are in the AAD already (part 1, `content`), so a value can't be moved to another field or kind.
- A **device counter** `n` goes up by one for every object the device signs, entries and summaries both, and is never reused. It is stored durably before the object is published. Two different objects with the same device and `n` are both kept and the device is flagged, since it's either a restore from backup or a forgery.
- A **re-seal** is an entry whose values keep their original `vv` but have a new `ep` and `ct`, signed by the device that did it. It still takes a fresh `n`.
- A **delete** is an entry with no values and `del` set to the join of the `vv`s of everything it removes, plus the writer's counter.

A counter in a `vv` is the `n` of the object that bumped it, so a device's own entry in a `vv` is at most its latest `n`. An entry is accepted if its device is in the accepted table and not revoked (a revoked device's objects are covered under Revocation), its signature checks, each value's `ep` is an epoch in the table (so at or above `floor.ep`), and every counter in the entry's `vv`s is at most the highest `n` this device has seen from that device (what the floor's `cut` covers counts as seen, since a commit threw those entries away on every device), except counters of devices that are revoked or retired, which have no later edits to poison. Otherwise it waits. Without the last check, an enrolled device could write counters far ahead for another device, and that device's real edits would look older than the poisoned value and be dropped. An entry from a device the table doesn't list yet waits for the table, and so does one whose `vv` has an ID that is not listed, revoked or retired: a writer can only know an ID once it holds a table that has it.

### What an entry holds

Field names and kinds are fixed per kind of entry, so every device puts the same field under the same key. A field with a name a device doesn't know is merged like any other and not shown. Text is UTF-8.

A login:

| `f` | `k` | Holds |
|---|---|---|
| `title` | 0 | What the list shows |
| `username` | 0 | |
| `url` | 0 | |
| `password` | 1 | |
| `totp` | 1 | The base32 secret, RFC 6238 with SHA-1, 6 *dih*gits and 30 seconds |
| `notes` | 1 | |

A passkey, which is any entry with a `cred` field:

| `f` | `k` | Holds |
|---|---|---|
| `rp` | 0 | The relying party ID |
| `cred` | 0 | The credential ID, 16 random bytes made with the passkey |
| `user` | 0 | The user handle the site gave, up to 64 bytes |
| `username` | 0 | The site's `user.name` |
| `display` | 0 | The site's `user.displayName`, left out when it is empty |
| `key` | 2, or 1 for a passkey not marked UV | The P-256 private scalar, 32 bytes big-endian, used with ES256 (COSE -7) |

- Marking a passkey UV or not is a write of `key` under the other kind. Merge goes by `f`, so the newer value replaces the older one whichever kind it is under.
- The credential ID isn't the entry ID. Entry IDs are visible to carriers and credential IDs to sites, and keeping them apart means the two can't be joined.
- Every vault passkey is *dih*scoverable, whatever the site asked for, as with the platform providers. A site that made a non-discoverable one sends its ID in the allow list anyway.
- The signature counter is always 0, which tells a site that the passkey can be on more than one device.
- ES256 only. Another algorithm would come as another field name.

### Merge

An entry ID's state is built from every object a device holds for it, and doesn't depend on the order they arrive. `a >= b` means every counter in `a` is at least the same counter in `b`.

1. Per field, collect every value. Drop a value if another for the field has a `vv` strictly greater. Two values with equal `vv` are the same value: keep the one with the higher `ep`. At the same `ep`, two devices have re-sealed it into that epoch, and the one whose value orders lower (by `f`, `k`, `ep`, `vv`, then `ct`) is kept.
2. What is left for a field is one value, or several that are concurrent. Several is a conflict: the device keeps all of them and shows them to you, and you pick one by writing a new value whose `vv` is above all of them.
3. A tombstone with `del = d` removes every value with `vv <= d`, and every tombstone with `del <= d`. Values it doesn't cover (concurrent with the delete) stay, and the entry is shown as deleted on one side and edited on the other, until you resolve it.
4. If nothing is left, the entry is deleted and only the tombstone is kept, until a checkpoint commit retires it.

Rule 0 (see Checkpoints) comes before all of these.

Equal `vv` with a *dih*ferent `ct` at the same `ep` from one device means that device reused a counter, most likely a restore from backup. Both are kept, the entry is flagged, and the device is named in the warning.

A value whose `vv` is below somthing the device already holds is a rollback or a duplicate. It is dropped, which is how a relay serving old versions gets caught.

Merge is a function of the set of objects, so the tests check the CRDT laws: merging is commutative, associative and idempotent over random sequences of writes, deletes, re-seals and arrival orders. Cheap, and it catches most sync bugs before a second device exists.

### Re-sealing

A device that holds both a value's epoch and the current one re-seals it as soon as it can, as long as it has the value merged. Entries from devices that are still enrolled are accepted under a retired epoch while it is at or above the floor. design.md's Invariants say any retired epoch, which has to change (see the changes at the end). A revoked device's values that were merged before its revocation get re-sealed too, which is how they outlive the retired epoch (see Revocation).

A re-seal keeps the original `vv`, so a device that alters the plaintext while re-sealing doesn't show up as an edit. Every enrolled device can already write anything with a fresh `vv`, so this isn't new power, only less visible. The re-sealing device's signature stays on the object, so history shows who did it.

Same `vv` and a different `ct` at a higher `ep` is a re-seal, not a reused counter. A device that holds the keys of both epochs decrypts both copies when the second one arrives and compares them, and if the plaintext differs it flags that value (the field and the `vv`, so a sibling's mismatch can't hide behind the others) and names the device that signed the higher `ep` copy (at the same `ep`, both devices, since either could be the one that changed it). The flag is kept on the device, since merge is a function of the objects and can't hold it. The higher `ep` copy is still the one kept, since the other goes at the next commit. This catches a bug in a re-seal as well as a device doing it on purpose, and costs one extra decryption per re-seal.

The comparison has to run on arrival, because merge rule 1 drops the lower `ep` copy straight away. Either copy can arrive first, it runs when the second one does. A device that never held the old key can't compare, and a re-seal that reaches a device after the commit that retired the old epoch is taken as it is. So a device re-sealing on purpose is only caught if some device holding the old key saw both copies first. That is accepted: an enrolled device can write anything with a fresh `vv` anyway, so this only decides how visible it is.

### Revocation

Revoking a device sets `state: "revoked"`. From the moment a device accepts that table, it rejects every object signed by the revoked device that it hasn't already merged, whatever its `n`. Objects it already merged stay, and the enrolled devices that merged them re-seal them under the new epoch (the rotation that comes with a revocation needs that anyway). A device that never saw one of them gets it from that re-seal, which an enrolled device signed, and never from the revoked device itself. tacitctl reloads every entry on every open, so it keeps the hashes it had merged at its last open in `local/merged` and takes a revoked device's entry again only if it is listed there (that is what "already merged" means across a restart). The file is as long as the entries on disk and is rewritten on every open.

So once a device has accepted the revoking table, someone holding the stolen device's signing key can't slip a back-dated object in on it, because the only path left for the revoked device's work is through the others. Before it accepts the table, nothing stops it merging such an object, which is the relay withholding a revocation case in design.md. If two objects from the device then turn up with the same `n`, they are both kept and flagged, as above.

Anything the revoked device wrote that no enrolled device had merged before accepting the table is lost, since nobody can re-seal it. Entries held from a suspended device count as unmerged, so revoking it drops them. The revoke screen can show how many objects that device has had since its last sync, if it's reachable. Once a commit has retired the device, an entry that names it as signer is thrown away unread: the device had no key for any epoch at or above the floor, so nothing it signed can be kept, and its public key is no longer in the table to check anything against.

## Summaries

```
summary = { "t": "summary", "v": 1, "vault": ..., "dev": device ID, "n": u64,
            "tab": 32 bytes,             ; hash of the current table (not "ver", which isn't unique across forks)
            "ack": { "next": 32 bytes, "live": [32 bytes] } | null,   ; checkpoint ack: SHA-256 of the `next` object, see Checkpoints
            "ts": u64,                   ; unix seconds, advisory
            "sig": 64 bytes }
```

A device publishes one now and then, and the one with the highest `n` from a device is that device's latest. Its `n` also tells everyone how far that device's counters have got (see Entries).

`ts` is the signer's own clock and nothing is ever decided on it. It only drives the warning in design.md's Revocation, that no table or peer update has been seen for a while.

## Checkpoints

A checkpoint retires what nothing can need any more: tombstones, epochs below the floor, old tables and revoked devices. Without it all of those only ever grow. It has two steps, **open** and **commit**, and a commit only happens once every device that isn't revoked has said its state matches.

A timer or the floor alone can't retire a tombstone. Say S is offline and holds a live value V, and the relay withholds the delete from S. S gets the new epoch's keys and re-seals V under it (the same hazard exists with no new epoch, when the relay replays the old value after the tombstone is gone). Everyone else drops the tombstone once the floor passes it, and then the relay delivers S's re-seal: it is at or above the floor and its `vv` is below the delete, and V is back. Something has to show that S merged the tombstone, and that is what the acks do.

`cut` is a `vv`. For each device it holds the highest `n` the opening device had merged from it. `x <= cut` means every counter in `x` is at most the same device's counter in `cut`, with a missing one counted as 0.

### Open

An admin table sets `next` to `{ep: its own epoch, cut}`, with `cut` at least `floor.cut` so a checkpoint never loosens what the last one froze. A later table replaces a `next` that never committed, and carries the same `next` along unchanged if it does something else (an enrolment, say). A table that raises `epoch` can't carry it along: it opens a new `next` at its own epoch, which also resets the acks. Otherwise the commit would stop at the old epoch and its keys would stay held.

An ack names the checkpoint by the SHA-256 of its `next` object (the map as it is encoded inside the table), not by the table that opened it. Tables change hash with every other change, and a device enrolled while a checkpoint is open never saw the opening table. That device acks an empty manifest (`live` is `[]`, no chunks), which only blocks the commit until it has synced.

### Manifest and ack

For an open checkpoint a device builds its **manifest**: the merge (Merge, rules 1 to 4) of every value and tombstone it holds with `vv` or `del <= cut`. Its items are the values left over, plus tombstones that a left-over value is concurrent with.

```
manifest = { "t": "manifest", "v": 1, "vault": ..., "items": [ item ] }
item     = { "e": entry ID, "f": text, "vv": vv } | { "e": entry ID, "del": vv }
```

Items are sorted by their encoding, then chunks are filled in that order and a new chunk starts when the next item wouldn't fit under 512 KiB (a guess, todo), so equal manifests always give equal chunks. A chunk with no items is malformed: an empty manifest is no chunks at all (`live` is `[]`), and an empty chunk would be a second way to say it. The chunk hashes are the device's `live`, sorted by their bytes like `floor.live`, and a summary whose `live` isn't sorted is malformed, so a commit's `live` and an ack's compare byte for byte. Merge only reads plaintext fields, so a device builds this without any content key.

A device publishes `ack` in its summary once it has accepted a table whose `next` is this one and every live value it holds is at `ep >= next.ep`, re-sealing first if it has to. It publishes again whenever its manifest changes.

### Commit

A commit is a table whose `floor` is the parent's `next`, with `live` set to the chunk hashes the acks name. It sets its own `next` to null, or to a new checkpoint in the same table when it opens the next one straight away. It is signed (the parent's admin rule, as for any table) only when every device not revoked in it has a latest summary with an `ack` that names that `next` and that `live`. A device accepts a commit only if its own latest `ack` is the same one when it first takes it (acceptance rule 8), otherwise the commit waits and is shown.

A device that is waiting because it holds something `<= cut` that the others don't have offers to re-write it with a fresh `vv`, the same way commit step 1 does for its own writes. Otherwise, if the commit went ahead without it (a relay hid its newer summary from whoever signed), the others would reject that write under rule 0 and it would be lost.

On accepting a commit a device:

1. re-seals to the current epoch every value it holds with `ep < floor.ep` whose `vv` is not `<= cut` (its own unsynced writes);
2. drops values with `ep < floor.ep`, and every value or tombstone `<= cut` that isn't a manifest item;
3. wipes the keys of epochs below `floor.ep` and deletes their seals;
4. if `cut` has a counter for itself that is above its own, moves its counter past it and flags a restore from backup.

Step 4 runs first in practice, since the re-seals in step 1 take fresh counters and a restored device would reuse some of its old ones.

From then on, **Merge rule 0** applies: a value or tombstone with `vv` or `del <= floor.cut` is kept only if it is a manifest item. Values with `ep < floor.ep` are rejected, not left waiting.

### Why it holds

- Merge is a join. If every device's manifest is equal, the manifest is the merge of everything anyone holds below the cut.
- After the cut an honest device only creates objects `<= cut` as re-seals, which keep their `vv`.
- Rule 0 freezes everything below the cut at the manifest on every device, new, recovering and restored ones too, whatever a relay replays. Tombstones above the cut are kept, so the usual merge rules cover them.
- In the straggler case, S's manifest can only equal the others' once S has merged the tombstone. S's earlier re-seal of V is `<= cut` and not an item, so everyone rejects it.
- Nothing is lost: the ack needs every live value at `ep >= next.ep`, so every item has a copy at or above the floor on every device that isn't revoked.
- The cases:
  - A suspended device, or one offline for months, can't ack, so it blocks the commit until you re-admit or revoke it.
  - If both branches of a fork rotated, devices don't adopt a forked opening table, so nothing commits until the fork is resolved, and the duplicte epoch numbers fall below the floor.
  - A device restored from backup has its stale re-seals rejected by rule 0, and its own writes after the cut that sit below the floor are kept by step 1.

### Pruning

The **prune point** is the newest commit that every device not revoked names in its latest summary's `tab` (that commit, or a descendant of it).

- Tables and their signatures older than the prune point are deleted, locally and on carriers.
- The prune point never moves back. A restored device's old `tab` can't pull it back.
- An offline device holds a table at or above it, since its own latest `tab` is, so it can walk forward. A device restored from a backup can be behind the tables that were deleted. It re-anchors the way a recovering device does: an enrolled device co-signs the current table and you confirm it. It refuses if its own device ID is already revoked in that table, and if no enrolled device is reachable it recovers as a new device does, suspending the others and rotating.
- A table is **below the prune point** when its `ver` is at or below the prune point's and it doesn't descend from it, or when its parent can't be got from any carrier. That is recognised, not waited on. It is never accepted. Every device shows a warning that stays up until you act on it, names each change on the dropped branch, lists every revocation that wasn't applied, and offers to redo all of it as one table. Warnings are grouped by the table the branch forked from, so an old quorum minting branches can't bury a real one under copies. A device can't check the branch's own signatures against their parent, which is gone, so it checks them only against the current rule, which is stricter. A revocation on it applies only under the first Forks bullet (the current rule and signers, with a security key among them, and the signatures are `fido` ones, which need the key's PIN-verified flag), otherwise it is shown and not applied. Everything else on it is dropped, a signer removal after a phish included, so you redo it.
- That is a fork that branched before the last checkpoint, which should be rare: a device restored from backup that signs before it syncs, a recovering device served a stale table by a relay, a branch held only by devices the main chain later revokes, or someone with an old quorum building one on purpose. Keeping the old tables so these could merge would mean keeping every table forever, since all of them can fork from any table. Dropping hides nothing: the branch is shown on every device that sees its table, and a relay that withholds it hides it the same as any other table.
- A fork resolution takes the floor and `next` of the parent with the higher floor, and has the chosen parent's devices with anything revoked on the other side marked revoked (acceptance rule 7). Two floors can have been committed across two branches only when the acks switched in between (see the open points at the end). A resolution that would lower a floor, by `ep` and then by `cut`, is not valid. So if one branch committed, you resolve towards it.
- A commit moves any device that was revoked in the table that opened it from `devices` to `retired`. A device that never held that table (it was enrolled while the checkpoint was open) can't tell which devices were revoked then, so it accepts a commit that retires any subset of the devices revoked in the oldest table it holds that carries the `next`. It doesn't build that commit itself, since its guess could retire more than a device holding the opener accepts. A device enrolled before the checkpoint opened commits it, and a rotation run on the device that never held the opener opens a new checkpoint without committing the old one. The counter check exempts revoked and retired IDs alike. `retired` is 16 bytes per device ever revoked, which is bounded by how many devices a vault ever had and not by time.

Deleting from a carrier is only housekeeping, since a relay can keep anything and nothing relies on it. Seals go when `epoch < floor.ep` or the slot isn't listed. Entry objects go when every value or tombstone in them is dominated by something kept, or is `<= cut` and not an item, or has `ep < floor.ep`. Only each listed device's latest summary stays. Manifests go once no table at or above the prune point names them and no device's latest summary acks them.

### When a checkpoint runs

A checkpoint is one admin table that opens a new `next` and commits the previous one if it's ready, with no key rotation: `next.ep` is the table's own epoch, so what it retires is what is already dead (tombstones, tables older than the commit, retired devices, and any epoch below the current one). Keys are rotated only by a revocation or a re-split. Any admin table can commit a ready `next`.

A table that rotates (a revocation, a re-split, a recovery) always opens a `next` at its new epoch, so the old keys start towards retirement in the same table and nothing extra is asked for. A device prompts for the commit as soon as every ack is in. Without a rotation, a device prompts for a checkpoint when what one would retire passes a size: the tombstones, the old tables it still holds (before the first commit that is every table) and the retired IDs together, 256 KiB by default and user-set (the number is a guess, todo). So growth is bounded by that size plus however long a missing device is allowed to block, not by a calendar, and a vault that is never written to is never asked. Rotating on purpose, as a re-split with nothing else changed, is always available, and is what a suspected silent theft calls for. Nothing rotates keys on a timer. A device that hasn't acked blocks the commit, and the screen shows it with its last-seen time, so you wait for it or revoke it in that same table.

It is the same admin table as any change, signed by the parent's rule (the password and a security key). Devices don't sign it for themselves. Even in the tightest form, where a device can only commit a `next` an admin table already opened, it would save only the commit prompt after a rotation, break the rule that no admin signer set is made of device factors, and add a second way to accept a table.

### Open points

- Nothing stops an admin table from changing a listed device's `sign` key. In `tacitctl` the ceremonies check a device's own summaries against the key its anchor table lists, and tidy checks every summary against the current table, so the two can disagree after such a change. Probably a device's `sign` never changes once it's listed, and re-keying a device means enrolling it again, but not sure (todo).
- The list of commits a device has taken (rule 8) keeps everything it took until its anchor moves up to a new prune point, and then keeps the ones it holds above that point, since a hash it doesn't hold can't be placed above or below it, and keeping those would keep a dead branch's commits forever. A commit above the point that a carrier holds back at exactly that moment drops off the list, and if the device's ack has moved past it by the time it shows up again, it waits on rule 8. Rare, since every device is already past the point, but not impossible (todo).
- A version vector keeps a component for every device it has ever carried, retired ones included. That is bounded by the number of devices ever enrolled (a handful, about 24 bytes each), not by time, so it isn't pruned. Dropping a component isn't safe either: it can turn two concurrent values into a dominated one.
- An ID that is not listed, revoked or retired is never exempt from the counter check, so it waits. Exempting unknown IDs would let an enrolled device write a huge counter for an ID it learned at enrolment: it would be accepted where the table isn't known yet and held back where it is, so what a device keeps would depend on arrival order and merge would stop being a function of the objects. A new device receives `retired` with the table, so values that carry a retired device's counter don't wait forever on it.
- Objects that wait (parent not known, table not seen yet) aren't stored by the device. They stay on the carrier, and the device reads them again when what they wait for arrives. What it holds is bounded by what it has accepted, whatever a relay supplies.
- Fork and commit orderings, including "higher floor wins" for a resolution, are covered by the chain tests in `tacit-core`. The published vector has a fork but no resolution yet (todo, see the test vectors).
- "At most one floor can have been committed across two branches" assumes both branches need the same devices' acks. Two branches that revoke each other's devices can each commit, when every device's latest ack switches from one branch's `next` to the other's between the two commits (rule 8 only stops a device taking both while its ack names one). A resolution then takes the higher floor, by `ep` and then by a `cut` that contains the other's, and one that would take the lower is invalid. If neither cut contains the other there is no valid resolution at all (todo: probably a commit on one branch whose `next` is the join of both cuts, once everyone acks it). The test chain tries both cases.
- Chunk size and item size are guesses (todo).
- A device whose manifest can never equal the others' waits forever, for example when one device holds an object `<= cut` that never reaches the rest. That only stalls cleanup, but a stall nobody sees is the thing this section exists to prevent, so the ceremony screen names the device that isn't matching.
- A device's counter is the highest `n` it has signed. A device that receives an object it signed and doesn't hold, with an `n` above that counter, moves its counter past it and flags a restore from backup. An object it signed and doesn't hold with an `n` equal to its counter is a collision, kept and flagged as above. Anything it wrote between the restore and this point, with a lower `n` than the lost history has, would be dominated by the lost values and lost quietly, so the values it wrote since are written again with a `vv` past what it got back, the way commit step 1 does. A relay can withhold the device's own objects, and then only commit step 4 catches the restore. (todo) `tacit-core` does the first part only, the counter moves past an object it sees ahead of it and the restore is flagged, but not the equal `n` collision (an own object at the counter that isn't loaded yet looks the same as a lost one at startup) and not the re-write of what it wrote since.
- Manifests list the live entry IDs, field names and `vv`s in one place, and `tab` and `ack` show when each device catches up. Entries already show the first part.

## Password signer

The password signer changes design.md (see the changes at the end). Its extra input, the vault secret `VS`, is the fourth key kind from part 1: kind `3`, 32 random bytes made with every epoch next to the three content keys. It has its own entry in `ck`, is sealed like a content key (label `content-key seal`), and nothing is ever encrypted under it. A device opens it only for an admin action and wipes it afterwards, like the UV key.

- The signer's seed is `HKDF(Argon2id(password, salt, params) || VS, "password signer", vault, 32 bytes)`, and its public half is in `signers` as `kind: "password"`. The salt and parameters are in `pwd`, new every time.
- `VS` is sealed only to `device-key-pin` slots and to the recovery slot. The default `keys` are `[2, 3]` for a `device-key-pin` slot and `[0, 1, 2, 3]` for the recovery slot, and no other slot lists `3`. The slot-matrix tests assert that.
- Whoever opens `VS` derives the public key from a password guess and compares it with the one in the table. A mismatch means the password is wrong, since `VS` is authenticated by the seal and `ck`.
- Every table that raises `epoch` replaces the password signer with a new one, because `VS` is new, and the new one signs the table (acceptance rule 6). The old one leaves `signers` in the same table. So a revocation, a re-split and a fork resolution that rotates each need the password. A checkpoint on its own doesn't raise the epoch, so it makes no new password signer, but it is still signed by the parent's rule like any table.
- A rotation signed without the password (path 2 after a forgotten password, or the labelled floor) can't make a signer, so it lists none. The elements with `pw: 1` can't be satisfied until a table signed by a `pw: 0` element lists a new password signer, which also signs it. A recovery by path 2 re-splits, which sets a new password, so it lists one anyway. After a rotation by the floor, then, administering needs a security key until a floor or path 2 table lists a password signer again. Losing both security keys in that window leaves path 1 unable to sign (reading still works through the recovery slot), so the floor user is told to add the password signer back at the next chance. A floor user can add one with a password of their own choosing, which is the same power the floor already has. The floor can rotate without it: a floor user who couldn't revoke and rotate after a stolen device would have no protection for later writes, which is the one thing revocation is for.
- Path 1 (password and two portable factors) rebuilds the recovery secret, which opens `VS` through the recovery slot, so it works without a security key. Path 2 needs no password signer.
- Adding or removing a factor, or changing the password, is a re-split, which rotates (part 1), so it makes a new `VS` and a new signer. A removed key's slots leave the table. Enrolling a device or pairing a key is an admin action that already has `VS` open, so it seals the current `VS` to the new slots. A revoked device's copy dies with the epoch.
- Everyday admin only works on a device that has a `device-key-pin` slot for the security key being used. That slot gives the fresh UV unlock and `VS` in the same touch, so a backup key that was never paired with a phone can't do admin from the phone. It can from the desktop, or with the other key.
- Who can test a password guess offline: anyone who can open a `device-key-pin` slot (the device, the key and its PIN), and anyone who can rebuild the recovery secret (three shares). Under design.md's version it was anyone holding the UV key, a phone thief who watched the PIN included. Part 1's rebuilding step already lets anyone with two portable factors check a guess against the recovery slot, and two photos of printed keys are such a pair. A stolen enrolled device with its key and PIN is one portable factor plus a device, which is a little below that line, and the threat model has to say so.
- A device that once opened `VS` keeps its copy and the old public key, and can test guesses until the password changes. A revoked or stolen device is such a device, and history copies can't be assumeed deleted. That is accepted, like any copy of an old key, and Argon2id and changing the password are what limit it.
- Argon2id cost is the only thing limiting all of those, and part 1's numbers are a guess (todo).
- Losing the last device that has a `device-key-pin` slot leaves path 1 (or the floor) as the only way to administer, so setup keeps two such devices. design.md's setup minimum says two enrolled devices, not two that are paired with a key (listed under the changes to design.md).
- The device + key slot isn't specified until part 3, so this rests on it. Every platform has to be able to hold one: Windows through `webauthn.dll`, Android over NFC (todo, the prototypes check it).

## Recovery key, printed form

The recovery key's 32-byte secret is written as 24 words from the BIP-39 English list, which is 256 bits plus the 8-bit checksum that format already has. Established encoding, no new one: the list is the one wallets have used for years, its words are chosen to be told apart by their first four letters, and only the entropy-to-words mapping is used, not the seed derivation that goes with it. The only weak point is the 8-bit checksum: a mistake slips past it about once in 256. Setup verifies the save by having you type the whole thing back, and the checksum catches nearly every wrong or misordered word before it is accepted. The words encode the secret only. The factor key and the signer are derived from it (part 1, and `recovery key signer`).

## Test vectors

Added to `docs/spec/vectors/`, on top of part 1's composite vault.

- A chain of tables: creation, enrolling a device, adding a security key, rotation, revoking a device, a fork with both branches rotating and its resolution. Every table, signature and seal listed by name, and the whole chain accepted in order, in a shuffled order, and with one signature missing (rejected at the right rule). What exists so far is `docs/spec/vectors/chain`: creation, an enrolment, a rotation that revokes a device, its commit, a new checkpoint and a second checkpoint on the same table over a different cut, which is a fork, with every signature, read by `check_chain.py` without any Rust (canonical encoding, names, parent links, signatures against the parent's signers and rule, what each step changes, the fork's parent and cut) and accepted in order by the core's `Chain`, with the second checkpoint kept as a fork and the first one current, in newest-first order and with one signature missing (security keys, a fork where both branches rotate and its resolution are still todo).
- FIDO assertions: ES256 and EdDSA, one with UV clear, one with a wrong challenge, one with a wrong RP ID, from a real authenticator and a software one. The software set is `docs/spec/vectors/fido`: each case as a `table-sig` object, the two signers and what each case should come to in `expect.txt` (accepted, or the one check that refuses it), checked by the core and by `check_fido.py` without any Rust. A real authenticator's set is still todo.
- Merge: scripted histories (concurrent field edits, delete against edit, re-seal, counter reuse) with the expected state, and the random-order property test.
- Revocation: a back-dated object from a revoked device arriving at a device that hadn't merged it (rejected), and the same value arriving as a re-seal from an enrolled device (accepted, even though its `vv` carries a counter of the revoked device the lagging device never saw).
- A fork below the prune point: a table built from an old table after a commit (from a restored device, a stale table to a recovering device, an old quorum), shown as a warning with its changes named, its revocation applied only with a current security key among the signers, and a re-anchoring of a restored device.
- Checkpoints: the straggler (a device offline that holds a live value, a relay that withholds the delete, the straggler re-sealing at the new epoch, the delete retired by a commit, and the re-seal arriving afterwards: the commit must not happen without the straggler's ack, and a replay of the re-seal after a commit that did include it must be rejected by rule 0); a device restored from backup across a commit; a checkpoint with no rotation (`next.ep` is the current epoch, `floor.ep` stays put); a fork where both branches rotated, resolved before and after a commit; a pre-delete value replayed to a device that has the tombstone and to a new one that got it in its first sync.

## Left for part 3

Part 3 has started with [tacitd.md](tacitd.md), the session, socket API and virtual key of `tacitd` on Linux.

- How a device unwraps a slot's private key: the device + key combination (TPM wrap secret and hmac-secret output through a KDF), the TPM sealed object layout, and how Keystore wraps the X25519 key. The platform bindings. Part 1 and this part assume them and the prototypes check them.
- What a relay speaks: authentication, how it names things, how big a request can be. Carriers here are only layouts.
- Credential creation parameters on security keys (`credProtect`, which credential makes which signer or factor key).
- Trusted-display protocol, and the phone as a factor on the desktop.

## Changes to design.md (todo)

- The Password row of the admin signer table: `VS` is a fourth key kind, made with every epoch and sealed only to the device + key-with-PIN slots and the recovery slot, instead of stored under the UV key. Every table that raises the epoch lists a new password signer.
- Factors: "everyday admin needs the password plus a portable factor" becomes a security key with its PIN, on a device that has a slot for that key.
- The slot matrix: the device + security key with its PIN row, and the recovery row, gain the vault secret.
- The "three independent content keys" and "opens the content keys" sentences, the "Admin never unwraps" paragraph (the approving device needs `VS` open too) and `docs/key-flow.mmd` (it still decrypts `VS` under the UV key) all assume the old design.
- Re-splitting: a rotation remakes `VS` and the password signer.
- The threat model's stolen enrolled device row: with a security key and its PIN as well, an offline guess at the password, limited by Argon2id. The stolen security key row: with its PIN and a photo of a printed key (or both printed keys), the same. That second one is true today and isn't written down anywhere (principle 11).
- The threat model's stolen phone row says "never admin". Under design.md's version the phone's UV key also gave an offline guess at the password. Part 2 removes that.
- The Admin signatures section gains the rule format, and says the parent table is what checks a new one.
- The Sync section's Deletes paragraph says tombstones are dropped once every device's summary of the highest counters covers them. Part 2 retires them with checkpoints instead (see Checkpoints), because that rule lets a straggler bring a deleted entry back.
- Invariants say an entry from an enrolled device is accepted under every retired epoch. With a floor it is every epoch at or above the floor.
- Slot table forks: a branch that forked before the last checkpoint is dropped, with a warning that stays up, names each change, lists revocations that weren't applied and offers one table to redo it. It is shown, not hidden, which is what principle 15 asks for, but it isn't chosen by you either.
- A checkpoint is an admin-signed table with no key rotation, prompted when what it would retire passes a size. Principle 1 allows rare ceremony. Devices don't sign it for themselves, which keeps principle 14.
- Threat model: with no scheduled rotation, a device stolen and never noticed reads every later write until a revocation or a re-split. The stolen device row says so.
- Recovery: a suspended or missing device blocks a checkpoint until you re-admit or revoke it.
- Revocation: revoked devices leave the table at the next commit.
- The relay row of the threat model also gains manifests and the table hash and ack in summaries.
- A device stolen after a commit has wiped the keys of epochs below the floor. That only holds if the wipe really happened, and history copies elsewhere still can't be assumed deleted, so it isn't a claim.
- The relay row of the threat model lists device count, sync times and object counts and sizes. Carriers also see which device signed which entry and how often each entry changes (`dev`, `n` and `vv` are plaintext), and which entries were deleted.
- The password-share sentence in the recovery section (a guess can't be checked without two more shares) is about the recovery slot only and already says so.
- The 24-word printed form fills in what design.md lists as open.
- The setup minimum: two devices that each have a slot for a security key (so losing one doesn't leave path 1 as the only way to administer). A vault also has at most two printed recovery keys, since a third would let photos alone rebuild the recovery secret. That second part is a rule on the table (at most `k - 1` recovery-key factors), and setup just doesn't offer more.
- A rotation signed with no password lists no password signer. The labelled floor is the case design.md has to say it can do.
