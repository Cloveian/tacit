# Vault format, part 1: primitives, slots and recovery

Draft. This is the roadmap's step 0, and `tacit-core` is written against it. Part 1 covers encoding, primitives, content keys, slots and the recovery split. The slot table's signatures, entries, version vectors and tombstones are in [part 2](vault-format-2.md). [design.md](../design.md) says why; this says exactly what bytes.

Anything not settled says (todo).

## Scope

`tacit-core` takes factors as plain inputs: 32 bytes of secret, or an X25519 private key. How a TPM, a security key, a PIN or Keystore produces them is outside this spec, and the core never sees any of that. Everything below is a pure function of its inputs plus a CSPRNG.

## Encoding

- Every object is deterministic CBOR (RFC 8949 section 4.2.1): shortest-form integers, definite lengths, map keys sorted by encoded bytes, no floats, no tags.
- Map keys are short text strings.
- A decoder re-encodes what it parsed and rejects the input if the bytes *dih*fer. One value then has one encoding, so hashes and signatures never depend on who serialised it.
- It also rejects trailing bytes, nesting deeper than 16, objects over 1 MiB (before parsing, not after), unknown map keys, and a byte string where a text string belongs or the other way round.
- Key order is bytewise on the encoded key (header byte, then the text), which for short keys puts shorter ones first: a slot's keys go `id, pub, keys, kind, needs`. A test derives the expected order from the encoded bytes and checks the serialiser's field order against it, since serde writes fields as declared.
- An object's name is the SHA-256 of its encoding. Sync (part 2) uses the same names.
- Every top-level object carries `t` (a type string), `v` (format version, `1`) and `vault` (the 16-byte vault ID chosen at creation). A decoder rejects an unknown `v` or a `vault` that isn't its own. Objects that only ever sit inside another one (`share-seal`, `password-share`, slots) leave all three out and take them from what holds them.

## Primitives

| Use | Primitive | Notes |
|---|---|---|
| Sealing to a public key | HPKE, RFC 9180, base mode: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305 | Single-shot seal and open |
| Symmetric encryption under a content key | XChaCha20-Poly1305 | 192-bit random nonces, since one content key encrypts a lot of entries and a 96-bit random nonce would hit the birthday bound |
| Key derivation | HKDF-SHA256 | Labels below; salt unset (the zero salt), output length stated per use |
| Password hashing | Argon2id, RFC 9106 | Parameters stored next to the data |
| Signatures | Ed25519, RFC 8032 | ES256 is only verified (part 2) |
| Secret sharing | Shamir over GF(2^8), by hand | See "Recovery split". Multiply and inverse are constant-time, with no log or exp tables, since the values are secret |
| Randomness | OS CSPRNG | Nothing is seeded or reproducible outside tests |

Argon2id parameters: 256 MiB, 3 passes, 1 lane, fresh 16-byte random salt per use. That is a floor, and the numbers are a guess until the prototypes say what the slowest device can take (todo). Setup raises memory toward 1 GiB and time to about 2 s on the slowest device that has to run it, as far as that device's RAM allows. Argon2id only runs for recovery, a re-split and the password signer. The signer runs for every admin signature, and a rotation runs it twice (the old signer to sign, the new one to make), so slow is paid there too, but still only for admin, which is rare. The parameters live in the object, so a verifier uses what was written, refuses anything under the floor, and refuses anything over a hard cap (1 GiB, 10 passes, 8 lanes) so a bad table can't be a denial of service.

Argon2id is version 1.3 with a 32-byte output and no secret or associated data. X25519 scalars made from derived bytes are clamped as RFC 7748 says.

Key types zeroize on drop and have no `Clone`, `Debug` or `Display`. A secret is only ever shown to the caller as bytes inside a closure or a short-lived borrow.

### Labels

Every derivation, seal and encryption is domain-separated. The context is the CBOR encoding of an array `["tacit v1 <purpose>", ...context]`, so a value made for one purpose can't be accepted for another.

- HKDF takes that encoding as `info`.
- HPKE takes its SHA-256 as `info`, always 32 bytes, so no library's input length limit can matter. HPKE `aad` is empty.
- XChaCha20-Poly1305 takes the encoding as AAD.

| Purpose string | Context |
|---|---|
| `content-key seal` | vault ID, epoch, key kind, slot ID |
| `content` | vault ID, epoch, key kind, entry ID, field name |
| `content commit` | vault ID, epoch, key kind |
| `request log` | vault ID, epoch, time, request, client, outcome (tacitd.md, Request log) |
| `factor key` | vault ID, factor ID |
| `recovery slot key` | vault ID, recovery generation |
| `recovery share seal` | vault ID, recovery generation, x |
| `password share mask` | vault ID, recovery generation, x |
| `password signer` | vault ID |
| `recovery key signer` | vault ID |

The last two are the Ed25519 seeds for design.md's admin signers, from the Argon2id output (with the vault secret, part 2) and from the printed recovery key's secret. They get a label here so neither can collide with the factor key made from the same secret. Everything else about the signers is part 2.

## Content keys

Four independent 32-byte keys: index, session, UV and vault secret (kinds `0` to `3`). Kinds `0` to `2` encrypt content. Kind `3` is the vault secret `VS` the password signer is made from (part 2), and nothing is ever encrypted under it. A set of the four, all made together from the CSPRNG, is an **epoch**, numbered from 1 and only going up. A retired epoch's keys are wiped when a checkpoint commits (part 2), and the numbers aren't reassigned.

Rotation makes a new epoch with fresh keys and seals each kind to the slots that list it in their `keys` (see Slots), and to no others. Nothing derives a new epoch from an old one, so a key that leaks says nothing about the next epoch.

Content is encrypted with XChaCha20-Poly1305 under the `content` label, which puts the vault, epoch, key kind, entry ID and field name in the AAD. A ciphertext can't be replayed as another kind, epoch, entry or field.

XChaCha20-Poly1305 isn't key-committing: someone holding two keys can build one ciphertext that opens under both, and a revoked device holds old epochs. So every ciphertext also carries a 32-byte commitment:

```
ciphertext = { "n": 24-byte nonce, "ct": ..., "c": 32 bytes }
c = HMAC-SHA256(HKDF(content key, "content commit", 32 bytes), n || ct)
```

where `ct` includes the Poly1305 tag. An open checks `c` first, in constant time, then decrypts. That is 32 bytes more per ciphertext.

## Slots

A slot is an X25519 key pair. The slot table (part 2) lists the public half:

```
slot = {
  "id":    16 random bytes,
  "kind":  "device" | "device-pin" | "device-key" | "device-key-pin" | "recovery",
  "pub":   32 bytes,
  "keys":  array of key kinds (0 to 3) this slot is sealed,
  "needs": array of factor IDs   ; informational, what the policy says opens it
}
```

`keys` is signed with the table and is the only thing that decides what a slot receives. The core seals exactly those kinds to exactly those slots, so a slot can't pick up more by being new or by being an odd `kind`. The slot matrix in design.md is then `keys` per policy, and the tests check it there.

`keys` and `needs` are sorted ascending with no repeats, so one set has one encoding, and a decoder rejects any other order. The default `keys` per kind are design.md's slot matrix: `device` `[0]`, `device-pin` `[0, 1, 2]`, `device-key` `[0, 1]`, `device-key-pin` `[2, 3]` and `recovery` `[0, 1, 2, 3]`.

`needs` is for the slot matrix tests and the UI. The core never reads it when sealing or opening, and it can't be trusted to describe what really protects the private key.

A private key is unwrapped by whatever the platform uses. For the portable factors the core can derive it.

### Factor keys

A portable factor's X25519 key is not a slot. It's listed in its own section of the slot table (`factors`: ID, kind, public key), never has `keys`, and is only ever sealed to by the recovery split. A security key's factor key therefore can't open content on its own, however it is made.

`X25519 scalar = HKDF(secret, "factor key", vault, factor ID)`, where `secret` is the 32 bytes the factor yields (a PIN-verified hmac-secret output, or the printed recovery key's secret). Factor IDs are 16 random bytes made at enrolment.

### Sealed content key

One per slot, per kind, per epoch:

```
sealed = {
  "t": "key-seal", "v": 1, "vault": ...,
  "epoch": u64, "kind": 0|1|2|3, "slot": slot ID,
  "enc": 32 bytes,       ; HPKE encapsulated key
  "ct":  48 bytes        ; 32-byte key plus 16-byte tag
}
```

Sealing needs the slot's public key and nothing else, so any device with the keys open can seal to any slot, provided it lists that kind in `keys`. Opening needs the private key. An open that fails for any reason returns one error, and doesn't say whether the tag, the length or the context was wrong.

## Recovery split

The recovery secret `RS` is 32 random bytes, made fresh on every split.

### Recovery slot

The recovery slot's key pair is derived, not random: `scalar = HKDF(RS, "recovery slot key", vault, generation)`. Its public half is a normal `recovery` slot in the slot table with `keys` of all four kinds, and the keys are sealed to it like to any other slot. Whoever rebuilds `RS` can open them, and nobody else can.

The **generation** is a number in the recovery section of the slot table. It goes up by one on every re-split.

### Shares

Shamir's scheme over GF(2^8), reduction polynomial x^8 + x^4 + x^3 + x + 1 (the AES one), applied byte by byte to `RS`. The threshold `k` is stored in the table, and is 3 in v1. Each portable factor and the password get a fixed non-zero `x` (1 to 255), stored with them. The coefficients above the secret come from the CSPRNG for every split. A share is `(x, 32 bytes of y)`. Splitting and rebuilding reject `x = 0`, a repeated `x`, and `k` below 2 or larger than the number of *dih*stinct `x`.

A portable factor's share is HPKE-sealed to its factor key:

```
share-seal = { "x": u8, "enc": 32 bytes, "ct": 48 bytes }
```

The password's share is masked, not sealed. `mask = HKDF(Argon2id(password, salt, params), "password share mask", vault, generation, x)` expanded to 32 bytes, and the stored value is `y XOR mask`. There is no tag, as in design.md: a wrong password gives a wrong-looking share and nothing says so. The salt is new for every split.

```
password-share = { "x": u8, "salt": 16 bytes, "argon": [m, t, p], "masked": 32 bytes }
```

### Rebuilding

1. Gather any `k` shares and interpolate at 0 to get a candidate `RS`.
2. Derive the recovery key pair from it and compare the public half with the recovery slot in the table. Equal means the shares were right.
3. Unequal means a share was wrong. Sealed shares are authenticated by the HPKE tag, so only the password share can be silently wrong. The caller tries the same shares with the password share left out, if it has `k` others, and otherwise reports a wrong password.

Step 2 is how a wrong password guess gets checked against the recovery slot, and it needs `k - 1` other shares. Fewer than `k` shares say nothing about `RS`, so the public key isn't an oracle for the password. That claim is about this slot only. The password signer is a separate guessing target (see part 2).

### Re-splitting

Makes a new `RS`, a generation one higher, new shares for every factor and the password, and a new recovery slot. It always rotates the epoch too, and the old recovery slot leaves the table. Otherwise a removed factor, or an old compromised password, plus the others' old shares would still open the old recovery slot and its seals of the current epoch. Re-splits are rare, so the cost is one re-seal.

A bad password share is silent and kills recovery path 1 until someone tries it, so before anything is published:

1. the current password is checked through the password signer (part 2);
2. the new password is typed twice;
3. the new share is unmasked again with the typed password and compared with `y`.

Old epochs stay readable to whoever held them. As in design.md, revocation only protects what's written afterwards.

## Test vectors

Committed in `docs/spec/vectors/` as CBOR with a `.diag` text twin.

- HPKE: the RFC 9180 appendix A vectors for the exact suite, run against the primitive wrapper.
- Argon2id: the RFC 9106 vectors.
- Shamir: generated once from a fixed coefficient stream, checked by an independent script, so the hand-written code isn't only tested against itself.
- Composite: a whole vault with one device's two slots (device + PIN, and the index-only `device` slot of tacitd.md), two factors, a password and a recovery slot, with `floor` and `next` at their starting values (part 2), built from a fixed seed, with every object listed by name. Decoding it and opening every slot must work, and re-encoding it must give the same bytes. It is in `docs/spec/vectors/composite/` in the carriers' layout, with two logins, an edit, a delete, a passkey marked UV (part 2, What an entry holds), a summary and a manifest on top (part 2), one request log line (tacitd.md, Request log), a `.diag` twin of every object, and `expect.txt` with the test secrets and what the values say. `vectors/check_composite.py` reads it without any of the Rust: canonical CBOR, names, signatures, key check values, every value decrypted, the index slot holding the index alone under its scalar's public key, the passkey's index fields under the index key and its key under the UV key as a P-256 scalar, and the log detail opening only on its own line. The HPKE seals, Argon2id and the split are covered by the vectors above. `TACIT_WRITE_VECTORS=1 cargo test -p tacit-core vector` rewrites the files, and the same test fails when they differ from what the code builds.
