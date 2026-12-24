# How it works, one demo act at a time

okie so this is the plain version, in the order `tacitctl demo` shows things. the exact rules are in [the spec](spec/vault-format-2.md) and the reasons are in [design.md](design.md), this is just *what happens* so the rest is easier to read. the [browser demo](https://cloveian.github.io/tacit/) shows acts 1 to 3 live, with the real values at every step.

## 1. A vault is a folder of files

Every login, TOTP seed and note is an **entry**: one small file named by the SHA-256 of its own bytes. The titles, usernames, passwords and notes inside are encrypted (XChaCha20-Poly1305) under keys that never sit in the folder in the clear. What's left readable is what sync needs: the field names and which key each one uses, which device wrote it, that device's counter, and a version vector saying what it had seen. So a cloud drive, a thief or a relay can tell when an entry changes, which device did it and what got deleted, but not what any of it says.

Three keys cover the content: an **index** key (titles, so a list can be drawn), a **session** key (the secrets) and a **UV** key (what needs a fresh user verification, like signing in with a passkey). The fourth, the **vault secret**, encrypts nothing and is what makes the admin password signer. A new set of all four is an **epoch**.

## 2. Who can open it

The content keys are never stored plainly. They are sealed (HPKE, X25519) to **slots**, and each slot is opened by something you have:

- a **device slot**: this device's key file (a TPM or phone keystore in the real thing, a file in the demo) plus the PIN, stretched with Argon2id (256 MiB each try) so guessing is slow.
- the **recovery slot**: a random secret split three ways with Shamir, one share for the password and one for each of the two paper keys. All three are needed. One paper key and the password gets you nothing, and neither does the same key twice.

Sealing only needs public keys, so one device can add a slot for another without that other device being there.

## 3. The slot table, and who may change it

All of that (the slots, the devices, the rule for who may change things) is a **slot table**, a signed object that names its parent by hash, so tables form a chain. Every device starts from a table it was handed and only walks forward through tables that follow the rules. To change anything (enrol a device, revoke one, change the password) you sign the new table with the **admin rule**. In the demo that is the password *and* both paper keys, and the full design adds a security key with its PIN (with the password, or with the paper keys and no password). A stolen device alone can't do it.

## 4. Two devices editing apart

Each entry field carries a version vector. If two devices change the same password while offline, neither vector contains the other, so the merge keeps **both** values, shows them, and you pick. Picking just writes a new value that has seen both. Nothing is overwritten and nothing is decided by a clock.

## 5. Changing one byte

A file is named by the hash of its bytes, so a changed one doesn't match its name. Rename it to match and the entry's signature (by the device that wrote it) no longer verifies. Either way it's skipped with a warning (once per run, not once per read), and it's never shown as if it were the real login. A folder full of junk can't stop a device from opening, and a planted symlink can't get it to copy its own key file out or overwrite it.

## 6. A stolen phone

Revoking the phone rotates everything: new keys (a new epoch) sealed to every device *except* the phone, the old password signer replaced, the recovery secret untouched unless the password changes too. The devices that remain re-seal what they hold into the new epoch, so what they had merged from it isn't lost, and what is written afterwards is shut to the phone for good. What the phone already had stays readable to it, that can't be undone.

## 7. Tombstones, old keys and the checkpoint

A deleted login leaves a tombstone, and old epochs leave old keys behind. If nothing ever cleaned those up they would only grow, and a device that had been away could bring a deleted login back. So now and then an admin **opens a checkpoint**: a cut of what has been merged. Each device re-seals into the current epoch, publishes a short signed summary naming that state, and once every device that isn't revoked has said the same thing, an admin **commits**. After that the cut is frozen: tombstones under it go, keys of older epochs are wiped, a revoked device leaves the table for good, and old tables are pruned.

## 8. Losing the device

The device key is gone, so the PIN is no use. The password plus both paper keys rebuild the recovery secret, which opens the recovery slot, which holds the current keys. That is the only way back in without a device, and it is why setup asks you to write two keys on paper and keep them apart.

## What isn't real yet

The device key is a file in the demo (`tacitctl` can seal it to a TPM on Linux instead, see [the README](../README.md)), sync is copying files, there is no relay and no apps, and it hasn't been audited. Passkeys need `tacitd` and its virtual security key, which this walk-through doesn't run ([setting them up](linux-setup.md)). The browser demo runs the same core, compiled to WebAssembly, but on a vault that only lives in the page.

The primitives are all established ones. The new part is how they fit together, so that part is written down first, in the spec, and tested with random runs where a few devices add, edit, revoke, checkpoint and sync in any order and still have to end up with the same logins.
