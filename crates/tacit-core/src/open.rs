// getting the epoch keys back out of the seals: with a slot's own key, or by recovering the recovery slot's key
use std::collections::BTreeMap;

use crate::error::{Error, Result};
use crate::hpke::PrivateKey;
use crate::keys::KeyKind;
use crate::keyseal::KeySeal;
use crate::object::VaultId;
use crate::recovery::slot_key;
use crate::secret::Secret;
use crate::shamir::Share;
use crate::slot::{FactorKind, SlotId, factor_key};
use crate::table::SlotTable;

// every key by (epoch, kind)
pub type Keys = BTreeMap<(u64, KeyKind), Secret<32>>;

// a second set of the same keys, for a device that hands them on and keeps its own
pub fn copy_keys(keys: &Keys) -> Keys {
    keys.iter().map(|(k, v)| (*k, v.copied())).collect()
}

// the seals for `slot` that open against the table's ck. one that doesn't (junk from a carrier, a seal made for another table) is skipped, and none opening means the key is wrong
pub fn open_seals(
    table: &SlotTable,
    vault: &VaultId,
    slot: &SlotId,
    sk: &PrivateKey,
    seals: &[KeySeal],
) -> Result<Keys> {
    let mut keys = Keys::new();
    for seal in seals.iter().filter(|s| s.slot == *slot) {
        let ck = table
            .epochs
            .iter()
            .find(|e| e.n == seal.epoch)
            .and_then(|e| e.ck.get(seal.kind as usize));
        if let Some(ck) = ck {
            if let Ok(key) = seal.open(vault, sk, ck) {
                keys.insert((seal.epoch, seal.kind), key);
            }
        }
    }
    if keys.is_empty() {
        return Err(Error::Open);
    }
    Ok(keys)
}

// path 1: the password and printed keys rebuild the recovery secret. a printed key that matches no factor is ignored
pub fn recovery_slot_key(
    table: &SlotTable,
    vault: &VaultId,
    printed: &[Secret<32>],
    password: &[u8],
) -> Result<PrivateKey> {
    let rec = &table.recovery;
    let slot = table
        .slots
        .iter()
        .find(|s| s.id == rec.slot)
        .ok_or(Error::Malformed("recovery slot"))?;
    let mut shares = Vec::new();
    for secret in printed {
        for f in table
            .factors
            .iter()
            .filter(|f| f.kind == FactorKind::RecoveryKey)
        {
            let (sk, pk) = factor_key(secret, vault, &f.id)?;
            if pk != f.pub_key {
                continue;
            }
            if let Some((_, sealed)) = rec.sealed.iter().find(|(id, _)| *id == f.id) {
                let share = sealed.open(vault, rec.generation, &sk)?;
                // the same key typed twice is one share
                if !shares.iter().any(|s: &Share| s.x == share.x) {
                    shares.push(share);
                }
            }
            break;
        }
    }
    let rs = rec.unlock(vault, &slot.pub_key, &shares, Some(password))?;
    Ok(slot_key(&rs, vault, rec.generation)?.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::argon2;
    use crate::setup::{Setup, SetupIn, setup};
    use crate::slot::SlotKind;
    use crate::tablesig::public_key;
    use crate::testutil::Fixed;
    use std::sync::OnceLock;

    const VAULT: VaultId = [7; 16];

    // one setup for the lot: three Argon2id runs
    fn made() -> &'static (Setup, PrivateKey) {
        static MADE: OnceLock<(Setup, PrivateKey)> = OnceLock::new();
        MADE.get_or_init(|| {
            let mut rng = Fixed(21);
            let (sk, pk) = PrivateKey::generate(&mut rng);
            let inp = SetupIn {
                vault: VAULT,
                device: [5; 16],
                device_sign: public_key(&Secret::new([6; 32])),
                device_slot: pk,
                device_index: None,
                password: b"correct horse",
                retyped: b"correct horse",
                argon: argon2::FLOOR,
            };
            (setup(&inp, &mut rng).unwrap(), sk)
        })
    }

    fn slot_of(s: &Setup, kind: SlotKind) -> SlotId {
        s.table
            .slots
            .iter()
            .find(|x| x.kind == kind)
            .map(|x| x.id)
            .unwrap()
    }

    #[test]
    fn the_device_slot_key_opens_its_kinds() {
        let (s, sk) = made();
        let keys = open_seals(
            &s.table,
            &VAULT,
            &slot_of(s, SlotKind::DevicePin),
            sk,
            &s.seals,
        )
        .unwrap();
        assert_eq!(
            keys.keys().copied().collect::<Vec<_>>(),
            [(1, KeyKind::Index), (1, KeyKind::Session), (1, KeyKind::Uv)]
        );
        for ((_, kind), key) in &keys {
            assert!(key.ct_eq(s.keys.get(*kind)));
        }
    }

    #[test]
    fn a_wrong_key_or_slot_opens_nothing() {
        let (s, sk) = made();
        let (other, _) = PrivateKey::generate(&mut Fixed(22));
        assert_eq!(
            open_seals(
                &s.table,
                &VAULT,
                &slot_of(s, SlotKind::DevicePin),
                &other,
                &s.seals
            )
            .err(),
            Some(Error::Open)
        );
        assert_eq!(
            open_seals(
                &s.table,
                &VAULT,
                &slot_of(s, SlotKind::Recovery),
                sk,
                &s.seals
            )
            .err(),
            Some(Error::Open)
        );
        assert_eq!(
            open_seals(&s.table, &VAULT, &[0; 16], sk, &s.seals).err(),
            Some(Error::Open)
        );
    }

    #[test]
    fn junk_seals_are_skipped() {
        let (s, sk) = made();
        let slot = slot_of(s, SlotKind::DevicePin);
        let mut seals = s.seals.clone();
        let mut junk = seals.iter().find(|x| x.slot == slot).cloned().unwrap();
        junk.ct[0] ^= 1;
        junk.kind = KeyKind::Uv;
        seals.retain(|x| !(x.slot == slot && x.kind == KeyKind::Uv));
        seals.push(junk);
        let keys = open_seals(&s.table, &VAULT, &slot, sk, &seals).unwrap();
        assert_eq!(keys.len(), 2);
    }

    #[test]
    fn the_password_and_both_printed_keys_get_everything() {
        let (s, _) = made();
        let rsk = recovery_slot_key(
            &s.table,
            &VAULT,
            &[s.printed[0].copied(), s.printed[1].copied()],
            b"correct horse",
        )
        .unwrap();
        let keys = open_seals(
            &s.table,
            &VAULT,
            &slot_of(s, SlotKind::Recovery),
            &rsk,
            &s.seals,
        )
        .unwrap();
        assert_eq!(keys.len(), 4);
        // the order the keys were typed in doesn't matter
        recovery_slot_key(
            &s.table,
            &VAULT,
            &[s.printed[1].copied(), s.printed[0].copied()],
            b"correct horse",
        )
        .unwrap();
    }

    #[test]
    fn too_little_or_wrong_is_refused() {
        let (s, _) = made();
        let one = [s.printed[0].copied()];
        assert!(recovery_slot_key(&s.table, &VAULT, &one, b"correct horse").is_err());
        let twice = [s.printed[0].copied(), s.printed[0].copied()];
        assert!(recovery_slot_key(&s.table, &VAULT, &twice, b"correct horse").is_err());
        let both = [s.printed[0].copied(), s.printed[1].copied()];
        assert!(recovery_slot_key(&s.table, &VAULT, &both, b"wrong horse").is_err());
        let stranger = [s.printed[0].copied(), Secret::new([1; 32])];
        assert!(recovery_slot_key(&s.table, &VAULT, &stranger, b"correct horse").is_err());
    }
}
