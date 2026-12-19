// a rotation: a new epoch whose keys go to every slot still allowed, which is also how a device is revoked
use rand_core::CryptoRng;

use crate::argon2;
use crate::error::{Error, Result};
use crate::keys::{self, EpochKeys, KeyKind};
use crate::keyseal::KeySeal;
use crate::object::{ObjectId, VaultId};
use crate::open::Keys;
use crate::table::{DeviceState, EpochEntry, Next, Signer, SignerKind, SlotTable};
use crate::tablesig::{TableSig, password_seed, public_key};
use crate::vv::{DeviceId, Vv};

pub struct RotateIn<'a> {
    pub vault: VaultId,
    pub parent: &'a SlotTable,
    // devices to revoke with it, none for a rotation on its own
    pub revoke: &'a [DeviceId],
    // the password signer is made again from it, with the new vault secret
    pub password: &'a [u8],
    // what the opening device has merged, the cut of the checkpoint this opens
    pub cut: Vv,
}

pub struct Rotated {
    pub table: SlotTable,
    pub hash: ObjectId,
    pub seals: Vec<KeySeal>,
    // the new epoch's keys, for the device that made it
    pub keys: Keys,
    // the new password signer signs the table too, on top of what the parent's rule asks for
    pub signer_sig: TableSig,
}

pub fn rotate(inp: &RotateIn, rng: &mut impl CryptoRng) -> Result<Rotated> {
    let vault = &inp.vault;
    let epoch = inp
        .parent
        .epoch
        .checked_add(1)
        .ok_or(Error::Limit("epoch"))?;
    let fresh = EpochKeys::generate(rng);
    let mut ck = [[0u8; 32]; 4];
    for (out, kind) in ck.iter_mut().zip(KeyKind::ALL) {
        *out = keys::ck(vault, epoch, kind, fresh.get(kind))?;
    }

    let mut t = inp.parent.clone();
    t.ver += 1;
    t.parent = Some(inp.parent.hash(vault)?);
    t.merged = None;
    t.epoch = epoch;
    t.epochs.push(EpochEntry { n: epoch, ck });
    for id in inp.revoke {
        let d = t
            .devices
            .iter_mut()
            .find(|d| d.id == *id)
            .ok_or(Error::Malformed("revoking a device the table doesn't list"))?;
        d.state = DeviceState::Revoked;
    }
    t.next = Some(Next {
        ep: epoch,
        cut: inp.cut.join(&t.floor.cut),
    });

    // a new vault secret is a new password signer
    let stretched = argon2::argon2id(inp.password, &t.pwd.salt, &t.pwd.argon)?;
    let seed = password_seed(&stretched, fresh.get(KeyKind::VaultSecret), vault)?;
    let mut id = [0u8; 16];
    rng.fill_bytes(&mut id);
    t.signers.retain(|s| s.kind != SignerKind::Password);
    t.signers.push(Signer {
        id,
        kind: SignerKind::Password,
        pub_key: public_key(&seed).to_vec(),
        factor: None,
        fido: None,
    });
    t.well_formed()?;
    let hash = t.hash(vault)?;
    let signer_sig = TableSig::sign(&seed, id, false, vault, &hash)?;

    // every slot of a device that is still active, and the recovery slot
    let allowed = |slot: &[u8; 16]| {
        *slot == t.recovery.slot
            || t.devices
                .iter()
                .any(|d| d.state == DeviceState::Active && d.slots.contains(slot))
    };
    let mut seals = Vec::new();
    for slot in t.slots.iter().filter(|s| allowed(&s.id)) {
        for &kind in &slot.keys {
            seals.push(KeySeal::seal(
                vault,
                epoch,
                kind,
                &slot.id,
                &slot.pub_key,
                fresh.get(kind),
                rng,
            )?);
        }
    }
    let keys = KeyKind::ALL
        .into_iter()
        .map(|k| {
            (
                (epoch, k),
                crate::secret::Secret::new(*fresh.get(k).expose()),
            )
        })
        .collect();
    Ok(Rotated {
        table: t,
        hash,
        seals,
        keys,
        signer_sig,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enroll::{EnrollIn, enroll};
    use crate::hpke::PrivateKey;
    use crate::secret::Secret;
    use crate::setup::{SetupIn, setup};
    use crate::testutil::Fixed;

    const VAULT: VaultId = [0x31; 16];
    const A: DeviceId = [0xa1; 16];
    const B: DeviceId = [0xb2; 16];
    const PASSWORD: &[u8] = b"correct horse";

    // a and b enrolled
    fn two() -> SlotTable {
        let mut rng = Fixed(0x1234);
        let (_, slot_a) = PrivateKey::generate(&mut rng);
        let s = setup(
            &SetupIn {
                vault: VAULT,
                device: A,
                device_sign: public_key(&Secret::new([0xa1; 32])),
                device_slot: slot_a,
                password: PASSWORD,
                retyped: PASSWORD,
                argon: argon2::FLOOR,
            },
            &mut rng,
        )
        .unwrap();
        let keys = KeyKind::ALL
            .into_iter()
            .map(|k| ((1, k), Secret::new(*s.keys.get(k).expose())))
            .collect();
        let (_, slot_b) = PrivateKey::generate(&mut rng);
        enroll(
            &EnrollIn {
                vault: VAULT,
                parent: &s.table,
                device: B,
                device_sign: public_key(&Secret::new([0xb2; 32])),
                device_slot: slot_b,
                keys: &keys,
            },
            &mut rng,
        )
        .unwrap()
        .table
    }

    fn rotated(parent: &SlotTable, revoke: &[DeviceId], cut: Vv) -> Result<Rotated> {
        let inp = RotateIn {
            vault: VAULT,
            parent,
            revoke,
            password: PASSWORD,
            cut,
        };
        rotate(&inp, &mut Fixed(0x77))
    }

    fn sealed_slots(r: &Rotated) -> Vec<[u8; 16]> {
        let mut v: Vec<_> = r.seals.iter().map(|s| s.slot).collect();
        v.dedup();
        v.sort();
        v
    }

    #[test]
    fn seals_go_to_active_devices_and_the_recovery_slot_only() {
        let mut parent = two();
        let a_slot = parent.devices.iter().find(|d| d.id == A).unwrap().slots[0];
        let b_slot = parent.devices.iter().find(|d| d.id == B).unwrap().slots[0];
        let r = rotated(&parent, &[], Vv::default()).unwrap();
        let mut want = vec![a_slot, b_slot, parent.recovery.slot];
        want.sort();
        assert_eq!(sealed_slots(&r), want);
        assert_eq!(r.table.epoch, parent.epoch + 1);
        assert_eq!(r.table.recovery.generation, parent.recovery.generation);

        // suspended is left out like revoked
        for state in [DeviceState::Suspended, DeviceState::Revoked] {
            parent.devices.iter_mut().find(|d| d.id == B).unwrap().state = state;
            let r = rotated(&parent, &[], Vv::default()).unwrap();
            let mut want = vec![a_slot, parent.recovery.slot];
            want.sort();
            assert_eq!(sealed_slots(&r), want);
        }
    }

    #[test]
    fn the_password_signer_is_new_and_signs_the_table() {
        let parent = two();
        let old = parent
            .signers
            .iter()
            .find(|s| s.kind == SignerKind::Password)
            .unwrap();
        let r = rotated(&parent, &[], Vv::default()).unwrap();
        let new: Vec<_> = r
            .table
            .signers
            .iter()
            .filter(|s| s.kind == SignerKind::Password)
            .collect();
        assert_eq!(new.len(), 1);
        assert_ne!(new[0].id, old.id);
        assert_ne!(new[0].pub_key, old.pub_key);
        assert_eq!(r.signer_sig.signer, new[0].id);
        assert_eq!(r.hash, r.table.hash(&VAULT).unwrap());
    }

    #[test]
    fn next_opens_at_the_new_epoch_and_never_under_the_floor() {
        let mut parent = two();
        parent.floor.cut = Vv::new(vec![(A, 5)]);
        let r = rotated(&parent, &[], Vv::new(vec![(B, 2)])).unwrap();
        let next = r.table.next.clone().unwrap();
        assert_eq!(next.ep, r.table.epoch);
        assert_eq!(next.cut, Vv::new(vec![(A, 5), (B, 2)]));
    }

    #[test]
    fn revoking_a_device_the_table_doesnt_list_is_refused() {
        assert!(rotated(&two(), &[[9; 16]], Vv::default()).is_err());
    }
}
