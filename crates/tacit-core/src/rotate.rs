// a rotation: a new epoch whose keys go to every slot still allowed, which is also how a device is revoked
use rand_core::CryptoRng;

use crate::argon2;
use crate::error::{Error, Result};
use crate::keys::{self, EpochKeys, KeyKind};
use crate::keyseal::KeySeal;
use crate::object::{ObjectId, VaultId};
use crate::open::Keys;
use crate::recovery::{self, FactorIn, SplitIn};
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
    // a password change: `password` is the new one, this is its second typing. the recovery section is split again
    pub resplit: Option<&'a [u8]>,
    // the parent's open checkpoint, when every device acked it. it commits in the same table
    pub commit: Option<crate::checkpoint::Ready>,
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

// new shares for every factor and the password, a new recovery slot in place of the old one
fn resplit(
    t: &mut SlotTable,
    inp: &RotateIn,
    retyped: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<()> {
    let old = &inp.parent.recovery;
    let factors = old
        .sealed
        .iter()
        .map(|(id, seal)| {
            let f = t
                .factors
                .iter()
                .find(|f| f.id == *id)
                .ok_or(Error::Malformed(
                    "recovery seal for a factor the table doesn't list",
                ))?;
            Ok(FactorIn {
                id: *id,
                x: seal.x,
                pub_key: f.pub_key,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let mut slot_id = [0u8; 16];
    rng.fill_bytes(&mut slot_id);
    let (rec, slot) = recovery::split(
        &SplitIn {
            vault: &inp.vault,
            generation: old
                .generation
                .checked_add(1)
                .ok_or(Error::Limit("generation"))?,
            k: old.k,
            slot_id,
            factors: &factors,
            pw_x: old.pw.x,
            argon: old.pw.argon,
            password: inp.password,
            retyped,
        },
        rng,
    )?;
    t.slots.retain(|s| s.id != old.slot);
    t.slots.push(slot);
    t.recovery = rec;
    Ok(())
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

    let mut t = match &inp.commit {
        Some(ready) => crate::checkpoint::commit(vault, inp.parent, ready, None)?,
        None => inp.parent.child(vault)?,
    };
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
    t.next = Some(Next::over(epoch, &inp.cut, &t.floor));

    if let Some(retyped) = inp.resplit {
        resplit(&mut t, inp, retyped, rng)?;
    }
    // fresh salt on every rotation
    rng.fill_bytes(&mut t.pwd.salt);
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
        .map(|k| ((epoch, k), fresh.get(k).copied()))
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

    fn two() -> SlotTable {
        two_with_keys().0
    }

    // a and b enrolled, and the printed keys
    fn two_with_keys() -> (SlotTable, [Secret<32>; 2]) {
        two_with_index(None)
    }

    fn two_with_index(b_index: Option<crate::hpke::PublicKey>) -> (SlotTable, [Secret<32>; 2]) {
        let mut rng = Fixed(0x1234);
        let (_, slot_a) = PrivateKey::generate(&mut rng);
        let s = setup(
            &SetupIn {
                vault: VAULT,
                device: A,
                device_sign: public_key(&Secret::new([0xa1; 32])),
                device_slot: slot_a,
                device_index: None,
                password: PASSWORD,
                retyped: PASSWORD,
                argon: argon2::FLOOR,
            },
            &mut rng,
        )
        .unwrap();
        let keys = KeyKind::ALL
            .into_iter()
            .map(|k| ((1, k), s.keys.get(k).copied()))
            .collect();
        let (_, slot_b) = PrivateKey::generate(&mut rng);
        let made = enroll(
            &EnrollIn {
                vault: VAULT,
                parent: &s.table,
                device: B,
                device_sign: public_key(&Secret::new([0xb2; 32])),
                device_slot: slot_b,
                device_index: b_index,
                keys: &keys,
            },
            &mut rng,
        )
        .unwrap();
        (made.table, s.printed)
    }

    fn rotated(parent: &SlotTable, revoke: &[DeviceId], cut: Vv) -> Result<Rotated> {
        let inp = RotateIn {
            vault: VAULT,
            parent,
            revoke,
            password: PASSWORD,
            cut,
            resplit: None,
            commit: None,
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
    fn a_password_change_splits_the_recovery_secret_again_and_the_old_password_stops_opening_it() {
        use crate::open::recovery_slot_key;
        let (parent, printed) = two_with_keys();
        let new = b"battery staple horse";
        let r = rotate(
            &RotateIn {
                vault: VAULT,
                parent: &parent,
                revoke: &[],
                password: new,
                cut: Vv::default(),
                resplit: Some(new),
                commit: None,
            },
            &mut Fixed(0x78),
        )
        .unwrap();
        let t = &r.table;
        assert_eq!(t.recovery.generation, parent.recovery.generation + 1);
        assert_ne!(t.recovery.slot, parent.recovery.slot);
        assert!(t.slots.iter().all(|s| s.id != parent.recovery.slot));
        assert_ne!(t.pwd.salt, parent.pwd.salt);
        // same threshold, argon params and x for every factor and the password
        let (old, now) = (&parent.recovery, &t.recovery);
        assert_eq!(
            (now.k, now.pw.x, now.pw.argon),
            (old.k, old.pw.x, old.pw.argon)
        );
        let xs = |r: &crate::recovery::Recovery| -> Vec<_> {
            r.sealed.iter().map(|(id, s)| (*id, s.x)).collect()
        };
        assert_eq!(xs(now), xs(old));
        // the recovery slot has a seal of the new epoch's keys and nothing else of the old one's
        assert!(r.seals.iter().any(|s| s.slot == t.recovery.slot));
        assert!(r.seals.iter().all(|s| s.slot != parent.recovery.slot));
        // new password and both keys open it, the old password doesn't
        assert!(recovery_slot_key(t, &VAULT, &printed, new).is_ok());
        assert!(recovery_slot_key(t, &VAULT, &printed, PASSWORD).is_err());
        assert!(recovery_slot_key(t, &VAULT, &printed[..1], new).is_err());
        // two typings that *dih*fer are refused
        let bad = rotate(
            &RotateIn {
                vault: VAULT,
                parent: &parent,
                revoke: &[],
                password: new,
                cut: Vv::default(),
                resplit: Some(b"battery staple hors"),
                commit: None,
            },
            &mut Fixed(0x79),
        );
        assert!(bad.is_err());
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
    fn an_index_slot_gets_the_new_index_and_goes_with_its_device() {
        use crate::open::open_seals;
        use crate::slot::SlotKind;
        let (index_sk, index_pub) = PrivateKey::generate(&mut Fixed(0x55));
        let (parent, _) = two_with_index(Some(index_pub));
        let b = parent.devices.iter().find(|d| d.id == B).unwrap();
        let slot = parent
            .slots
            .iter()
            .find(|s| s.kind == SlotKind::Device && b.slots.contains(&s.id))
            .unwrap()
            .id;
        let r = rotated(&parent, &[], Vv::default()).unwrap();
        let got = open_seals(&r.table, &VAULT, &slot, &index_sk, &r.seals).unwrap();
        assert_eq!(
            got.keys().copied().collect::<Vec<_>>(),
            [(r.table.epoch, KeyKind::Index)]
        );
        let r = rotated(&parent, &[B], Vv::default()).unwrap();
        assert!(r.seals.iter().all(|s| s.slot != slot));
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
    fn a_password_change_can_commit_a_ready_checkpoint_too() {
        use crate::checkpoint::Ready;
        use crate::open::recovery_slot_key;
        let (two, printed) = two_with_keys();
        let parent = crate::checkpoint::open(&VAULT, &two, &Vv::new(vec![(A, 3)])).unwrap();
        let new = b"battery staple horse";
        let r = rotate(
            &RotateIn {
                vault: VAULT,
                parent: &parent,
                revoke: &[],
                password: new,
                cut: Vv::new(vec![(B, 2)]),
                resplit: Some(new),
                commit: Some(Ready::as_opened_by(&parent, vec![[5; 32]])),
            },
            &mut Fixed(0x7a),
        )
        .unwrap();
        let t = &r.table;
        let opened = parent.next.clone().unwrap();
        assert_eq!((t.floor.ep, &t.floor.cut), (opened.ep, &opened.cut));
        assert_eq!(t.floor.live, vec![[5; 32]]);
        assert_eq!(
            t.epochs.iter().map(|e| e.n).collect::<Vec<_>>(),
            vec![opened.ep, t.epoch]
        );
        assert_eq!(t.next.clone().unwrap().cut, Vv::new(vec![(A, 3), (B, 2)]));
        assert_eq!(t.recovery.generation, parent.recovery.generation + 1);
        assert!(recovery_slot_key(t, &VAULT, &printed, new).is_ok());
        // nothing open, nothing to commit
        assert!(
            rotate(
                &RotateIn {
                    vault: VAULT,
                    parent: &two,
                    revoke: &[],
                    password: PASSWORD,
                    cut: Vv::default(),
                    resplit: None,
                    commit: Some(Ready::as_opened_by(&two, vec![])),
                },
                &mut Fixed(0x7b),
            )
            .is_err()
        );
    }

    #[test]
    fn revoking_a_device_the_table_doesnt_list_is_refused() {
        assert!(rotated(&two(), &[[9; 16]], Vv::default()).is_err());
    }
}
