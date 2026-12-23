// enrolling a device: the table that lists it, and the seals that open the current epoch to it. the admin signatures are admin.rs's
use rand_core::CryptoRng;

use crate::error::{Error, Result};
use crate::hpke::PublicKey;
use crate::keyseal::KeySeal;
use crate::object::{ObjectId, VaultId};
use crate::open::Keys;
use crate::slot::{Slot, SlotKind};
use crate::table::{Device, DeviceState, SlotTable};
use crate::vv::DeviceId;

pub struct EnrollIn<'a> {
    pub vault: VaultId,
    pub parent: &'a SlotTable,
    // the new device
    pub device: DeviceId,
    pub device_sign: [u8; 32],
    // public key of its own slot, from whatever unlocks it
    pub device_slot: PublicKey,
    // its `device` slot for the index alone, opened with no PIN
    pub device_index: Option<PublicKey>,
    // what the enrolling side holds, the table's current epoch is sealed to the new slot
    pub keys: &'a Keys,
}

pub struct Enrolled {
    pub table: SlotTable,
    pub seals: Vec<KeySeal>,
    pub hash: ObjectId,
}

pub fn enroll(inp: &EnrollIn, rng: &mut impl CryptoRng) -> Result<Enrolled> {
    if inp.parent.devices.iter().any(|d| d.id == inp.device)
        || inp.parent.retired.contains(&inp.device)
    {
        return Err(Error::Malformed("that device ID was used before"));
    }
    let mut new_slot = |kind, pk| {
        let mut id = [0u8; 16];
        rng.fill_bytes(&mut id);
        Slot::new(id, kind, pk, vec![])
    };
    let slot = new_slot(SlotKind::DevicePin, inp.device_slot);
    let index_slot = inp.device_index.map(|pk| new_slot(SlotKind::Device, pk));

    let mut seals = Vec::new();
    for s in std::iter::once(&slot).chain(index_slot.as_ref()) {
        for &kind in &s.keys {
            let key = inp.keys.get(&(inp.parent.epoch, kind)).ok_or(Error::Open)?;
            seals.push(KeySeal::seal(
                &inp.vault,
                inp.parent.epoch,
                kind,
                &s.id,
                &s.pub_key,
                key,
                rng,
            )?);
        }
    }

    let mut table = inp.parent.child(&inp.vault)?;
    table.devices.push(Device {
        id: inp.device,
        sign: inp.device_sign,
        slots: {
            let mut ids: Vec<_> = std::iter::once(slot.id)
                .chain(index_slot.as_ref().map(|s| s.id))
                .collect();
            ids.sort();
            ids
        },
        state: DeviceState::Active,
    });
    table.slots.push(slot);
    table.slots.extend(index_slot);
    table.well_formed()?;
    let hash = table.hash(&inp.vault)?;
    Ok(Enrolled { table, seals, hash })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin::sign_with_secrets;
    use crate::argon2;
    use crate::chain::{Chain, Offer, Placement};
    use crate::hpke::PrivateKey;
    use crate::keys::KeyKind;
    use crate::open::open_seals;
    use crate::secret::Secret;
    use crate::setup::{Setup, SetupIn, setup};
    use crate::tablesig::public_key;
    use crate::testutil::Fixed;

    const VAULT: VaultId = [7; 16];

    // a vault with its first device, plus that device's content keys by epoch
    fn first_device(rng: &mut Fixed) -> (Setup, Keys) {
        let (_, first_pub) = PrivateKey::generate(rng);
        let s = setup(
            &SetupIn {
                vault: VAULT,
                device: [5; 16],
                device_sign: public_key(&Secret::new([6; 32])),
                device_slot: first_pub,
                device_index: None,
                password: b"correct horse",
                retyped: b"correct horse",
                argon: argon2::FLOOR,
            },
            rng,
        )
        .unwrap();
        let keys: Keys = KeyKind::ALL
            .into_iter()
            .map(|k| ((1, k), s.keys.get(k).copied()))
            .collect();
        (s, keys)
    }

    #[test]
    fn a_second_device_is_listed_signed_by_the_password_and_both_keys_and_opens_the_current_epoch()
    {
        let mut rng = Fixed(99);
        let (s, keys) = first_device(&mut rng);

        let (sk, slot_pub) = PrivateKey::generate(&mut rng);
        let made = enroll(
            &EnrollIn {
                vault: VAULT,
                parent: &s.table,
                device: [8; 16],
                device_sign: public_key(&Secret::new([9; 32])),
                device_slot: slot_pub,
                device_index: None,
                keys: &keys,
            },
            &mut rng,
        )
        .unwrap();

        // the password and one printed key aren't enough, with both the chain takes it
        let mut chain = Chain::anchor(&VAULT, &s.table.to_bytes(&VAULT).unwrap()).unwrap();
        let bytes = made.table.to_bytes(&VAULT).unwrap();
        let sign = |printed: &[Secret<32>], pw: &[u8]| {
            sign_with_secrets(&VAULT, &s.table, &keys, pw, printed, &made.hash).unwrap()
        };
        let one = [Secret::new(*s.printed[0].expose())];
        assert!(matches!(
            chain.offer(&bytes, &sign(&one, b"correct horse")),
            Ok(Offer::Waiting(_))
        ));
        assert!(matches!(
            chain.offer(&bytes, &sign(&s.printed, b"wrong horse")),
            Ok(Offer::Waiting(_))
        ));
        assert_eq!(
            chain.offer(&bytes, &sign(&s.printed, b"correct horse")),
            Ok(Offer::Accepted(Placement::Current))
        );

        // the new device opens the three content keys from its own slot
        let slot = made.table.devices[1].slots[0];
        let got = open_seals(&made.table, &VAULT, &slot, &sk, &made.seals).unwrap();
        assert_eq!(got.len(), 3);
        for (k, v) in &got {
            assert_eq!(v.expose(), keys[k].expose());
        }
        // and the same ID can't be enrolled twice
        let again = enroll(
            &EnrollIn {
                vault: VAULT,
                parent: &made.table,
                device: [8; 16],
                device_sign: [1; 32],
                device_slot: slot_pub,
                device_index: None,
                keys: &keys,
            },
            &mut rng,
        );
        assert!(again.is_err());
    }

    #[test]
    fn a_device_with_an_index_slot_opens_only_the_index_from_it() {
        let mut rng = Fixed(98);
        let (s, keys) = first_device(&mut rng);
        let (_, slot_pub) = PrivateKey::generate(&mut rng);
        let (index_sk, index_pub) = PrivateKey::generate(&mut rng);
        let made = enroll(
            &EnrollIn {
                vault: VAULT,
                parent: &s.table,
                device: [8; 16],
                device_sign: public_key(&Secret::new([9; 32])),
                device_slot: slot_pub,
                device_index: Some(index_pub),
                keys: &keys,
            },
            &mut rng,
        )
        .unwrap();
        let index_slot = made
            .table
            .slots
            .iter()
            .find(|x| x.kind == SlotKind::Device)
            .unwrap()
            .id;
        assert!(made.table.devices[1].slots.contains(&index_slot));
        let got = open_seals(&made.table, &VAULT, &index_slot, &index_sk, &made.seals).unwrap();
        assert_eq!(
            got.keys().map(|k| k.1).collect::<Vec<_>>(),
            [KeyKind::Index]
        );
    }

    #[test]
    fn a_retired_id_cant_be_enrolled_again() {
        let mut rng = Fixed(98);
        let (s, keys) = first_device(&mut rng);
        let mut parent = s.table.clone();
        parent.retired.push([8; 16]);
        let (_, slot_pub) = PrivateKey::generate(&mut rng);
        let again = enroll(
            &EnrollIn {
                vault: VAULT,
                parent: &parent,
                device: [8; 16],
                device_sign: [1; 32],
                device_slot: slot_pub,
                device_index: None,
                keys: &keys,
            },
            &mut rng,
        );
        assert_eq!(
            again.err(),
            Some(Error::Malformed("that device ID was used before"))
        );
    }
}
