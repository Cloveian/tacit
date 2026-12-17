// the key-seal object: one epoch key of one kind, HPKE-sealed to one slot
use ciborium::value::Value;
use rand_core::CryptoRng;
use subtle::ConstantTimeEq;

use crate::error::{Error, Result};
use crate::hpke::{self, Enc, PrivateKey, PublicKey};
use crate::keys::{KeyKind, ck};
use crate::label::{self, Purpose};
use crate::object::{self, ObjectId, VaultId};
use crate::secret::Secret;

pub type SlotId = [u8; 16];

#[derive(Clone)]
pub struct KeySeal {
    pub epoch: u64,
    pub kind: KeyKind,
    pub slot: SlotId,
    pub enc: Enc,
    // 32-byte key plus 16-byte tag
    pub ct: [u8; 48],
}

fn seal_label(vault: &VaultId, epoch: u64, kind: KeyKind, slot: &SlotId) -> Result<Vec<u8>> {
    label::encode(
        Purpose::ContentKeySeal,
        vec![
            Value::Bytes(vault.to_vec()),
            Value::from(epoch),
            Value::from(kind as u64),
            Value::Bytes(slot.to_vec()),
        ],
    )
}

impl KeySeal {
    pub fn seal(
        vault: &VaultId,
        epoch: u64,
        kind: KeyKind,
        slot: &SlotId,
        slot_pub: &PublicKey,
        key: &Secret<32>,
        rng: &mut impl CryptoRng,
    ) -> Result<KeySeal> {
        let label = seal_label(vault, epoch, kind, slot)?;
        let (enc, ct) = hpke::seal(slot_pub, &label, key.expose(), rng)?;
        let ct = ct
            .try_into()
            .map_err(|_| Error::Malformed("key seal length"))?;
        Ok(KeySeal {
            epoch,
            kind,
            slot: *slot,
            enc,
            ct,
        })
    }

    // want_ck is the table's value for this epoch and kind, a key that doesn't hash to it is refused
    pub fn open(&self, vault: &VaultId, sk: &PrivateKey, want_ck: &ObjectId) -> Result<Secret<32>> {
        let label =
            seal_label(vault, self.epoch, self.kind, &self.slot).map_err(|_| Error::Open)?;
        let pt = hpke::open(sk, &self.enc, &label, &self.ct)?;
        let key = Secret::fill(|out| {
            let ok = pt.len() == out.len();
            if ok {
                out.copy_from_slice(&pt);
            }
            ok
        })
        .ok_or(Error::Open)?;
        let got = ck(vault, self.epoch, self.kind, &key).map_err(|_| Error::Open)?;
        if bool::from(got.ct_eq(want_ck)) {
            Ok(key)
        } else {
            Err(Error::Open)
        }
    }

    pub fn to_bytes(&self, vault: &VaultId) -> Result<Vec<u8>> {
        object::build(
            "key-seal",
            vault,
            vec![
                ("epoch", Value::from(self.epoch)),
                ("kind", Value::from(self.kind as u64)),
                ("slot", Value::Bytes(self.slot.to_vec())),
                ("enc", Value::Bytes(self.enc.to_vec())),
                ("ct", Value::Bytes(self.ct.to_vec())),
            ],
        )
    }

    pub fn from_bytes(bytes: &[u8], vault: &VaultId) -> Result<KeySeal> {
        let mut o = object::open(bytes, vault)?;
        if o.t != "key-seal" {
            return Err(Error::Malformed("not a key-seal"));
        }
        let f = &mut o.fields;
        let seal = KeySeal {
            epoch: f.uint("epoch").and_then(|e| {
                if e == 0 {
                    Err(Error::Malformed("epoch 0"))
                } else {
                    Ok(e)
                }
            })?,
            kind: KeyKind::from_u64(f.uint("kind")?)?,
            slot: f.bytes("slot")?,
            enc: f.bytes("enc")?,
            ct: f.bytes("ct")?,
        };
        o.fields.finish()?;
        Ok(seal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::Fixed;

    const VAULT: VaultId = [1; 16];
    const SLOT: SlotId = [2; 16];

    fn setup() -> (PrivateKey, PublicKey, Secret<32>, KeySeal, ObjectId) {
        let (sk, pk) = PrivateKey::generate(&mut Fixed(11));
        let key = Secret::random(&mut Fixed(12));
        let seal = KeySeal::seal(
            &VAULT,
            3,
            KeyKind::Session,
            &SLOT,
            &pk,
            &key,
            &mut Fixed(13),
        )
        .unwrap();
        let want = ck(&VAULT, 3, KeyKind::Session, &key).unwrap();
        (sk, pk, key, seal, want)
    }

    #[test]
    fn seals_and_opens() {
        let (sk, _, key, seal, want) = setup();
        assert!(seal.open(&VAULT, &sk, &want).unwrap().ct_eq(&key));
    }

    #[test]
    fn a_key_that_doesnt_hash_to_ck_is_refused() {
        let (sk, pk, _, _, want) = setup();
        // an attacker seals their own key to the slot, everything else is valid
        let evil = Secret::random(&mut Fixed(99));
        let seal = KeySeal::seal(
            &VAULT,
            3,
            KeyKind::Session,
            &SLOT,
            &pk,
            &evil,
            &mut Fixed(14),
        )
        .unwrap();
        assert_eq!(seal.open(&VAULT, &sk, &want).err(), Some(Error::Open));
    }

    #[test]
    fn the_seal_is_bound_to_vault_epoch_kind_and_slot() {
        let (sk, _, _, seal, want) = setup();
        assert_eq!(seal.open(&[9; 16], &sk, &want).err(), Some(Error::Open));
        for moved in [
            KeySeal {
                epoch: 4,
                ..seal.clone()
            },
            KeySeal {
                kind: KeyKind::Uv,
                ..seal.clone()
            },
            KeySeal {
                slot: [3; 16],
                ..seal.clone()
            },
        ] {
            assert_eq!(moved.open(&VAULT, &sk, &want).err(), Some(Error::Open));
        }
        let (other, _) = PrivateKey::generate(&mut Fixed(77));
        assert_eq!(seal.open(&VAULT, &other, &want).err(), Some(Error::Open));
    }

    #[test]
    fn object_round_trips_and_rejects_bad_ones() {
        let (sk, _, _, seal, want) = setup();
        let bytes = seal.to_bytes(&VAULT).unwrap();
        let back = KeySeal::from_bytes(&bytes, &VAULT).unwrap();
        assert!(back.open(&VAULT, &sk, &want).is_ok());
        assert_eq!(back.to_bytes(&VAULT).unwrap(), bytes);

        assert!(KeySeal::from_bytes(&bytes, &[9; 16]).is_err());
        let wrong_t = object::build("slot-table", &VAULT, vec![]).unwrap();
        assert!(KeySeal::from_bytes(&wrong_t, &VAULT).is_err());
        let body = |epoch: u64, kind: u64, ct: usize| {
            object::build(
                "key-seal",
                &VAULT,
                vec![
                    ("epoch", Value::from(epoch)),
                    ("kind", Value::from(kind)),
                    ("slot", Value::Bytes(vec![0; 16])),
                    ("enc", Value::Bytes(vec![0; 32])),
                    ("ct", Value::Bytes(vec![0; ct])),
                ],
            )
            .unwrap()
        };
        assert!(KeySeal::from_bytes(&body(1, 0, 48), &VAULT).is_ok());
        assert!(KeySeal::from_bytes(&body(1, 4, 48), &VAULT).is_err());
        assert!(KeySeal::from_bytes(&body(1, 0, 47), &VAULT).is_err());
        assert!(KeySeal::from_bytes(&body(0, 0, 48), &VAULT).is_err());
    }
}
