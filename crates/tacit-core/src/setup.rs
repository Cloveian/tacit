// makes a new vault: the first table, epoch 1 keys, their seals and the printed recovery keys
use rand_core::CryptoRng;

use crate::argon2::{self, Params};
use crate::error::Result;
use crate::hpke::PublicKey;
use crate::keys::{self, EpochKeys, KeyKind};
use crate::keyseal::KeySeal;
use crate::object::VaultId;
use crate::recovery::{self, FactorIn, SplitIn};
use crate::secret::Secret;
use crate::slot::{Factor, FactorKind, Slot, SlotKind, factor_key};
use crate::table::{
    Device, DeviceState, Element, EpochEntry, Floor, Pwd, Signer, SignerKind, SlotTable,
};
use crate::tablesig::{password_seed, public_key, recovery_key_seed};
use crate::vv::{DeviceId, Vv};

pub struct SetupIn<'a> {
    pub vault: VaultId,
    pub device: DeviceId,
    // the device's entry signing key (public half)
    pub device_sign: [u8; 32],
    // public key of the device's own slot, from whatever unlocks this device
    pub device_slot: PublicKey,
    // a `device` slot for the index alone, which the device opens with no PIN (design.md, Keys and slots)
    pub device_index: Option<PublicKey>,
    pub password: &'a [u8],
    // the second typing
    pub retyped: &'a [u8],
    pub argon: Params,
}

pub struct Setup {
    pub table: SlotTable,
    pub keys: EpochKeys,
    pub seals: Vec<KeySeal>,
    // the two recovery keys' secrets, to be printed. with the password they are path 1
    pub printed: [Secret<32>; 2],
}

// ids and the salt aren't secret, so no Secret
fn random_id(rng: &mut impl CryptoRng) -> [u8; 16] {
    let mut id = [0u8; 16];
    rng.fill_bytes(&mut id);
    id
}

pub fn setup(inp: &SetupIn, rng: &mut impl CryptoRng) -> Result<Setup> {
    let vault = &inp.vault;
    let keys = EpochKeys::generate(rng);
    let mut ck = [[0u8; 32]; 4];
    for (out, kind) in ck.iter_mut().zip(KeyKind::ALL) {
        *out = keys::ck(vault, 1, kind, keys.get(kind))?;
    }

    // two printed recovery keys, a factor and a signer each
    let printed = [Secret::<32>::random(rng), Secret::<32>::random(rng)];
    let mut factors = Vec::new();
    let mut signers = Vec::new();
    let mut factor_ins = Vec::new();
    for (i, secret) in printed.iter().enumerate() {
        let id = random_id(rng);
        let (_, factor_pub) = factor_key(secret, vault, &id)?;
        factors.push(Factor {
            id,
            kind: FactorKind::RecoveryKey,
            pub_key: factor_pub,
        });
        factor_ins.push(FactorIn {
            id,
            x: 1 + i as u8,
            pub_key: factor_pub,
        });
        signers.push(Signer {
            id: random_id(rng),
            kind: SignerKind::RecoveryKey,
            pub_key: public_key(&recovery_key_seed(secret, vault)?).to_vec(),
            factor: Some(id),
            fido: None,
        });
    }

    let (recovery, recovery_slot) = recovery::split(
        &SplitIn {
            vault,
            generation: 1,
            k: 3,
            slot_id: random_id(rng),
            factors: &factor_ins,
            pw_x: 3,
            argon: inp.argon,
            password: inp.password,
            retyped: inp.retyped,
        },
        rng,
    )?;

    // the password signer: Argon2id(password) with this epoch's vault secret
    let pwd = Pwd {
        salt: random_id(rng),
        argon: inp.argon,
    };
    let seed = password_seed(
        &argon2::argon2id(inp.password, &pwd.salt, &pwd.argon)?,
        keys.get(KeyKind::VaultSecret),
        vault,
    )?;
    signers.push(Signer {
        id: random_id(rng),
        kind: SignerKind::Password,
        pub_key: public_key(&seed).to_vec(),
        factor: None,
        fido: None,
    });

    let device_slot = Slot::new(random_id(rng), SlotKind::DevicePin, inp.device_slot, vec![]);
    let index_slot = inp
        .device_index
        .map(|pk| Slot::new(random_id(rng), SlotKind::Device, pk, vec![]));
    let mut seals = Vec::new();
    for slot in [&device_slot, &recovery_slot]
        .into_iter()
        .chain(index_slot.as_ref())
    {
        for &kind in &slot.keys {
            seals.push(KeySeal::seal(
                vault,
                1,
                kind,
                &slot.id,
                &slot.pub_key,
                keys.get(kind),
                rng,
            )?);
        }
    }

    let table = SlotTable {
        ver: 1,
        parent: None,
        merged: None,
        epoch: 1,
        epochs: vec![EpochEntry { n: 1, ck }],
        floor: Floor {
            ep: 1,
            cut: Vv::default(),
            live: vec![],
        },
        next: None,
        devices: vec![Device {
            id: inp.device,
            sign: inp.device_sign,
            slots: {
                let mut ids: Vec<_> = [Some(device_slot.id), index_slot.as_ref().map(|s| s.id)]
                    .into_iter()
                    .flatten()
                    .collect();
                ids.sort();
                ids
            },
            state: DeviceState::Active,
        }],
        retired: vec![],
        slots: [Some(device_slot), Some(recovery_slot), index_slot]
            .into_iter()
            .flatten()
            .collect(),
        factors,
        signers,
        // password and both printed keys
        rule: vec![Element {
            pw: 1,
            sk: 0,
            port: 2,
        }],
        pwd,
        recovery,
    };
    table.well_formed()?;
    Ok(Setup {
        table,
        keys,
        seals,
        printed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::Chain;
    use crate::error::Error;
    use crate::hpke::PrivateKey;
    use crate::testutil::Fixed;

    const VAULT: VaultId = [7; 16];

    fn input<'a>(device_slot: PublicKey, retyped: &'a [u8]) -> SetupIn<'a> {
        SetupIn {
            vault: VAULT,
            device: [5; 16],
            device_sign: public_key(&Secret::new([6; 32])),
            device_slot,
            device_index: None,
            password: b"correct horse",
            retyped,
            argon: argon2::FLOOR,
        }
    }

    fn make(rng: &mut Fixed) -> (Setup, PrivateKey) {
        let (device_sk, device_pk) = PrivateKey::generate(rng);
        (
            setup(&input(device_pk, b"correct horse"), rng).unwrap(),
            device_sk,
        )
    }

    fn open(s: &Setup, sk: &PrivateKey, slot: &Slot, kind: KeyKind) -> Result<Secret<32>> {
        let seal = s
            .seals
            .iter()
            .find(|x| x.slot == slot.id && x.kind == kind)
            .ok_or(Error::Open)?;
        seal.open(&VAULT, sk, &s.table.epochs[0].ck[kind as usize])
    }

    #[test]
    fn the_table_is_an_anchor_and_round_trips() {
        let (s, _) = make(&mut Fixed(1));
        let bytes = s.table.to_bytes(&VAULT).unwrap();
        // sections come back sorted by ID, so the bytes are what has to agree
        let back = SlotTable::from_bytes(&bytes, &VAULT).unwrap();
        assert_eq!(back.to_bytes(&VAULT).unwrap(), bytes);
        assert_eq!(back.hash(&VAULT).unwrap(), s.table.hash(&VAULT).unwrap());
        Chain::anchor(&VAULT, &bytes).unwrap();
    }

    #[test]
    fn the_device_opens_its_keys_but_not_the_vault_secret() {
        let (s, sk) = make(&mut Fixed(2));
        let slot = s
            .table
            .slots
            .iter()
            .find(|x| x.kind == SlotKind::DevicePin)
            .unwrap();
        for kind in [KeyKind::Index, KeyKind::Session, KeyKind::Uv] {
            assert!(open(&s, &sk, slot, kind).unwrap().ct_eq(s.keys.get(kind)));
        }
        assert!(open(&s, &sk, slot, KeyKind::VaultSecret).is_err());
    }

    #[test]
    fn an_index_slot_opens_the_index_and_nothing_else() {
        let mut rng = Fixed(9);
        let (_, pin_pk) = PrivateKey::generate(&mut rng);
        let (index_sk, index_pk) = PrivateKey::generate(&mut rng);
        let mut inp = input(pin_pk, b"correct horse");
        inp.device_index = Some(index_pk);
        let s = setup(&inp, &mut rng).unwrap();
        s.table.well_formed().unwrap();
        assert_eq!(s.table.devices[0].slots.len(), 2);
        let slot = s
            .table
            .slots
            .iter()
            .find(|x| x.kind == SlotKind::Device)
            .unwrap();
        assert!(s.table.devices[0].slots.contains(&slot.id));
        assert!(
            open(&s, &index_sk, slot, KeyKind::Index)
                .unwrap()
                .ct_eq(s.keys.get(KeyKind::Index))
        );
        for kind in [KeyKind::Session, KeyKind::Uv, KeyKind::VaultSecret] {
            assert!(open(&s, &index_sk, slot, kind).is_err());
        }
        Chain::anchor(&VAULT, &s.table.to_bytes(&VAULT).unwrap()).unwrap();
    }

    #[test]
    fn the_password_and_both_printed_keys_open_everything() {
        let (s, _) = make(&mut Fixed(3));
        let rec = &s.table.recovery;
        let slot = s.table.slots.iter().find(|x| x.id == rec.slot).unwrap();
        let shares: Vec<_> = s
            .printed
            .iter()
            .zip(&s.table.factors)
            .map(|(secret, f)| {
                let (fk, _) = factor_key(secret, &VAULT, &f.id).unwrap();
                let sealed = &rec.sealed.iter().find(|(id, _)| *id == f.id).unwrap().1;
                sealed.open(&VAULT, rec.generation, &fk).unwrap()
            })
            .collect();
        // one key and the password isn't enough, two keys and a wrong password aren't either
        assert!(
            rec.unlock(&VAULT, &slot.pub_key, &shares[..1], Some(b"correct horse"))
                .is_err()
        );
        assert!(
            rec.unlock(&VAULT, &slot.pub_key, &shares, Some(b"wrong horse"))
                .is_err()
        );
        let rs = rec
            .unlock(&VAULT, &slot.pub_key, &shares, Some(b"correct horse"))
            .unwrap();
        let (sk, _) = recovery::slot_key(&rs, &VAULT, rec.generation).unwrap();
        for kind in KeyKind::ALL {
            assert!(open(&s, &sk, slot, kind).unwrap().ct_eq(s.keys.get(kind)));
        }
    }

    #[test]
    fn seals_follow_each_slots_key_list() {
        let (s, _) = make(&mut Fixed(6));
        let t = &s.table;
        let dev = t
            .slots
            .iter()
            .find(|x| x.kind == SlotKind::DevicePin)
            .unwrap();
        let rec = t.slots.iter().find(|x| x.id == t.recovery.slot).unwrap();
        assert_eq!(dev.keys, [KeyKind::Index, KeyKind::Session, KeyKind::Uv]);
        assert_eq!(rec.keys, KeyKind::ALL);
        // the recovery slot lists both printed keys, and VS is sealed to it alone
        let mut need: Vec<_> = t.factors.iter().map(|f| f.id).collect();
        need.sort();
        assert_eq!(rec.needs, need);
        assert_eq!(s.seals.len(), dev.keys.len() + rec.keys.len());
        let vs = s.seals.iter().filter(|x| x.kind == KeyKind::VaultSecret);
        assert!(vs.map(|x| x.slot).eq([rec.id]));
    }

    #[test]
    fn the_signers_match_their_secrets() {
        let (s, _) = make(&mut Fixed(4));
        let t = &s.table;
        let pw = t
            .signers
            .iter()
            .find(|x| x.kind == SignerKind::Password)
            .unwrap();
        let out = argon2::argon2id(b"correct horse", &t.pwd.salt, &t.pwd.argon).unwrap();
        let seed = password_seed(&out, s.keys.get(KeyKind::VaultSecret), &VAULT).unwrap();
        assert_eq!(pw.pub_key, public_key(&seed).to_vec());
        for (secret, f) in s.printed.iter().zip(&t.factors) {
            let signer = t.signers.iter().find(|x| x.factor == Some(f.id)).unwrap();
            let seed = recovery_key_seed(secret, &VAULT).unwrap();
            assert_eq!(signer.pub_key, public_key(&seed).to_vec());
        }
    }

    #[test]
    fn two_typings_of_the_password_have_to_match() {
        let mut rng = Fixed(5);
        let (_, pk) = PrivateKey::generate(&mut rng);
        assert!(setup(&input(pk, b"correct horsf"), &mut rng).is_err());
    }
}
