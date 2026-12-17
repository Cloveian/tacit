// the recovery split: the recovery slot's key, sealed and masked shares, rebuilding the secret, and making a fresh split
use ciborium::value::Value;
use rand_core::CryptoRng;
use subtle::ConstantTimeEq;

use crate::argon2::{self, Params};
use crate::error::{Error, Result};
use crate::hpke::{self, Enc, PrivateKey, PublicKey};
use crate::kdf::hkdf;
use crate::label::{self, Purpose};
use crate::object::{Fields, VaultId};
use crate::secret::Secret;
use crate::shamir::{self, Share};
use crate::slot::{FactorId, Slot, SlotId, SlotKind};

// sealed to a factor's key, one per portable factor
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShareSeal {
    pub x: u8,
    pub enc: Enc,
    // 32-byte share plus 16-byte tag
    pub ct: [u8; 48],
}

// no tag on purpose, a wrong password gives a wrong-looking share and nothing says so
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasswordShare {
    pub x: u8,
    pub salt: [u8; 16],
    pub argon: Params,
    pub masked: [u8; 32],
}

// the table's recovery section
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recovery {
    pub generation: u64,
    pub k: u8,
    pub slot: SlotId,
    pub sealed: Vec<(FactorId, ShareSeal)>,
    pub pw: PasswordShare,
}

fn share_label(purpose: Purpose, vault: &VaultId, generation: u64, x: u8) -> Result<Vec<u8>> {
    label::encode(
        purpose,
        vec![
            Value::Bytes(vault.to_vec()),
            Value::from(generation),
            Value::from(x as u64),
        ],
    )
}

// the recovery slot's key pair, from RS alone
pub fn slot_key(
    rs: &Secret<32>,
    vault: &VaultId,
    generation: u64,
) -> Result<(PrivateKey, PublicKey)> {
    let info = label::encode(
        Purpose::RecoverySlotKey,
        vec![Value::Bytes(vault.to_vec()), Value::from(generation)],
    )?;
    PrivateKey::from_scalar(&hkdf::<32>(rs.expose(), &info)?)
}

// the public half has to match the table's recovery slot, anything else means a share was wrong
fn rebuild(
    vault: &VaultId,
    generation: u64,
    slot_pub: &PublicKey,
    shares: &[&Share],
) -> Result<Secret<32>> {
    let rs = shamir::combine(shares)?;
    let (_, pk) = slot_key(&rs, vault, generation)?;
    if bool::from(pk.ct_eq(slot_pub)) {
        Ok(rs)
    } else {
        Err(Error::Open)
    }
}

impl ShareSeal {
    pub fn seal(
        vault: &VaultId,
        generation: u64,
        share: &Share,
        factor_pub: &PublicKey,
        rng: &mut impl CryptoRng,
    ) -> Result<ShareSeal> {
        let label = share_label(Purpose::RecoveryShareSeal, vault, generation, share.x)?;
        let (enc, ct) = hpke::seal_secret(factor_pub, &label, &share.y, rng)?;
        Ok(ShareSeal {
            x: share.x,
            enc,
            ct,
        })
    }

    pub fn open(&self, vault: &VaultId, generation: u64, factor_key: &PrivateKey) -> Result<Share> {
        let label = share_label(Purpose::RecoveryShareSeal, vault, generation, self.x)
            .map_err(|_| Error::Open)?;
        let y = hpke::open_secret(factor_key, &self.enc, &label, &self.ct)?;
        Ok(Share { x: self.x, y })
    }
}

impl PasswordShare {
    fn mask(&self, vault: &VaultId, generation: u64, password: &[u8]) -> Result<Secret<32>> {
        let stretched = argon2::argon2id(password, &self.salt, &self.argon)?;
        hkdf::<32>(
            stretched.expose(),
            &share_label(Purpose::PasswordShareMask, vault, generation, self.x)?,
        )
    }

    fn make(
        vault: &VaultId,
        generation: u64,
        share: &Share,
        password: &[u8],
        salt: [u8; 16],
        argon: Params,
    ) -> Result<PasswordShare> {
        let mut ps = PasswordShare {
            x: share.x,
            salt,
            argon,
            masked: [0; 32],
        };
        let mask = ps.mask(vault, generation, password)?;
        for ((m, y), k) in ps
            .masked
            .iter_mut()
            .zip(share.y.expose())
            .zip(mask.expose())
        {
            *m = y ^ k;
        }
        Ok(ps)
    }

    // always gives a share, a wrong password just makes a wrong one
    fn open(&self, vault: &VaultId, generation: u64, password: &[u8]) -> Result<Share> {
        let mask = self.mask(vault, generation, password)?;
        let y = Secret::build(|out| {
            for ((o, m), k) in out.iter_mut().zip(&self.masked).zip(mask.expose()) {
                *o = m ^ k;
            }
        });
        Ok(Share { x: self.x, y })
    }
}

impl Recovery {
    // factor shares are what the platform opened, the password is whatever was typed. k factors go first so a wrong password (or bad argon params) costs nothing
    pub fn unlock(
        &self,
        vault: &VaultId,
        slot_pub: &PublicKey,
        factor_shares: &[Share],
        password: Option<&[u8]>,
    ) -> Result<Secret<32>> {
        let k = self.k as usize;
        if factor_shares.len() >= k {
            let set: Vec<&Share> = factor_shares.iter().take(k).collect();
            if let Ok(rs) = rebuild(vault, self.generation, slot_pub, &set) {
                return Ok(rs);
            }
        }
        if let Some(password) = password {
            let pw = self.pw.open(vault, self.generation, password)?;
            let mut set: Vec<&Share> = vec![&pw];
            set.extend(factor_shares.iter().take(k.saturating_sub(1)));
            return rebuild(vault, self.generation, slot_pub, &set);
        }
        Err(Error::Open)
    }

    pub fn to_value(&self) -> Value {
        let mut sealed: Vec<_> = self.sealed.iter().collect();
        sealed.sort_by_key(|(id, _)| *id);
        Value::Map(vec![
            (Value::Text("gen".into()), Value::from(self.generation)),
            (Value::Text("k".into()), Value::from(self.k as u64)),
            (Value::Text("slot".into()), Value::Bytes(self.slot.to_vec())),
            (
                Value::Text("sealed".into()),
                Value::Array(
                    sealed
                        .into_iter()
                        .map(|(id, s)| {
                            Value::Map(vec![
                                (Value::Text("factor".into()), Value::Bytes(id.to_vec())),
                                (Value::Text("seal".into()), s.to_value()),
                            ])
                        })
                        .collect(),
                ),
            ),
            (Value::Text("pw".into()), self.pw.to_value()),
        ])
    }

    pub fn from_value(v: Value) -> Result<Recovery> {
        let mut f = Fields::new(v)?;
        let mut sealed = Vec::new();
        for item in f.array("sealed")? {
            let mut e = Fields::new(item)?;
            let entry = (e.bytes("factor")?, ShareSeal::from_value(e.take("seal")?)?);
            e.finish()?;
            sealed.push(entry);
        }
        if !sealed
            .windows(2)
            .all(|w| matches!(w, [(a, _), (b, _)] if a < b))
        {
            return Err(Error::Malformed("sealed shares not sorted by factor"));
        }
        let rec = Recovery {
            generation: f.uint("gen")?,
            k: to_u8(f.uint("k")?)?,
            slot: f.bytes("slot")?,
            sealed,
            pw: PasswordShare::from_value(f.take("pw")?)?,
        };
        f.finish()?;
        rec.check_shape()?;
        Ok(rec)
    }

    // what the section says about itself, the rest is the table's
    fn check_shape(&self) -> Result<()> {
        if self.k < 2 || self.k as usize > self.sealed.len() + 1 {
            return Err(Error::Malformed("k needs 2 up to the number of shares"));
        }
        let mut xs: Vec<u8> = self.sealed.iter().map(|(_, s)| s.x).collect();
        xs.push(self.pw.x);
        xs.sort();
        if xs.first() == Some(&0) || xs.windows(2).any(|w| matches!(w, [a, b] if a == b)) {
            return Err(Error::Malformed("share x is 0 or repeated"));
        }
        Ok(())
    }
}

fn to_u8(n: u64) -> Result<u8> {
    u8::try_from(n).map_err(|_| Error::Malformed("over 255"))
}

impl ShareSeal {
    fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Text("x".into()), Value::from(self.x as u64)),
            (Value::Text("enc".into()), Value::Bytes(self.enc.to_vec())),
            (Value::Text("ct".into()), Value::Bytes(self.ct.to_vec())),
        ])
    }

    fn from_value(v: Value) -> Result<ShareSeal> {
        let mut f = Fields::new(v)?;
        let s = ShareSeal {
            x: to_u8(f.uint("x")?)?,
            enc: f.bytes("enc")?,
            ct: f.bytes("ct")?,
        };
        f.finish()?;
        Ok(s)
    }
}

impl PasswordShare {
    fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Text("x".into()), Value::from(self.x as u64)),
            (Value::Text("salt".into()), Value::Bytes(self.salt.to_vec())),
            (Value::Text("argon".into()), self.argon.to_value()),
            (
                Value::Text("masked".into()),
                Value::Bytes(self.masked.to_vec()),
            ),
        ])
    }

    fn from_value(v: Value) -> Result<PasswordShare> {
        let mut f = Fields::new(v)?;
        let x = to_u8(f.uint("x")?)?;
        let salt = f.bytes("salt")?;
        let argon = Params::from_value(f.take("argon")?)?;
        let masked = f.bytes("masked")?;
        f.finish()?;
        Ok(PasswordShare {
            x,
            salt,
            argon,
            masked,
        })
    }
}

pub struct FactorIn {
    pub id: FactorId,
    pub x: u8,
    pub pub_key: PublicKey,
}

pub struct SplitIn<'a> {
    pub vault: &'a VaultId,
    pub generation: u64,
    pub k: u8,
    pub slot_id: SlotId,
    pub factors: &'a [FactorIn],
    pub pw_x: u8,
    pub argon: Params,
    pub password: &'a [u8],
    // the second typing of the password
    pub retyped: &'a [u8],
}

// makes RS, splits it, and returns the section and the recovery slot to put in the table. RS itself never leaves
pub fn split(inp: &SplitIn, rng: &mut impl CryptoRng) -> Result<(Recovery, Slot)> {
    let mut ids: Vec<FactorId> = inp.factors.iter().map(|f| f.id).collect();
    ids.sort();
    if ids.windows(2).any(|w| matches!(w, [a, b] if a == b)) {
        return Err(Error::Malformed("repeated factor id"));
    }
    let rs = Secret::<32>::random(rng);
    let mut xs: Vec<u8> = inp.factors.iter().map(|f| f.x).collect();
    xs.push(inp.pw_x);
    let shares = shamir::split(&rs, inp.k as usize, &xs, rng)?;
    let share_for = |x: u8| {
        shares
            .iter()
            .find(|s| s.x == x)
            .ok_or(Error::Malformed("share x"))
    };

    let mut sealed = Vec::with_capacity(inp.factors.len());
    for f in inp.factors {
        sealed.push((
            f.id,
            ShareSeal::seal(inp.vault, inp.generation, share_for(f.x)?, &f.pub_key, rng)?,
        ));
    }
    sealed.sort_by_key(|(id, _)| *id);

    let mut salt = [0u8; 16];
    rng.fill_bytes(&mut salt);
    let pw_share = share_for(inp.pw_x)?;
    let pw = PasswordShare::make(
        inp.vault,
        inp.generation,
        pw_share,
        inp.password,
        salt,
        inp.argon,
    )?;
    // a bad password share is silent and kills recovery until someone tries it, so unmask it again with the second typing
    if !pw
        .open(inp.vault, inp.generation, inp.retyped)?
        .y
        .ct_eq(&pw_share.y)
    {
        return Err(Error::Malformed("password typed twice differs"));
    }

    let (_, slot_pub) = slot_key(&rs, inp.vault, inp.generation)?;
    let slot = Slot::new(inp.slot_id, SlotKind::Recovery, slot_pub, ids);
    let rec = Recovery {
        generation: inp.generation,
        k: inp.k,
        slot: inp.slot_id,
        sealed,
        pw,
    };
    Ok((rec, slot))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::argon2::FLOOR;
    use crate::testutil::{Fixed, hex};

    const VAULT: VaultId = [1; 16];
    const SALT: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

    // expected values below are from an independent python (mini cbor, hmac hkdf, openssl argon2id, cryptography x25519)
    #[test]
    fn labels_and_slot_key_match_the_independent_one() {
        assert_eq!(
            hex(&share_label(Purpose::RecoveryShareSeal, &VAULT, 1, 7).unwrap()),
            "84781c7461636974207631207265636f76657279207368617265207365616c50010101010101010101010101010101010107"
        );
        let rs = Secret::new(core::array::from_fn(|i| i as u8));
        let (_, pk) = slot_key(&rs, &VAULT, 1).unwrap();
        assert_eq!(
            hex(&pk),
            "94b9c4575436a82cbc43a839e25cddd5c73d5f43fdd95b13dd338ac773007e64"
        );
    }

    #[test]
    fn password_mask_matches_the_independent_one() {
        let y = Secret::new(core::array::from_fn(|i| 100 + i as u8));
        let share = Share { x: 7, y };
        let ps = PasswordShare::make(&VAULT, 1, &share, b"correct horse", SALT, FLOOR).unwrap();
        assert_eq!(
            hex(&ps.masked),
            "3039778c71287d9bc5753ebf68e61c24ea17d2f389734ef01ca55009c5452730"
        );
        assert!(
            ps.open(&VAULT, 1, b"correct horse")
                .unwrap()
                .y
                .ct_eq(&share.y)
        );
        assert!(
            !ps.open(&VAULT, 1, b"correct horsf")
                .unwrap()
                .y
                .ct_eq(&share.y)
        );
        assert!(
            !ps.open(&VAULT, 2, b"correct horse")
                .unwrap()
                .y
                .ct_eq(&share.y)
        );
    }

    struct Setup {
        rec: Recovery,
        slot: Slot,
        keys: Vec<PrivateKey>,
    }

    fn setup(factors: u8, k: u8) -> Setup {
        let mut rng = Fixed(31);
        let pairs: Vec<_> = (0..factors)
            .map(|_| PrivateKey::generate(&mut rng))
            .collect();
        let ins: Vec<FactorIn> = pairs
            .iter()
            .enumerate()
            .map(|(i, (_, pk))| FactorIn {
                id: [10 + i as u8; 16],
                x: 1 + i as u8,
                pub_key: *pk,
            })
            .collect();
        let inp = SplitIn {
            vault: &VAULT,
            generation: 1,
            k,
            slot_id: [9; 16],
            factors: &ins,
            pw_x: 100,
            argon: FLOOR,
            password: b"correct horse",
            retyped: b"correct horse",
        };
        let (rec, slot) = split(&inp, &mut rng).unwrap();
        Setup {
            rec,
            slot,
            keys: pairs.into_iter().map(|(sk, _)| sk).collect(),
        }
    }

    fn opened(s: &Setup, which: &[usize]) -> Vec<Share> {
        which
            .iter()
            .map(|&i| {
                let (_, seal) = &s.rec.sealed[i];
                seal.open(&VAULT, 1, &s.keys[i]).unwrap()
            })
            .collect()
    }

    #[test]
    fn the_recovery_slot_has_all_four_keys_and_needs_the_factors() {
        let s = setup(2, 3);
        assert_eq!(s.slot.kind, SlotKind::Recovery);
        assert_eq!(s.slot.keys.len(), 4);
        assert_eq!(s.slot.needs, vec![[10; 16], [11; 16]]);
        assert_eq!(s.rec.slot, s.slot.id);
    }

    #[test]
    fn password_and_two_factors_rebuild() {
        let s = setup(2, 3);
        let shares = opened(&s, &[0, 1]);
        let rs = s
            .rec
            .unlock(&VAULT, &s.slot.pub_key, &shares, Some(b"correct horse"))
            .unwrap();
        assert_eq!(slot_key(&rs, &VAULT, 1).unwrap().1, s.slot.pub_key);
    }

    #[test]
    fn password_and_one_factor_never_reach_the_threshold() {
        let s = setup(2, 3);
        let one = opened(&s, &[0]);
        assert_eq!(
            s.rec
                .unlock(&VAULT, &s.slot.pub_key, &one, Some(b"correct horse"))
                .err(),
            Some(Error::Open)
        );
        assert_eq!(
            s.rec.unlock(&VAULT, &s.slot.pub_key, &one, None).err(),
            Some(Error::Open)
        );
    }

    #[test]
    fn three_factors_work_without_or_despite_the_password() {
        let s = setup(3, 3);
        let shares = opened(&s, &[0, 1, 2]);
        assert!(s.rec.unlock(&VAULT, &s.slot.pub_key, &shares, None).is_ok());
        assert!(
            s.rec
                .unlock(&VAULT, &s.slot.pub_key, &shares, Some(b"wrong"))
                .is_ok()
        );
    }

    #[test]
    fn k_factors_open_it_whatever_the_password_share_says() {
        let mut s = setup(3, 3);
        s.rec.pw.argon = Params { m: 64, ..FLOOR };
        let shares = opened(&s, &[0, 1, 2]);
        let pw = Some(&b"wrong"[..]);
        assert!(s.rec.unlock(&VAULT, &s.slot.pub_key, &shares, pw).is_ok());
        let two = opened(&s, &[0, 1]);
        assert!(s.rec.unlock(&VAULT, &s.slot.pub_key, &two, pw).is_err());
    }

    #[test]
    fn a_wrong_password_with_two_factors_fails_the_slot_check() {
        let s = setup(2, 3);
        let shares = opened(&s, &[0, 1]);
        assert_eq!(
            s.rec
                .unlock(&VAULT, &s.slot.pub_key, &shares, Some(b"wrong"))
                .err(),
            Some(Error::Open)
        );
    }

    #[test]
    fn a_seal_is_bound_to_its_generation_and_factor() {
        let s = setup(2, 3);
        let (_, seal) = &s.rec.sealed[0];
        assert_eq!(seal.open(&VAULT, 2, &s.keys[0]).err(), Some(Error::Open));
        assert_eq!(seal.open(&VAULT, 1, &s.keys[1]).err(), Some(Error::Open));
        assert_eq!(seal.open(&[2; 16], 1, &s.keys[0]).err(), Some(Error::Open));
    }

    #[test]
    fn a_password_typed_differently_the_second_time_is_refused() {
        let (_, pk) = PrivateKey::generate(&mut Fixed(1));
        let factors = [
            FactorIn {
                id: [1; 16],
                x: 1,
                pub_key: pk,
            },
            FactorIn {
                id: [2; 16],
                x: 2,
                pub_key: pk,
            },
        ];
        let inp = SplitIn {
            vault: &VAULT,
            generation: 1,
            k: 3,
            slot_id: [9; 16],
            factors: &factors,
            pw_x: 3,
            argon: FLOOR,
            password: b"correct horse",
            retyped: b"correct horze",
        };
        assert!(split(&inp, &mut Fixed(2)).is_err());
    }

    #[test]
    fn split_rejects_bad_x_and_k() {
        let (_, pk) = PrivateKey::generate(&mut Fixed(1));
        let mk = |xs: [u8; 2], pw_x: u8, k: u8| {
            let factors = [
                FactorIn {
                    id: [1; 16],
                    x: xs[0],
                    pub_key: pk,
                },
                FactorIn {
                    id: [2; 16],
                    x: xs[1],
                    pub_key: pk,
                },
            ];
            let inp = SplitIn {
                vault: &VAULT,
                generation: 1,
                k,
                slot_id: [9; 16],
                factors: &factors,
                pw_x,
                argon: FLOOR,
                password: b"pw",
                retyped: b"pw",
            };
            split(&inp, &mut Fixed(2)).is_ok()
        };
        assert!(mk([1, 2], 3, 3));
        assert!(!mk([1, 1], 3, 3));
        assert!(!mk([1, 2], 0, 3));
        assert!(!mk([1, 2], 2, 3));
        assert!(!mk([1, 2], 3, 4));
        assert!(!mk([1, 2], 3, 1));
    }

    #[test]
    fn split_rejects_a_repeated_factor_id() {
        let (_, pk) = PrivateKey::generate(&mut Fixed(1));
        let f = |x| FactorIn {
            id: [1; 16],
            x,
            pub_key: pk,
        };
        let factors = [f(1), f(2)];
        let inp = SplitIn {
            vault: &VAULT,
            generation: 1,
            k: 3,
            slot_id: [9; 16],
            factors: &factors,
            pw_x: 3,
            argon: FLOOR,
            password: b"pw",
            retyped: b"pw",
        };
        assert!(split(&inp, &mut Fixed(2)).is_err());
    }

    #[test]
    fn from_value_rejects_a_k_or_x_that_cant_have_been_split() {
        let s = setup(2, 3);
        let ok = |r: &Recovery| Recovery::from_value(r.to_value()).is_ok();
        assert!(ok(&s.rec));
        for k in [0, 1, 4] {
            assert!(!ok(&Recovery { k, ..s.rec.clone() }));
        }
        let mut zero = s.rec.clone();
        zero.pw.x = 0;
        assert!(!ok(&zero));
        let mut twice = s.rec.clone();
        twice.pw.x = twice.sealed[1].1.x;
        assert!(!ok(&twice));
    }

    #[test]
    fn section_round_trips_and_rejects_unsorted_or_extra() {
        let s = setup(2, 3);
        assert_eq!(Recovery::from_value(s.rec.to_value()).unwrap(), s.rec);

        let Value::Map(mut pairs) = s.rec.to_value() else {
            panic!("not a map")
        };
        pairs.push((Value::Text("extra".into()), Value::from(1)));
        assert!(Recovery::from_value(Value::Map(pairs)).is_err());

        // to_value sorts, so build the unsorted array by hand
        let Value::Map(mut pairs) = s.rec.to_value() else {
            panic!("not a map")
        };
        for (k, v) in pairs.iter_mut() {
            if k == &Value::Text("sealed".into()) {
                if let Value::Array(a) = v {
                    a.reverse();
                }
            }
        }
        assert!(Recovery::from_value(Value::Map(pairs)).is_err());
    }

    #[test]
    fn the_stored_argon_params_are_held_to_the_floor() {
        let s = setup(2, 3);
        let mut weak = s.rec.pw.clone();
        weak.argon = Params { m: 64, ..FLOOR };
        assert!(weak.open(&VAULT, 1, b"correct horse").is_err());
    }
}
