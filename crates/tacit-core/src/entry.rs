// the entry object: one signed write by a device (vault-format-2.md "Entries")
use ciborium::value::Value;

use crate::aead::Sealed;
use crate::cbor;
use crate::error::{Error, Result};
use crate::keys::KeyKind;
use crate::label::Purpose;
use crate::object::{self, Fields, ObjectId, VaultId, name};
use crate::secret::Secret;
use crate::tablesig::{ed25519_sign, ed25519_verify, message};
use crate::vv::{DeviceId, Vv};

const KIND: &str = "entry";

pub type EntryId = [u8; 16];

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FieldValue {
    pub f: String,
    // 0 index, 1 session, 2 UV. kind 3 is never used for content
    pub k: KeyKind,
    pub ep: u64,
    pub vv: Vv,
    pub ct: Sealed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub id: EntryId,
    pub dev: DeviceId,
    // the device's object counter
    pub n: u64,
    pub vals: Vec<FieldValue>,
    // tombstone
    pub del: Option<Vv>,
    pub sig: [u8; 64],
}

impl FieldValue {
    fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Text("f".into()), Value::Text(self.f.clone())),
            (Value::Text("k".into()), Value::from(self.k as u64)),
            (Value::Text("ep".into()), Value::from(self.ep)),
            (Value::Text("vv".into()), self.vv.to_value()),
            (Value::Text("ct".into()), self.ct.to_value()),
        ])
    }

    fn from_value(v: Value) -> Result<FieldValue> {
        let mut f = Fields::new(v)?;
        let k = KeyKind::from_u64(f.uint("k")?)?;
        if k == KeyKind::VaultSecret {
            return Err(Error::Malformed("kind 3 is never content"));
        }
        let val = FieldValue {
            f: f.text("f")?,
            k,
            ep: f.uint("ep")?,
            vv: Vv::from_value(f.take("vv")?)?,
            ct: Sealed::from_value(f.take("ct")?)?,
        };
        f.finish()?;
        Ok(val)
    }
}

impl Entry {
    fn body(&self) -> Result<Vec<(&'static str, Value)>> {
        let mut vals = self
            .vals
            .iter()
            .map(|v| {
                let v = v.to_value();
                Ok((cbor::encode(&v)?, v))
            })
            .collect::<Result<Vec<_>>>()?;
        // sorted by encoding, so one entry has one encoding
        vals.sort_by(|a, b| a.0.cmp(&b.0));
        let vals = vals.into_iter().map(|(_, v)| v).collect();
        Ok(vec![
            ("id", Value::Bytes(self.id.to_vec())),
            ("dev", Value::Bytes(self.dev.to_vec())),
            ("n", Value::from(self.n)),
            ("vals", Value::Array(vals)),
            ("del", self.del.as_ref().map_or(Value::Null, Vv::to_value)),
        ])
    }

    // what the signature is over: the object without `sig`, hashed
    fn signed_hash(&self, vault: &VaultId) -> Result<ObjectId> {
        Ok(name(&object::build(KIND, vault, self.body()?)?))
    }

    pub fn sign(
        seed: &Secret<32>,
        vault: &VaultId,
        id: EntryId,
        dev: DeviceId,
        n: u64,
        vals: Vec<FieldValue>,
        del: Option<Vv>,
    ) -> Result<Entry> {
        let mut e = Entry {
            id,
            dev,
            n,
            vals,
            del,
            sig: [0; 64],
        };
        e.sig = ed25519_sign(
            seed,
            &message(Purpose::EntrySignature, vault, &e.signed_hash(vault)?)?,
        );
        Ok(e)
    }

    // pk is the device's `sign` key from the accepted table
    pub fn verify(&self, vault: &VaultId, pk: &[u8]) -> Result<()> {
        ed25519_verify(
            pk,
            &message(Purpose::EntrySignature, vault, &self.signed_hash(vault)?)?,
            &self.sig,
        )
    }

    pub fn to_bytes(&self, vault: &VaultId) -> Result<Vec<u8>> {
        let mut body = self.body()?;
        body.push(("sig", Value::Bytes(self.sig.to_vec())));
        object::build(KIND, vault, body)
    }

    pub fn from_bytes(bytes: &[u8], vault: &VaultId) -> Result<Entry> {
        let mut o = object::open(bytes, vault)?;
        if o.t != KIND {
            return Err(Error::Malformed("not an entry"));
        }
        let f = &mut o.fields;
        let e = Entry {
            id: f.bytes("id")?,
            dev: f.bytes("dev")?,
            n: f.uint("n")?,
            vals: f
                .array("vals")?
                .into_iter()
                .map(FieldValue::from_value)
                .collect::<Result<_>>()?,
            del: match f.take("del")? {
                Value::Null => None,
                v => Some(Vv::from_value(v)?),
            },
            sig: f.bytes("sig")?,
        };
        o.fields.finish()?;
        if e.to_bytes(vault)? != bytes {
            return Err(Error::Malformed("entry vals not sorted"));
        }
        // sorted, so a repeat sits next to its twin
        if e.vals.windows(2).any(|w| matches!(w, [a, b] if a == b)) {
            return Err(Error::Malformed("entry vals repeat"));
        }
        Ok(e)
    }

    pub fn hash(&self, vault: &VaultId) -> Result<ObjectId> {
        Ok(name(&self.to_bytes(vault)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::hex;

    const VAULT: VaultId = [1; 16];

    fn sample_value() -> FieldValue {
        FieldValue {
            f: "password".into(),
            k: KeyKind::Session,
            ep: 2,
            vv: Vv::new(vec![([3; 16], 5)]),
            ct: Sealed {
                n: [4; 24],
                ct: vec![5; 27],
                c: [6; 32],
            },
        }
    }

    fn seed() -> Secret<32> {
        Secret::new(core::array::from_fn(|i| i as u8))
    }

    fn sample() -> Entry {
        Entry::sign(
            &seed(),
            &VAULT,
            [2; 16],
            [3; 16],
            5,
            vec![sample_value()],
            None,
        )
        .unwrap()
    }

    // expected from /tmp/vectors' python: a mini cbor map encoder with sorted keys, sha256, cryptography's Ed25519
    #[test]
    fn matches_the_independent_one() {
        let e = sample();
        let unsigned = object::build(KIND, &VAULT, e.body().unwrap()).unwrap();
        assert_eq!(hex(&unsigned), UNSIGNED);
        assert_eq!(
            hex(&e.signed_hash(&VAULT).unwrap()),
            "046c3f626dbf08d2e43739a987eb887c568431051967c7ab2fffd9128a598700"
        );
        assert_eq!(
            hex(&e.sig),
            "1c43ec56ffb49531f17223b0d51e694ea4480bb4c7e3ab27903b562e640cb35dd46c637df9ff903ce507c7b436f2bb9c7299d0d2bc708be8a0cda818dad8510d"
        );
        assert_eq!(
            hex(&e.hash(&VAULT).unwrap()),
            "64d8c9b59210ff3cb62c7ee95c90df23767993fe4f6ab913b2acee1a11af9c1f"
        );
    }

    #[test]
    fn round_trips_and_verifies() {
        let e = sample();
        let bytes = e.to_bytes(&VAULT).unwrap();
        let back = Entry::from_bytes(&bytes, &VAULT).unwrap();
        assert_eq!(back, e);
        let pk = crate::tablesig::public_key(&seed());
        back.verify(&VAULT, &pk).unwrap();
        assert!(back.verify(&[2; 16], &pk).is_err());
        assert!(
            back.verify(&VAULT, &crate::tablesig::public_key(&Secret::new([9; 32])))
                .is_err()
        );
        let moved = Entry { n: 6, ..e.clone() };
        assert!(moved.verify(&VAULT, &pk).is_err());
        let retargeted = Entry { id: [9; 16], ..e };
        assert!(retargeted.verify(&VAULT, &pk).is_err());
    }

    #[test]
    fn a_tombstone_and_an_empty_entry_round_trip() {
        let del = Some(Vv::new(vec![([3; 16], 4)]));
        let e = Entry::sign(&seed(), &VAULT, [2; 16], [3; 16], 6, vec![], del).unwrap();
        assert_eq!(
            Entry::from_bytes(&e.to_bytes(&VAULT).unwrap(), &VAULT).unwrap(),
            e
        );
    }

    #[test]
    fn values_are_written_sorted_whatever_order_they_were_built_in() {
        let a = sample_value();
        let b = FieldValue {
            f: "username".into(),
            ..sample_value()
        };
        let one = Entry::sign(
            &seed(),
            &VAULT,
            [2; 16],
            [3; 16],
            5,
            vec![a.clone(), b.clone()],
            None,
        )
        .unwrap();
        let two = Entry::sign(&seed(), &VAULT, [2; 16], [3; 16], 5, vec![b, a], None).unwrap();
        assert_eq!(one.to_bytes(&VAULT).unwrap(), two.to_bytes(&VAULT).unwrap());
    }

    #[test]
    fn a_repeated_value_is_rejected() {
        let v = sample_value();
        let twice = Entry::sign(
            &seed(),
            &VAULT,
            [2; 16],
            [3; 16],
            5,
            vec![v.clone(), v],
            None,
        )
        .unwrap();
        assert!(Entry::from_bytes(&twice.to_bytes(&VAULT).unwrap(), &VAULT).is_err());
    }

    #[test]
    fn kind_3_wrong_type_and_extra_fields_are_rejected() {
        let e = sample();
        let mut bad = e.clone();
        bad.vals[0].k = KeyKind::VaultSecret;
        assert!(Entry::from_bytes(&bad.to_bytes(&VAULT).unwrap(), &VAULT).is_err());
        let other = object::build("slot-table", &VAULT, vec![]).unwrap();
        assert!(Entry::from_bytes(&other, &VAULT).is_err());
        let mut body = e.body().unwrap();
        body.push(("sig", Value::Bytes(vec![0; 64])));
        body.push(("extra", Value::from(1)));
        assert!(Entry::from_bytes(&object::build(KIND, &VAULT, body).unwrap(), &VAULT).is_err());
        let mut short = e.body().unwrap();
        short.push(("sig", Value::Bytes(vec![0; 63])));
        assert!(Entry::from_bytes(&object::build(KIND, &VAULT, short).unwrap(), &VAULT).is_err());
    }

    const UNSIGNED: &str = "a8616e05617465656e74727961760162696450020202020202020202020202020202026364656cf66364657650030303030303030303030303030303036476616c7381a561666870617373776f7264616b01626374a3616358200606060606060606060606060606060606060606060606060606060606060606616e5818040404040404040404040404040404040404040404040404626374581b050505050505050505050505050505050505050505050505050505626570026276768182500303030303030303030303030303030305657661756c745001010101010101010101010101010101";
}
