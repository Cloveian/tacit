// top-level object frame (t, v, vault), object names, and a field reader for the typed objects
use std::collections::HashSet;

use ciborium::value::Value;
use sha2::{Digest, Sha256};

use crate::cbor;
use crate::error::{Error, Result};

pub type ObjectId = [u8; 32];
pub type VaultId = [u8; 16];

pub const VERSION: u64 = 1;

pub fn name(bytes: &[u8]) -> ObjectId {
    Sha256::digest(bytes).into()
}

// a decoded map, fields get taken one by one and finish() rejects whats left
pub struct Fields(Vec<(String, Value)>);

impl Fields {
    pub fn new(v: Value) -> Result<Fields> {
        let Value::Map(pairs) = v else {
            return Err(Error::Malformed("not a map"));
        };
        let mut out = Vec::with_capacity(pairs.len());
        for (k, val) in pairs {
            let Value::Text(k) = k else {
                return Err(Error::Malformed("map key isn't text"));
            };
            out.push((k, val));
        }
        // decode() cant make a duplicate, but this takes any Value
        let mut seen = HashSet::new();
        if !out.iter().all(|(k, _)| seen.insert(k.as_str())) {
            return Err(Error::Malformed("duplicate map key"));
        }
        Ok(Fields(out))
    }

    pub fn take(&mut self, key: &str) -> Result<Value> {
        let at = self
            .0
            .iter()
            .position(|(k, _)| k == key)
            .ok_or(Error::Malformed("missing field"))?;
        Ok(self.0.remove(at).1)
    }

    pub fn bytes<const N: usize>(&mut self, key: &str) -> Result<[u8; N]> {
        as_bytes(self.take(key)?)
    }

    pub fn bytes_vec(&mut self, key: &str) -> Result<Vec<u8>> {
        match self.take(key)? {
            Value::Bytes(b) => Ok(b),
            _ => Err(Error::Malformed("not a byte string")),
        }
    }

    pub fn text(&mut self, key: &str) -> Result<String> {
        match self.take(key)? {
            Value::Text(s) => Ok(s),
            _ => Err(Error::Malformed("not a text string")),
        }
    }

    pub fn uint(&mut self, key: &str) -> Result<u64> {
        as_uint(self.take(key)?)
    }

    pub fn array(&mut self, key: &str) -> Result<Vec<Value>> {
        match self.take(key)? {
            Value::Array(items) => Ok(items),
            _ => Err(Error::Malformed("not an array")),
        }
    }

    pub fn finish(self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Malformed("unknown field"))
        }
    }
}

pub fn as_uint(v: Value) -> Result<u64> {
    match v {
        Value::Integer(i) => u64::try_from(i).map_err(|_| Error::Malformed("not an unsigned int")),
        _ => Err(Error::Malformed("not an integer")),
    }
}

pub fn as_bytes<const N: usize>(v: Value) -> Result<[u8; N]> {
    match v {
        Value::Bytes(b) => {
            <[u8; N]>::try_from(b.as_slice()).map_err(|_| Error::Malformed("wrong byte length"))
        }
        _ => Err(Error::Malformed("not a byte string")),
    }
}

pub fn bytes_list<const N: usize>(v: Vec<Value>) -> Result<Vec<[u8; N]>> {
    v.into_iter().map(as_bytes).collect()
}

pub fn to_u8(n: u64) -> Result<u8> {
    u8::try_from(n).map_err(|_| Error::Malformed("over 255"))
}

// stricly increasing, so sorted with no repeats
pub fn ascending<T: Ord>(v: &[T]) -> bool {
    v.windows(2).all(|w| matches!(w, [a, b] if a < b))
}

pub struct Opened {
    pub t: String,
    pub fields: Fields,
}

// v and vault checked, rest of the map handed back
// the vault an object names, before anything about it is checked: how a folder with no device yet finds out which it holds
pub fn vault_of(bytes: &[u8]) -> Result<VaultId> {
    Fields::new(cbor::decode(bytes)?)?.bytes::<16>("vault")
}

pub fn open(bytes: &[u8], vault: &VaultId) -> Result<Opened> {
    let mut fields = Fields::new(cbor::decode(bytes)?)?;
    let t = fields.text("t")?;
    if fields.uint("v")? != VERSION {
        return Err(Error::Malformed("unknown version"));
    }
    if fields.bytes::<16>("vault")? != *vault {
        return Err(Error::Malformed("another vault's object"));
    }
    Ok(Opened { t, fields })
}

pub fn build(t: &str, vault: &VaultId, body: Vec<(&str, Value)>) -> Result<Vec<u8>> {
    let mut pairs = vec![
        (Value::Text("t".into()), Value::Text(t.into())),
        (Value::Text("v".into()), Value::from(VERSION)),
        (Value::Text("vault".into()), Value::Bytes(vault.to_vec())),
    ];
    pairs.extend(body.into_iter().map(|(k, v)| (Value::Text(k.into()), v)));
    cbor::encode(&Value::Map(pairs))
}

#[cfg(test)]
mod tests {
    use super::*;

    const VAULT: VaultId = [7; 16];

    #[test]
    fn name_is_sha256() {
        let empty = [
            0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
            0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
            0x78, 0x52, 0xb8, 0x55,
        ];
        assert_eq!(name(b""), empty);
    }

    #[test]
    fn the_vault_is_read_without_knowing_it_first() {
        let bytes = build("thing", &VAULT, vec![("n", Value::from(5))]).unwrap();
        assert_eq!(vault_of(&bytes).unwrap(), VAULT);
        assert!(vault_of(b"\xa0").is_err());
    }

    #[test]
    fn build_then_open() {
        let bytes = build(
            "thing",
            &VAULT,
            vec![("n", Value::from(5)), ("id", Value::Bytes(vec![1; 4]))],
        )
        .unwrap();
        let mut o = open(&bytes, &VAULT).unwrap();
        assert_eq!(o.t, "thing");
        assert_eq!(o.fields.uint("n").unwrap(), 5);
        assert_eq!(o.fields.bytes::<4>("id").unwrap(), [1; 4]);
        o.fields.finish().unwrap();
    }

    #[test]
    fn open_rejects_the_wrong_frame() {
        let bytes = build("thing", &VAULT, vec![]).unwrap();
        assert!(open(&bytes, &[8; 16]).is_err());

        let v2 = cbor::encode(&Value::Map(vec![
            (Value::Text("t".into()), Value::Text("thing".into())),
            (Value::Text("v".into()), Value::from(2)),
            (Value::Text("vault".into()), Value::Bytes(VAULT.to_vec())),
        ]))
        .unwrap();
        assert!(open(&v2, &VAULT).is_err());

        let no_vault = cbor::encode(&Value::Map(vec![
            (Value::Text("t".into()), Value::Text("thing".into())),
            (Value::Text("v".into()), Value::from(1)),
        ]))
        .unwrap();
        assert!(open(&no_vault, &VAULT).is_err());
    }

    #[test]
    fn unknown_fields_and_wrong_types_are_rejected() {
        let bytes = build("thing", &VAULT, vec![("extra", Value::from(1))]).unwrap();
        let o = open(&bytes, &VAULT).unwrap();
        assert!(o.fields.finish().is_err());

        let bytes = build("thing", &VAULT, vec![("x", Value::Text("s".into()))]).unwrap();
        let mut o = open(&bytes, &VAULT).unwrap();
        assert!(o.fields.bytes::<1>("x").is_err());
        let bytes = build("thing", &VAULT, vec![("x", Value::Bytes(vec![1, 2]))]).unwrap();
        let mut o = open(&bytes, &VAULT).unwrap();
        assert!(o.fields.bytes::<3>("x").is_err());
        let bytes = build("thing", &VAULT, vec![("x", Value::from(-1))]).unwrap();
        let mut o = open(&bytes, &VAULT).unwrap();
        assert!(o.fields.uint("x").is_err());
    }

    #[test]
    fn fields_new_rejects_duplicates_and_non_maps() {
        let dup = Value::Map(vec![
            (Value::Text("a".into()), Value::from(1)),
            (Value::Text("a".into()), Value::from(2)),
        ]);
        assert!(Fields::new(dup).is_err());
        assert!(Fields::new(Value::from(1)).is_err());
    }
}
