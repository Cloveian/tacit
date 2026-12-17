// slots, portable factors and factor_key
use ciborium::value::Value;

use crate::error::{Error, Result};
use crate::hpke::{PrivateKey, PublicKey};
use crate::kdf::hkdf;
use crate::keys::KeyKind;
use crate::label::{self, Purpose};
use crate::object::{Fields, VaultId, as_bytes, as_uint};
use crate::secret::Secret;

pub type SlotId = [u8; 16];
pub type FactorId = [u8; 16];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotKind {
    Device,
    DevicePin,
    DeviceKey,
    DeviceKeyPin,
    Recovery,
}

impl SlotKind {
    pub const ALL: [SlotKind; 5] = [
        SlotKind::Device,
        SlotKind::DevicePin,
        SlotKind::DeviceKey,
        SlotKind::DeviceKeyPin,
        SlotKind::Recovery,
    ];

    fn as_str(self) -> &'static str {
        match self {
            SlotKind::Device => "device",
            SlotKind::DevicePin => "device-pin",
            SlotKind::DeviceKey => "device-key",
            SlotKind::DeviceKeyPin => "device-key-pin",
            SlotKind::Recovery => "recovery",
        }
    }

    fn from_str(s: &str) -> Result<SlotKind> {
        SlotKind::ALL
            .into_iter()
            .find(|k| k.as_str() == s)
            .ok_or(Error::Malformed("unknown slot kind"))
    }

    // the slot matrix in design.md. UV and the vault secret only sit behind a security key with its PIN, or the recovery secret
    pub fn default_keys(self) -> &'static [KeyKind] {
        use KeyKind::*;
        match self {
            SlotKind::Device => &[Index],
            SlotKind::DevicePin => &[Index, Session, Uv],
            SlotKind::DeviceKey => &[Index, Session],
            SlotKind::DeviceKeyPin => &[Uv, VaultSecret],
            SlotKind::Recovery => &[Index, Session, Uv, VaultSecret],
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Slot {
    pub id: SlotId,
    pub kind: SlotKind,
    pub pub_key: PublicKey,
    pub keys: Vec<KeyKind>,
    // informational, the core never reads it when sealing or opening
    pub needs: Vec<FactorId>,
}

fn ascending<T: Ord>(v: &[T]) -> bool {
    v.windows(2).all(|w| matches!(w, [a, b] if a < b))
}

impl Slot {
    pub fn new(id: SlotId, kind: SlotKind, pub_key: PublicKey, mut needs: Vec<FactorId>) -> Slot {
        needs.sort();
        needs.dedup();
        Slot {
            id,
            kind,
            pub_key,
            keys: kind.default_keys().to_vec(),
            needs,
        }
    }

    // keys and needs are written sorted, whatever order the fields were built in
    pub fn to_value(&self) -> Value {
        let mut keys = self.keys.clone();
        keys.sort();
        keys.dedup();
        let mut needs = self.needs.clone();
        needs.sort();
        needs.dedup();
        Value::Map(vec![
            (Value::Text("id".into()), Value::Bytes(self.id.to_vec())),
            (
                Value::Text("kind".into()),
                Value::Text(self.kind.as_str().into()),
            ),
            (
                Value::Text("pub".into()),
                Value::Bytes(self.pub_key.to_vec()),
            ),
            (
                Value::Text("keys".into()),
                Value::Array(keys.iter().map(|k| Value::from(*k as u64)).collect()),
            ),
            (
                Value::Text("needs".into()),
                Value::Array(
                    needs
                        .into_iter()
                        .map(|n| Value::Bytes(n.to_vec()))
                        .collect(),
                ),
            ),
        ])
    }

    // keys and needs have to be sorted with no repeats, so one set has one encoding
    pub fn from_value(v: Value) -> Result<Slot> {
        let mut f = Fields::new(v)?;
        let slot = Slot {
            id: f.bytes("id")?,
            kind: SlotKind::from_str(&f.text("kind")?)?,
            pub_key: f.bytes("pub")?,
            keys: f
                .array("keys")?
                .into_iter()
                .map(|k| KeyKind::from_u64(as_uint(k)?))
                .collect::<Result<_>>()?,
            needs: f
                .array("needs")?
                .into_iter()
                .map(as_bytes)
                .collect::<Result<_>>()?,
        };
        f.finish()?;
        if !ascending(&slot.keys) || !ascending(&slot.needs) {
            return Err(Error::Malformed("slot keys or needs not sorted"));
        }
        Ok(slot)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FactorKind {
    SecurityKey,
    RecoveryKey,
}

// a portable factor's own key, only ever sealed to by the recovery split. never has `keys`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Factor {
    pub id: FactorId,
    pub kind: FactorKind,
    pub pub_key: PublicKey,
}

impl Factor {
    pub fn to_value(&self) -> Value {
        let kind = match self.kind {
            FactorKind::SecurityKey => "security-key",
            FactorKind::RecoveryKey => "recovery-key",
        };
        Value::Map(vec![
            (Value::Text("id".into()), Value::Bytes(self.id.to_vec())),
            (Value::Text("kind".into()), Value::Text(kind.into())),
            (
                Value::Text("pub".into()),
                Value::Bytes(self.pub_key.to_vec()),
            ),
        ])
    }

    pub fn from_value(v: Value) -> Result<Factor> {
        let mut f = Fields::new(v)?;
        let factor = Factor {
            id: f.bytes("id")?,
            kind: match f.text("kind")?.as_str() {
                "security-key" => FactorKind::SecurityKey,
                "recovery-key" => FactorKind::RecoveryKey,
                _ => return Err(Error::Malformed("unknown factor kind")),
            },
            pub_key: f.bytes("pub")?,
        };
        f.finish()?;
        Ok(factor)
    }
}

// secret is the 32 bytes the factor yields (PIN-verified hmac-secret output, or the printed key's secret)
pub fn factor_key(
    secret: &Secret<32>,
    vault: &VaultId,
    id: &FactorId,
) -> Result<(PrivateKey, PublicKey)> {
    let info = label::encode(
        Purpose::FactorKey,
        vec![Value::Bytes(vault.to_vec()), Value::Bytes(id.to_vec())],
    )?;
    PrivateKey::from_scalar(&hkdf::<32>(secret.expose(), &info)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor;
    use crate::testutil::hex;

    fn slot() -> Slot {
        Slot::new(
            [1; 16],
            SlotKind::DeviceKeyPin,
            [2; 32],
            vec![[9; 16], [3; 16], [9; 16]],
        )
    }

    // design.md's slot matrix, as far as a slot's `keys` goes
    #[test]
    fn defaults_follow_the_matrix() {
        use KeyKind::*;
        assert_eq!(SlotKind::Device.default_keys(), [Index]);
        assert_eq!(SlotKind::DevicePin.default_keys(), [Index, Session, Uv]);
        assert_eq!(SlotKind::DeviceKey.default_keys(), [Index, Session]);
        assert_eq!(SlotKind::DeviceKeyPin.default_keys(), [Uv, VaultSecret]);
        assert_eq!(
            SlotKind::Recovery.default_keys(),
            [Index, Session, Uv, VaultSecret]
        );
    }

    // from design.md's matrix tests: only the key-with-PIN slot and the recovery slot hold the vault secret
    #[test]
    fn only_key_with_pin_and_recovery_hold_the_vault_secret() {
        for kind in SlotKind::ALL {
            let strong = matches!(kind, SlotKind::DeviceKeyPin | SlotKind::Recovery);
            assert_eq!(
                kind.default_keys().contains(&KeyKind::VaultSecret),
                strong,
                "{kind:?}"
            );
        }
    }

    #[test]
    fn uv_needs_a_fresh_factor_so_a_bare_device_or_key_tap_never_holds_it() {
        for kind in [SlotKind::Device, SlotKind::DeviceKey] {
            assert!(!kind.default_keys().contains(&KeyKind::Uv), "{kind:?}");
        }
    }

    #[test]
    fn to_value_sorts_what_was_built_unsorted() {
        let mut s = slot();
        s.keys = vec![KeyKind::VaultSecret, KeyKind::Uv, KeyKind::Uv];
        s.needs = vec![[9; 16], [3; 16]];
        let back = Slot::from_value(s.to_value()).unwrap();
        assert_eq!(back.keys, vec![KeyKind::Uv, KeyKind::VaultSecret]);
        assert_eq!(back.needs, vec![[3; 16], [9; 16]]);
    }

    #[test]
    fn slot_round_trips_and_needs_come_out_sorted() {
        let s = slot();
        assert_eq!(s.needs, vec![[3; 16], [9; 16]]);
        assert_eq!(Slot::from_value(s.to_value()).unwrap(), s);
    }

    #[test]
    fn every_slot_kind_round_trips() {
        for kind in SlotKind::ALL {
            let s = Slot::new([1; 16], kind, [2; 32], vec![]);
            assert_eq!(Slot::from_value(s.to_value()).unwrap(), s, "{kind:?}");
        }
    }

    #[test]
    fn slot_keys_encode_in_the_order_the_spec_says() {
        let bytes = cbor::encode(&slot().to_value()).unwrap();
        let Value::Map(pairs) = cbor::decode(&bytes).unwrap() else {
            panic!("not a map")
        };
        let order: Vec<_> = pairs.into_iter().map(|(k, _)| k).collect();
        let want: Vec<_> = ["id", "pub", "keys", "kind", "needs"]
            .into_iter()
            .map(|k| Value::Text(k.into()))
            .collect();
        assert_eq!(order, want);
    }

    #[test]
    fn bad_slots_are_rejected() {
        let with = |name: &str, v: Value| {
            let Value::Map(mut pairs) = slot().to_value() else {
                panic!("not a map")
            };
            pairs.retain(|(k, _)| k != &Value::Text(name.into()));
            pairs.push((Value::Text(name.into()), v));
            Value::Map(pairs)
        };
        let ints = |v: &[u64]| Value::Array(v.iter().map(|n| Value::from(*n)).collect());
        assert!(Slot::from_value(with("kind", Value::Text("device-pln".into()))).is_err());
        assert!(Slot::from_value(with("keys", ints(&[3, 2]))).is_err());
        assert!(Slot::from_value(with("keys", ints(&[2, 2]))).is_err());
        assert!(Slot::from_value(with("keys", ints(&[2, 4]))).is_err());
        assert!(
            Slot::from_value(with(
                "needs",
                Value::Array(vec![Value::Bytes(vec![9; 16]), Value::Bytes(vec![3; 16])])
            ))
            .is_err()
        );
        assert!(Slot::from_value(with("pub", Value::Bytes(vec![0; 31]))).is_err());
        assert!(Slot::from_value(with("extra", Value::from(1))).is_err());
    }

    #[test]
    fn factor_round_trips() {
        for kind in [FactorKind::SecurityKey, FactorKind::RecoveryKey] {
            let f = Factor {
                id: [4; 16],
                kind,
                pub_key: [5; 32],
            };
            assert_eq!(Factor::from_value(f.to_value()).unwrap(), f);
        }
        let Value::Map(mut pairs) = Factor {
            id: [4; 16],
            kind: FactorKind::SecurityKey,
            pub_key: [5; 32],
        }
        .to_value() else {
            panic!("not a map")
        };
        pairs.push((Value::Text("keys".into()), Value::Array(vec![])));
        assert!(
            Factor::from_value(Value::Map(pairs)).is_err(),
            "a factor never has keys"
        );
    }

    // expected public key from a python hmac loop and the cryptography package's X25519
    #[test]
    fn factor_key_matches_the_independent_one() {
        let secret = Secret::new(core::array::from_fn(|i| i as u8));
        let (_, pk) = factor_key(&secret, &[1; 16], &[2; 16]).unwrap();
        assert_eq!(
            hex(&pk),
            "2c22649e5a7bfb6f9cf4a39344c3e526d4ec6f7732e9f29c7976f27dc3902041"
        );
        let (_, other) = factor_key(&secret, &[1; 16], &[3; 16]).unwrap();
        assert_ne!(pk, other);
    }
}
