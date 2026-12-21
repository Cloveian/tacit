// the slot-table object (vault-format-2.md "Slot table"): the types, the codec, and the well-formed checks that need no parent
use std::collections::{HashMap, HashSet};

use ciborium::value::Value;

use crate::argon2::Params;
use crate::error::{Error, Result};
use crate::object::{
    self, Fields, ObjectId, VaultId, as_bytes, ascending, bytes_list, name, to_u8,
};
use crate::recovery::Recovery;
use crate::slot::{Factor, FactorId, FactorKind, Slot, SlotId, SlotKind};
use crate::vv::{DeviceId, Vv};

const KIND: &str = "slot-table";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceState {
    Active,
    Suspended,
    Revoked,
}

impl DeviceState {
    fn as_str(self) -> &'static str {
        match self {
            DeviceState::Active => "active",
            DeviceState::Suspended => "suspended",
            DeviceState::Revoked => "revoked",
        }
    }
}

// signs entries and summaries (Ed25519), and cosigns tables
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    pub id: DeviceId,
    pub sign: [u8; 32],
    pub slots: Vec<SlotId>,
    pub state: DeviceState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignerKind {
    Fido,
    Password,
    RecoveryKey,
}

// only for fido signers
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fido {
    // -7 ES256, -8 EdDSA
    pub alg: i64,
    pub cred: Vec<u8>,
    pub rp: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signer {
    pub id: [u8; 16],
    pub kind: SignerKind,
    // raw public key: 64 bytes x || y for ES256, 32 for EdDSA and the Ed25519 ones
    pub pub_key: Vec<u8>,
    // not for the password signer
    pub factor: Option<FactorId>,
    pub fido: Option<Fido>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochEntry {
    pub n: u64,
    // one per key kind
    pub ck: [[u8; 32]; 4],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Floor {
    pub ep: u64,
    pub cut: Vv,
    pub live: Vec<ObjectId>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Next {
    pub ep: u64,
    pub cut: Vv,
}

// one way to be allowed to change the table
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Element {
    pub pw: u8,
    pub sk: u8,
    pub port: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pwd {
    pub salt: [u8; 16],
    pub argon: Params,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotTable {
    pub ver: u64,
    pub parent: Option<ObjectId>,
    pub merged: Option<ObjectId>,
    pub epoch: u64,
    pub epochs: Vec<EpochEntry>,
    pub floor: Floor,
    pub next: Option<Next>,
    pub devices: Vec<Device>,
    pub retired: Vec<DeviceId>,
    pub slots: Vec<Slot>,
    pub factors: Vec<Factor>,
    pub signers: Vec<Signer>,
    pub rule: Vec<Element>,
    pub pwd: Pwd,
    pub recovery: Recovery,
}

fn text(s: &str) -> Value {
    Value::Text(s.into())
}

fn field(k: &str, v: Value) -> (Value, Value) {
    (text(k), v)
}

fn id_list<'a, const N: usize>(ids: impl IntoIterator<Item = &'a [u8; N]>) -> Value {
    Value::Array(ids.into_iter().map(|i| Value::Bytes(i.to_vec())).collect())
}

fn opt_hash(h: &Option<ObjectId>) -> Value {
    h.map_or(Value::Null, |h| Value::Bytes(h.to_vec()))
}

fn from_opt_hash(v: Value) -> Result<Option<ObjectId>> {
    match v {
        Value::Null => Ok(None),
        other => Ok(Some(as_bytes(other)?)),
    }
}

fn sorted<T: Clone, K: Ord>(items: &[T], key: impl Fn(&T) -> K) -> Vec<T> {
    let mut v = items.to_vec();
    v.sort_by_key(key);
    v
}

fn array<T>(items: &[T], to_value: impl Fn(&T) -> Value) -> Value {
    Value::Array(items.iter().map(to_value).collect())
}

fn list<T>(f: &mut Fields, key: &str, from_value: fn(Value) -> Result<T>) -> Result<Vec<T>> {
    f.array(key)?.into_iter().map(from_value).collect()
}

impl Device {
    fn to_value(&self) -> Value {
        let mut slots = self.slots.clone();
        slots.sort();
        Value::Map(vec![
            field("id", Value::Bytes(self.id.to_vec())),
            field("sign", Value::Bytes(self.sign.to_vec())),
            field("slots", id_list(&slots)),
            field("state", text(self.state.as_str())),
        ])
    }

    fn from_value(v: Value) -> Result<Device> {
        let mut f = Fields::new(v)?;
        let d = Device {
            id: f.bytes("id")?,
            sign: f.bytes("sign")?,
            slots: bytes_list(f.array("slots")?)?,
            state: match f.text("state")?.as_str() {
                "active" => DeviceState::Active,
                "suspended" => DeviceState::Suspended,
                "revoked" => DeviceState::Revoked,
                _ => return Err(Error::Malformed("unknown device state")),
            },
        };
        f.finish()?;
        if !ascending(&d.slots) {
            return Err(Error::Malformed("device slots not sorted"));
        }
        Ok(d)
    }
}

impl Signer {
    fn to_value(&self) -> Value {
        let kind = match self.kind {
            SignerKind::Fido => "fido",
            SignerKind::Password => "password",
            SignerKind::RecoveryKey => "recovery-key",
        };
        let mut m = vec![
            field("id", Value::Bytes(self.id.to_vec())),
            field("kind", text(kind)),
            field("pub", Value::Bytes(self.pub_key.clone())),
        ];
        if let Some(factor) = &self.factor {
            m.push(field("factor", Value::Bytes(factor.to_vec())));
        }
        if let Some(fido) = &self.fido {
            m.push(field("alg", Value::from(fido.alg)));
            m.push(field("cred", Value::Bytes(fido.cred.clone())));
            m.push(field("rp", text(&fido.rp)));
        }
        Value::Map(m)
    }

    fn from_value(v: Value) -> Result<Signer> {
        let mut f = Fields::new(v)?;
        let id = f.bytes("id")?;
        let kind = match f.text("kind")?.as_str() {
            "fido" => SignerKind::Fido,
            "password" => SignerKind::Password,
            "recovery-key" => SignerKind::RecoveryKey,
            _ => return Err(Error::Malformed("unknown signer kind")),
        };
        let pub_key = f.bytes_vec("pub")?;
        let factor = if kind == SignerKind::Password {
            None
        } else {
            Some(f.bytes("factor")?)
        };
        let fido = if kind == SignerKind::Fido {
            let alg = match f.take("alg")? {
                Value::Integer(i) => i64::try_from(i).map_err(|_| Error::Malformed("alg"))?,
                _ => return Err(Error::Malformed("alg is an integer")),
            };
            Some(Fido {
                alg,
                cred: f.bytes_vec("cred")?,
                rp: f.text("rp")?,
            })
        } else {
            None
        };
        f.finish()?;
        Ok(Signer {
            id,
            kind,
            pub_key,
            factor,
            fido,
        })
    }
}

impl EpochEntry {
    fn to_value(&self) -> Value {
        Value::Map(vec![
            field("n", Value::from(self.n)),
            field(
                "ck",
                Value::Array(self.ck.iter().map(|c| Value::Bytes(c.to_vec())).collect()),
            ),
        ])
    }

    fn from_value(v: Value) -> Result<EpochEntry> {
        let mut f = Fields::new(v)?;
        let n = f.uint("n")?;
        let ck = <[[u8; 32]; 4]>::try_from(bytes_list::<32>(f.array("ck")?)?)
            .map_err(|_| Error::Malformed("ck is 4 hashes"))?;
        f.finish()?;
        Ok(EpochEntry { n, ck })
    }
}

impl Floor {
    fn to_value(&self) -> Value {
        let mut live = self.live.clone();
        live.sort();
        Value::Map(vec![
            field("ep", Value::from(self.ep)),
            field("cut", self.cut.to_value()),
            field("live", id_list(&live)),
        ])
    }

    fn from_value(v: Value) -> Result<Floor> {
        let mut f = Fields::new(v)?;
        let fl = Floor {
            ep: f.uint("ep")?,
            cut: Vv::from_value(f.take("cut")?)?,
            live: bytes_list(f.array("live")?)?,
        };
        f.finish()?;
        if !ascending(&fl.live) {
            return Err(Error::Malformed("floor live not sorted"));
        }
        Ok(fl)
    }
}

impl Next {
    // a checkpoint at `ep` over what the opening device merged, never below what the floor already froze
    pub fn over(ep: u64, cut: &Vv, floor: &Floor) -> Next {
        Next {
            ep,
            cut: cut.join(&floor.cut),
        }
    }

    // what an ack names
    pub fn hash(&self) -> Result<ObjectId> {
        Ok(name(&crate::cbor::encode(&self.to_value())?))
    }

    fn to_value(&self) -> Value {
        Value::Map(vec![
            field("ep", Value::from(self.ep)),
            field("cut", self.cut.to_value()),
        ])
    }

    fn from_value(v: Value) -> Result<Next> {
        let mut f = Fields::new(v)?;
        let n = Next {
            ep: f.uint("ep")?,
            cut: Vv::from_value(f.take("cut")?)?,
        };
        f.finish()?;
        Ok(n)
    }
}

impl Element {
    fn to_value(self) -> Value {
        Value::Map(vec![
            field("pw", Value::from(self.pw)),
            field("sk", Value::from(self.sk)),
            field("port", Value::from(self.port)),
        ])
    }

    fn from_value(v: Value) -> Result<Element> {
        let mut f = Fields::new(v)?;
        let e = Element {
            pw: to_u8(f.uint("pw")?)?,
            sk: to_u8(f.uint("sk")?)?,
            port: to_u8(f.uint("port")?)?,
        };
        f.finish()?;
        Ok(e)
    }
}

impl SlotTable {
    pub fn to_bytes(&self, vault: &VaultId) -> Result<Vec<u8>> {
        let epochs = sorted(&self.epochs, |e| (e.n, e.ck));
        let devices = sorted(&self.devices, |d| d.id);
        let mut retired = self.retired.clone();
        retired.sort();
        let slots = sorted(&self.slots, |s| s.id);
        let factors = sorted(&self.factors, |f| f.id);
        let signers = sorted(&self.signers, |s| s.id);
        let rule = sorted(&self.rule, |e| *e);
        object::build(
            KIND,
            vault,
            vec![
                ("ver", Value::from(self.ver)),
                ("parent", opt_hash(&self.parent)),
                ("merged", opt_hash(&self.merged)),
                ("epoch", Value::from(self.epoch)),
                ("epochs", array(&epochs, EpochEntry::to_value)),
                ("floor", self.floor.to_value()),
                (
                    "next",
                    self.next.as_ref().map_or(Value::Null, Next::to_value),
                ),
                ("devices", array(&devices, Device::to_value)),
                ("retired", id_list(&retired)),
                ("slots", array(&slots, Slot::to_value)),
                ("factors", array(&factors, Factor::to_value)),
                ("signers", array(&signers, Signer::to_value)),
                ("rule", array(&rule, |e| e.to_value())),
                (
                    "pwd",
                    Value::Map(vec![
                        field("salt", Value::Bytes(self.pwd.salt.to_vec())),
                        field("argon", self.pwd.argon.to_value()),
                    ]),
                ),
                ("recovery", self.recovery.to_value()),
            ],
        )
    }

    // the table hash is name(bytes)
    pub fn from_bytes(bytes: &[u8], vault: &VaultId) -> Result<SlotTable> {
        let mut o = object::open(bytes, vault)?;
        if o.t != KIND {
            return Err(Error::Malformed("not a slot-table"));
        }
        let f = &mut o.fields;
        let table = SlotTable {
            ver: f.uint("ver")?,
            parent: from_opt_hash(f.take("parent")?)?,
            merged: from_opt_hash(f.take("merged")?)?,
            epoch: f.uint("epoch")?,
            epochs: list(f, "epochs", EpochEntry::from_value)?,
            floor: Floor::from_value(f.take("floor")?)?,
            next: match f.take("next")? {
                Value::Null => None,
                v => Some(Next::from_value(v)?),
            },
            devices: list(f, "devices", Device::from_value)?,
            retired: bytes_list(f.array("retired")?)?,
            slots: list(f, "slots", Slot::from_value)?,
            factors: list(f, "factors", Factor::from_value)?,
            signers: list(f, "signers", Signer::from_value)?,
            rule: list(f, "rule", Element::from_value)?,
            pwd: {
                let mut p = Fields::new(f.take("pwd")?)?;
                let pwd = Pwd {
                    salt: p.bytes("salt")?,
                    argon: Params::from_value(p.take("argon")?)?,
                };
                p.finish()?;
                pwd
            },
            recovery: Recovery::from_value(f.take("recovery")?)?,
        };
        o.fields.finish()?;
        table.well_formed()?;
        // sorted by the bytes of the ID, so one table has one encoding. to_bytes does it, so this is a re-encode compare
        if table.to_bytes(vault)? != bytes {
            return Err(Error::Malformed("slot-table arrays not sorted"));
        }
        Ok(table)
    }

    // the next version on top of this one, before anything else in it changes
    pub fn child(&self, vault: &VaultId) -> Result<SlotTable> {
        let mut t = self.clone();
        t.ver += 1;
        t.parent = Some(self.hash(vault)?);
        t.merged = None;
        Ok(t)
    }

    pub fn hash(&self, vault: &VaultId) -> Result<ObjectId> {
        Ok(name(&self.to_bytes(vault)?))
    }

    // what the table says about itself. checks against the parent are acceptance's (rules 4 to 8 and the transitions)
    pub fn well_formed(&self) -> Result<()> {
        let bad = |why: &'static str| Err(Error::Malformed(why));
        if self.ver == 0 || self.parent.is_none() != (self.ver == 1) {
            return bad("parent is null exactly at ver 1");
        }
        if self.merged.is_some() && self.parent.is_none() {
            return bad("merged without a parent");
        }
        if self.epoch == 0 || self.floor.ep == 0 || self.floor.ep > self.epoch {
            return bad("epoch and floor.ep run from 1 and floor.ep <= epoch");
        }

        // IDs unique in each section. hash sets, since a table can be 1 MiB of them
        fn unique<'a>(mut ids: impl Iterator<Item = &'a [u8; 16]>) -> Option<HashSet<[u8; 16]>> {
            let mut seen = HashSet::new();
            ids.all(|id| seen.insert(*id)).then_some(seen)
        }
        let (Some(device_ids), Some(slot_ids), Some(_), Some(_), Some(_)) = (
            unique(self.devices.iter().map(|d| &d.id)),
            unique(self.slots.iter().map(|s| &s.id)),
            unique(self.factors.iter().map(|f| &f.id)),
            unique(self.signers.iter().map(|s| &s.id)),
            unique(self.retired.iter()),
        ) else {
            return bad("an ID repeats within a section");
        };
        if self.retired.iter().any(|r| device_ids.contains(r)) {
            return bad("a retired ID is still in devices");
        }

        // references
        if self
            .devices
            .iter()
            .any(|d| d.slots.iter().any(|s| !slot_ids.contains(s)))
        {
            return bad("a device names a slot the table doesn't have");
        }
        match self.slots.iter().find(|s| s.id == self.recovery.slot) {
            Some(s) if s.kind == SlotKind::Recovery => {}
            _ => return bad("recovery.slot isn't a recovery slot in the table"),
        }
        let factor_kinds: HashMap<FactorId, FactorKind> =
            self.factors.iter().map(|f| (f.id, f.kind)).collect();
        if self
            .recovery
            .sealed
            .iter()
            .any(|(id, _)| !factor_kinds.contains_key(id))
        {
            return bad("a share is sealed to a factor the table doesn't have");
        }
        for s in &self.signers {
            let want = match s.kind {
                SignerKind::Fido => Some(FactorKind::SecurityKey),
                SignerKind::RecoveryKey => Some(FactorKind::RecoveryKey),
                SignerKind::Password => None,
            };
            // factor and fido fields come with the kind, or the encoding wouldn't decode
            let got = s
                .factor
                .as_ref()
                .and_then(|id| factor_kinds.get(id))
                .copied();
            if got != want || s.factor.is_some() != want.is_some() {
                return bad("a signer's factor is missing or the wrong kind");
            }
            if s.fido.is_some() != (s.kind == SignerKind::Fido) {
                return bad("alg, cred and rp are for fido signers only");
            }
            let key_len = match s.fido.as_ref().map(|f| f.alg) {
                Some(-7) => 64,
                Some(-8) | None => 32,
                Some(_) => return bad("fido alg is -7 or -8"),
            };
            if s.pub_key.len() != key_len {
                return bad("signer pub has the wrong length");
            }
        }
        if self
            .signers
            .iter()
            .filter(|s| s.kind == SignerKind::Password)
            .count()
            > 1
        {
            return bad("more than one password signer");
        }
        let recovery_keys = self
            .factors
            .iter()
            .filter(|f| f.kind == FactorKind::RecoveryKey)
            .count();
        if recovery_keys + 1 > self.recovery.k as usize {
            return bad("recovery-key factors reach k");
        }
        if self.recovery.generation == 0 {
            return bad("recovery generation starts at 1");
        }

        // epochs: exactly floor.ep up to epoch, a number twice only after a fork resolution
        let keys: Vec<_> = self.epochs.iter().map(|e| (e.n, e.ck)).collect();
        if !ascending(&keys)
            || self.epochs.first().map(|e| e.n) != Some(self.floor.ep)
            || self.epochs.last().map(|e| e.n) != Some(self.epoch)
            || self
                .epochs
                .windows(2)
                .any(|w| matches!(w, [a, b] if b.n - a.n > 1))
        {
            return bad("epochs don't run from floor.ep to epoch");
        }

        // checkpoint
        if let Some(next) = &self.next {
            if next.ep < self.floor.ep || next.ep > self.epoch || !self.floor.cut.at_most(&next.cut)
            {
                return bad("next sits below the floor or above epoch");
            }
        }

        // rule
        if self.rule.is_empty()
            || self
                .rule
                .iter()
                .any(|e| e.pw > 1 || e.port == 0 || e.sk > e.port)
        {
            return bad("a rule element needs port >= 1 and sk <= port");
        }
        if !ascending(&sorted(&self.rule, |e| *e)) {
            return bad("a rule element repeats");
        }

        self.pwd.argon.check()?;
        self.recovery.pw.argon.check()?;
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::recovery::{PasswordShare, ShareSeal};

    const VAULT: VaultId = [1; 16];

    fn id(n: u8) -> [u8; 16] {
        [n; 16]
    }

    fn slot(n: u8, kind: SlotKind) -> Slot {
        Slot::new(id(n), kind, [n; 32], vec![])
    }

    pub(crate) fn sample() -> SlotTable {
        let seal = |x| ShareSeal {
            x,
            enc: [x; 32],
            ct: [x; 48],
        };
        SlotTable {
            ver: 2,
            parent: Some([9; 32]),
            merged: None,
            epoch: 2,
            epochs: vec![
                EpochEntry {
                    n: 1,
                    ck: [[1; 32]; 4],
                },
                EpochEntry {
                    n: 2,
                    ck: [[2; 32]; 4],
                },
            ],
            floor: Floor {
                ep: 1,
                cut: Vv::default(),
                live: vec![],
            },
            next: None,
            devices: vec![
                Device {
                    id: id(1),
                    sign: [1; 32],
                    slots: vec![id(11), id(12)],
                    state: DeviceState::Active,
                },
                Device {
                    id: id(2),
                    sign: [2; 32],
                    slots: vec![id(11)],
                    state: DeviceState::Revoked,
                },
            ],
            retired: vec![id(3)],
            slots: vec![
                slot(11, SlotKind::Device),
                slot(12, SlotKind::DeviceKeyPin),
                slot(13, SlotKind::Recovery),
            ],
            factors: vec![
                Factor {
                    id: id(21),
                    kind: FactorKind::SecurityKey,
                    pub_key: [21; 32],
                },
                Factor {
                    id: id(22),
                    kind: FactorKind::SecurityKey,
                    pub_key: [22; 32],
                },
                Factor {
                    id: id(23),
                    kind: FactorKind::RecoveryKey,
                    pub_key: [23; 32],
                },
            ],
            signers: vec![
                Signer {
                    id: id(31),
                    kind: SignerKind::Fido,
                    pub_key: vec![31; 64],
                    factor: Some(id(21)),
                    fido: Some(Fido {
                        alg: -7,
                        cred: vec![1, 2, 3],
                        rp: "tacit.example".into(),
                    }),
                },
                Signer {
                    id: id(32),
                    kind: SignerKind::Fido,
                    pub_key: vec![32; 32],
                    factor: Some(id(22)),
                    fido: Some(Fido {
                        alg: -8,
                        cred: vec![4],
                        rp: "tacit.example".into(),
                    }),
                },
                Signer {
                    id: id(33),
                    kind: SignerKind::Password,
                    pub_key: vec![33; 32],
                    factor: None,
                    fido: None,
                },
                Signer {
                    id: id(34),
                    kind: SignerKind::RecoveryKey,
                    pub_key: vec![34; 32],
                    factor: Some(id(23)),
                    fido: None,
                },
            ],
            rule: vec![
                Element {
                    pw: 0,
                    sk: 0,
                    port: 3,
                },
                Element {
                    pw: 1,
                    sk: 0,
                    port: 2,
                },
                Element {
                    pw: 1,
                    sk: 1,
                    port: 1,
                },
            ],
            pwd: Pwd {
                salt: [5; 16],
                argon: crate::argon2::FLOOR,
            },
            recovery: Recovery {
                generation: 1,
                k: 3,
                slot: id(13),
                sealed: vec![(id(21), seal(1)), (id(22), seal(2)), (id(23), seal(3))],
                pw: PasswordShare {
                    x: 4,
                    salt: [6; 16],
                    argon: crate::argon2::FLOOR,
                    masked: [7; 32],
                },
            },
        }
    }

    #[test]
    fn a_sample_round_trips_byte_for_byte() {
        let t = sample();
        t.well_formed().unwrap();
        let bytes = t.to_bytes(&VAULT).unwrap();
        let back = SlotTable::from_bytes(&bytes, &VAULT).unwrap();
        assert_eq!(back, t);
        assert_eq!(back.to_bytes(&VAULT).unwrap(), bytes);
        assert_eq!(back.hash(&VAULT).unwrap(), name(&bytes));
    }

    #[test]
    fn built_in_any_order_it_encodes_the_same() {
        let t = sample();
        let mut shuffled = t.clone();
        shuffled.devices.reverse();
        shuffled.slots.reverse();
        shuffled.signers.reverse();
        shuffled.factors.reverse();
        shuffled.rule.reverse();
        shuffled.epochs.reverse();
        assert_eq!(
            shuffled.to_bytes(&VAULT).unwrap(),
            t.to_bytes(&VAULT).unwrap()
        );
    }

    #[test]
    fn wrong_vault_and_wrong_type_are_rejected() {
        let bytes = sample().to_bytes(&VAULT).unwrap();
        assert!(SlotTable::from_bytes(&bytes, &[2; 16]).is_err());
        let other = object::build("key-seal", &VAULT, vec![]).unwrap();
        assert!(SlotTable::from_bytes(&other, &VAULT).is_err());
    }

    type Edit = fn(&mut SlotTable);

    #[test]
    fn every_well_formed_rule_has_a_table_that_breaks_it() {
        let cases: Vec<(&str, Edit)> = vec![
            ("ver 0", |t| t.ver = 0),
            ("ver 1 with a parent", |t| t.ver = 1),
            ("ver 2 without a parent", |t| t.parent = None),
            ("merged without parent", |t| {
                t.ver = 1;
                t.parent = None;
                t.merged = Some([1; 32]);
            }),
            ("epoch 0", |t| t.epoch = 0),
            ("floor above epoch", |t| t.floor.ep = 3),
            ("repeated device", |t| t.devices.push(t.devices[0].clone())),
            ("repeated slot", |t| t.slots.push(t.slots[0].clone())),
            ("retired and listed", |t| t.retired.push(id(1))),
            ("device names an unknown slot", |t| {
                t.devices[0].slots.push(id(99))
            }),
            ("recovery slot isn't a recovery slot", |t| {
                t.recovery.slot = id(11)
            }),
            ("recovery slot missing", |t| t.recovery.slot = id(99)),
            ("share for an unknown factor", |t| {
                t.recovery.sealed[0].0 = id(99)
            }),
            ("fido signer on a recovery-key factor", |t| {
                t.signers[0].factor = Some(id(23))
            }),
            ("password signer with a factor", |t| {
                t.signers[2].factor = Some(id(21))
            }),
            ("fido signer without a factor", |t| {
                t.signers[0].factor = None
            }),
            ("es256 pub of 32 bytes", |t| {
                t.signers[0].pub_key = vec![0; 32]
            }),
            ("eddsa pub of 64 bytes", |t| {
                t.signers[1].pub_key = vec![0; 64]
            }),
            ("alg -1", |t| t.signers[0].fido.as_mut().unwrap().alg = -1),
            ("two password signers", |t| {
                let mut p = t.signers[2].clone();
                p.id = id(35);
                t.signers.push(p);
            }),
            ("recovery keys reach k", |t| {
                t.factors.push(Factor {
                    id: id(24),
                    kind: FactorKind::RecoveryKey,
                    pub_key: [24; 32],
                });
                t.factors.push(Factor {
                    id: id(25),
                    kind: FactorKind::RecoveryKey,
                    pub_key: [25; 32],
                });
            }),
            ("password signer with a made up factor", |t| {
                t.signers[2].factor = Some(id(99))
            }),
            ("fido signer without its fido fields", |t| {
                t.signers[0].fido = None
            }),
            ("password signer with fido fields", |t| {
                t.signers[2].fido = t.signers[0].fido.clone()
            }),
            ("recovery generation 0", |t| t.recovery.generation = 0),
            ("epoch above the last entry", |t| t.epoch = 3),
            ("epochs skip a number", |t| {
                t.epochs[1].n = 3;
                t.epoch = 3;
            }),
            ("epochs start below the floor", |t| t.floor.ep = 2),
            ("epochs repeat a ck", |t| t.epochs.push(t.epochs[1].clone())),
            ("next below the floor", |t| {
                t.floor.ep = 2;
                t.epochs.remove(0);
                t.next = Some(Next {
                    ep: 1,
                    cut: Vv::default(),
                });
            }),
            ("next above epoch", |t| {
                t.next = Some(Next {
                    ep: 3,
                    cut: Vv::default(),
                })
            }),
            ("next cut below floor cut", |t| {
                t.floor.cut = Vv::new(vec![(id(1), 5)]);
                t.next = Some(Next {
                    ep: 2,
                    cut: Vv::default(),
                });
            }),
            ("empty rule", |t| t.rule.clear()),
            ("rule element twice", |t| t.rule.push(t.rule[0])),
            ("rule element with port 0", |t| {
                t.rule.push(Element {
                    pw: 1,
                    sk: 0,
                    port: 0,
                })
            }),
            ("rule element sk over port", |t| {
                t.rule.push(Element {
                    pw: 0,
                    sk: 2,
                    port: 1,
                })
            }),
            ("rule element pw 2", |t| {
                t.rule.push(Element {
                    pw: 2,
                    sk: 1,
                    port: 1,
                })
            }),
            ("pwd argon under the floor", |t| t.pwd.argon.m = 64),
            ("recovery argon over the cap", |t| {
                t.recovery.pw.argon.t = 11
            }),
        ];
        for (why, edit) in cases {
            let mut t = sample();
            edit(&mut t);
            assert!(t.well_formed().is_err(), "{why}");
        }
    }

    #[test]
    fn epochs_at_u64_max_dont_overflow() {
        let mut t = sample();
        t.floor.ep = u64::MAX;
        t.epoch = u64::MAX;
        t.epochs = vec![
            EpochEntry {
                n: u64::MAX,
                ck: [[1; 32]; 4],
            },
            EpochEntry {
                n: u64::MAX,
                ck: [[2; 32]; 4],
            },
        ];
        t.well_formed().unwrap();
    }

    #[test]
    fn a_resolution_may_list_one_epoch_twice_with_different_ck() {
        let mut t = sample();
        t.epochs.push(EpochEntry {
            n: 2,
            ck: [[3; 32]; 4],
        });
        t.well_formed().unwrap();
        let bytes = t.to_bytes(&VAULT).unwrap();
        assert_eq!(SlotTable::from_bytes(&bytes, &VAULT).unwrap(), t);
    }

    #[test]
    fn unsorted_arrays_are_rejected_on_decode() {
        let t = sample();
        let mut value = match cbor_value(&t) {
            Value::Map(m) => m,
            _ => panic!("not a map"),
        };
        for (k, v) in value.iter_mut() {
            if k == &Value::Text("devices".into()) {
                if let Value::Array(a) = v {
                    a.reverse();
                }
            }
        }
        let bytes = crate::cbor::encode(&Value::Map(value)).unwrap();
        assert!(SlotTable::from_bytes(&bytes, &VAULT).is_err());
    }

    fn cbor_value(t: &SlotTable) -> Value {
        crate::cbor::decode(&t.to_bytes(&VAULT).unwrap()).unwrap()
    }

    #[test]
    fn extra_and_missing_fields_are_rejected() {
        let Value::Map(mut m) = cbor_value(&sample()) else {
            panic!("not a map")
        };
        let mut extra = m.clone();
        extra.push((Value::Text("extra".into()), Value::from(1)));
        assert!(
            SlotTable::from_bytes(&crate::cbor::encode(&Value::Map(extra)).unwrap(), &VAULT)
                .is_err()
        );
        m.retain(|(k, _)| k != &Value::Text("rule".into()));
        assert!(
            SlotTable::from_bytes(&crate::cbor::encode(&Value::Map(m)).unwrap(), &VAULT).is_err()
        );
    }

    #[test]
    fn an_unknown_device_state_is_rejected() {
        let Value::Map(mut m) = cbor_value(&sample()) else {
            panic!("not a map")
        };
        for (k, v) in m.iter_mut() {
            if k == &Value::Text("devices".into()) {
                if let Value::Array(a) = v {
                    if let Some(Value::Map(d)) = a.first_mut() {
                        for (dk, dv) in d.iter_mut() {
                            if dk == &Value::Text("state".into()) {
                                *dv = Value::Text("gone".into());
                            }
                        }
                    }
                }
            }
        }
        assert!(
            SlotTable::from_bytes(&crate::cbor::encode(&Value::Map(m)).unwrap(), &VAULT).is_err()
        );
    }
}
