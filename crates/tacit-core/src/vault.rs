// one device's view of a vault, in memory
use std::collections::BTreeMap;

use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::content::{self, Place};
use crate::entry::{Entry, EntryId, FieldValue};
use crate::error::{Error, Result};
use crate::keys::KeyKind;
use crate::merge::State;
use crate::object::{ObjectId, VaultId};
use crate::secret::Secret;
use crate::table::{DeviceState, SlotTable};
use crate::vv::{DeviceId, Vv};

pub struct Vault {
    id: VaultId,
    table: SlotTable,
    keys: BTreeMap<(u64, KeyKind), Secret<32>>,
    device: DeviceId,
    seed: Secret<32>,
    // last object counter this device used. the caller stores it durably before publishing the object
    n: u64,
    // highest n seen from each device
    seen: BTreeMap<DeviceId, u64>,
    held: BTreeMap<ObjectId, Entry>,
    by_id: BTreeMap<EntryId, Vec<ObjectId>>,
    // which object used each (device, n), to catch a second one
    used: BTreeMap<(DeviceId, u64), ObjectId>,
    flags: Vec<Flag>,
}

// what a device keeps to warn about. merge is a function of the objects and can't hold these
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Flag {
    // two objects under one device and n, most likely a resotre from backup
    CounterReused {
        dev: DeviceId,
        n: u64,
    },
    // a re-seal whose plaintext *dih*fers from the copy it replaced. dev signed the higher ep copy
    ResealChanged {
        entry: EntryId,
        field: String,
        vv: Vv,
        dev: DeviceId,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum Accept {
    Merged,
    Known,
    // the table or an earlier entry it depends on isn't here yet, offer it again later
    Waiting(&'static str),
}

// one surviving value of a field
pub struct Field {
    pub name: String,
    pub plain: Zeroizing<Vec<u8>>,
}

pub struct Record {
    pub fields: Vec<Field>,
    // fields with concurrent values, which show up in `fields` more than once
    pub conflicts: Vec<String>,
    // deleted on one side and edited on the other
    pub delete_vs_edit: bool,
    // fields with equal vv and ep but *dih*ferent ct
    pub reused: Vec<String>,
}

impl Vault {
    pub fn new(
        id: VaultId,
        table: SlotTable,
        keys: BTreeMap<(u64, KeyKind), Secret<32>>,
        device: DeviceId,
        seed: Secret<32>,
        n: u64,
    ) -> Vault {
        Vault {
            id,
            table,
            keys,
            device,
            seed,
            n,
            seen: BTreeMap::new(),
            held: BTreeMap::new(),
            by_id: BTreeMap::new(),
            used: BTreeMap::new(),
            flags: Vec::new(),
        }
    }

    pub fn id(&self) -> VaultId {
        self.id
    }

    pub fn counter(&self) -> u64 {
        self.n
    }

    pub fn table(&self) -> &SlotTable {
        &self.table
    }

    pub fn flags(&self) -> &[Flag] {
        &self.flags
    }

    // the acceptance rule of vault-format-2.md "Entries"
    pub fn accept(&mut self, e: Entry) -> Result<Accept> {
        let hash = e.hash(&self.id)?;
        if self.held.contains_key(&hash) {
            return Ok(Accept::Known);
        }
        let t = &self.table;
        let Some(dev) = t.devices.iter().find(|d| d.id == e.dev) else {
            return Ok(Accept::Waiting("device isn't in the table"));
        };
        e.verify(&self.id, &dev.sign)?;
        if dev.state == DeviceState::Revoked {
            return Err(Error::Malformed("device is revoked"));
        }
        if e.vals.iter().any(|v| !t.epochs.iter().any(|x| x.n == v.ep)) {
            return Ok(Accept::Waiting("epoch isn't in the table"));
        }
        let listed = |d: &DeviceId| t.devices.iter().any(|x| x.id == *d);
        let retired = |d: &DeviceId| t.retired.contains(d);
        let counters = e
            .vals
            .iter()
            .map(|v| &v.vv)
            .chain(e.del.iter())
            .flat_map(Vv::pairs);
        for (d, c) in counters {
            if d == e.dev {
                if c > e.n {
                    return Err(Error::Malformed("a counter above the entry's own n"));
                }
            } else if t
                .devices
                .iter()
                .any(|x| x.id == d && x.state == DeviceState::Revoked)
                || retired(&d)
            {
                // nothing later from it to poison
            } else if !listed(&d) {
                return Ok(Accept::Waiting(
                    "a vv names a device the table doesn't list",
                ));
            } else if c > self.seen.get(&d).copied().unwrap_or(0) {
                return Ok(Accept::Waiting(
                    "a vv runs ahead of what's seen from that device",
                ));
            }
        }
        self.check_reseals(&e);
        let seen = self.seen.entry(e.dev).or_default();
        *seen = (*seen).max(e.n);
        if self
            .used
            .insert((e.dev, e.n), hash)
            .is_some_and(|other| other != hash)
        {
            self.flag(Flag::CounterReused { dev: e.dev, n: e.n });
        }
        self.by_id.entry(e.id).or_default().push(hash);
        self.held.insert(hash, e);
        Ok(Accept::Merged)
    }

    fn of(&self, id: &EntryId) -> impl Iterator<Item = &Entry> {
        self.by_id
            .get(id)
            .into_iter()
            .flatten()
            .filter_map(|h| self.held.get(h))
    }

    fn state(&self, id: &EntryId) -> State {
        State::from_entries(self.of(id))
    }

    // the plaintext of a value, if its key is held and it opens
    fn plain(&self, id: &EntryId, v: &FieldValue) -> Option<Option<Zeroizing<Vec<u8>>>> {
        let key = self.keys.get(&(v.ep, v.k))?;
        let at = Place {
            vault: &self.id,
            epoch: v.ep,
            kind: v.k,
            entry: id,
            field: &v.f,
        };
        Some(content::decrypt(&at, key, &v.ct).ok())
    }

    // same vv at another ep is a re-seal. with both keys held the plaintexts are compared on arrival, merge drops the lower ep copy straight away
    fn check_reseals(&mut self, e: &Entry) {
        let mut found = Vec::new();
        for v in &e.vals {
            let twins: Vec<(&Entry, &FieldValue)> = self
                .of(&e.id)
                .flat_map(|h| h.vals.iter().map(move |w| (h, w)))
                .filter(|(_, w)| w.f == v.f && w.vv == v.vv && w.ep != v.ep)
                .collect();
            if twins.is_empty() {
                continue;
            }
            // opened once per value, not once per twin
            let Some(a) = self.plain(&e.id, v) else {
                continue;
            };
            for (h, w) in twins {
                let Some(b) = self.plain(&e.id, w) else {
                    continue;
                };
                if a.is_none() || a != b {
                    let dev = if v.ep > w.ep { e.dev } else { h.dev };
                    found.push(Flag::ResealChanged {
                        entry: e.id,
                        field: v.f.clone(),
                        vv: v.vv.clone(),
                        dev,
                    });
                }
            }
        }
        for f in found {
            self.flag(f);
        }
    }

    fn flag(&mut self, f: Flag) {
        if !self.flags.contains(&f) {
            self.flags.push(f);
        }
    }

    fn key(&self, ep: u64, kind: KeyKind) -> Result<&Secret<32>> {
        self.keys.get(&(ep, kind)).ok_or(Error::Open)
    }

    // changed fields only, the others keep their values. each is sealed under the table's current epoch
    pub fn put(
        &mut self,
        id: EntryId,
        fields: &[(&str, KeyKind, &[u8])],
        rng: &mut impl CryptoRng,
    ) -> Result<Entry> {
        let n = self
            .n
            .checked_add(1)
            .ok_or(Error::Limit("device counter"))?;
        if fields
            .iter()
            .enumerate()
            .any(|(i, f)| fields.iter().skip(i + 1).any(|g| g.0 == f.0))
        {
            return Err(Error::Malformed("a field twice in one write"));
        }
        let state = self.state(&id);
        // above every tombstone too, so a write after a delete isn't covered by it
        let tombs = state
            .tombstones()
            .iter()
            .fold(Vv::default(), |a, d| a.join(d));
        let mut vals = Vec::new();
        for (name, kind, plain) in fields {
            let base = state
                .values()
                .iter()
                .filter(|v| v.value.f == *name)
                .fold(tombs.clone(), |a, v| a.join(&v.value.vv));
            let ep = self.table.epoch;
            let at = Place {
                vault: &self.id,
                epoch: ep,
                kind: *kind,
                entry: &id,
                field: name,
            };
            vals.push(FieldValue {
                f: (*name).into(),
                k: *kind,
                ep,
                vv: base.with(self.device, n),
                ct: content::encrypt(&at, self.key(ep, *kind)?, plain, rng)?,
            });
        }
        self.publish(Entry::sign(
            &self.seed,
            &self.id,
            id,
            self.device,
            n,
            vals,
            None,
        )?)
    }

    // removes every value and tombstone it can see
    pub fn delete(&mut self, id: EntryId) -> Result<Entry> {
        let n = self
            .n
            .checked_add(1)
            .ok_or(Error::Limit("device counter"))?;
        let state = self.state(&id);
        let all = state
            .values()
            .iter()
            .map(|v| &v.value.vv)
            .chain(state.tombstones())
            .fold(Vv::default(), |a, v| a.join(v));
        let del = Some(all.with(self.device, n));
        self.publish(Entry::sign(
            &self.seed,
            &self.id,
            id,
            self.device,
            n,
            vec![],
            del,
        )?)
    }

    fn publish(&mut self, e: Entry) -> Result<Entry> {
        // moves even if accept fails, the counter is never reused
        self.n = e.n;
        match self.accept(e.clone())? {
            Accept::Merged => Ok(e),
            _ => Err(Error::Malformed("own entry wasn't accepted")),
        }
    }

    // entries that aren't deleted
    pub fn ids(&self) -> Vec<EntryId> {
        let mut ids: Vec<EntryId> = self.by_id.keys().copied().collect();
        ids.retain(|id| !self.state(id).values().is_empty());
        ids
    }

    pub fn get(&self, id: &EntryId) -> Result<Option<Record>> {
        let state = self.state(id);
        if state.values().is_empty() {
            return Ok(None);
        }
        let mut fields = Vec::new();
        for v in state.values() {
            let v = &v.value;
            let at = Place {
                vault: &self.id,
                epoch: v.ep,
                kind: v.k,
                entry: id,
                field: &v.f,
            };
            fields.push(Field {
                name: v.f.clone(),
                plain: content::decrypt(&at, self.key(v.ep, v.k)?, &v.ct)?,
            });
        }
        Ok(Some(Record {
            fields,
            conflicts: state.conflicts().into_iter().map(String::from).collect(),
            delete_vs_edit: state.delete_vs_edit(),
            reused: state
                .reused_counters()
                .into_iter()
                .map(|(f, _)| f.to_string())
                .collect(),
        }))
    }

    pub fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.held.values()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::argon2;
    use crate::setup::{SetupIn, setup};
    use crate::table::Device;
    use crate::tablesig::public_key;
    use crate::testutil::Fixed;
    use std::sync::OnceLock;

    const VAULT: VaultId = [7; 16];
    const A: DeviceId = [5; 16];
    const B: DeviceId = [8; 16];

    // one setup for all of them, it runs Argon2id three times
    fn base() -> &'static (SlotTable, [[u8; 32]; 4]) {
        static BASE: OnceLock<(SlotTable, [[u8; 32]; 4])> = OnceLock::new();
        BASE.get_or_init(|| {
            let mut rng = Fixed(77);
            let (_, slot_pub) = crate::hpke::PrivateKey::generate(&mut rng);
            let inp = SetupIn {
                vault: VAULT,
                device: A,
                device_sign: public_key(&Secret::new([6; 32])),
                device_slot: slot_pub,
                password: b"correct horse",
                retyped: b"correct horse",
                argon: argon2::FLOOR,
            };
            let s = setup(&inp, &mut rng).unwrap();
            let keys = KeyKind::ALL.map(|k| *s.keys.get(k).expose());
            (s.table, keys)
        })
    }

    // device A signs with seed [6; 32], device B with [9; 32]. the table lists both
    fn vault_of(dev: DeviceId) -> Vault {
        let (table, keys) = base();
        let mut table = table.clone();
        table.devices.push(Device {
            id: B,
            sign: public_key(&Secret::new([9; 32])),
            slots: vec![],
            state: DeviceState::Active,
        });
        let keys = KeyKind::ALL
            .into_iter()
            .zip(keys)
            .map(|(k, key)| ((1, k), Secret::new(*key)))
            .collect();
        let seed = Secret::new(if dev == A { [6; 32] } else { [9; 32] });
        Vault::new(VAULT, table, keys, dev, seed, 0)
    }

    fn text(r: &Record, name: &str) -> Vec<String> {
        r.fields
            .iter()
            .filter(|f| f.name == name)
            .map(|f| String::from_utf8(f.plain.to_vec()).unwrap())
            .collect()
    }

    #[test]
    fn a_login_goes_in_and_comes_out_and_an_edit_changes_one_field() {
        let mut rng = Fixed(1);
        let mut v = vault_of(A);
        let id = [1; 16];
        v.put(
            id,
            &[
                ("title", KeyKind::Index, b"bank"),
                ("password", KeyKind::Session, b"hunter2"),
            ],
            &mut rng,
        )
        .unwrap();
        v.put(id, &[("password", KeyKind::Session, b"hunter3")], &mut rng)
            .unwrap();
        let r = v.get(&id).unwrap().unwrap();
        assert_eq!(text(&r, "title"), ["bank"]);
        assert_eq!(text(&r, "password"), ["hunter3"]);
        assert!(r.conflicts.is_empty() && !r.delete_vs_edit);
        assert_eq!(v.counter(), 2);
        assert_eq!(v.ids(), vec![id]);
        assert!(v.get(&[2; 16]).unwrap().is_none());
    }

    #[test]
    fn a_delete_removes_it_and_a_later_write_brings_it_back() {
        let mut rng = Fixed(2);
        let mut v = vault_of(A);
        let id = [1; 16];
        v.put(id, &[("title", KeyKind::Index, b"bank")], &mut rng)
            .unwrap();
        v.delete(id).unwrap();
        assert!(v.ids().is_empty() && v.get(&id).unwrap().is_none());
        v.put(id, &[("title", KeyKind::Index, b"bank again")], &mut rng)
            .unwrap();
        assert_eq!(text(&v.get(&id).unwrap().unwrap(), "title"), ["bank again"]);
    }

    #[test]
    fn another_device_gets_the_same_entries_from_their_bytes_in_any_order() {
        let mut rng = Fixed(3);
        let mut a = vault_of(A);
        let id = [1; 16];
        let one = a
            .put(id, &[("title", KeyKind::Index, b"bank")], &mut rng)
            .unwrap();
        let two = a
            .put(id, &[("title", KeyKind::Index, b"bank 2")], &mut rng)
            .unwrap();
        let mut b = vault_of(B);
        for e in [&two, &one, &two] {
            let e = Entry::from_bytes(&e.to_bytes(&VAULT).unwrap(), &VAULT).unwrap();
            b.accept(e).unwrap();
        }
        assert_eq!(text(&b.get(&id).unwrap().unwrap(), "title"), ["bank 2"]);
        assert_eq!(b.entries().count(), 2);
    }

    #[test]
    fn concurrent_edits_are_a_conflict_until_one_is_written_over_both() {
        let mut rng = Fixed(4);
        let (mut a, mut b) = (vault_of(A), vault_of(B));
        let id = [1; 16];
        let first = a
            .put(id, &[("password", KeyKind::Session, b"p0")], &mut rng)
            .unwrap();
        b.accept(first).unwrap();
        let ea = a
            .put(id, &[("password", KeyKind::Session, b"from a")], &mut rng)
            .unwrap();
        let eb = b
            .put(id, &[("password", KeyKind::Session, b"from b")], &mut rng)
            .unwrap();
        a.accept(eb.clone()).unwrap();
        b.accept(ea).unwrap();
        for v in [&a, &b] {
            let r = v.get(&id).unwrap().unwrap();
            assert_eq!(r.conflicts, ["password"]);
            let mut got = text(&r, "password");
            got.sort();
            assert_eq!(got, ["from a", "from b"]);
        }
        let pick = a
            .put(id, &[("password", KeyKind::Session, b"from a")], &mut rng)
            .unwrap();
        b.accept(pick).unwrap();
        let r = b.get(&id).unwrap().unwrap();
        assert!(r.conflicts.is_empty());
        assert_eq!(text(&r, "password"), ["from a"]);
    }

    #[test]
    fn an_entry_waits_for_what_it_depends_on() {
        let mut rng = Fixed(5);
        let (mut a, mut b) = (vault_of(A), vault_of(B));
        let id = [1; 16];
        let ea = a
            .put(id, &[("title", KeyKind::Index, b"x")], &mut rng)
            .unwrap();
        b.accept(ea.clone()).unwrap();
        let eb = b
            .put(id, &[("title", KeyKind::Index, b"y")], &mut rng)
            .unwrap();
        // B's edit has A's counter in its vv, so a fresh device that hasn't seen A's yet can't take it
        let mut c = vault_of(A);
        assert_eq!(
            c.accept(eb.clone()).unwrap(),
            Accept::Waiting("a vv runs ahead of what's seen from that device")
        );
        assert_eq!(c.accept(ea).unwrap(), Accept::Merged);
        assert_eq!(c.accept(eb.clone()).unwrap(), Accept::Merged);
        assert_eq!(c.accept(eb).unwrap(), Accept::Known);
    }

    #[test]
    fn what_the_table_doesnt_cover_waits_or_is_refused() {
        let mut rng = Fixed(6);
        let mut a = vault_of(A);
        let id = [1; 16];
        let e = a
            .put(id, &[("title", KeyKind::Index, b"x")], &mut rng)
            .unwrap();

        let mut bad = e.clone();
        bad.sig[0] ^= 1;
        assert_eq!(vault_of(B).accept(bad), Err(Error::BadSignature));

        // a device the table doesn't list
        let mut stranger = vault_of(B);
        stranger.table.devices.retain(|d| d.id != A);
        assert_eq!(
            stranger.accept(e.clone()).unwrap(),
            Accept::Waiting("device isn't in the table")
        );

        let mut revoked = vault_of(B);
        for d in &mut revoked.table.devices {
            d.state = DeviceState::Revoked;
        }
        assert_eq!(
            revoked.accept(e.clone()),
            Err(Error::Malformed("device is revoked"))
        );

        // an epoch the table doesn't have
        let mut off = vault_of(B);
        off.table.epochs[0].n = 9;
        assert_eq!(
            off.accept(e).unwrap(),
            Accept::Waiting("epoch isn't in the table")
        );
    }

    #[test]
    fn a_counter_above_the_entrys_own_n_is_refused() {
        let mut rng = Fixed(7);
        let a = vault_of(A);
        let at = Place {
            vault: &VAULT,
            epoch: 1,
            kind: KeyKind::Index,
            entry: &[1; 16],
            field: "title",
        };
        let key = a.key(1, KeyKind::Index).unwrap();
        let val = FieldValue {
            f: "title".into(),
            k: KeyKind::Index,
            ep: 1,
            vv: Vv::new(vec![(A, 5)]),
            ct: content::encrypt(&at, key, b"x", &mut rng).unwrap(),
        };
        let e = Entry::sign(
            &Secret::new([6; 32]),
            &VAULT,
            [1; 16],
            A,
            1,
            vec![val],
            None,
        )
        .unwrap();
        let mut v = vault_of(A);
        assert_eq!(
            v.accept(e),
            Err(Error::Malformed("a counter above the entry's own n"))
        );
    }

    #[test]
    fn a_field_twice_in_one_write_is_refused() {
        let mut v = vault_of(A);
        let two = [
            ("title", KeyKind::Index, &b"a"[..]),
            ("title", KeyKind::Index, &b"b"[..]),
        ];
        assert!(v.put([1; 16], &two, &mut Fixed(1)).is_err());
        assert_eq!(v.counter(), 0);
    }

    #[test]
    fn a_missing_key_is_an_error_not_an_empty_field() {
        let mut rng = Fixed(8);
        let mut v = vault_of(A);
        let id = [1; 16];
        v.put(id, &[("title", KeyKind::Index, b"x")], &mut rng)
            .unwrap();
        v.keys.clear();
        assert!(v.get(&id).is_err());
    }

    // a value for `field` at epoch `ep` that the device holding `v` can seal, with a chosen vv
    fn sealed(v: &Vault, id: &EntryId, ep: u64, field: &str, plain: &[u8], vv: Vv) -> FieldValue {
        let at = Place {
            vault: &VAULT,
            epoch: ep,
            kind: KeyKind::Index,
            entry: id,
            field,
        };
        let key = v.key(ep, KeyKind::Index).unwrap();
        FieldValue {
            f: field.into(),
            k: KeyKind::Index,
            ep,
            vv,
            ct: content::encrypt(&at, key, plain, &mut Fixed(plain.len() as u64 + ep)).unwrap(),
        }
    }

    fn signed(dev: DeviceId, n: u64, id: EntryId, vals: Vec<FieldValue>) -> Entry {
        let seed = Secret::new(if dev == A { [6; 32] } else { [9; 32] });
        Entry::sign(&seed, &VAULT, id, dev, n, vals, None).unwrap()
    }

    // epoch 2 listed and its keys held, so there is something to re-seal into
    fn with_epoch_2(dev: DeviceId) -> Vault {
        let mut v = vault_of(dev);
        let ck = v.table.epochs[0].ck;
        v.table.epochs.push(crate::table::EpochEntry { n: 2, ck });
        for kind in KeyKind::ALL {
            let key = Secret::new(*v.keys[&(1, kind)].expose());
            v.keys.insert((2, kind), key);
        }
        v
    }

    #[test]
    fn two_objects_under_one_device_and_n_are_both_kept_and_flagged() {
        let mut v = vault_of(A);
        let one = signed(A, 1, [1; 16], vec![]);
        let two = signed(A, 1, [2; 16], vec![]);
        assert_eq!(v.accept(one).unwrap(), Accept::Merged);
        assert!(v.flags().is_empty());
        assert_eq!(v.accept(two).unwrap(), Accept::Merged);
        assert_eq!(v.flags(), [Flag::CounterReused { dev: A, n: 1 }]);
        assert_eq!(v.entries().count(), 2);
    }

    #[test]
    fn equal_vv_and_ep_with_another_ct_names_the_field() {
        let mut v = vault_of(A);
        let id = [1; 16];
        let vv = Vv::new(vec![(A, 3)]);
        v.accept(signed(
            A,
            3,
            id,
            vec![sealed(&v, &id, 1, "title", b"one", vv.clone())],
        ))
        .unwrap();
        v.accept(signed(
            A,
            3,
            id,
            vec![sealed(&v, &id, 1, "title", b"two", vv)],
        ))
        .unwrap();
        assert_eq!(v.get(&id).unwrap().unwrap().reused, ["title"]);
        assert_eq!(v.flags(), [Flag::CounterReused { dev: A, n: 3 }]);
    }

    // (who re-seals, whether the re-seal arrives first). another device's re-seal carries the original's counter in its vv, so it waits for the original
    const ORDERS: [(DeviceId, bool); 3] = [(A, false), (A, true), (B, false)];

    #[test]
    fn an_honest_reseal_isnt_flagged() {
        let id = [1; 16];
        let vv = Vv::new(vec![(A, 1)]);
        for (who, flip) in ORDERS {
            let mut v = with_epoch_2(B);
            let old = signed(
                A,
                1,
                id,
                vec![sealed(&v, &id, 1, "title", b"bank", vv.clone())],
            );
            let new = signed(
                who,
                2,
                id,
                vec![sealed(&v, &id, 2, "title", b"bank", vv.clone())],
            );
            let (first, second) = if flip { (new, old) } else { (old, new) };
            assert_eq!(v.accept(first).unwrap(), Accept::Merged);
            assert_eq!(v.accept(second).unwrap(), Accept::Merged);
            assert!(v.flags().is_empty());
            let r = v.get(&id).unwrap().unwrap();
            assert_eq!(text(&r, "title"), ["bank"]);
            assert!(r.conflicts.is_empty() && r.reused.is_empty());
        }
    }

    #[test]
    fn a_reseal_that_changes_the_plaintext_names_the_device_that_made_it() {
        let id = [1; 16];
        let vv = Vv::new(vec![(A, 1)]);
        for (who, flip) in ORDERS {
            let mut v = with_epoch_2(A);
            let old = signed(
                A,
                1,
                id,
                vec![sealed(&v, &id, 1, "title", b"bank", vv.clone())],
            );
            let new = signed(
                who,
                2,
                id,
                vec![sealed(&v, &id, 2, "title", b"evil", vv.clone())],
            );
            let (first, second) = if flip { (new, old) } else { (old, new) };
            assert_eq!(v.accept(first).unwrap(), Accept::Merged);
            assert_eq!(v.accept(second).unwrap(), Accept::Merged);
            assert_eq!(
                v.flags(),
                [Flag::ResealChanged {
                    entry: id,
                    field: "title".into(),
                    vv: vv.clone(),
                    dev: who
                }]
            );
            // the higher ep copy is still the one kept
            assert_eq!(text(&v.get(&id).unwrap().unwrap(), "title"), ["evil"]);
        }
    }

    #[test]
    fn another_devices_reseal_waits_for_the_original() {
        let id = [1; 16];
        let vv = Vv::new(vec![(A, 1)]);
        let mut v = with_epoch_2(B);
        let new = signed(B, 1, id, vec![sealed(&v, &id, 2, "title", b"bank", vv)]);
        assert!(matches!(v.accept(new).unwrap(), Accept::Waiting(_)));
    }

    #[test]
    fn a_reseal_with_a_key_missing_cant_be_compared() {
        let id = [1; 16];
        let vv = Vv::new(vec![(A, 1)]);
        let mut v = with_epoch_2(A);
        let old = signed(
            A,
            1,
            id,
            vec![sealed(&v, &id, 1, "title", b"bank", vv.clone())],
        );
        let new = signed(B, 1, id, vec![sealed(&v, &id, 2, "title", b"evil", vv)]);
        v.keys.remove(&(1, KeyKind::Index));
        v.accept(old).unwrap();
        v.accept(new).unwrap();
        assert!(v.flags().is_empty());
    }
}
