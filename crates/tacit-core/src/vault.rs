// one device's view of a vault, in memory
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::content::{self, Place};
use crate::entry::{Entry, EntryId, FieldValue};
use crate::error::{Error, Result};
use crate::keys::KeyKind;
use crate::manifest::{self, Frozen};
use crate::merge::State;
use crate::object::{ObjectId, VaultId};
use crate::secret::Secret;
use crate::summary::{Ack, Summary};
use crate::table::{DeviceState, Next, SlotTable};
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
    // rule 0 of the last commit this device applied
    frozen: Option<Frozen>,
}

// what a device keeps to warn about. merge is a function of the objects and can't hold these
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Flag {
    // two objects under one device and n, most likely a resotre from backup
    CounterReused {
        dev: DeviceId,
        n: u64,
    },
    // a commit's cut has a counter of this device's above its own, so it was restored from backup. n is the one in the cut
    Restored {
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
    // nothing in it survives the last commit (rule 0, or under the floor's epoch)
    Frozen,
    // signed by a revoked device and not merged before it was, so it is skipped (a re-seal by another device is the way in)
    Revoked,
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
    // fields whose key isn't held or whose ciphertext doesn't open, left out of `fields` and never shown as empty
    pub unreadable: Vec<String>,
    // fields with equal vv and ep but *dih*ferent ct, and the device that signed them
    pub reused: Vec<(String, DeviceId)>,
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
            frozen: None,
        }
    }

    pub fn id(&self) -> VaultId {
        self.id
    }

    pub fn counter(&self) -> u64 {
        self.n
    }

    pub fn device(&self) -> DeviceId {
        self.device
    }

    // whether any key of that epoch is held, a revoked device never gets the next epoch's
    pub fn holds_epoch(&self, ep: u64) -> bool {
        self.keys.keys().any(|(e, _)| *e == ep)
    }

    pub fn table(&self) -> &SlotTable {
        &self.table
    }

    pub fn flags(&self) -> &[Flag] {
        &self.flags
    }

    // the acceptance rule of vault-format-2.md "Entries"
    pub fn accept(&mut self, e: Entry) -> Result<Accept> {
        self.admit(e, false, false)
    }

    // an entry this device merged before the table revoked its signer, for a caller that reloads from disk and kept `held_hashes`
    pub fn accept_merged_before(&mut self, e: Entry) -> Result<Accept> {
        self.admit(e, false, true)
    }

    pub fn held_hashes(&self) -> impl Iterator<Item = &ObjectId> {
        self.held.keys()
    }

    // `fresh` is an entry this device just signed, the others come from outside
    fn admit(&mut self, e: Entry, fresh: bool, merged_before: bool) -> Result<Accept> {
        let hash = e.hash(&self.id)?;
        if self.held.contains_key(&hash) {
            return Ok(Accept::Known);
        }
        let Some(dev) = self.table.devices.iter().find(|d| d.id == e.dev) else {
            // a retired device had nothing at or above the floor's epoch, a commit dropped all it wrote
            if self.table.retired.contains(&e.dev) {
                return Ok(Accept::Frozen);
            }
            return Ok(Accept::Waiting("device isn't in the table"));
        };
        e.verify(&self.id, &dev.sign)?;
        if dev.state == DeviceState::Revoked && !merged_before {
            return Ok(Accept::Revoked);
        }
        if e.dev == self.device && !fresh && e.n > self.n {
            // signed by this device with a counter it never got to: it was restored from backup
            self.n = e.n;
            self.flag(Flag::Restored { n: e.n });
        }
        if !self.survives(&e) {
            // its counter still counts, other entries' vvs name it
            let seen = self.seen.entry(e.dev).or_default();
            *seen = (*seen).max(e.n);
            return Ok(Accept::Frozen);
        }
        let t = &self.table;
        // a value under the floor was thrown out by the commit, whatever the table lists
        let live_ep = |v: &&FieldValue| v.ep >= t.floor.ep;
        if e.vals
            .iter()
            .filter(live_ep)
            .any(|v| !t.epochs.iter().any(|x| x.n == v.ep))
        {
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
            } else if c > self.seen_from(&d) {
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

    // a table the chain accepted, with the keys of any epoch it adds
    pub fn adopt(&mut self, table: SlotTable, keys: BTreeMap<(u64, KeyKind), Secret<32>>) {
        self.table = table;
        self.keys.extend(keys);
    }

    // the highest n seen from a device. what the floor's cut covers counts as seen, since every device merged it before the commit
    fn seen_from(&self, d: &DeviceId) -> u64 {
        let floor = self
            .table
            .floor
            .cut
            .pairs()
            .find(|(id, _)| id == d)
            .map_or(0, |(_, n)| n);
        self.seen.get(d).copied().unwrap_or(0).max(floor)
    }

    // what this device has merged from each device, the cut for a checkpoint it opens. never under the floor's
    pub fn cut(&self) -> Vv {
        let seen = Vv::new(self.seen.iter().map(|(d, n)| (*d, *n)).collect());
        seen.join(&self.table.floor.cut)
    }

    // the commit's steps 1 to 4 on a table the chain accepted as one. `chunks` are the manifest objects its floor names.
    // returns the re-seals to publish. an Err leaves this vault half way, drop it and open again
    pub fn apply_commit(
        &mut self,
        table: SlotTable,
        keys: BTreeMap<(u64, KeyKind), Secret<32>>,
        chunks: &[Vec<u8>],
        rng: &mut impl CryptoRng,
    ) -> Result<Vec<Entry>> {
        let frozen = Frozen::build(&table.floor, &self.id, chunks)?;
        let (ep, cut) = (table.floor.ep, table.floor.cut.clone());
        self.adopt(table, keys);
        // step 4 first, the re-seals below take fresh counters
        self.catch_up(&cut);
        let resealed = self.reseal(ep, Some(&cut), rng)?;
        self.frozen = Some(frozen);
        self.drop_frozen();
        self.keys.retain(|(e, _), _| *e >= ep);
        Ok(resealed)
    }

    // rule 0 of the table's floor, before the entries are loaded so the ones it threw out are told apart on arrival
    pub fn freeze(&mut self, chunks: &[Vec<u8>]) -> Result<()> {
        self.frozen = Some(Frozen::build(&self.table.floor, &self.id, chunks)?);
        Ok(())
    }

    fn catch_up(&mut self, cut: &Vv) {
        let theirs = cut.pairs().find(|(d, _)| *d == self.device);
        if let Some((_, n)) = theirs.filter(|(_, n)| *n > self.n) {
            self.n = n;
            self.flag(Flag::Restored { n });
        }
    }

    // objects with nothing the last commit keeps, and the counters and flags that only named them
    fn drop_frozen(&mut self) {
        let gone: BTreeSet<ObjectId> = self
            .held
            .iter()
            .filter(|(_, e)| !self.survives(e))
            .map(|(h, _)| *h)
            .collect();
        self.held.retain(|h, _| !gone.contains(h));
        for hs in self.by_id.values_mut() {
            hs.retain(|h| !gone.contains(h));
        }
        self.by_id.retain(|_, hs| !hs.is_empty());
        self.used = self.held.iter().map(|(h, e)| ((e.dev, e.n), *h)).collect();
        let flags = std::mem::take(&mut self.flags);
        self.flags = flags.into_iter().filter(|f| self.still_named(f)).collect();
    }

    // a flag stays while an object it is about is still held
    fn still_named(&self, f: &Flag) -> bool {
        match f {
            Flag::CounterReused { dev, n } => self.used.contains_key(&(*dev, *n)),
            Flag::Restored { .. } => true,
            Flag::ResealChanged {
                entry, field, vv, ..
            } => self
                .of(entry)
                .any(|e| e.vals.iter().any(|v| v.f == *field && v.vv == *vv)),
        }
    }

    // this device's summary: it takes a counter like any object it signs, stored durably before it is published
    pub fn summarize(&mut self, tab: ObjectId, ack: Option<Ack>, ts: u64) -> Result<Summary> {
        let n = self.next_n()?;
        self.n = n;
        Summary::sign(&self.seed, &self.id, self.device, n, tab, ack, ts)
    }

    // size of the tombstone objects held, which a commit retires
    pub fn tombstone_bytes(&self) -> Result<usize> {
        let mut total = 0usize;
        for e in self.held.values().filter(|e| e.del.is_some()) {
            total = total.saturating_add(e.to_bytes(&self.id)?.len());
        }
        Ok(total)
    }

    // the manifest objects for an open checkpoint
    pub fn manifest(&self, next: &Next) -> Result<Vec<Vec<u8>>> {
        let items = manifest::items(self.held.values(), &next.cut, self.frozen.as_ref())?;
        manifest::chunks(&self.id, &items, manifest::CHUNK_MAX)
    }

    // the ack for it. every value has to be at the checkpoint's epoch or above first (`reseal`)
    pub fn ack(&self, next: &Next) -> Result<Ack> {
        let stale = self
            .by_id
            .keys()
            .any(|id| self.state(id).values().iter().any(|v| v.value.ep < next.ep));
        if stale {
            return Err(Error::Malformed("a value is under the checkpoint's epoch"));
        }
        Ok(Ack {
            next: next.hash()?,
            live: manifest::live(&self.manifest(next)?),
        })
    }

    // anything in the entry the last commit still keeps
    fn survives(&self, e: &Entry) -> bool {
        self.frozen.as_ref().is_none_or(|z| {
            e.vals
                .iter()
                .any(|v| z.keeps_value(&e.id, &v.f, v.ep, &v.vv))
                || e.del.as_ref().is_some_and(|d| z.keeps_del(&e.id, d))
        })
    }

    fn of(&self, id: &EntryId) -> impl Iterator<Item = &Entry> {
        self.by_id
            .get(id)
            .into_iter()
            .flatten()
            .filter_map(|h| self.held.get(h))
    }

    fn state(&self, id: &EntryId) -> State {
        State::under(self.of(id), None, self.frozen.as_ref())
    }

    // a re-seal into an epoch this device has no key for hides a value it can still read from the copy it held before
    fn older_copy(&self, id: &EntryId, v: &FieldValue) -> Option<Zeroizing<Vec<u8>>> {
        let mut older: Vec<&FieldValue> = self
            .of(id)
            .flat_map(|e| e.vals.iter())
            .filter(|w| w.f == v.f && w.vv == v.vv && w.ep < v.ep)
            .collect();
        older.sort_by_key(|w| std::cmp::Reverse(w.ep));
        older.into_iter().find_map(|w| self.plain(id, w).flatten())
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
                .filter(|(h, w)| w.f == v.f && w.vv == v.vv && (w.ep != v.ep || h.dev != e.dev))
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
                    // at the same ep either device could be the one that changed it
                    let devs = match v.ep.cmp(&w.ep) {
                        Ordering::Greater => vec![e.dev],
                        Ordering::Less => vec![h.dev],
                        Ordering::Equal => vec![e.dev, h.dev],
                    };
                    for dev in devs {
                        found.push(Flag::ResealChanged {
                            entry: e.id,
                            field: v.f.clone(),
                            vv: v.vv.clone(),
                            dev,
                        });
                    }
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

    fn next_n(&self) -> Result<u64> {
        self.n.checked_add(1).ok_or(Error::Limit("device counter"))
    }

    fn key(&self, ep: u64, kind: KeyKind) -> Result<&Secret<32>> {
        self.keys.get(&(ep, kind)).ok_or(Error::Open)
    }

    // the values of one entry held under an epoch below `ep`, sealed again under the table's epoch with their vv kept.
    // with `above` only the ones not at or below that cut
    fn resealed(
        &self,
        id: &EntryId,
        ep: u64,
        above: Option<&Vv>,
        rng: &mut impl CryptoRng,
    ) -> Result<Vec<FieldValue>> {
        let now = self.table.epoch;
        let mut vals = Vec::new();
        for v in self.state(id).values() {
            let v = &v.value;
            if v.ep >= ep || above.is_some_and(|c| v.vv.at_most(c)) {
                continue;
            }
            let at = |epoch| Place {
                vault: &self.id,
                epoch,
                kind: v.k,
                entry: id,
                field: &v.f,
            };
            let plain = content::decrypt(&at(v.ep), self.key(v.ep, v.k)?, &v.ct)?;
            vals.push(FieldValue {
                f: v.f.clone(),
                k: v.k,
                ep: now,
                vv: v.vv.clone(),
                ct: content::encrypt(&at(now), self.key(now, v.k)?, &plain, rng)?,
            });
        }
        Ok(vals)
    }

    // changed fields only, the others keep their values. each is sealed under the table's current epoch
    pub fn put(
        &mut self,
        id: EntryId,
        fields: &[(&str, KeyKind, &[u8])],
        rng: &mut impl CryptoRng,
    ) -> Result<Entry> {
        let n = self.next_n()?;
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

    // one entry per entry ID that has something to re-seal, each signed with a fresh counter
    pub fn reseal(
        &mut self,
        ep: u64,
        above: Option<&Vv>,
        rng: &mut impl CryptoRng,
    ) -> Result<Vec<Entry>> {
        let ids: Vec<EntryId> = self.by_id.keys().copied().collect();
        let mut out = Vec::new();
        for id in ids {
            let vals = self.resealed(&id, ep, above, rng)?;
            if vals.is_empty() {
                continue;
            }
            let n = self.next_n()?;
            let e = Entry::sign(&self.seed, &self.id, id, self.device, n, vals, None)?;
            out.push(self.publish(e)?);
        }
        Ok(out)
    }

    // removes every value and tombstone it can see
    pub fn delete(&mut self, id: EntryId) -> Result<Entry> {
        let n = self.next_n()?;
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
        match self.admit(e.clone(), true, false)? {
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
        let mut unreadable = Vec::new();
        for v in state.values() {
            let v = &v.value;
            match self
                .plain(id, v)
                .flatten()
                .or_else(|| self.older_copy(id, v))
            {
                Some(plain) => fields.push(Field {
                    name: v.f.clone(),
                    plain,
                }),
                None => unreadable.push(v.f.clone()),
            }
        }
        Ok(Some(Record {
            fields,
            unreadable,
            conflicts: state.conflicts().into_iter().map(String::from).collect(),
            delete_vs_edit: state.delete_vs_edit(),
            reused: state
                .reused_counters()
                .into_iter()
                .map(|(f, _, dev)| (f.to_string(), dev))
                .collect(),
        }))
    }

    // the kind each surviving value sits under, known without its key (a passkey's `key` says whether it is marked UV)
    pub fn kinds(&self, id: &EntryId) -> Vec<(String, KeyKind)> {
        self.state(id)
            .values()
            .iter()
            .map(|v| (v.value.f.clone(), v.value.k))
            .collect()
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
    // a device that only receives, so what A and B sign comes from outside
    const OBSERVER: DeviceId = [0xee; 16];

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
    fn a_passkey_marked_uv_reads_back_without_its_key_and_says_so() {
        let mut rng = Fixed(1);
        let mut v = vault_of(A);
        let p =
            crate::passkey::Passkey::new("example.com", b"u1", "alice", "Alice", &mut rng).unwrap();
        let key = crate::passkey::new_key(&mut rng);
        v.put([3; 16], &p.fields(&key, true), &mut rng).unwrap();
        // what a device with only the index open sees
        let (table, keys) = base();
        let index = [((1, KeyKind::Index), Secret::new(keys[0]))].into();
        let mut reader = Vault::new(
            VAULT,
            table.clone(),
            index,
            OBSERVER,
            Secret::new([1; 32]),
            0,
        );
        for e in v.entries() {
            reader.accept(e.clone()).unwrap();
        }
        let r = reader.get(&[3; 16]).unwrap().unwrap();
        assert_eq!(crate::passkey::Passkey::from_fields(&r.fields), Some(p));
        assert_eq!(r.unreadable, ["key"]);
        assert!(
            reader
                .kinds(&[3; 16])
                .contains(&("key".into(), KeyKind::Uv))
        );
    }

    #[test]
    fn a_summary_takes_a_counter_and_verifies_against_the_table() {
        let mut v = vault_of(A);
        let first = v.summarize([3; 32], None, 7).unwrap();
        let second = v.summarize([3; 32], None, 8).unwrap();
        assert_eq!((first.n, second.n, v.counter()), (1, 2, 2));
        let pk = v.table().devices.iter().find(|d| d.id == A).unwrap().sign;
        second.verify(&VAULT, &pk).unwrap();
        assert_eq!(second.dev, A);
    }

    #[test]
    fn tombstone_bytes_count_the_deletes_and_nothing_else() {
        let mut rng = Fixed(12);
        let mut v = vault_of(A);
        let id = [1; 16];
        v.put(id, &[("title", KeyKind::Index, b"bank")], &mut rng)
            .unwrap();
        assert_eq!(v.tombstone_bytes().unwrap(), 0);
        let del = v.delete(id).unwrap();
        assert_eq!(
            v.tombstone_bytes().unwrap(),
            del.to_bytes(&VAULT).unwrap().len()
        );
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
    fn a_counter_under_the_floors_cut_counts_as_seen_after_the_entries_are_gone() {
        let mut rng = Fixed(5);
        let (mut a, mut b) = (vault_of(A), vault_of(B));
        let id = [1; 16];
        let ea = a
            .put(id, &[("title", KeyKind::Index, b"x")], &mut rng)
            .unwrap();
        b.accept(ea).unwrap();
        let eb = b
            .put(id, &[("title", KeyKind::Index, b"y")], &mut rng)
            .unwrap();
        // c never held A's entry, but a commit's cut covers it
        let mut c = vault_of(OBSERVER);
        c.table.floor.cut = Vv::new(vec![(A, 1)]);
        assert_eq!(c.accept(eb).unwrap(), Accept::Merged);
        // one past the cut still waits
        let ea2 = a
            .put(id, &[("title", KeyKind::Index, b"z")], &mut rng)
            .unwrap();
        b.accept(ea2).unwrap();
        let eb2 = b
            .put(id, &[("title", KeyKind::Index, b"w")], &mut rng)
            .unwrap();
        assert_eq!(
            c.accept(eb2).unwrap(),
            Accept::Waiting("a vv runs ahead of what's seen from that device")
        );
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
        assert_eq!(revoked.accept(e.clone()), Ok(Accept::Revoked));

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
    fn a_missing_key_leaves_that_field_unreadable_and_not_empty() {
        let mut rng = Fixed(8);
        let mut v = vault_of(A);
        let id = [1; 16];
        v.put(id, &[("title", KeyKind::Index, b"x")], &mut rng)
            .unwrap();
        v.put(id, &[("password", KeyKind::Session, b"y")], &mut rng)
            .unwrap();
        v.keys.remove(&(1, KeyKind::Index));
        let r = v.get(&id).unwrap().unwrap();
        assert_eq!(r.unreadable, ["title"]);
        assert_eq!(text(&r, "password"), ["y"]);
        assert!(text(&r, "title").is_empty());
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
        list_epoch_2(&mut v);
        v
    }

    fn list_epoch_2(v: &mut Vault) {
        let ck = v.table.epochs[0].ck;
        v.table.epochs.push(crate::table::EpochEntry { n: 2, ck });
        for kind in KeyKind::ALL {
            let key = Secret::new(*v.keys[&(1, kind)].expose());
            v.keys.insert((2, kind), key);
        }
    }

    #[test]
    fn two_objects_under_one_device_and_n_are_both_kept_and_flagged() {
        let mut v = vault_of(OBSERVER);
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
        let mut v = vault_of(OBSERVER);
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
        assert_eq!(
            v.get(&id).unwrap().unwrap().reused,
            [("title".to_string(), A)]
        );
        assert_eq!(v.flags(), [Flag::CounterReused { dev: A, n: 3 }]);
    }

    // (who re-seals, whether the re-seal arrives first). another device's re-seal carries the original's counter in its vv, so it waits for the original
    const ORDERS: [(DeviceId, bool); 3] = [(A, false), (A, true), (B, false)];

    #[test]
    fn an_honest_reseal_isnt_flagged() {
        let id = [1; 16];
        let vv = Vv::new(vec![(A, 1)]);
        for (who, flip) in ORDERS {
            let mut v = with_epoch_2(OBSERVER);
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
            let mut v = with_epoch_2(OBSERVER);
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
    fn an_object_of_mine_with_a_counter_i_never_reached_moves_it_and_flags_a_restore() {
        let mut rng = Fixed(40);
        let mut old = vault_of(A);
        let id = [1; 16];
        for _ in 0..4 {
            old.put(id, &[("title", KeyKind::Index, b"x")], &mut rng)
                .unwrap();
        }
        // the same device restored from a backup that only has the first object
        let mut restored = vault_of(A);
        let mut mine: Vec<Entry> = old.entries().cloned().collect();
        mine.sort_by_key(|e| e.n);
        restored.n = 1;
        restored.accept(mine[0].clone()).unwrap();
        assert!(restored.flags().is_empty());
        restored.accept(mine[3].clone()).unwrap();
        assert_eq!(restored.counter(), 4);
        assert_eq!(restored.flags(), [Flag::Restored { n: 4 }]);
        // its next write is past everything it has seen
        let next = restored
            .put(id, &[("title", KeyKind::Index, b"y")], &mut rng)
            .unwrap();
        assert_eq!(next.n, 5);
        // another device's objects never move my counter, and nor does my own write
        let mut b = vault_of(B);
        let theirs = b
            .put([2; 16], &[("title", KeyKind::Index, b"z")], &mut rng)
            .unwrap();
        restored.accept(theirs).unwrap();
        assert_eq!(restored.counter(), 5);
        assert_eq!(restored.flags().len(), 1);
    }

    #[test]
    fn a_reseal_moves_every_value_below_the_epoch_and_keeps_what_they_say() {
        let mut rng = Fixed(8);
        let mut a = vault_of(A);
        let id = [1; 16];
        a.put(
            id,
            &[
                ("title", KeyKind::Index, b"bank"),
                ("password", KeyKind::Session, b"hunter2"),
            ],
            &mut rng,
        )
        .unwrap();
        list_epoch_2(&mut a);
        a.table.epoch = 2;
        assert!(a.reseal(1, None, &mut rng).unwrap().is_empty());
        let made = a.reseal(2, None, &mut rng).unwrap();
        assert_eq!(made.len(), 1);
        assert!(made[0].vals.iter().all(|v| v.ep == 2));
        let r = a.get(&id).unwrap().unwrap();
        assert_eq!(text(&r, "password"), ["hunter2"]);
        assert_eq!(text(&r, "title"), ["bank"]);
        assert!(a.flags().is_empty());
        // nothing left below 2, a second pass has nothing to do
        assert!(a.reseal(2, None, &mut rng).unwrap().is_empty());
        assert_eq!(a.counter(), 2);
    }

    #[test]
    fn a_reseal_with_a_cut_leaves_what_the_cut_covers() {
        let mut rng = Fixed(9);
        let mut a = vault_of(A);
        let id = [1; 16];
        a.put(id, &[("title", KeyKind::Index, b"old")], &mut rng)
            .unwrap();
        let cut = a.cut();
        a.put(id, &[("password", KeyKind::Session, b"new")], &mut rng)
            .unwrap();
        list_epoch_2(&mut a);
        a.table.epoch = 2;
        let made = a.reseal(2, Some(&cut), &mut rng).unwrap();
        let names: Vec<_> = made[0].vals.iter().map(|v| v.f.as_str()).collect();
        assert_eq!(names, ["password"]);
    }

    // everything each holds goes to the other, twice so one that waited on another gets in
    fn sync(a: &mut Vault, b: &mut Vault) {
        for _ in 0..2 {
            let from_a: Vec<Entry> = a.entries().cloned().collect();
            let from_b: Vec<Entry> = b.entries().cloned().collect();
            for e in from_a {
                b.accept(e).unwrap();
            }
            for e in from_b {
                a.accept(e).unwrap();
            }
        }
    }

    fn epoch_2_keys() -> BTreeMap<(u64, KeyKind), Secret<32>> {
        KeyKind::ALL
            .into_iter()
            .map(|k| ((2, k), Secret::new([2; 32])))
            .collect()
    }

    // the table that opens a checkpoint at epoch 2, which is also a rotation
    fn opening(v: &Vault, cut: Vv) -> SlotTable {
        let mut t = v.table().clone();
        t.epoch = 2;
        t.epochs.push(crate::table::EpochEntry {
            n: 2,
            ck: [[2; 32]; 4],
        });
        t.next = Some(Next { ep: 2, cut });
        t
    }

    // the commit of what `open` opened
    fn committed(open: &SlotTable, live: Vec<ObjectId>) -> SlotTable {
        let next = open.next.clone().unwrap();
        let mut t = open.clone();
        t.epochs.retain(|e| e.n >= next.ep);
        t.floor = crate::table::Floor {
            ep: next.ep,
            cut: next.cut,
            live,
        };
        t.next = None;
        t
    }

    #[test]
    fn two_devices_converge_through_a_checkpoint_and_what_it_froze_stays_gone() {
        let mut rng = Fixed(21);
        let (mut a, mut b) = (vault_of(A), vault_of(B));
        let (x, y) = ([1; 16], [2; 16]);
        a.put(
            x,
            &[
                ("title", KeyKind::Index, b"bank"),
                ("password", KeyKind::Session, b"hunter2"),
            ],
            &mut rng,
        )
        .unwrap();
        a.put(y, &[("title", KeyKind::Index, b"old wifi")], &mut rng)
            .unwrap();
        sync(&mut a, &mut b);
        b.put(x, &[("password", KeyKind::Session, b"hunter3")], &mut rng)
            .unwrap();
        a.delete(y).unwrap();
        sync(&mut a, &mut b);
        let before = a.entries().count();
        let stale: Vec<Entry> = a.entries().cloned().collect();

        // open at what A has merged, both move to the new table and re-seal into epoch 2
        let open = opening(&a, a.cut());
        let next = open.next.clone().unwrap();
        for v in [&mut a, &mut b] {
            v.adopt(open.clone(), epoch_2_keys());
        }
        let resealed_a = a.reseal(2, None, &mut rng).unwrap();
        let resealed_b = b.reseal(2, None, &mut rng).unwrap();
        for e in resealed_a.into_iter().chain(resealed_b) {
            a.accept(e.clone()).unwrap();
            b.accept(e).unwrap();
        }
        sync(&mut a, &mut b);
        assert_eq!(a.manifest(&next).unwrap(), b.manifest(&next).unwrap());
        let ack = a.ack(&next).unwrap();
        assert_eq!(ack, b.ack(&next).unwrap());

        let commit = committed(&open, ack.live);
        let chunks = a.manifest(&next).unwrap();
        for v in [&mut a, &mut b] {
            let more = v
                .apply_commit(commit.clone(), BTreeMap::new(), &chunks, &mut rng)
                .unwrap();
            assert!(more.is_empty());
            assert!(v.keys.keys().all(|(ep, _)| *ep == 2));
            let r = v.get(&x).unwrap().unwrap();
            assert_eq!(text(&r, "password"), ["hunter3"]);
            assert_eq!(text(&r, "title"), ["bank"]);
            assert!(v.get(&y).unwrap().is_none() && v.ids() == vec![x]);
            assert!(v.entries().count() < before + 4, "the old objects went");
            // a replay of anything from before the commit is thrown out
            for old in &stale {
                assert_eq!(v.accept(old.clone()).unwrap(), Accept::Frozen);
            }
        }
    }

    #[test]
    fn a_counter_of_a_retired_device_is_exempt_like_a_revoked_one_after_a_real_commit() {
        let mut rng = Fixed(31);
        let mut a = vault_of(A);
        let id = [1; 16];
        a.table.devices[1].state = DeviceState::Revoked;
        let entry = |v: &Vault, n: u64, who: DeviceId, count: u64| {
            let vv = Vv::new(vec![(who, count), (A, n)]);
            signed(A, n, id, vec![sealed(v, &id, 1, "title", b"x", vv)])
        };
        let first = entry(&a, 1, B, 5);
        assert_eq!(a.accept(first).unwrap(), Accept::Merged);

        // B moves to retired and the floor stays where it is
        let mut t = a.table().clone();
        t.devices.retain(|d| d.id != B);
        t.retired.push(B);
        let empty = manifest::chunks(&VAULT, &[], manifest::CHUNK_MAX).unwrap();
        a.apply_commit(t, BTreeMap::new(), &empty, &mut rng)
            .unwrap();
        let second = entry(&a, 2, B, 7);
        assert_eq!(a.accept(second).unwrap(), Accept::Merged);
        // a device the table never listed still waits
        let third = entry(&a, 3, [99; 16], 1);
        assert!(matches!(a.accept(third).unwrap(), Accept::Waiting(_)));
    }

    #[test]
    fn a_reseal_into_an_epoch_without_a_key_leaves_the_older_copy_readable() {
        let id = [1; 16];
        let vv = Vv::new(vec![(A, 1)]);
        let mut v = with_epoch_2(OBSERVER);
        let old = signed(
            A,
            1,
            id,
            vec![sealed(&v, &id, 1, "title", b"bank", vv.clone())],
        );
        let new = signed(B, 1, id, vec![sealed(&v, &id, 2, "title", b"bank", vv)]);
        v.accept(old).unwrap();
        v.accept(new).unwrap();
        v.keys.remove(&(2, KeyKind::Index));
        let r = v.get(&id).unwrap().unwrap();
        assert_eq!(text(&r, "title"), ["bank"]);
        assert!(r.unreadable.is_empty());
        // with neither key there is nothing to show
        v.keys.remove(&(1, KeyKind::Index));
        assert_eq!(v.get(&id).unwrap().unwrap().unreadable, ["title"]);
    }

    #[test]
    fn a_reseal_with_a_key_missing_cant_be_compared() {
        let id = [1; 16];
        let vv = Vv::new(vec![(A, 1)]);
        let mut v = with_epoch_2(OBSERVER);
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
