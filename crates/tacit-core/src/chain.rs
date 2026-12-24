// a device's view of the slot tables: acceptance (vault-format-2.md "Accepting a table"), forks, and early revocations
use std::collections::{BTreeMap, BTreeSet};

use crate::error::{Error, Result};
use crate::object::{ObjectId, VaultId, name};
use crate::rule::{tally, verified};
use crate::summary::Ack;
use crate::table::{DeviceState, EpochEntry, Floor, Next, SignerKind, SlotTable};
use crate::tablesig::TableSig;
use crate::vv::DeviceId;

struct Held {
    table: SlotTable,
    // the ones that verified, against the parent's signers, the table's own or the current table's
    sigs: Vec<TableSig>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placement {
    Current,
    // an ancestor of the current table, which is how a relay serving old tables gets caught
    Old,
    Fork,
}

// what to fetch or wait for before offering the table again
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Wait {
    Parent(ObjectId),
    NeedSigs,
    // a commit this device's own latest ack doesn't match yet (rule 8)
    Ack,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Offer {
    Accepted(Placement),
    Waiting(Wait),
    // a branch that forked below the prune point. never accepted, shown until it is *dih*smissed (`dropped`)
    Dropped,
}

// what a dropped branch shows: where it forked from, and the revocations on it, applied or only shown
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dropped {
    pub hash: ObjectId,
    pub parent: Option<ObjectId>,
    pub revoked: Vec<DeviceId>,
    pub applied: bool,
}

// the commits a device took, each with its table's ver (vault-format-2.md, rule 8)
pub type Taken = BTreeMap<ObjectId, u64>;

pub struct Chain {
    vault: VaultId,
    // every held table except the current one
    others: BTreeMap<ObjectId, Held>,
    current: ObjectId,
    head: Held,
    // revoked_early, kept up to date by offer since is_revoked asks a lot
    early: BTreeSet<DeviceId>,
    // this device's latest ack, which a commit has to match
    ack: Option<Ack>,
    // commits this device took (rule 8 held then), from its own local state. a later ack doesn't undo them
    taken: Taken,
    // the prune point. nothing older is held, and it never moves back
    pruned: Option<ObjectId>,
    // branches recognised as forking off below it, kept with the signatures that verify now until *dih*smissed
    dropped: BTreeMap<ObjectId, Held>,
    // how many more than DROPPED_MAX that applied nothing were turned away
    dropped_more: usize,
}

// a cap on kept dropped branches that revoke nothing (todo, a guess). one that applies a revocation is always kept
const DROPPED_MAX: usize = 64;

impl Chain {
    // the first table a device holds, from a path it trusts (creation, an enrolment's handed-over hash, a co-signed recovery).
    // it can have any ver, and nothing here vouches for it
    pub fn anchor(vault: &VaultId, bytes: &[u8]) -> Result<Chain> {
        let table = SlotTable::from_bytes(bytes, vault)?;
        Ok(Chain {
            vault: *vault,
            others: BTreeMap::new(),
            current: name(bytes),
            head: Held {
                table,
                sigs: vec![],
            },
            early: BTreeSet::new(),
            ack: None,
            taken: Taken::new(),
            pruned: None,
            dropped: BTreeMap::new(),
            dropped_more: 0,
        })
    }

    // after it changes a commit that was waiting can be offered again
    pub fn set_ack(&mut self, ack: Option<Ack>) {
        self.ack = ack;
    }

    // rule 8 isn't asked again for these
    pub fn set_taken(&mut self, taken: Taken) {
        self.taken = taken;
    }

    // all of them, held now or not: one a carrier held back for a while is still taken when it shows up again
    pub fn taken(&self) -> Taken {
        self.taken.clone()
    }

    // the ones above the point's ver, to keep once the anchor moves up to it. one a carrier holds back right then stays,
    // a dead branch's go once the prune point passes them. ver 0 (a list from before vers) goes unless offer gave it one
    pub fn taken_above(&self, point: &ObjectId) -> Taken {
        // a point that isn't held tirms nothing
        let Some(at) = self.held(point).map(|h| h.table.ver) else {
            return self.taken.clone();
        };
        self.taken
            .iter()
            .filter(|(_, ver)| **ver > at)
            .map(|(h, v)| (*h, *v))
            .collect()
    }

    pub fn current(&self) -> &SlotTable {
        &self.head.table
    }

    pub fn current_hash(&self) -> ObjectId {
        self.current
    }

    fn held(&self, hash: &ObjectId) -> Option<&Held> {
        if *hash == self.current {
            Some(&self.head)
        } else {
            self.others.get(hash)
        }
    }

    // the tables and everything they descend from that are held
    fn ancestors(&self, from: &[ObjectId]) -> BTreeSet<ObjectId> {
        let mut seen = BTreeSet::new();
        let mut todo: Vec<ObjectId> = from.to_vec();
        while let Some(h) = todo.pop() {
            if !seen.insert(h) {
                continue;
            }
            if let Some(held) = self.held(&h) {
                todo.extend(held.table.parent);
                todo.extend(held.table.merged);
            }
        }
        seen
    }

    fn placement(&self, hash: &ObjectId) -> Placement {
        if *hash == self.current {
            Placement::Current
        } else if self.ancestors(&[self.current]).contains(hash) {
            Placement::Old
        } else {
            Placement::Fork
        }
    }

    // Err means the table can never be accepted. Waiting means it might be once the parent or more signatures arrive.
    // a table that is already held can be offered again: signatures it didn't have count for a fork (see revoked_early)
    pub fn offer(&mut self, bytes: &[u8], sigs: &[TableSig]) -> Result<Offer> {
        let hash = name(bytes);
        if self.held(&hash).is_some() {
            return Ok(Offer::Accepted(self.more_sigs(&hash, sigs)));
        }
        if self.dropped.contains_key(&hash) {
            self.more_dropped_sigs(&hash, sigs);
            return Ok(Offer::Dropped);
        }
        let t = SlotTable::from_bytes(bytes, &self.vault)?;

        // rule 3
        let Some(parent_hash) = t.parent else {
            return Err(Error::Malformed("a second root table"));
        };
        let point = self.pruned.and_then(|p| self.held(&p));
        if point.is_some_and(|p| t.ver <= p.table.ver) {
            let held = Held {
                table: t,
                sigs: sigs.to_vec(),
            };
            self.drop_branch(hash, held);
            self.refresh_early();
            return Ok(Offer::Dropped);
        }
        let Some(parent) = self.held(&parent_hash) else {
            return Ok(Offer::Waiting(Wait::Parent(parent_hash)));
        };
        let merged = match t.merged {
            Some(h) => match self.held(&h) {
                Some(m) => Some(&m.table),
                None => return Ok(Offer::Waiting(Wait::Parent(h))),
            },
            None => None,
        };
        let parent = &parent.table;

        check_ver(parent, merged, &t)?;
        let commit = check_commit(parent, merged, &t)?;
        let acked = commit.as_ref().map(Next::hash).transpose()?;
        check_transition(parent, merged, &t, commit.as_ref())?;
        check_revocations(parent, merged, &t)?;
        let opener = commit.as_ref().map(|n| self.opener(parent, n));
        check_retired(parent, merged, &t, opener)?;

        // rule 5, against the parent's list and rule and never the table's own
        let got = tally(&self.vault, &hash, &parent.signers, &parent.factors, sigs);
        if !got.satisfies(&parent.rule, false) {
            return Ok(Offer::Waiting(Wait::NeedSigs));
        }
        // rule 6, a signer that isn't the same one in the parent
        let (keep, own) = self.collect(&hash, &t, parent, sigs, vec![]);
        let unsigned_new = t
            .signers
            .iter()
            .any(|s| !parent.signers.contains(s) && !own.contains(&s.id));
        if unsigned_new {
            return Ok(Offer::Waiting(Wait::NeedSigs));
        }

        // rule 8, when the commit is first taken
        if let Some(next) = acked {
            let matches = |a: &Ack| a.next == next && a.live == t.floor.live;
            if !self.taken.contains_key(&hash) && !self.ack.as_ref().is_some_and(matches) {
                return Ok(Offer::Waiting(Wait::Ack));
            }
            self.taken.insert(hash, t.ver);
        }

        let from: Vec<ObjectId> = [Some(parent_hash), t.merged]
            .into_iter()
            .flatten()
            .collect();
        let descends = self.ancestors(&from).contains(&self.current);
        let new = Held {
            table: t,
            sigs: keep,
        };
        if descends {
            let old = std::mem::replace(&mut self.head, new);
            self.others.insert(self.current, old);
            self.current = hash;
            self.refresh_early();
            return Ok(Offer::Accepted(Placement::Current));
        }
        let more = self.early_of(&hash, &new);
        self.others.insert(hash, new);
        self.early.extend(more);
        Ok(Offer::Accepted(Placement::Fork))
    }

    // the signiture set that verifies for t under the parent's signers, its own or the current table's (a fork is checked
    // against those), added to what is held. and which of t's own signers signed it
    fn collect(
        &self,
        hash: &ObjectId,
        t: &SlotTable,
        parent: &SlotTable,
        sigs: &[TableSig],
        mut keep: Vec<TableSig>,
    ) -> (Vec<TableSig>, BTreeSet<[u8; 16]>) {
        let mut own = BTreeSet::new();
        for s in sigs {
            let by_own = verified(&self.vault, hash, &t.signers, s).is_some();
            if by_own {
                own.insert(s.signer);
            }
            let good = by_own
                || verified(&self.vault, hash, &parent.signers, s).is_some()
                || verified(&self.vault, hash, &self.head.table.signers, s).is_some();
            if good && !keep.contains(s) {
                keep.push(s.clone());
            }
        }
        (keep, own)
    }

    fn more_sigs(&mut self, hash: &ObjectId, sigs: &[TableSig]) -> Placement {
        let place = self.placement(hash);
        if place != Placement::Fork {
            return place;
        }
        let Some(held) = self.others.get(hash) else {
            return place;
        };
        let Some(parent) = held.table.parent.and_then(|p| self.held(&p)) else {
            return place;
        };
        let (keep, _) = self.collect(hash, &held.table, &parent.table, sigs, held.sigs.clone());
        if keep.len() != held.sigs.len() {
            if let Some(h) = self.others.get_mut(hash) {
                h.sigs = keep;
            }
            self.refresh_early();
        }
        place
    }

    // the table that opened `next`: the oldest one up the parent line that has carried it unchanged since, under the same floor.
    // false when the held tables run out first (this device was enrolled while it was open), so the real opener is unknown
    fn opener<'a>(&'a self, parent: &'a SlotTable, next: &Next) -> (&'a SlotTable, bool) {
        let mut cur = parent;
        loop {
            let Some(up) = cur.parent else {
                return (cur, true);
            };
            let Some(p) = self.held(&up) else {
                // the prune point is a commit, so it is where an opener stops
                return (cur, self.is_pruned_at(cur));
            };
            if p.table.next.as_ref() != Some(next) || p.table.floor != cur.floor {
                return (cur, true);
            }
            cur = &p.table;
        }
    }

    // what a commit of the current table's checkpoint retires, the devices revoked in its opener. None with nothing open, or
    // when the opener was never held, since a guess from the oldest held table could retire more than a device holding it accepts
    pub fn retiring(&self) -> Option<Vec<DeviceId>> {
        let cur = self.current();
        let (op, known) = self.opener(cur, cur.next.as_ref()?);
        known.then(|| {
            revoked_ids(op)
                .filter(|d| !cur.retired.contains(d))
                .collect()
        })
    }

    fn is_pruned_at(&self, t: &SlotTable) -> bool {
        self.pruned
            .and_then(|p| self.held(&p))
            .is_some_and(|p| std::ptr::eq(&p.table, t))
    }

    // the newest commit on the current line that every device's latest `tab` is at or past. a tab that isn't held can't be shown to be
    pub fn prune_point(&self, tabs: &[ObjectId]) -> Option<ObjectId> {
        if tabs.is_empty() {
            return None;
        }
        let past: Vec<BTreeSet<ObjectId>> = tabs.iter().map(|t| self.ancestors(&[*t])).collect();
        let mut at = self.current;
        loop {
            let here = self.held(&at)?;
            let parent = here.table.parent?;
            let up = self.held(&parent)?;
            // a commit is a table whose floor moved from its parent's
            if up.table.floor != here.table.floor && past.iter().all(|a| a.contains(&at)) {
                return Some(at);
            }
            at = parent;
        }
    }

    // deletes every table older than `point`, a commit on the current line. a table that forked off before it can't reach it
    // any more and becomes a dropped branch. a point that isn't past the one already set is ignored
    pub fn prune(&mut self, point: ObjectId) -> Result<()> {
        let line = self.ancestors(&[self.current]);
        let Some(ver) = self.held(&point).map(|h| h.table.ver) else {
            return Err(Error::Malformed("the prune point isn't held"));
        };
        if !line.contains(&point) {
            return Err(Error::Malformed(
                "the prune point isn't on the current line",
            ));
        }
        if self
            .pruned
            .is_some_and(|old| !self.ancestors(&[point]).contains(&old))
        {
            return Ok(());
        }
        let out: Vec<ObjectId> = self
            .others
            .iter()
            .filter(|(h, held)| {
                **h != point
                    && if line.contains(*h) {
                        held.table.ver <= ver
                    } else {
                        !self.ancestors(&[**h]).contains(&point)
                    }
            })
            .map(|(h, _)| *h)
            .collect();
        for h in out {
            if let Some(held) = self.others.remove(&h) {
                if !line.contains(&h) {
                    self.drop_branch(h, held);
                }
            }
        }
        self.pruned = Some(point);
        self.refresh_early();
        Ok(())
    }

    fn more_dropped_sigs(&mut self, hash: &ObjectId, sigs: &[TableSig]) {
        let now = &self.head.table;
        let Some(held) = self.dropped.get_mut(hash) else {
            return;
        };
        for s in sigs {
            if !held.sigs.contains(s) && verified(&self.vault, hash, &now.signers, s).is_some() {
                held.sigs.push(s.clone());
            }
        }
        self.refresh_early();
    }

    // devices the table has revoked that the current one hasn't
    fn new_revocations(&self, t: &SlotTable) -> Vec<DeviceId> {
        let now = self.current();
        revoked_ids(t)
            .filter(|d| !revoked_ids(now).any(|r| r == *d) && !now.retired.contains(d))
            .collect()
    }

    // a dropped branch whose revocation counts now
    fn applies(&self, hash: &ObjectId, held: &Held) -> bool {
        !self.new_revocations(&held.table).is_empty() && !self.early_of(hash, held).is_empty()
    }

    // kept with only the signatures that verify against the current signers, the branch's own parent is gone
    fn drop_branch(&mut self, hash: ObjectId, mut held: Held) {
        let now = &self.head.table;
        held.sigs
            .retain(|s| verified(&self.vault, &hash, &now.signers, s).is_some());
        if self.applies(&hash, &held) || self.dropped.len() < DROPPED_MAX {
            self.dropped.insert(hash, held);
        } else {
            self.dropped_more += 1;
        }
    }

    // size of every held table but the current one, which a commit and the prune after it retire
    pub fn old_table_bytes(&self) -> Result<usize> {
        let mut total = 0usize;
        for held in self.others.values() {
            total = total.saturating_add(held.table.to_bytes(&self.vault)?.len());
        }
        Ok(total)
    }

    // tips of the branchs that aren't the current one
    pub fn forks(&self) -> Vec<ObjectId> {
        let behind_current = self.ancestors(&[self.current]);
        let off: Vec<(&ObjectId, &Held)> = self
            .others
            .iter()
            .filter(|(h, _)| !behind_current.contains(*h))
            .collect();
        // every parent is held, so a table that is somebody's parent or merged isn't a tip
        let below: BTreeSet<ObjectId> = off
            .iter()
            .flat_map(|(_, h)| h.table.parent.into_iter().chain(h.table.merged))
            .collect();
        off.into_iter()
            .map(|(h, _)| *h)
            .filter(|h| !below.contains(h))
            .collect()
    }

    // devices a fork marks revoked that count at once, see early_of
    pub fn revoked_early(&self) -> &BTreeSet<DeviceId> {
        &self.early
    }

    // what a fork table revokes at once: its signatures meet the current rule through the current table's signers
    // (the password counted as met) with a security key among them
    fn early_of(&self, hash: &ObjectId, held: &Held) -> Vec<DeviceId> {
        let now = self.current();
        let got = tally(&self.vault, hash, &now.signers, &now.factors, &held.sigs);
        if !got.satisfies_fork(&now.rule) {
            return vec![];
        }
        revoked_ids(&held.table).collect()
    }

    // current moved or a fork got signatures, so every fork is checked again
    fn refresh_early(&mut self) {
        let behind_current = self.ancestors(&[self.current]);
        self.early = self
            .others
            .iter()
            .filter(|(h, _)| !behind_current.contains(*h))
            .chain(self.dropped.iter())
            .flat_map(|(h, held)| self.early_of(h, held))
            .collect();
    }

    // branches that forked below the prune point, to be shown until dismissed. grouped by `parent`, the table they forked from
    pub fn dropped(&self) -> Vec<Dropped> {
        let mut out: Vec<Dropped> = self
            .dropped
            .iter()
            .map(|(h, held)| Dropped {
                hash: *h,
                parent: held.table.parent,
                revoked: self.new_revocations(&held.table),
                applied: self.applies(h, held),
            })
            .collect();
        out.sort_by_key(|d| (d.parent, d.hash));
        out
    }

    // dropped branches turned away past the cap, which applied nothing
    pub fn dropped_unshown(&self) -> usize {
        self.dropped_more
    }

    // the user acted on it (redid it as one table, or let it go)
    pub fn dismiss(&mut self, hash: &ObjectId) {
        if self.dropped.remove(hash).is_some() {
            self.refresh_early();
        }
    }

    pub fn is_revoked(&self, id: &DeviceId) -> bool {
        revoked_ids(self.current()).any(|d| d == *id)
            || self.current().retired.contains(id)
            || self.early.contains(id)
    }
}

pub(crate) fn revoked_ids(t: &SlotTable) -> impl Iterator<Item = DeviceId> + '_ {
    t.devices
        .iter()
        .filter(|d| d.state == DeviceState::Revoked)
        .map(|d| d.id)
}

// rule 4
fn check_ver(parent: &SlotTable, merged: Option<&SlotTable>, t: &SlotTable) -> Result<()> {
    let from = merged.map_or(parent.ver, |m| parent.ver.max(m.ver));
    if from.checked_add(1) != Some(t.ver) {
        return Err(Error::Malformed("ver isn't the parent's plus one"));
    }
    Ok(())
}

// the floor a table made from these parents starts from: the higher one by epoch, then by cut. two floors at one epoch with
// cuts that don't contain each other (two commits that never saw each other) have no higher one, and nothing resolves them
fn top_floor<'a>(parent: &'a SlotTable, merged: Option<&'a SlotTable>) -> Result<&'a Floor> {
    let Some(m) = merged else {
        return Ok(&parent.floor);
    };
    let (a, b) = (&parent.floor, &m.floor);
    if a.ep != b.ep {
        return Ok(if a.ep > b.ep { a } else { b });
    }
    if b.cut.at_most(&a.cut) {
        Ok(a)
    } else if a.cut.at_most(&b.cut) {
        Ok(b)
    } else {
        Err(Error::Malformed(
            "the branches committed floors that can't be ordered",
        ))
    }
}

// a table whose floor moved is a commit, and it commits the checkpoint the parent has open (vault-format-2.md "Commit").
// its `live` is whatever the acks name, which only rule 8 can check, and only for this device
fn check_commit(
    parent: &SlotTable,
    merged: Option<&SlotTable>,
    t: &SlotTable,
) -> Result<Option<Next>> {
    let floor = top_floor(parent, merged)?;
    if t.floor == *floor {
        return Ok(None);
    }
    let bad = |why: &'static str| Err(Error::Malformed(why));
    let Some(next) = parent.next.clone() else {
        return bad("floor changed outside a checkpoint commit");
    };
    if merged.is_some() {
        return bad("a commit doesn't also merge");
    }
    if t.floor.ep != next.ep || t.floor.cut != next.cut {
        return bad("the floor isn't the open checkpoint");
    }
    Ok(Some(next))
}

// retired grows only in a commit, and by exactly the devices revoked in the table that opened it (and not retired before)
fn check_retired(
    parent: &SlotTable,
    merged: Option<&SlotTable>,
    t: &SlotTable,
    opener: Option<(&SlotTable, bool)>,
) -> Result<()> {
    let before: BTreeSet<&DeviceId> = parent
        .retired
        .iter()
        .chain(merged.into_iter().flat_map(|m| m.retired.iter()))
        .collect();
    let added: BTreeSet<DeviceId> = t
        .retired
        .iter()
        .filter(|r| !before.contains(r))
        .copied()
        .collect();
    let want: BTreeSet<DeviceId> = match opener {
        Some((op, _)) => revoked_ids(op).filter(|d| !before.contains(d)).collect(),
        None => BTreeSet::new(),
    };
    // with the real opener unknown the table held is a later one, so its revoked set is only an upper bound
    let ok = match opener {
        Some((_, false)) => added.is_subset(&want),
        _ => added == want,
    };
    match (opener, ok) {
        (_, true) => Ok(()),
        (None, false) => Err(Error::Malformed("retired grew outside a commit")),
        (Some(_), false) => Err(Error::Malformed("retired isn't what the commit retires")),
    }
}

// rule 7. a device in retired counts as kept, check_retired is what says it was a commit that retired it
fn check_revocations(parent: &SlotTable, merged: Option<&SlotTable>, t: &SlotTable) -> Result<()> {
    let kept: BTreeSet<DeviceId> = revoked_ids(t).collect();
    let retired: BTreeSet<&DeviceId> = t.retired.iter().collect();
    let mut was = revoked_ids(parent).chain(merged.into_iter().flat_map(revoked_ids));
    if was.any(|d| !kept.contains(&d) && !retired.contains(&d)) {
        return Err(Error::Malformed("a revoked device came back"));
    }
    Ok(())
}

// the parent-relative half of "Well-formed": what a table may change compared with where it came from
fn check_transition(
    parent: &SlotTable,
    merged: Option<&SlotTable>,
    t: &SlotTable,
    commit: Option<&Next>,
) -> Result<()> {
    let bad = |why: &'static str| Err(Error::Malformed(why));

    // retired only grows
    let now: BTreeSet<&DeviceId> = t.retired.iter().collect();
    let retired_grow = |p: &SlotTable| p.retired.iter().all(|r| now.contains(r));
    if !retired_grow(parent) || !merged.is_none_or(retired_grow) {
        return bad("retired shrank");
    }

    // epoch, and the epochs listed. a rotation is a raise past both parents
    let top = merged.map_or(parent.epoch, |m| parent.epoch.max(m.epoch));
    let rotated = t.epoch > top;
    if t.epoch < top || t.epoch - top > 1 {
        return bad("epoch moved by more than one");
    }
    // the other branch is ahead (an epoch or a recovery generation the parent lacks), or rotated to the same number with
    // other keys. the parent's seals, password signer and recovery section don't cover that, so the resolution rotates
    let keys_at_top = |s: &SlotTable| s.epochs.iter().find(|e| e.n == top).map(|e| e.ck);
    let other_is_ahead = |m: &SlotTable| {
        m.epoch > parent.epoch
            || m.recovery.generation > parent.recovery.generation
            || (m.epoch == parent.epoch && keys_at_top(m) != keys_at_top(parent))
    };
    if merged.is_some_and(other_is_ahead) && !rotated {
        return bad("the other branch is ahead or has other keys, so the resolution has to rotate");
    }
    // the floor: a commit moved it (check_commit), otherwise it is the parent's, or the other branch's when that is higher
    let top = top_floor(parent, merged)?;
    let base = match merged {
        Some(m) if std::ptr::eq(top, &m.floor) => m,
        _ => parent,
    };
    let entry = |e: &EpochEntry| (e.n, e.ck);
    let known: BTreeSet<_> = parent
        .epochs
        .iter()
        .chain(merged.iter().flat_map(|m| m.epochs.iter()))
        .filter(|e| e.n >= t.floor.ep)
        .map(entry)
        .collect();
    let have: BTreeSet<_> = t.epochs.iter().map(entry).collect();
    let mut added = have.difference(&known);
    let one_new = if rotated {
        added.next().is_some_and(|e| e.0 == t.epoch) && added.next().is_none()
    } else {
        added.next().is_none()
    };
    if !known.is_subset(&have) || !one_new {
        return bad("epochs don't follow from the parents'");
    }

    // next
    let fresh = |n: &Next| n.ep == t.epoch && t.floor.cut.at_most(&n.cut);
    if commit.is_some_and(|c| t.next.as_ref() == Some(c)) {
        return bad("a commit can't leave the same checkpoint open");
    }
    let next_ok = match &t.next {
        Some(n) if fresh(n) => true,
        Some(n) => !rotated && commit.is_none() && base.next.as_ref() == Some(n),
        None => !rotated,
    };
    if !next_ok {
        return bad("next isn't new at its own epoch, carried or null");
    }

    // recovery generation
    let gen_up = parent.recovery.generation.checked_add(1) == Some(t.recovery.generation);
    if t.recovery.generation != parent.recovery.generation && !(gen_up && rotated) {
        return bad("recovery generation moved without a rotation");
    }

    // password signer and pwd
    let pw_of = |s: &SlotTable| {
        s.signers
            .iter()
            .find(|x| x.kind == SignerKind::Password)
            .cloned()
    };
    match (pw_of(parent), pw_of(t)) {
        (old, Some(new)) if rotated => {
            // a new vault secret makes a new key, so the same id or the same pub means nothing was replaced
            if old.is_some_and(|o| o.id == new.id || o.pub_key == new.pub_key) {
                return bad("a rotation keeps the old password signer");
            }
        }
        (_, None) if rotated => {}
        (a, b) if a == b && t.pwd == parent.pwd => {}
        (None, Some(_)) => {}
        _ => return bad("password signer or pwd changed outside a rotation"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkpoint::Ready;
    use crate::secret::Secret;
    use crate::slot::{Factor, FactorKind};
    use crate::table::tests::sample;
    use crate::table::{Device, Fido, Signer};
    use crate::tablesig::public_key;
    use crate::testutil::software_fido;
    use crate::vv::Vv;

    const VAULT: VaultId = [1; 16];
    const RP: &str = "tacit.example";

    // signer ID -> seed: 31, 32 and 37 are security-key credentials, 33 and 36 password signers, 34 and 35 printed keys
    fn seed(signer: u8) -> Secret<32> {
        Secret::new(
            [match signer {
                31 => 1,
                32 => 2,
                33 => 3,
                34 => 4,
                35 => 5,
                36 => 6,
                _ => 7,
            }; 32],
        )
    }

    fn signer(id: u8, kind: SignerKind, factor: Option<u8>) -> Signer {
        let fido = (kind == SignerKind::Fido).then(|| Fido {
            alg: -8,
            cred: vec![id],
            rp: RP.into(),
        });
        Signer {
            id: [id; 16],
            kind,
            pub_key: public_key(&seed(id)).to_vec(),
            factor: factor.map(|f| [f; 16]),
            fido,
        }
    }

    fn base() -> SlotTable {
        let mut t = sample();
        t.signers = vec![
            signer(31, SignerKind::Fido, Some(21)),
            signer(32, SignerKind::Fido, Some(22)),
            signer(33, SignerKind::Password, None),
            signer(34, SignerKind::RecoveryKey, Some(23)),
            signer(35, SignerKind::RecoveryKey, Some(24)),
        ];
        t.factors.push(Factor {
            id: [24; 16],
            kind: FactorKind::RecoveryKey,
            pub_key: [24; 32],
        });
        t
    }

    fn sigs(hash: &ObjectId, who: &[u8]) -> Vec<TableSig> {
        who.iter()
            .map(|&n| match n {
                31 | 32 | 37 => software_fido(&seed(n), [n; 16], RP, hash),
                _ => TableSig::sign(&seed(n), [n; 16], false, &VAULT, hash).unwrap(),
            })
            .collect()
    }

    fn child(of: &SlotTable) -> SlotTable {
        of.child(&VAULT).unwrap()
    }

    fn offer(chain: &mut Chain, t: &SlotTable, who: &[u8]) -> Result<Offer> {
        let bytes = t.to_bytes(&VAULT).unwrap();
        chain.offer(&bytes, &sigs(&name(&bytes), who))
    }

    fn chain() -> Chain {
        Chain::anchor(&VAULT, &base().to_bytes(&VAULT).unwrap()).unwrap()
    }

    fn with_device(mut t: SlotTable, n: u8) -> SlotTable {
        t.devices.push(Device {
            id: [n; 16],
            sign: [n; 32],
            slots: vec![],
            state: DeviceState::Active,
        });
        t
    }

    // epoch 3, a new password signer (36), next open at the new epoch
    fn rotation(of: &SlotTable) -> SlotTable {
        let mut t = child(of);
        t.epoch += 1;
        t.epochs.push(EpochEntry {
            n: t.epoch,
            ck: [[9; 32]; 4],
        });
        t.signers.retain(|s| s.kind != SignerKind::Password);
        t.signers.push(signer(36, SignerKind::Password, None));
        t.next = Some(Next {
            ep: t.epoch,
            cut: Vv::default(),
        });
        t
    }

    #[test]
    fn a_child_signed_by_the_rule_becomes_current() {
        let mut c = chain();
        let first = c.current_hash();
        let t = with_device(child(c.current()), 4);
        assert_eq!(
            offer(&mut c, &t, &[33, 31]),
            Ok(Offer::Accepted(Placement::Current))
        );
        assert_eq!(c.current(), &t);
        assert_ne!(c.current_hash(), first);
        // offered again it's known, and the old one is old
        assert_eq!(
            offer(&mut c, &t, &[]),
            Ok(Offer::Accepted(Placement::Current))
        );
        let bytes = base().to_bytes(&VAULT).unwrap();
        assert_eq!(c.offer(&bytes, &[]), Ok(Offer::Accepted(Placement::Old)));
    }

    #[test]
    fn a_table_waits_for_its_parent_and_then_goes_in() {
        let mut c = chain();
        let one = with_device(child(c.current()), 4);
        let two = with_device(child(&one), 5);
        assert_eq!(
            offer(&mut c, &two, &[33, 31]),
            Ok(Offer::Waiting(Wait::Parent(one.hash(&VAULT).unwrap())))
        );
        offer(&mut c, &one, &[33, 31]).unwrap();
        assert_eq!(
            offer(&mut c, &two, &[33, 31]),
            Ok(Offer::Accepted(Placement::Current))
        );
    }

    #[test]
    fn a_table_waits_until_the_rule_is_met() {
        let mut c = chain();
        let t = with_device(child(c.current()), 4);
        for short in [&[][..], &[33], &[31], &[33, 34], &[34, 35], &[31, 32]] {
            assert_eq!(
                offer(&mut c, &t, short),
                Ok(Offer::Waiting(Wait::NeedSigs)),
                "{short:?}"
            );
        }
        // path 1 and path 2 meet it too
        assert!(offer(&mut c, &t, &[33, 34, 35]).is_ok());
        let mut c = chain();
        assert_eq!(
            offer(&mut c, &t, &[31, 32, 34]),
            Ok(Offer::Accepted(Placement::Current))
        );
    }

    #[test]
    fn junk_next_to_the_right_signatures_doesnt_block_it() {
        let mut c = chain();
        let t = with_device(child(c.current()), 4);
        let bytes = t.to_bytes(&VAULT).unwrap();
        let hash = name(&bytes);
        let mut all = sigs(&hash, &[33, 31]);
        let mut bent = sigs(&hash, &[32]).remove(0);
        bent.sig[3] ^= 1;
        all.push(bent);
        all.extend(sigs(&[7; 32], &[34]));
        all.push(TableSig {
            signer: [99; 16],
            ..sigs(&hash, &[34]).remove(0)
        });
        assert_eq!(
            c.offer(&bytes, &all),
            Ok(Offer::Accepted(Placement::Current))
        );
    }

    #[test]
    fn what_a_table_may_change_is_checked_against_its_parent() {
        type Edit = fn(&mut SlotTable);
        let cases: Vec<(&str, &str, Edit)> = vec![
            ("ver skips one", "ver isn't the parent's plus one", |t| {
                t.ver += 1
            }),
            ("ver stays", "ver isn't the parent's plus one", |t| {
                t.ver -= 1
            }),
            (
                "a revoked device comes back",
                "a revoked device came back",
                |t| {
                    t.devices
                        .iter_mut()
                        .for_each(|d| d.state = DeviceState::Active)
                },
            ),
            ("retired shrinks", "retired shrank", |t| t.retired.clear()),
            (
                "floor changes without a commit",
                "floor changed outside a checkpoint commit",
                |t| t.floor.cut = Vv::new(vec![([1; 16], 1)]),
            ),
            ("epoch moves by two", "epoch moved by more than one", |t| {
                for n in [t.epoch + 1, t.epoch + 2] {
                    t.epochs.push(EpochEntry {
                        n,
                        ck: [[9; 32]; 4],
                    });
                }
                t.epoch += 2;
            }),
            (
                "epoch moves with no new ck",
                "epochs don't run from floor.ep to epoch",
                |t| t.epoch += 1,
            ),
            (
                "a rotation opens no next",
                "next isn't new at its own epoch, carried or null",
                |t| {
                    t.epoch += 1;
                    t.epochs.push(EpochEntry {
                        n: t.epoch,
                        ck: [[9; 32]; 4],
                    });
                },
            ),
            (
                "a next at an old epoch",
                "next isn't new at its own epoch, carried or null",
                |t| {
                    t.next = Some(Next {
                        ep: 1,
                        cut: Vv::default(),
                    })
                },
            ),
            (
                "recovery generation moves with no rotation",
                "recovery generation moved without a rotation",
                |t| t.recovery.generation += 1,
            ),
            (
                "recovery generation skips",
                "recovery generation moved without a rotation",
                |t| {
                    t.recovery.generation += 2;
                    t.epoch += 1;
                    t.epochs.push(EpochEntry {
                        n: t.epoch,
                        ck: [[9; 32]; 4],
                    });
                    t.next = Some(Next {
                        ep: t.epoch,
                        cut: Vv::default(),
                    });
                },
            ),
            (
                "the password signer is swapped with no rotation",
                "password signer or pwd changed outside a rotation",
                |t| {
                    t.signers.retain(|s| s.kind != SignerKind::Password);
                    t.signers.push(signer(36, SignerKind::Password, None));
                },
            ),
            (
                "pwd changes with no rotation",
                "password signer or pwd changed outside a rotation",
                |t| t.pwd.salt = [8; 16],
            ),
            (
                "a rotation keeps the old password signer",
                "a rotation keeps the old password signer",
                |t| {
                    t.epoch += 1;
                    t.epochs.push(EpochEntry {
                        n: t.epoch,
                        ck: [[9; 32]; 4],
                    });
                    t.next = Some(Next {
                        ep: t.epoch,
                        cut: Vv::default(),
                    });
                },
            ),
            ("a second root", "a second root table", |t| {
                t.ver = 1;
                t.parent = None;
            }),
        ];
        for (why, msg, edit) in cases {
            let mut c = chain();
            let mut t = child(c.current());
            edit(&mut t);
            assert_eq!(
                offer(&mut c, &t, &[33, 31, 32, 34, 35]),
                Err(Error::Malformed(msg)),
                "{why}"
            );
        }
    }

    #[test]
    fn a_new_signer_has_to_sign_its_own_table() {
        let mut c = chain();
        let mut t = child(c.current());
        t.signers.push(signer(37, SignerKind::Fido, Some(21)));
        assert_eq!(
            offer(&mut c, &t, &[33, 31]),
            Ok(Offer::Waiting(Wait::NeedSigs))
        );
        assert_eq!(
            offer(&mut c, &t, &[33, 31, 37]),
            Ok(Offer::Accepted(Placement::Current))
        );
    }

    #[test]
    fn a_rotation_is_signed_by_the_old_password_and_the_new_one_signs_too() {
        let mut c = chain();
        let t = rotation(c.current());
        assert_eq!(
            offer(&mut c, &t, &[33, 31]),
            Ok(Offer::Waiting(Wait::NeedSigs))
        );
        // the new signer alone doesn't meet the parent's rule
        assert_eq!(
            offer(&mut c, &t, &[36, 31]),
            Ok(Offer::Waiting(Wait::NeedSigs))
        );
        assert_eq!(
            offer(&mut c, &t, &[33, 31, 36]),
            Ok(Offer::Accepted(Placement::Current))
        );
        assert_eq!(c.current().epoch, 3);
    }

    fn revoking(of: &SlotTable) -> SlotTable {
        let mut t = child(of);
        t.devices[0].state = DeviceState::Revoked;
        t
    }

    #[test]
    fn a_fork_is_kept_apart_and_its_revocation_needs_a_security_key_now() {
        let mut c = chain();
        let anchor = c.current().clone();
        offer(&mut c, &rotation(&anchor), &[33, 31, 36]).unwrap();
        let d1 = anchor.devices[0].id;
        assert!(!c.is_revoked(&d1));

        // a sibling of the old table, signed by the old password and a security key, revoking device 1
        let fork = revoking(&anchor);
        assert_eq!(
            offer(&mut c, &fork, &[33, 31]),
            Ok(Offer::Accepted(Placement::Fork))
        );
        assert_eq!(c.forks(), vec![fork.hash(&VAULT).unwrap()]);
        assert_eq!(c.current().epoch, 3);
        assert!(c.revoked_early().contains(&d1));
        assert!(c.is_revoked(&d1));
    }

    #[test]
    fn photos_of_the_printed_keys_and_an_old_password_dont_revoke_early() {
        let mut c = chain();
        let anchor = c.current().clone();
        offer(&mut c, &rotation(&anchor), &[33, 31, 36]).unwrap();
        // valid against the old table (path 1: old password and two printed keys), nothing a security key signed
        let fork = revoking(&anchor);
        assert_eq!(
            offer(&mut c, &fork, &[33, 34, 35]),
            Ok(Offer::Accepted(Placement::Fork))
        );
        assert_eq!(c.forks().len(), 1);
        assert!(c.revoked_early().is_empty());
        assert!(!c.is_revoked(&anchor.devices[0].id));
    }

    #[test]
    fn a_resolution_takes_both_branches_and_keeps_every_revocation() {
        let mut c = chain();
        let anchor = c.current().clone();
        let rotated = rotation(&anchor);
        offer(&mut c, &rotated, &[33, 31, 36]).unwrap();
        let fork = revoking(&anchor);
        offer(&mut c, &fork, &[33, 31]).unwrap();

        let mut res = child(&rotated);
        res.merged = Some(fork.hash(&VAULT).unwrap());
        res.ver = rotated.ver.max(fork.ver) + 1;
        // the fork's revocation has to carry over (rule 7)
        assert!(offer(&mut c, &res, &[36, 31]).is_err());
        res.devices[0].state = DeviceState::Revoked;
        assert_eq!(
            offer(&mut c, &res, &[36, 31]),
            Ok(Offer::Accepted(Placement::Current))
        );
        assert!(c.forks().is_empty());
        assert!(c.is_revoked(&anchor.devices[0].id));
    }

    #[test]
    fn two_branches_that_rotated_need_a_resolution_that_rotates_again() {
        let mut c = chain();
        let anchor = c.current().clone();
        let rotated = rotation(&anchor);
        offer(&mut c, &rotated, &[33, 31, 36]).unwrap();
        let mut other = rotation(&anchor);
        other.epochs.last_mut().unwrap().ck = [[8; 32]; 4];
        assert_eq!(
            offer(&mut c, &other, &[33, 31, 36]),
            Ok(Offer::Accepted(Placement::Fork))
        );
        let mut res = child(&rotated);
        res.merged = Some(other.hash(&VAULT).unwrap());
        res.ver = rotated.ver.max(other.ver) + 1;
        assert_eq!(
            offer(&mut c, &res, &[36, 31]),
            Err(Error::Malformed(
                "the other branch is ahead or has other keys, so the resolution has to rotate"
            ))
        );
        // rotating again keeps both key sets at epoch 3 and adds a fresh 4
        let mut res = rotation(&rotated);
        res.merged = Some(other.hash(&VAULT).unwrap());
        res.ver = rotated.ver.max(other.ver) + 1;
        res.epochs.push(other.epochs.last().unwrap().clone());
        res.epochs.sort_by_key(|e| (e.n, e.ck));
        res.signers.retain(|s| s.kind != SignerKind::Password);
        res.signers.push(signer(38, SignerKind::Password, None));
        assert_eq!(
            offer(&mut c, &res, &[36, 31, 38]),
            Ok(Offer::Accepted(Placement::Current))
        );
    }

    #[test]
    fn a_resolution_toward_a_branch_that_lags_has_to_rotate() {
        let mut c = chain();
        let anchor = c.current().clone();
        let rotated = rotation(&anchor);
        offer(&mut c, &rotated, &[33, 31, 36]).unwrap();
        // the lagging branch at epoch 2, kept as a fork
        let lagging = with_device(child(&anchor), 4);
        assert_eq!(
            offer(&mut c, &lagging, &[33, 31]),
            Ok(Offer::Accepted(Placement::Fork))
        );
        let mut res = child(&lagging);
        res.merged = Some(rotated.hash(&VAULT).unwrap());
        res.ver = lagging.ver.max(rotated.ver) + 1;
        res.epoch = rotated.epoch;
        res.epochs = rotated.epochs.clone();
        assert_eq!(
            offer(&mut c, &res, &[33, 31]),
            Err(Error::Malformed(
                "the other branch is ahead or has other keys, so the resolution has to rotate"
            ))
        );
    }

    #[test]
    fn a_rotation_has_to_change_the_password_signers_key_too() {
        let mut c = chain();
        let mut t = rotation(c.current());
        // a new id over the old key
        let mut same_key = signer(36, SignerKind::Password, None);
        same_key.pub_key = signer(33, SignerKind::Password, None).pub_key;
        t.signers.retain(|s| s.kind != SignerKind::Password);
        t.signers.push(same_key);
        assert_eq!(
            offer(&mut c, &t, &[33, 31, 36]),
            Err(Error::Malformed("a rotation keeps the old password signer"))
        );
    }

    #[test]
    fn a_fork_offered_again_with_more_signatures_counts_them() {
        let mut c = chain();
        let anchor = c.current().clone();
        offer(&mut c, &rotation(&anchor), &[33, 31, 36]).unwrap();
        // old password and two printed keys is enough for the fork's parent, but not for the current rule's security key
        let fork = revoking(&anchor);
        offer(&mut c, &fork, &[33, 34, 35]).unwrap();
        assert!(c.revoked_early().is_empty());
        let bytes = fork.to_bytes(&VAULT).unwrap();
        assert_eq!(
            c.offer(&bytes, &sigs(&name(&bytes), &[31])),
            Ok(Offer::Accepted(Placement::Fork))
        );
        assert!(c.is_revoked(&anchor.devices[0].id));
    }

    #[test]
    fn another_vaults_or_malformed_bytes_are_rejected() {
        let mut c = chain();
        let t = with_device(child(c.current()), 4);
        let other = t.to_bytes(&[2; 16]).unwrap();
        assert!(c.offer(&other, &[]).is_err());
        assert!(c.offer(b"not a table", &[]).is_err());
        assert!(Chain::anchor(&VAULT, b"nope").is_err());
    }

    // a table that opens a checkpoint at its own epoch, without rotating
    fn opened(of: &SlotTable, cut: Vv) -> SlotTable {
        let mut t = child(of);
        t.next = Some(Next { ep: t.epoch, cut });
        t
    }

    // an honest commit of the checkpoint `of` has open: the chunks named, and every device revoked in `of` moved to retired
    fn commit_of(of: &SlotTable, live: Vec<ObjectId>) -> SlotTable {
        crate::checkpoint::commit(&VAULT, of, &Ready::as_opened_by(of, live), None).unwrap()
    }

    fn ack_of(t: &SlotTable, live: Vec<ObjectId>) -> Ack {
        Ack {
            next: t.next.as_ref().unwrap().hash().unwrap(),
            live,
        }
    }

    fn cut() -> Vv {
        Vv::new(vec![([1; 16], 4)])
    }

    #[test]
    fn a_commit_waits_for_this_devices_own_ack_and_then_goes_in() {
        let mut c = chain();
        let open = opened(c.current(), cut());
        offer(&mut c, &open, &[33, 31]).unwrap();
        let live = vec![[5; 32], [6; 32]];
        let commit = commit_of(&open, live.clone());
        assert_eq!(
            offer(&mut c, &commit, &[33, 31]),
            Ok(Offer::Waiting(Wait::Ack))
        );
        // an ack for another checkpoint, another live set, and a bit short
        let other = opened(c.current(), Vv::default());
        c.set_ack(Some(ack_of(&other, live.clone())));
        assert_eq!(
            offer(&mut c, &commit, &[33, 31]),
            Ok(Offer::Waiting(Wait::Ack))
        );
        c.set_ack(Some(ack_of(&open, vec![[5; 32], [7; 32]])));
        assert_eq!(
            offer(&mut c, &commit, &[33, 31]),
            Ok(Offer::Waiting(Wait::Ack))
        );
        c.set_ack(Some(ack_of(&open, vec![[5; 32]])));
        assert_eq!(
            offer(&mut c, &commit, &[33, 31]),
            Ok(Offer::Waiting(Wait::Ack))
        );
        // the right one, and the floor moved
        c.set_ack(Some(ack_of(&open, live)));
        assert_eq!(
            offer(&mut c, &commit, &[33, 31]),
            Ok(Offer::Accepted(Placement::Current))
        );
        assert_eq!(c.current().floor.ep, 2);
        assert_eq!(c.current().epochs.len(), 1);
        assert!(c.current().next.is_none());
    }

    #[test]
    fn a_commit_taken_once_stays_taken_after_a_later_ack() {
        let mut c = chain();
        let open = opened(c.current(), cut());
        offer(&mut c, &open, &[33, 31]).unwrap();
        c.set_ack(Some(ack_of(&open, vec![])));
        let commit = commit_of(&open, vec![]);
        assert_eq!(
            offer(&mut c, &commit, &[33, 31]),
            Ok(Offer::Accepted(Placement::Current))
        );
        let taken = c.taken();
        assert_eq!(taken.get(&commit.hash(&VAULT).unwrap()), Some(&commit.ver));

        // the device then acks a later checkpoint, and reads the chain again from its anchor
        let later = ack_of(&opened(&commit, Vv::new(vec![([1; 16], 9)])), vec![]);
        let again = |taken: Taken| {
            let mut c = chain();
            c.set_ack(Some(later.clone()));
            c.set_taken(taken);
            offer(&mut c, &open, &[33, 31]).unwrap();
            offer(&mut c, &commit, &[33, 31])
        };
        assert_eq!(again(Taken::new()), Ok(Offer::Waiting(Wait::Ack)));
        assert_eq!(
            again(taken.clone()),
            Ok(Offer::Accepted(Placement::Current))
        );

        // held back from one read, it stays on the list, even when the anchor moves up right then; once the anchor's ver
        // passes it, it goes
        let mut c = chain();
        c.set_taken(taken.clone());
        assert_eq!(c.taken(), taken);
        assert_eq!(c.taken_above(&c.current().hash(&VAULT).unwrap()), taken);
        offer(&mut c, &open, &[33, 31]).unwrap();
        c.set_ack(Some(ack_of(&open, vec![])));
        offer(&mut c, &commit, &[33, 31]).unwrap();
        assert_eq!(c.taken_above(&open.hash(&VAULT).unwrap()), taken);
        assert!(c.taken_above(&commit.hash(&VAULT).unwrap()).is_empty());

        // a list from before vers (ver 0): one not read again drops at the next trim, one read again gets its ver back
        let old: Taken = taken.keys().map(|h| (*h, 0)).collect();
        let mut fresh = chain();
        fresh.set_ack(Some(later.clone()));
        fresh.set_taken(old);
        assert!(
            fresh
                .taken_above(&fresh.current().hash(&VAULT).unwrap())
                .is_empty()
        );
        offer(&mut fresh, &open, &[33, 31]).unwrap();
        assert_eq!(
            offer(&mut fresh, &commit, &[33, 31]),
            Ok(Offer::Accepted(Placement::Current))
        );
        assert_eq!(fresh.taken(), taken);
    }

    #[test]
    fn a_commit_still_needs_the_rule_and_the_ack_is_no_substitute() {
        let mut c = chain();
        let open = opened(c.current(), cut());
        offer(&mut c, &open, &[33, 31]).unwrap();
        c.set_ack(Some(ack_of(&open, vec![])));
        let commit = commit_of(&open, vec![]);
        assert_eq!(
            offer(&mut c, &commit, &[33]),
            Ok(Offer::Waiting(Wait::NeedSigs))
        );
        assert_eq!(
            offer(&mut c, &commit, &[33, 31]),
            Ok(Offer::Accepted(Placement::Current))
        );
    }

    #[test]
    fn a_commit_has_to_be_the_open_checkpoints() {
        type Edit = fn(&mut SlotTable);
        let cases: Vec<(&str, &str, Edit)> = vec![
            (
                "a lower ep than the open one",
                "the floor isn't the open checkpoint",
                |t| {
                    t.floor.ep = 1;
                    t.epochs.insert(
                        0,
                        EpochEntry {
                            n: 1,
                            ck: [[1; 32]; 4],
                        },
                    );
                },
            ),
            ("another cut", "the floor isn't the open checkpoint", |t| {
                t.floor.cut = Vv::new(vec![([1; 16], 3)])
            }),
            (
                "the same checkpoint left open",
                "a commit can't leave the same checkpoint open",
                |t| {
                    t.next = Some(Next {
                        ep: 2,
                        cut: Vv::new(vec![([1; 16], 4)]),
                    })
                },
            ),
            (
                "an old epoch kept",
                "epochs don't run from floor.ep to epoch",
                |t| {
                    t.epochs.insert(
                        0,
                        EpochEntry {
                            n: 1,
                            ck: [[1; 32]; 4],
                        },
                    )
                },
            ),
        ];
        for (what, err, edit) in cases {
            let mut c = chain();
            let open = opened(c.current(), cut());
            offer(&mut c, &open, &[33, 31]).unwrap();
            c.set_ack(Some(ack_of(&open, vec![])));
            let mut commit = commit_of(&open, vec![]);
            edit(&mut commit);
            assert_eq!(
                offer(&mut c, &commit, &[33, 31]),
                Err(Error::Malformed(err)),
                "{what}"
            );
        }
        // nothing open at all
        let mut c = chain();
        let mut t = child(c.current());
        t.floor.cut = cut();
        assert_eq!(
            offer(&mut c, &t, &[33, 31]),
            Err(Error::Malformed(
                "floor changed outside a checkpoint commit"
            ))
        );
    }

    #[test]
    fn a_commit_can_rotate_and_then_has_to_open_a_new_checkpoint() {
        let live = vec![[5; 32]];
        let mut c = chain();
        let open = opened(c.current(), cut());
        offer(&mut c, &open, &[33, 31]).unwrap();
        c.set_ack(Some(ack_of(&open, live.clone())));
        let mut commit = commit_of(&open, live);
        commit.epoch += 1;
        commit.epochs.push(EpochEntry {
            n: commit.epoch,
            ck: [[9; 32]; 4],
        });
        commit.signers.retain(|s| s.kind != SignerKind::Password);
        commit.signers.push(signer(36, SignerKind::Password, None));
        // a rotation always opens a new next, so null is out
        assert_eq!(
            offer(&mut c, &commit, &[33, 31, 36]),
            Err(Error::Malformed(
                "next isn't new at its own epoch, carried or null"
            ))
        );
        commit.next = Some(Next {
            ep: commit.epoch,
            cut: cut(),
        });
        assert_eq!(
            offer(&mut c, &commit, &[33, 31, 36]),
            Ok(Offer::Accepted(Placement::Current))
        );
        assert_eq!(c.current().floor.ep, 2);
        assert_eq!(c.current().epochs.len(), 2);
    }

    #[test]
    fn a_commit_can_open_the_next_one_straight_away() {
        let mut c = chain();
        let open = opened(c.current(), cut());
        offer(&mut c, &open, &[33, 31]).unwrap();
        c.set_ack(Some(ack_of(&open, vec![])));
        let mut commit = commit_of(&open, vec![]);
        let later = Vv::new(vec![([1; 16], 9)]);
        commit.next = Some(Next {
            ep: 2,
            cut: later.clone(),
        });
        assert_eq!(
            offer(&mut c, &commit, &[33, 31]),
            Ok(Offer::Accepted(Placement::Current))
        );
        // a cut below the floor's is no checkpoint at all
        let mut c = chain();
        offer(&mut c, &open, &[33, 31]).unwrap();
        c.set_ack(Some(ack_of(&open, vec![])));
        let mut low = commit_of(&open, vec![]);
        low.next = Some(Next {
            ep: 2,
            cut: Vv::default(),
        });
        assert!(offer(&mut c, &low, &[33, 31]).is_err());
    }

    #[test]
    fn a_commit_retires_the_devices_revoked_when_it_was_opened_and_only_those() {
        // device 2 is revoked already, device 1 gets revoked in the table that opens the checkpoint
        let one = chain().current().devices[0].id;
        let two = chain().current().devices[1].id;
        let mut c = chain();
        let mut open = opened(c.current(), cut());
        open.devices[0].state = DeviceState::Revoked;
        offer(&mut c, &open, &[33, 31]).unwrap();
        c.set_ack(Some(ack_of(&open, vec![])));

        // left in devices, where a commit has to move it from
        let mut stays = commit_of(&open, vec![]);
        stays.retired.retain(|d| *d != one);
        stays.devices.push(open.devices[0].clone());
        assert_eq!(
            offer(&mut c, &stays, &[33, 31]),
            Err(Error::Malformed("retired isn't what the commit retires"))
        );
        // nothing retired at all
        let mut nothing = commit_of(&open, vec![]);
        nothing.retired = vec![[3; 16]];
        nothing.devices = open.devices.clone();
        assert_eq!(
            offer(&mut c, &nothing, &[33, 31]),
            Err(Error::Malformed("retired isn't what the commit retires"))
        );
        // the right one
        assert_eq!(
            offer(&mut c, &commit_of(&open, vec![]), &[33, 31]),
            Ok(Offer::Accepted(Placement::Current))
        );
        for d in [one, two] {
            assert!(c.is_revoked(&d));
            assert!(c.current().retired.contains(&d));
        }
        assert!(
            c.current()
                .devices
                .iter()
                .all(|d| d.id != one && d.id != two)
        );
    }

    #[test]
    fn a_device_revoked_after_the_checkpoint_opened_stays_until_the_next_one() {
        let one = chain().current().devices[0].id;
        let mut c = chain();
        let plain = opened(c.current(), cut());
        offer(&mut c, &plain, &[33, 31]).unwrap();
        let mut late = child(&plain);
        late.devices[0].state = DeviceState::Revoked;
        offer(&mut c, &late, &[33, 31]).unwrap();
        c.set_ack(Some(ack_of(&plain, vec![])));

        // the commit builds on `late` but retires what was revoked when `plain` opened it
        let mut right = commit_of(&plain, vec![]);
        right.parent = Some(late.hash(&VAULT).unwrap());
        right.ver = late.ver + 1;
        right.devices = late
            .devices
            .iter()
            .filter(|d| d.state != DeviceState::Revoked || d.id == one)
            .cloned()
            .collect();
        assert_eq!(
            offer(&mut c, &right, &[33, 31]),
            Ok(Offer::Accepted(Placement::Current))
        );
        assert!(
            c.current()
                .devices
                .iter()
                .any(|d| d.id == one && d.state == DeviceState::Revoked)
        );

        // retiring it too is more than the commit may
        let mut c = chain();
        offer(&mut c, &plain, &[33, 31]).unwrap();
        offer(&mut c, &late, &[33, 31]).unwrap();
        c.set_ack(Some(ack_of(&plain, vec![])));
        assert_eq!(
            offer(&mut c, &commit_of(&late, vec![]), &[33, 31]),
            Err(Error::Malformed("retired isn't what the commit retires"))
        );
    }

    #[test]
    fn the_builder_retires_what_the_chain_names_not_what_the_parent_has_revoked() {
        let one = chain().current().devices[0].id;
        let mut c = chain();
        let plain = opened(c.current(), cut());
        offer(&mut c, &plain, &[33, 31]).unwrap();
        let mut late = child(&plain);
        late.devices[0].state = DeviceState::Revoked;
        offer(&mut c, &late, &[33, 31]).unwrap();
        c.set_ack(Some(ack_of(&plain, vec![])));

        assert!(!c.retiring().unwrap().contains(&one));
        let ready = Ready {
            live: vec![],
            retire: c.retiring().unwrap(),
        };
        let t = crate::checkpoint::commit(&VAULT, &late, &ready, None).unwrap();
        assert_eq!(
            offer(&mut c, &t, &[33, 31]),
            Ok(Offer::Accepted(Placement::Current))
        );
        assert!(c.current().devices.iter().any(|d| d.id == one));
        assert_eq!(c.retiring(), None);
    }

    #[test]
    fn retired_doesnt_grow_outside_a_commit() {
        let mut c = chain();
        let mut t = child(c.current());
        t.devices[0].state = DeviceState::Revoked;
        let id = t.devices[0].id;
        t.devices.retain(|d| d.id != id);
        t.retired.push(id);
        assert_eq!(
            offer(&mut c, &t, &[33, 31]),
            Err(Error::Malformed("retired grew outside a commit"))
        );
    }

    // a device enrolled while a checkpoint was open anchors on a table that carries `next` but didn't open it
    #[test]
    fn a_device_that_never_held_the_opener_takes_any_retiring_within_what_was_revoked() {
        let mut open = with_device(opened(chain().current(), cut()), 9);
        open.devices[0].state = DeviceState::Revoked;
        let one = open.devices[0].id;
        let anchored = || Chain::anchor(&VAULT, &open.to_bytes(&VAULT).unwrap()).unwrap();
        // it can't tell which revoked devices the commit retires
        assert_eq!(anchored().retiring(), None);

        // retiring both revoked devices, or only the one that was revoked before the anchor
        let all = commit_of(&open, vec![]);
        let mut some = commit_of(&open, vec![]);
        some.devices.push(open.devices[0].clone());
        some.retired.retain(|d| *d != one);
        for commit in [&all, &some] {
            let mut c = anchored();
            c.set_ack(Some(ack_of(&open, vec![])));
            assert_eq!(
                offer(&mut c, commit, &[33, 31]),
                Ok(Offer::Accepted(Placement::Current))
            );
        }
        // but not a device that wasn't revoked at all
        let mut wrong = commit_of(&open, vec![]);
        let active = wrong
            .devices
            .iter()
            .find(|d| d.state == DeviceState::Active)
            .map(|d| d.id);
        wrong.retired.extend(active);
        wrong.devices.retain(|d| Some(d.id) != active);
        let mut c = anchored();
        c.set_ack(Some(ack_of(&open, vec![])));
        assert_eq!(
            offer(&mut c, &wrong, &[33, 31]),
            Err(Error::Malformed("retired isn't what the commit retires"))
        );
    }

    #[test]
    fn a_commit_doesnt_also_merge() {
        let mut c = chain();
        let anchor = c.current().clone();
        let open = opened(&anchor, cut());
        offer(&mut c, &open, &[33, 31]).unwrap();
        let side = with_device(child(&anchor), 4);
        offer(&mut c, &side, &[33, 31]).unwrap();
        c.set_ack(Some(ack_of(&open, vec![])));
        let mut commit = commit_of(&open, vec![]);
        commit.merged = Some(side.hash(&VAULT).unwrap());
        commit.ver = open.ver.max(side.ver) + 1;
        assert_eq!(
            offer(&mut c, &commit, &[33, 31]),
            Err(Error::Malformed("a commit doesn't also merge"))
        );
    }

    #[test]
    fn rule_8_holds_for_a_commit_on_a_fork_branch_too() {
        let mut c = chain();
        let anchor = c.current().clone();
        offer(&mut c, &rotation(&anchor), &[33, 31, 36]).unwrap();
        // a checkpoint opened on the old branch, so it sits as a fork
        let open = opened(&anchor, cut());
        assert_eq!(
            offer(&mut c, &open, &[33, 31]),
            Ok(Offer::Accepted(Placement::Fork))
        );
        let commit = commit_of(&open, vec![]);
        assert_eq!(
            offer(&mut c, &commit, &[33, 31]),
            Ok(Offer::Waiting(Wait::Ack))
        );
        c.set_ack(Some(ack_of(&open, vec![])));
        assert_eq!(
            offer(&mut c, &commit, &[33, 31]),
            Ok(Offer::Accepted(Placement::Fork))
        );
    }

    #[test]
    fn a_commit_goes_in_right_after_a_fork_was_resolved() {
        let mut c = chain();
        let anchor = c.current().clone();
        let open = opened(&anchor, cut());
        offer(&mut c, &open, &[33, 31]).unwrap();
        let side = with_device(child(&anchor), 4);
        assert_eq!(
            offer(&mut c, &side, &[33, 31]),
            Ok(Offer::Accepted(Placement::Fork))
        );
        // the resolution keeps the open checkpoint (the main branch's next) and takes the other branch's device
        let mut res = with_device(child(&open), 4);
        res.merged = Some(side.hash(&VAULT).unwrap());
        res.ver = open.ver.max(side.ver) + 1;
        assert_eq!(
            offer(&mut c, &res, &[33, 31]),
            Ok(Offer::Accepted(Placement::Current))
        );
        assert!(c.forks().is_empty());
        assert_eq!(c.current().next, open.next);
        c.set_ack(Some(ack_of(&res, vec![])));
        let commit = commit_of(&res, vec![]);
        assert_eq!(
            offer(&mut c, &commit, &[33, 31]),
            Ok(Offer::Accepted(Placement::Current))
        );
        assert_eq!(c.current().floor.ep, 2);
    }

    // two branches off one table, each opens a checkpoint that revokes the other's device (4 and 5) and commits it. the
    // device acked one next, then the other
    fn both_committed(cut_a: Vv, cut_b: Vv) -> (Chain, SlotTable, SlotTable) {
        let mut c = chain();
        let anchor = c.current().clone();
        let both = with_device(with_device(child(&anchor), 4), 5);
        offer(&mut c, &both, &[33, 31]).unwrap();
        let revoke = |t: &mut SlotTable, id: u8| {
            t.devices
                .iter_mut()
                .find(|d| d.id == [id; 16])
                .unwrap()
                .state = DeviceState::Revoked;
        };
        let mut open_a = opened(&both, cut_a);
        revoke(&mut open_a, 4);
        let mut open_b = opened(&both, cut_b);
        revoke(&mut open_b, 5);
        assert_eq!(
            offer(&mut c, &open_a, &[33, 31]),
            Ok(Offer::Accepted(Placement::Current))
        );
        assert_eq!(
            offer(&mut c, &open_b, &[33, 31]),
            Ok(Offer::Accepted(Placement::Fork))
        );
        let (commit_a, commit_b) = (commit_of(&open_a, vec![]), commit_of(&open_b, vec![]));
        // the device's one latest ack names one next: the other branch's commit waits
        c.set_ack(Some(ack_of(&open_a, vec![])));
        assert_eq!(
            offer(&mut c, &commit_a, &[33, 31]),
            Ok(Offer::Accepted(Placement::Current))
        );
        assert_eq!(
            offer(&mut c, &commit_b, &[33, 31]),
            Ok(Offer::Waiting(Wait::Ack))
        );
        // a later ack for the other branch, as if every device switched: both are committed now
        c.set_ack(Some(ack_of(&open_b, vec![])));
        assert_eq!(
            offer(&mut c, &commit_b, &[33, 31]),
            Ok(Offer::Accepted(Placement::Fork))
        );
        assert!(c.is_revoked(&[4; 16]) && c.is_revoked(&[5; 16]));
        (c, commit_a, commit_b)
    }

    // the resolution of the two commits above on `on`'s floor, with both devices retired
    fn resolving(on: &SlotTable, other: &SlotTable) -> SlotTable {
        let mut res = child(on);
        res.merged = Some(other.hash(&VAULT).unwrap());
        res.ver = on.ver.max(other.ver) + 1;
        res.devices.retain(|d| d.id != [4; 16] && d.id != [5; 16]);
        res.retired = on.retired.iter().chain(&other.retired).copied().collect();
        res.retired.sort();
        res.retired.dedup();
        res
    }

    #[test]
    fn a_resolution_of_two_commits_takes_the_higher_floor_and_never_the_lower() {
        let low = Vv::new(vec![([1; 16], 4)]);
        let high = Vv::new(vec![([1; 16], 5)]);
        let (mut c, commit_a, commit_b) = both_committed(low, high);
        // a's floor is the lower one
        let on_a = resolving(&commit_a, &commit_b);
        assert_eq!(
            offer(&mut c, &on_a, &[33, 31]),
            Err(Error::Malformed(
                "floor changed outside a checkpoint commit"
            ))
        );
        let on_b = resolving(&commit_b, &commit_a);
        assert_eq!(
            offer(&mut c, &on_b, &[33, 31]),
            Ok(Offer::Accepted(Placement::Current))
        );
        assert_eq!(c.current().floor, commit_b.floor);
        assert!(c.forks().is_empty());
    }

    #[test]
    fn two_commits_whose_cuts_contain_each_other_in_neither_direction_have_no_resolution() {
        let (mut c, commit_a, commit_b) =
            both_committed(Vv::new(vec![([1; 16], 4)]), Vv::new(vec![([2; 16], 3)]));
        for (on, other) in [(&commit_a, &commit_b), (&commit_b, &commit_a)] {
            assert_eq!(
                offer(&mut c, &resolving(on, other), &[33, 31]),
                Err(Error::Malformed(
                    "the branches committed floors that can't be ordered"
                ))
            );
        }
    }

    // the anchor, a checkpoint opened and committed, and two branches off the anchor from before it: one adds a device, one revokes device 1
    fn committed_with_two_old_forks() -> (Chain, SlotTable, SlotTable, SlotTable, SlotTable) {
        let mut c = chain();
        let anchor = c.current().clone();
        let open = opened(&anchor, cut());
        offer(&mut c, &open, &[33, 31]).unwrap();
        let side = with_device(child(&anchor), 4);
        let fork = revoking(&anchor);
        assert_eq!(
            offer(&mut c, &side, &[33, 31]),
            Ok(Offer::Accepted(Placement::Fork))
        );
        assert_eq!(
            offer(&mut c, &fork, &[33, 31]),
            Ok(Offer::Accepted(Placement::Fork))
        );
        c.set_ack(Some(ack_of(&open, vec![])));
        let commit = commit_of(&open, vec![]);
        offer(&mut c, &commit, &[33, 31]).unwrap();
        (c, anchor, side, fork, commit)
    }

    #[test]
    fn the_prune_point_is_the_newest_commit_every_device_has_reached() {
        let (c, anchor, _, _, commit) = committed_with_two_old_forks();
        let at = commit.hash(&VAULT).unwrap();
        let old = anchor.hash(&VAULT).unwrap();
        assert_eq!(c.prune_point(&[at, at]), Some(at));
        // one device still on the anchor, one on a table that isn't held, and nobody
        assert_eq!(c.prune_point(&[at, old]), None);
        assert_eq!(c.prune_point(&[at, [3; 32]]), None);
        assert_eq!(c.prune_point(&[]), None);
    }

    #[test]
    fn pruning_drops_the_old_tables_and_shows_the_branches_that_forked_before() {
        let (mut c, anchor, side, fork, commit) = committed_with_two_old_forks();
        let (at, d1) = (commit.hash(&VAULT).unwrap(), anchor.devices[0].id);
        assert_eq!(c.forks().len(), 2);
        assert!(c.revoked_early().contains(&d1));
        c.prune(at).unwrap();
        assert!(c.forks().is_empty());
        let shown = c.dropped();
        assert_eq!(shown.len(), 2);
        let revoking = shown
            .iter()
            .find(|d| d.hash == fork.hash(&VAULT).unwrap())
            .unwrap();
        assert!(revoking.applied && revoking.revoked.contains(&d1));
        let plain = shown
            .iter()
            .find(|d| d.hash == side.hash(&VAULT).unwrap())
            .unwrap();
        assert!(!plain.applied && plain.revoked.is_empty());
        assert_eq!(plain.parent, revoking.parent);
        // the revocation stays applied while the branch is shown, and goes when it is dismissed
        assert!(c.is_revoked(&d1));
        c.dismiss(&fork.hash(&VAULT).unwrap());
        assert!(!c.is_revoked(&d1));
        assert_eq!(c.dropped().len(), 1);
    }

    #[test]
    fn a_table_below_the_prune_point_is_dropped_not_waited_on() {
        let (mut c, anchor, _, _, commit) = committed_with_two_old_forks();
        c.prune(commit.hash(&VAULT).unwrap()).unwrap();
        // its parent is gone, so it would wait forever otherwise
        let late = with_device(child(&anchor), 5);
        assert_eq!(offer(&mut c, &late, &[33, 31]), Ok(Offer::Dropped));
        assert_eq!(offer(&mut c, &late, &[33, 31, 34]), Ok(Offer::Dropped));
        assert!(
            c.dropped()
                .iter()
                .any(|d| d.hash == late.hash(&VAULT).unwrap())
        );
        // above the point it still waits for its parent like before
        let mut above = child(&commit);
        above.parent = Some([4; 32]);
        assert_eq!(
            offer(&mut c, &above, &[33, 31]),
            Ok(Offer::Waiting(Wait::Parent([4; 32])))
        );
        // and the point doesn't move back
        let own = c.current_hash();
        assert!(c.prune([8; 32]).is_err());
        c.prune(own).unwrap();
        assert!(c.prune(commit.hash(&VAULT).unwrap()).is_ok());
    }

    #[test]
    fn old_table_bytes_are_every_table_but_the_current_one() {
        let mut c = chain();
        assert_eq!(c.old_table_bytes().unwrap(), 0);
        let first = c.current().clone();
        let next = with_device(child(&first), 4);
        offer(&mut c, &next, &[33, 31]).unwrap();
        let size = first.to_bytes(&VAULT).unwrap().len();
        assert_eq!(c.old_table_bytes().unwrap(), size);
    }

    #[test]
    fn a_commit_after_the_prune_point_still_has_to_retire_exactly_what_was_revoked() {
        let mut c = chain();
        let anchor = c.current().clone();
        let open = opened(&anchor, cut());
        offer(&mut c, &open, &[33, 31]).unwrap();
        c.set_ack(Some(ack_of(&open, vec![])));
        // a commit that opens the next checkpoint right away, and revokes a device in it
        let mut commit = commit_of(&open, vec![]);
        commit.next = Some(Next {
            ep: commit.epoch,
            cut: Vv::new(vec![([1; 16], 5)]),
        });
        commit.devices[0].state = DeviceState::Revoked;
        offer(&mut c, &commit, &[33, 31]).unwrap();
        let gone = child(&commit);
        offer(&mut c, &gone, &[33, 31]).unwrap();
        c.prune(commit.hash(&VAULT).unwrap()).unwrap();
        c.set_ack(Some(ack_of(&gone, vec![])));
        // the opener is gone with the old tables, but the point is where it stops
        let mut lazy = commit_of(&gone, vec![]);
        lazy.retired = gone.retired.clone();
        lazy.devices = gone.devices.clone();
        assert_eq!(
            offer(&mut c, &lazy, &[33, 31]),
            Err(Error::Malformed("retired isn't what the commit retires"))
        );
        let honest = commit_of(&gone, vec![]);
        assert_eq!(
            offer(&mut c, &honest, &[33, 31]),
            Ok(Offer::Accepted(Placement::Current))
        );
    }

    #[test]
    fn dropped_branches_that_revoke_nothing_stop_at_the_cap() {
        let (mut c, anchor, _, _, commit) = committed_with_two_old_forks();
        c.prune(commit.hash(&VAULT).unwrap()).unwrap();
        for n in 10..(10 + DROPPED_MAX as u8 + 5) {
            offer(&mut c, &with_device(child(&anchor), n), &[33, 31]).unwrap();
        }
        assert_eq!(c.dropped().len(), DROPPED_MAX);
        assert!(c.dropped_unshown() > 0);
        // one that revokes is still kept
        let mut more = with_device(child(&anchor), 7);
        more.devices.last_mut().unwrap().state = DeviceState::Revoked;
        offer(&mut c, &more, &[33, 31]).unwrap();
        assert!(
            c.dropped()
                .iter()
                .any(|d| d.hash == more.hash(&VAULT).unwrap())
        );
    }
}
