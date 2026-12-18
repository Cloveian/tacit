// a device's view of the slot tables: acceptance (vault-format-2.md "Accepting a table"), forks, and early revocations
use std::collections::{BTreeMap, BTreeSet};

use crate::error::{Error, Result};
use crate::object::{ObjectId, VaultId, name};
use crate::rule::{tally, verified};
use crate::table::{DeviceState, EpochEntry, Next, SignerKind, SlotTable};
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
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Offer {
    Accepted(Placement),
    Waiting(Wait),
}

pub struct Chain {
    vault: VaultId,
    // every held table except the current one
    others: BTreeMap<ObjectId, Held>,
    current: ObjectId,
    head: Held,
    // revoked_early, kept up to date by offer since is_revoked asks a lot
    early: BTreeSet<DeviceId>,
}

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
        })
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
        let t = SlotTable::from_bytes(bytes, &self.vault)?;

        // rule 3
        let Some(parent_hash) = t.parent else {
            return Err(Error::Malformed("a second root table"));
        };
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
        check_transition(parent, merged, &t)?;
        check_revocations(parent, merged, &t)?;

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
            .flat_map(|(h, held)| self.early_of(h, held))
            .collect();
    }

    pub fn is_revoked(&self, id: &DeviceId) -> bool {
        revoked_ids(self.current()).any(|d| d == *id)
            || self.current().retired.contains(id)
            || self.early.contains(id)
    }
}

fn revoked_ids(t: &SlotTable) -> impl Iterator<Item = DeviceId> + '_ {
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

// rule 7. a device in retired counts as kept: nothing checks it was a commit that retired it yet (rule 8, M9)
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
fn check_transition(parent: &SlotTable, merged: Option<&SlotTable>, t: &SlotTable) -> Result<()> {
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
    // the floor: the parent's, or the other branch's when it is higher (a commit is chekpoint code)
    let base = match merged {
        Some(m) if m.floor.ep > parent.floor.ep => m,
        _ => parent,
    };
    if t.floor != base.floor {
        return bad("floor changed outside a checkpoint commit");
    }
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
    let next_ok = match &t.next {
        Some(n) if fresh(n) => true,
        Some(n) => !rotated && base.next.as_ref() == Some(n),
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
        let mut t = of.clone();
        t.ver += 1;
        t.parent = Some(of.hash(&VAULT).unwrap());
        t.merged = None;
        t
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
}
