// merging what a device holds for one entry ID (vault-format-2.md "Merge"). a function of the set of values and
// tombstones, so the order they arrive in never matters
use std::collections::BTreeMap;

use crate::entry::{Entry, FieldValue};
use crate::manifest::Frozen;
use crate::vv::{DeviceId, Vv};

// a value and the device that signed the object carrying it
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Val {
    pub value: FieldValue,
    pub dev: DeviceId,
}

// what is left after rules 1 and 3, both lists sorted with nothing dominated and no repeats
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    vals: Vec<Val>,
    tombs: Vec<Vv>,
}

// rule 1: a value goes when another for the field has a greater vv, or the same vv at a higher ep (a re-seal).
// at the same ep two devices have re-sealed it, so the lower encoding stays. one device with two copies is a reused counter and keeps both
fn beats(w: &Val, v: &Val) -> bool {
    let (wd, vd) = (w.dev, v.dev);
    let (w, v) = (&w.value, &v.value);
    w.f == v.f
        && if v.vv == w.vv {
            w.ep > v.ep || (w.ep == v.ep && wd != vd && w < v)
        } else {
            v.vv.at_most(&w.vv)
        }
}

// the vvs nothing else in the list is strictly above. a vv can only be below one with a larger counter sum, so going down by
// sum each one is only compared with the maxima found so far (as many as there are concurrent devices), not with everything
fn maximal(mut vvs: Vec<&Vv>) -> Vec<&Vv> {
    let sum = |v: &Vv| v.pairs().map(|(_, n)| u128::from(n)).sum::<u128>();
    vvs.sort_by(|a, b| sum(b).cmp(&sum(a)).then(a.cmp(b)));
    vvs.dedup();
    let mut top: Vec<&Vv> = Vec::new();
    for v in vvs {
        if !top.iter().any(|t| v.at_most(t)) {
            top.push(v);
        }
    }
    top
}

fn reduce(mut vals: Vec<Val>, mut tombs: Vec<Vv>) -> State {
    vals.sort();
    // the same value from two devices is one value, the lowest dev stays
    vals.dedup_by(|b, a| a.value == b.value);
    tombs.sort();
    tombs.dedup();
    // rule 3: a tombstone covers every tombstone and value at or below it
    let mut tombs_kept: Vec<Vv> = maximal(tombs.iter().collect())
        .into_iter()
        .cloned()
        .collect();
    tombs_kept.sort();
    // rule 1 per field: only the vvs nothing is strictly above, and among values with one vv the ep and tie rules of `beats`
    let mut classes: BTreeMap<(&str, &Vv), Vec<&Val>> = BTreeMap::new();
    for v in &vals {
        classes
            .entry((&v.value.f, &v.value.vv))
            .or_default()
            .push(v);
    }
    let mut per_field: BTreeMap<&str, Vec<&Vv>> = BTreeMap::new();
    for (f, vv) in classes.keys() {
        per_field.entry(f).or_default().push(vv);
    }
    let tops: BTreeMap<&str, Vec<&Vv>> = per_field
        .into_iter()
        .map(|(f, vvs)| (f, maximal(vvs)))
        .collect();
    let vals_kept = vals
        .iter()
        .filter(|v| {
            let top = tops.get(v.value.f.as_str());
            let class = classes.get(&(v.value.f.as_str(), &v.value.vv));
            top.is_some_and(|t| t.contains(&&v.value.vv))
                && !tombs_kept.iter().any(|d| v.value.vv.at_most(d))
                && !class.is_some_and(|c| c.iter().any(|w| beats(w, v)))
        })
        .cloned()
        .collect();
    State {
        vals: vals_kept,
        tombs: tombs_kept,
    }
}

impl State {
    pub fn from_entries<'a>(entries: impl IntoIterator<Item = &'a Entry>) -> State {
        State::under(entries, None, None)
    }

    // `cut` keeps only what is at or below it (a checkpoint's manifest), `frozen` is rule 0 of the last commit
    pub fn under<'a>(
        entries: impl IntoIterator<Item = &'a Entry>,
        cut: Option<&Vv>,
        frozen: Option<&Frozen>,
    ) -> State {
        let below = |vv: &Vv| cut.is_none_or(|c| vv.at_most(c));
        let mut vals = Vec::new();
        let mut tombs = Vec::new();
        for e in entries {
            let kept = |v: &&FieldValue| {
                below(&v.vv) && frozen.is_none_or(|z| z.keeps_value(&e.id, &v.f, v.ep, &v.vv))
            };
            vals.extend(e.vals.iter().filter(kept).map(|v| Val {
                value: v.clone(),
                dev: e.dev,
            }));
            tombs.extend(
                e.del
                    .iter()
                    .filter(|d| below(d) && frozen.is_none_or(|z| z.keeps_del(&e.id, d)))
                    .cloned(),
            );
        }
        reduce(vals, tombs)
    }

    // only the tests join states, a vault merges its whole held set. not associative when one device's reused counter meets a third device's re-seal at the same ep (the same-ep tie in `beats` isn't transitive across devices)
    pub fn join(&self, other: &State) -> State {
        reduce(
            self.vals.iter().chain(&other.vals).cloned().collect(),
            self.tombs.iter().chain(&other.tombs).cloned().collect(),
        )
    }

    // rule 4: nothing left but tombstones
    pub fn is_deleted(&self) -> bool {
        self.vals.is_empty() && !self.tombs.is_empty()
    }

    // a tombstone and a value it doesn't cover: deleted on one side, edited on the other
    pub fn delete_vs_edit(&self) -> bool {
        !self.vals.is_empty() && !self.tombs.is_empty()
    }

    pub fn values(&self) -> &[Val] {
        &self.vals
    }

    pub fn tombstones(&self) -> &[Vv] {
        &self.tombs
    }

    // rule 2: fields with several concurrent values, which you resolve by writing one above all of them
    pub fn conflicts(&self) -> Vec<&str> {
        let mut per: BTreeMap<&str, usize> = BTreeMap::new();
        for v in &self.vals {
            *per.entry(&v.value.f).or_default() += 1;
        }
        per.into_iter()
            .filter(|(_, n)| *n > 1)
            .map(|(f, _)| f)
            .collect()
    }

    // equal vv and ep with a different ct, a counter that one device used twice (most likely a restore from backup)
    pub fn reused_counters(&self) -> Vec<(&str, &Vv, DeviceId)> {
        let mut out: Vec<(&str, &Vv, DeviceId)> = Vec::new();
        for (i, a) in self.vals.iter().enumerate() {
            // beats() leaves equal vv and ep side by side only for one device
            let twin = self.vals.iter().skip(i + 1).any(|b| {
                a.value.f == b.value.f && a.value.vv == b.value.vv && a.value.ep == b.value.ep
            });
            let key = (a.value.f.as_str(), &a.value.vv, a.dev);
            if twin && !out.contains(&key) {
                out.push(key);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aead::Sealed;
    use crate::keys::KeyKind;
    use crate::testutil::Fixed;
    use rand_core::Rng;

    fn vv(p: &[(u8, u64)]) -> Vv {
        Vv::new(p.iter().map(|(d, n)| ([*d; 16], *n)).collect())
    }

    fn value(f: &str, v: &[(u8, u64)], ep: u64, ct: u8) -> FieldValue {
        FieldValue {
            f: f.into(),
            k: KeyKind::Session,
            ep,
            vv: vv(v),
            ct: Sealed {
                n: [ct; 24],
                ct: vec![ct; 20],
                c: [ct; 32],
            },
        }
    }

    fn entry(dev: u8, vals: Vec<FieldValue>, del: Option<Vv>) -> Entry {
        Entry {
            id: [9; 16],
            dev: [dev; 16],
            n: 1,
            vals,
            del,
            sig: [0; 64],
        }
    }

    fn state(entries: &[Entry]) -> State {
        State::from_entries(entries)
    }

    fn cts(s: &State) -> Vec<u8> {
        s.values().iter().map(|v| v.value.ct.n[0]).collect()
    }

    #[test]
    fn a_greater_vv_drops_the_lower_one_whatever_arrives_first() {
        let old = entry(1, vec![value("a", &[(1, 1)], 1, 10)], None);
        let new = entry(1, vec![value("a", &[(1, 2)], 1, 11)], None);
        assert_eq!(cts(&state(&[old.clone(), new.clone()])), vec![11]);
        assert_eq!(cts(&state(&[new, old])), vec![11]);
    }

    #[test]
    fn equal_vv_keeps_the_higher_ep_and_a_reseal_is_not_a_conflict() {
        let a = entry(1, vec![value("a", &[(1, 1)], 1, 10)], None);
        let resealed = entry(2, vec![value("a", &[(1, 1)], 2, 11)], None);
        let s = state(&[a, resealed]);
        assert_eq!(cts(&s), vec![11]);
        assert!(s.conflicts().is_empty());
        assert!(s.reused_counters().is_empty());
    }

    // the quadratic version the sweep in `reduce` replaced, as the reference
    fn reduce_naive(mut vals: Vec<Val>, mut tombs: Vec<Vv>) -> State {
        vals.sort();
        // the same value from two devices is one value, the lowest dev stays
        vals.dedup_by(|b, a| a.value == b.value);
        tombs.sort();
        tombs.dedup();
        // rule 3: a tombstone covers every tombstone and value at or below it
        let tombs_kept: Vec<Vv> = tombs
            .iter()
            .filter(|d| !tombs.iter().any(|o| o != *d && d.at_most(o)))
            .cloned()
            .collect();
        let vals_kept = vals
            .iter()
            .filter(|v| {
                !tombs_kept.iter().any(|d| v.value.vv.at_most(d))
                    && !vals.iter().any(|w| beats(w, v))
            })
            .cloned()
            .collect();
        State {
            vals: vals_kept,
            tombs: tombs_kept,
        }
    }

    #[test]
    fn the_sweep_gives_what_comparing_everything_with_everything_gave() {
        let mut rng = Fixed(0xfeed_f00d);
        let mut below = |n: u64| rng.next_u64() % n;
        let (mut ties, mut reused) = (0, 0);
        for round in 0..3000 {
            let vals: Vec<Val> = (0..(1 + below(14)))
                .map(|_| {
                    let v = vv(&[(1, below(4)), (2, below(4)), (3, below(3))]);
                    let f = if below(2) == 0 { "a" } else { "b" };
                    let mut val = Val {
                        value: value(f, &[(1, 0)], 1 + below(3), below(4) as u8),
                        dev: [1 + below(3) as u8; 16],
                    };
                    val.value.vv = v;
                    val
                })
                .collect();
            let tombs: Vec<Vv> = (0..below(3))
                .map(|_| vv(&[(1, below(5)), (2, below(5)), (3, below(4))]))
                .collect();
            for (i, a) in vals.iter().enumerate() {
                for b in &vals[i + 1..] {
                    let same = a.value.f == b.value.f
                        && a.value.vv == b.value.vv
                        && a.value.ep == b.value.ep
                        && a.value.ct != b.value.ct;
                    ties += (same && a.dev != b.dev) as u32;
                    reused += (same && a.dev == b.dev) as u32;
                }
            }
            assert_eq!(
                reduce(vals.clone(), tombs.clone()),
                reduce_naive(vals, tombs),
                "round {round}"
            );
        }
        // the inputs have to reach the equal vv and ep cases, across devices and within one
        assert!(ties > 50 && reused > 50, "{ties} {reused}");
    }

    #[test]
    fn a_long_chain_of_writes_from_one_device_reduces_without_comparing_all_pairs() {
        // 40k values would be 1.6e9 comparisons pairwise
        let vals: Vec<Val> = (1..=40_000u64)
            .map(|n| Val {
                value: value("a", &[(1, n)], 1, 7),
                dev: [1; 16],
            })
            .collect();
        let s = reduce(vals, vec![]);
        assert_eq!(s.values().len(), 1);
        assert_eq!(s.values()[0].value.vv, vv(&[(1, 40_000)]));
    }

    #[test]
    fn two_devices_resealing_the_same_value_leave_one_whatever_arrives_first() {
        let orig = entry(1, vec![value("a", &[(1, 1)], 1, 10)], None);
        let by_two = entry(2, vec![value("a", &[(1, 1)], 2, 12)], None);
        let by_three = entry(3, vec![value("a", &[(1, 1)], 2, 11)], None);
        let es = [orig, by_two, by_three];
        for order in [[0, 1, 2], [2, 1, 0], [1, 0, 2]] {
            let got: Vec<Entry> = order.iter().map(|i| es[*i].clone()).collect();
            let s = state(&got);
            assert_eq!(cts(&s), vec![11]);
            assert!(s.conflicts().is_empty() && s.reused_counters().is_empty());
        }
    }

    #[test]
    fn one_device_with_two_copies_at_the_same_ep_is_still_a_reused_counter() {
        let one = entry(2, vec![value("a", &[(1, 1)], 2, 11)], None);
        let two = entry(2, vec![value("a", &[(1, 1)], 2, 12)], None);
        let s = state(&[one, two]);
        assert_eq!(s.reused_counters().len(), 1);
        assert_eq!(cts(&s).len(), 2);
    }

    #[test]
    fn concurrent_values_are_a_conflict_until_one_is_written_above_both() {
        let a = entry(1, vec![value("a", &[(1, 2)], 1, 10)], None);
        let b = entry(2, vec![value("a", &[(2, 2)], 1, 11)], None);
        let s = state(&[a.clone(), b.clone()]);
        assert_eq!(s.conflicts(), vec!["a"]);
        assert_eq!(cts(&s).len(), 2);
        let pick = entry(1, vec![value("a", &[(1, 3), (2, 2)], 1, 12)], None);
        assert_eq!(cts(&state(&[a, b, pick])), vec![12]);
    }

    #[test]
    fn fields_merge_apart() {
        let a = entry(
            1,
            vec![value("a", &[(1, 1)], 1, 10), value("b", &[(1, 1)], 1, 20)],
            None,
        );
        let b = entry(2, vec![value("b", &[(1, 1), (2, 1)], 1, 21)], None);
        let s = state(&[a, b]);
        assert_eq!(cts(&s), vec![10, 21]);
        assert!(s.conflicts().is_empty());
    }

    #[test]
    fn a_tombstone_removes_what_it_covers_and_the_entry_is_deleted() {
        let w = entry(
            1,
            vec![value("a", &[(1, 1)], 1, 10), value("b", &[(1, 2)], 1, 11)],
            None,
        );
        let del = entry(1, vec![], Some(vv(&[(1, 3)])));
        let s = state(&[w, del]);
        assert!(s.is_deleted());
        assert_eq!(s.tombstones(), [vv(&[(1, 3)])]);
    }

    #[test]
    fn a_value_the_tombstone_doesnt_cover_stays_and_is_shown_as_both() {
        let w = entry(2, vec![value("a", &[(2, 1)], 1, 10)], None);
        let del = entry(1, vec![], Some(vv(&[(1, 3)])));
        let s = state(&[w, del]);
        assert!(!s.is_deleted());
        assert!(s.delete_vs_edit());
        assert_eq!(cts(&s), vec![10]);
    }

    #[test]
    fn a_later_tombstone_replaces_an_earlier_one() {
        let d1 = entry(1, vec![], Some(vv(&[(1, 2)])));
        let d2 = entry(1, vec![], Some(vv(&[(1, 4)])));
        assert_eq!(state(&[d1, d2]).tombstones(), [vv(&[(1, 4)])]);
    }

    #[test]
    fn a_reused_counter_keeps_both_and_names_the_field() {
        let a = entry(1, vec![value("a", &[(1, 5)], 1, 10)], None);
        let b = entry(1, vec![value("a", &[(1, 5)], 1, 11)], None);
        let s = state(&[a, b]);
        assert_eq!(cts(&s).len(), 2);
        assert_eq!(s.reused_counters(), vec![("a", &vv(&[(1, 5)]), [1; 16])]);
    }

    #[test]
    fn the_same_value_from_two_devices_is_one_value() {
        let a = entry(1, vec![value("a", &[(1, 1)], 1, 10)], None);
        let b = entry(2, vec![value("a", &[(1, 1)], 1, 10)], None);
        assert_eq!(state(&[a, b]).values().len(), 1);
    }

    // random causal histories over 3 devices
    fn scenario(rng: &mut Fixed) -> Vec<Entry> {
        let mut counter = [0u64; 3];
        let mut written: Vec<FieldValue> = vec![];
        let mut out = vec![];
        let mut ct = 0u8;
        for _ in 0..(3 + rng.next_u64() % 8) {
            let d = (rng.next_u64() % 3) as usize;
            counter[d] += 1;
            let own = ([d as u8 + 1; 16], counter[d]);
            // the join of a random few things already written, plus this device's bumped counter
            let mut over = vec![own];
            for w in written.iter().filter(|_| rng.next_u64() % 2 == 0) {
                over.extend(w.vv.pairs());
            }
            ct = ct.wrapping_add(1);
            let field = if rng.next_u64() % 2 == 0 { "a" } else { "b" };
            match rng.next_u64() % 4 {
                0 | 1 => {
                    let v = FieldValue {
                        vv: Vv::new(over),
                        ..value(field, &[], 1, ct)
                    };
                    written.push(v.clone());
                    out.push(Entry {
                        dev: [d as u8 + 1; 16],
                        n: counter[d],
                        ..entry(1, vec![v], None)
                    });
                }
                2 => out.push(Entry {
                    dev: [d as u8 + 1; 16],
                    n: counter[d],
                    ..entry(1, vec![], Some(Vv::new(over)))
                }),
                _ => {
                    // a re-seal of something already written: its vv, a higher ep, by whoever
                    if let Some(w) = written
                        .get((rng.next_u64() as usize) % written.len().max(1))
                        .cloned()
                    {
                        let v = FieldValue {
                            ep: w.ep + 1,
                            ct: value("x", &[], 1, ct).ct,
                            ..w
                        };
                        out.push(Entry {
                            dev: [d as u8 + 1; 16],
                            n: counter[d],
                            ..entry(1, vec![v], None)
                        });
                    }
                }
            }
        }
        out
    }

    fn shuffled(rng: &mut Fixed, mut v: Vec<Entry>) -> Vec<Entry> {
        for i in (1..v.len()).rev() {
            v.swap(i, (rng.next_u64() as usize) % (i + 1));
        }
        v
    }

    #[test]
    fn merging_is_commutative_associative_and_idempotent_over_random_histories() {
        let mut rng = Fixed(0x9e37_79b9_7f4a_7c15);
        let (mut conflicts, mut deleted, mut mixed) = (0, 0, 0);
        for round in 0..400 {
            let all = scenario(&mut rng);
            let whole = state(&all);
            conflicts += usize::from(!whole.conflicts().is_empty());
            deleted += usize::from(whole.is_deleted());
            mixed += usize::from(whole.delete_vs_edit());
            // idempotent, and the same entries twice change nothing
            assert_eq!(whole.join(&whole), whole, "idempotent, round {round}");
            let twice: Vec<Entry> = all.iter().chain(&all).cloned().collect();
            assert_eq!(state(&twice), whole, "repeats, round {round}");
            // any arrival order
            assert_eq!(
                state(&shuffled(&mut rng, all.clone())),
                whole,
                "order, round {round}"
            );
            // any split into three overlapping parts, joined in any grouping
            let mut parts: [Vec<Entry>; 3] = Default::default();
            for e in &all {
                let mask = rng.next_u64() % 7 + 1;
                for (i, p) in parts.iter_mut().enumerate() {
                    if mask & (1 << i) != 0 {
                        p.push(e.clone());
                    }
                }
            }
            let [a, b, c] = parts.map(|p| state(&p));
            assert_eq!(a.join(&b), b.join(&a), "commutative, round {round}");
            assert_eq!(
                a.join(&b).join(&c),
                a.join(&b.join(&c)),
                "associative, round {round}"
            );
            assert_eq!(a.join(&b).join(&c), whole, "parts add up, round {round}");
        }
        // the histories have to reach the interesting cases or the laws prove little
        assert!(
            conflicts > 20 && deleted > 20 && mixed > 20,
            "{conflicts} {deleted} {mixed}"
        );
    }
}
