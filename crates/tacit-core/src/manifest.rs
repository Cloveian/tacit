// the manifest object and what goes in it (vault-format-2.md "Manifest and ack")
use std::collections::{BTreeMap, BTreeSet};

use ciborium::value::Value;

use crate::cbor;
use crate::entry::{Entry, EntryId};
use crate::error::{Error, Result};
use crate::merge::State;
use crate::object::{self, Fields, ObjectId, VaultId, name};
use crate::table::Floor;
use crate::vv::Vv;

const KIND: &str = "manifest";

// a chunk is filled until the next item wouldn't fit under this (todo, a guess)
pub const CHUNK_MAX: usize = 512 * 1024;

// Ord only so a set can look one up, the manifest's order is by encoding
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Item {
    Value { e: EntryId, f: String, vv: Vv },
    Del { e: EntryId, del: Vv },
}

impl Item {
    fn to_value(&self) -> Value {
        let pair = |k: &str, v: Value| (Value::Text(k.into()), v);
        match self {
            Item::Value { e, f, vv } => Value::Map(vec![
                pair("e", Value::Bytes(e.to_vec())),
                pair("f", Value::Text(f.clone())),
                pair("vv", vv.to_value()),
            ]),
            Item::Del { e, del } => Value::Map(vec![
                pair("e", Value::Bytes(e.to_vec())),
                pair("del", del.to_value()),
            ]),
        }
    }

    fn from_value(v: Value) -> Result<Item> {
        let mut f = Fields::new(v)?;
        let e = f.bytes("e")?;
        let item = match f.take("f") {
            Ok(Value::Text(field)) => Item::Value {
                e,
                f: field,
                vv: Vv::from_value(f.take("vv")?)?,
            },
            Ok(_) => return Err(Error::Malformed("item field name isn't text")),
            Err(_) => Item::Del {
                e,
                del: Vv::from_value(f.take("del")?)?,
            },
        };
        f.finish()?;
        Ok(item)
    }
}

// the merge of everything held with a vv or del at or below `cut`: the values left, and the tombstones a left value is concurrent with.
// sorted by encoding with no repeats, so equal sets give equal manifests
pub fn items<'a>(
    entries: impl IntoIterator<Item = &'a Entry>,
    cut: &Vv,
    frozen: Option<&Frozen>,
) -> Result<Vec<Item>> {
    let mut by_id: BTreeMap<EntryId, Vec<&Entry>> = BTreeMap::new();
    for e in entries {
        by_id.entry(e.id).or_default().push(e);
    }
    let mut out = Vec::new();
    for (e, es) in by_id {
        let state = State::under(es, Some(cut), frozen);
        for v in state.values() {
            out.push(Item::Value {
                e,
                f: v.value.f.clone(),
                vv: v.value.vv.clone(),
            });
        }
        for d in state.tombstones() {
            // a value above the tombstone has left it behind, only a concurrent one keeps it
            if state.values().iter().any(|v| !d.at_most(&v.value.vv)) {
                out.push(Item::Del { e, del: d.clone() });
            }
        }
    }
    let mut keyed = out
        .into_iter()
        .map(|i| Ok((cbor::encode(&i.to_value())?, i)))
        .collect::<Result<Vec<_>>>()?;
    keyed.sort_by(|a, b| a.0.cmp(&b.0));
    keyed.dedup_by(|b, a| a.0 == b.0);
    Ok(keyed.into_iter().map(|(_, i)| i).collect())
}

// bytes the header of a CBOR array with n items takes
fn array_header(n: usize) -> usize {
    match n {
        0..=23 => 1,
        24..=255 => 2,
        256..=65535 => 3,
        65536..=4294967295 => 5,
        _ => 9,
    }
}

// the manifest objects for these items, in order. a new chunk starts when the next item wouldn't fit under `limit`
pub fn chunks(vault: &VaultId, items: &[Item], limit: usize) -> Result<Vec<Vec<u8>>> {
    let empty =
        object::build(KIND, vault, vec![("items", Value::Array(vec![]))])?.len() - array_header(0);
    let finish = |cur: Vec<Value>| object::build(KIND, vault, vec![("items", Value::Array(cur))]);
    let mut out = Vec::new();
    let mut cur: Vec<Value> = Vec::new();
    let mut bytes = 0;
    for item in items {
        let v = item.to_value();
        let len = cbor::encode(&v)?.len();
        if !cur.is_empty() && empty + array_header(cur.len() + 1) + bytes + len > limit {
            out.push(finish(std::mem::take(&mut cur))?);
            bytes = 0;
        }
        cur.push(v);
        bytes += len;
    }
    if !cur.is_empty() {
        out.push(finish(cur)?);
    }
    Ok(out)
}

// what a device's ack lists. sorted like the table's `floor.live` it has to equal
pub fn live(chunks: &[Vec<u8>]) -> Vec<ObjectId> {
    let mut hashes: Vec<ObjectId> = chunks.iter().map(|c| name(c)).collect();
    hashes.sort();
    hashes
}

pub fn parse(bytes: &[u8], vault: &VaultId) -> Result<Vec<Item>> {
    let mut o = object::open(bytes, vault)?;
    if o.t != KIND {
        return Err(Error::Malformed("not a manifest"));
    }
    let items = o
        .fields
        .array("items")?
        .into_iter()
        .map(Item::from_value)
        .collect::<Result<Vec<_>>>()?;
    o.fields.finish()?;
    // an empty manifest is no chunks (`live: []`), an empty chunk would be a second way to say it
    if items.is_empty() {
        return Err(Error::Malformed("an empty manifest chunk"));
    }
    let keys = items
        .iter()
        .map(|i| cbor::encode(&i.to_value()))
        .collect::<Result<Vec<_>>>()?;
    if !object::ascending(&keys) {
        return Err(Error::Malformed("manifest items not sorted by encoding"));
    }
    Ok(items)
}

// merge rule 0: what the floor froze. below its cut only the manifest's items are kept
#[derive(Clone, Debug)]
pub struct Frozen {
    ep: u64,
    cut: Vv,
    items: BTreeSet<Item>,
}

impl Frozen {
    // chunks have to hash to the floor's live list
    pub fn build(floor: &Floor, vault: &VaultId, chunks: &[Vec<u8>]) -> Result<Frozen> {
        if live(chunks) != floor.live {
            return Err(Error::Malformed("manifest chunks aren't the floor's live"));
        }
        let mut items = BTreeSet::new();
        for c in chunks {
            items.extend(parse(c, vault)?);
        }
        Ok(Frozen {
            ep: floor.ep,
            cut: floor.cut.clone(),
            items,
        })
    }

    pub fn ep(&self) -> u64 {
        self.ep
    }

    pub fn cut(&self) -> &Vv {
        &self.cut
    }

    // a value below the cut stays only as a manifest item, and a value under the floor's epoch is out whatever its vv
    pub fn keeps_value(&self, e: &EntryId, f: &str, ep: u64, vv: &Vv) -> bool {
        ep >= self.ep
            && (!vv.at_most(&self.cut)
                || self.items.contains(&Item::Value {
                    e: *e,
                    f: f.into(),
                    vv: vv.clone(),
                }))
    }

    pub fn keeps_del(&self, e: &EntryId, del: &Vv) -> bool {
        !del.at_most(&self.cut)
            || self.items.contains(&Item::Del {
                e: *e,
                del: del.clone(),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aead::Sealed;
    use crate::entry::FieldValue;
    use crate::keys::KeyKind;
    use crate::testutil::hex;
    use crate::vv::DeviceId;

    const VAULT: VaultId = [1; 16];
    const A: DeviceId = [3; 16];
    const B: DeviceId = [4; 16];

    fn vv(p: &[(DeviceId, u64)]) -> Vv {
        Vv::new(p.to_vec())
    }

    fn val(f: &str, v: Vv) -> FieldValue {
        FieldValue {
            f: f.into(),
            k: KeyKind::Index,
            ep: 1,
            vv: v,
            ct: Sealed {
                n: [1; 24],
                ct: vec![2; 20],
                c: [3; 32],
            },
        }
    }

    fn entry(id: u8, dev: DeviceId, vals: Vec<FieldValue>, del: Option<Vv>) -> Entry {
        Entry {
            id: [id; 16],
            dev,
            n: 1,
            vals,
            del,
            sig: [0; 64],
        }
    }

    // expected from /tmp/vectors' python: cmap for the items and the frame, sorted by encoding, sha256
    #[test]
    fn matches_the_independent_one() {
        let items = vec![
            Item::Value {
                e: [2; 16],
                f: "password".into(),
                vv: vv(&[(A, 5)]),
            },
            Item::Del {
                e: [9; 16],
                del: vv(&[(A, 4)]),
            },
        ];
        // sorted by encoding puts the smaller map (the tombstone) first
        let mut sorted = items.clone();
        sorted.reverse();
        let chunks = chunks(&VAULT, &sorted, CHUNK_MAX).unwrap();
        assert_eq!(chunks.len(), 1);
        assert_eq!(
            hex(&chunks[0]),
            "a46174686d616e6966657374617601656974656d7382a2616550090909090909090909090909090909096364656c8182500303030303030303030303030303030304a36165500202020202020202020202020202020261666870617373776f72646276768182500303030303030303030303030303030305657661756c745001010101010101010101010101010101"
        );
        assert_eq!(
            hex(&live(&chunks)[0]),
            "28f3c07fecc7112a3dcab1629ef5561d6065dafe7220efa734c0f68260f04fc3"
        );
        assert_eq!(parse(&chunks[0], &VAULT).unwrap(), sorted);
    }

    #[test]
    fn values_left_after_the_merge_are_the_items_and_nothing_above_the_cut_is() {
        let cut = vv(&[(A, 5)]);
        let es = vec![
            entry(
                1,
                A,
                vec![val("title", vv(&[(A, 1)])), val("pw", vv(&[(A, 2)]))],
                None,
            ),
            // replaces title
            entry(1, A, vec![val("title", vv(&[(A, 3)]))], None),
            // above the cut
            entry(1, A, vec![val("notes", vv(&[(A, 6)]))], None),
        ];
        let got = items(&es, &cut, None).unwrap();
        let fields: Vec<_> = got
            .iter()
            .map(|i| match i {
                Item::Value { f, vv, .. } => (f.as_str(), vv.clone()),
                Item::Del { .. } => ("del", Vv::default()),
            })
            .collect();
        assert_eq!(fields.len(), 2);
        assert!(fields.contains(&("title", vv(&[(A, 3)]))));
        assert!(fields.contains(&("pw", vv(&[(A, 2)]))));
    }

    #[test]
    fn a_deleted_entry_leaves_nothing_but_a_concurrent_value_keeps_the_tombstone() {
        let cut = vv(&[(A, 5), (B, 5)]);
        let deleted = vec![
            entry(1, A, vec![val("title", vv(&[(A, 1)]))], None),
            entry(1, A, vec![], Some(vv(&[(A, 2)]))),
        ];
        assert!(items(&deleted, &cut, None).unwrap().is_empty());

        let mut edited_elsewhere = deleted.clone();
        edited_elsewhere.push(entry(1, B, vec![val("title", vv(&[(B, 1)]))], None));
        let got = items(&edited_elsewhere, &cut, None).unwrap();
        assert_eq!(got.len(), 2);
        assert!(
            got.iter()
                .any(|i| matches!(i, Item::Del { del, .. } if *del == vv(&[(A, 2)])))
        );

        // written after the delete, so above it: the tombstone is behind it and isn't an item
        let mut rewritten = deleted;
        rewritten.push(entry(1, A, vec![val("title", vv(&[(A, 3)]))], None));
        let got = items(&rewritten, &cut, None).unwrap();
        assert_eq!(got.len(), 1);
        assert!(matches!(got[0], Item::Value { .. }));
    }

    fn floor_of(items: &[Item], cut: Vv, ep: u64) -> (Floor, Vec<Vec<u8>>) {
        let cs = chunks(&VAULT, items, CHUNK_MAX).unwrap();
        let floor = Floor {
            ep,
            cut,
            live: live(&cs),
        };
        (floor, cs)
    }

    #[test]
    fn below_the_cut_only_manifest_items_survive_and_above_it_nothing_changes() {
        let cut = vv(&[(A, 5), (B, 5)]);
        let old = entry(1, A, vec![val("title", vv(&[(A, 2)]))], None);
        let straggler = entry(1, B, vec![val("pw", vv(&[(A, 1), (B, 1)]))], None);
        let above = entry(1, A, vec![val("notes", vv(&[(A, 9)]))], None);
        let es = [old, straggler, above];
        // the manifest only has the title
        let kept = items(&es[..1], &cut, None).unwrap();
        let (floor, cs) = floor_of(&kept, cut, 1);
        let z = Frozen::build(&floor, &VAULT, &cs).unwrap();
        let s = State::under(&es, None, Some(&z));
        let fields: Vec<_> = s.values().iter().map(|v| v.value.f.as_str()).collect();
        assert_eq!(fields, vec!["notes", "title"]);
    }

    #[test]
    fn a_value_under_the_floor_epoch_is_out_and_other_chunks_than_the_floors_are_refused() {
        let cut = vv(&[(A, 5)]);
        let e = entry(1, A, vec![val("title", vv(&[(A, 9)]))], None);
        let (floor, cs) = floor_of(&[], cut.clone(), 2);
        let z = Frozen::build(&floor, &VAULT, &cs).unwrap();
        // val() is at ep 1
        assert!(State::under(&[e], None, Some(&z)).values().is_empty());
        let other = chunks(&VAULT, &kept_title(), CHUNK_MAX).unwrap();
        assert!(Frozen::build(&floor, &VAULT, &other).is_err());
    }

    fn kept_title() -> Vec<Item> {
        vec![Item::Value {
            e: [1; 16],
            f: "title".into(),
            vv: vv(&[(A, 2)]),
        }]
    }

    #[test]
    fn the_same_set_in_any_order_gives_the_same_chunks() {
        let cut = vv(&[(A, 100)]);
        let mut es: Vec<Entry> = (0..30u8)
            .map(|i| entry(i, A, vec![val("title", vv(&[(A, u64::from(i) + 1)]))], None))
            .collect();
        let one = chunks(&VAULT, &items(&es, &cut, None).unwrap(), 400).unwrap();
        es.reverse();
        let two = chunks(&VAULT, &items(&es, &cut, None).unwrap(), 400).unwrap();
        assert_eq!(one, two);
        assert!(one.len() > 3);
    }

    #[test]
    fn a_chunk_fits_its_limit_and_the_chunks_add_up_to_the_items() {
        let cut = vv(&[(A, 1000)]);
        let es: Vec<Entry> = (0..200u8)
            .map(|i| entry(i, A, vec![val("title", vv(&[(A, u64::from(i) + 1)]))], None))
            .collect();
        let all = items(&es, &cut, None).unwrap();
        for limit in [300, 700, 4096] {
            let cs = chunks(&VAULT, &all, limit).unwrap();
            assert!(cs.iter().all(|c| c.len() <= limit), "limit {limit}");
            let back: Vec<Item> = cs.iter().flat_map(|c| parse(c, &VAULT).unwrap()).collect();
            assert_eq!(back, all);
            // greedy: no chunk could have taken the first item of the next
            for pair in cs.windows(2) {
                let mut more = parse(&pair[0], &VAULT).unwrap();
                more.push(parse(&pair[1], &VAULT).unwrap().remove(0));
                assert!(
                    chunks(&VAULT, &more, limit).unwrap().len() > 1,
                    "limit {limit}"
                );
            }
            assert_eq!(live(&cs).len(), cs.len());
        }
        assert!(chunks(&VAULT, &[], CHUNK_MAX).unwrap().is_empty());
    }

    #[test]
    fn a_manifest_out_of_order_repeating_or_empty_is_rejected() {
        let a = Item::Del {
            e: [1; 16],
            del: vv(&[(A, 1)]),
        };
        let b = Item::Del {
            e: [2; 16],
            del: vv(&[(A, 1)]),
        };
        let build = |items: &[&Item]| {
            object::build(
                KIND,
                &VAULT,
                vec![(
                    "items",
                    Value::Array(items.iter().map(|i| i.to_value()).collect()),
                )],
            )
            .unwrap()
        };
        assert!(parse(&build(&[&a, &b]), &VAULT).is_ok());
        assert!(parse(&build(&[&b, &a]), &VAULT).is_err());
        assert!(parse(&build(&[&a, &a]), &VAULT).is_err());
        assert!(parse(&build(&[]), &[9; 16]).is_err());
        assert_eq!(
            parse(&build(&[]), &VAULT),
            Err(Error::Malformed("an empty manifest chunk"))
        );
    }
}
