// slot table chain of the test vectors: creation, enrolment, a rotation that revokes it, its commit, a new checkpoint and a second one forked beside it
// fixed seeds, TACIT_WRITE_VECTORS=1 rewrites docs/spec/vectors/chain
use std::fmt::Write as _;

use crate::admin::sign_with_secrets;
use crate::argon2;
use crate::checkpoint;
use crate::enroll::{EnrollIn, enroll};
use crate::hpke::PrivateKey;
use crate::keys::KeyKind;
use crate::object::{VaultId, name};
use crate::open::{Keys, copy_keys};
use crate::rotate::{RotateIn, rotate};
use crate::secret::Secret;
use crate::setup::{SetupIn, setup};
use crate::table::SlotTable;
use crate::tablesig::{TableSig, public_key};
use crate::testutil::{Fixed, hex};
use crate::vv::{DeviceId, Vv};

const VAULT: VaultId = [0x51; 16];
const A: DeviceId = [0xa1; 16];
const B: DeviceId = [0xb2; 16];
const PASSWORD: &[u8] = b"correct horse battery staple";

// path under the vector directory -> bytes
type Files = Vec<(String, Vec<u8>)>;

struct Built {
    // the five tables, in order, with the signatures each one carries
    tables: Vec<(SlotTable, Vec<TableSig>)>,
    // a second checkpoint on table 4, besdie table 5
    fork: (SlotTable, Vec<TableSig>),
}

fn keys_of(k: impl Fn(KeyKind) -> [u8; 32], ep: u64) -> Keys {
    KeyKind::ALL
        .into_iter()
        .map(|kind| ((ep, kind), Secret::new(k(kind))))
        .collect()
}

fn build_chain() -> Built {
    let mut rng = Fixed(0xc0de);
    let (_, slot_a) = PrivateKey::generate(&mut rng);
    let (_, slot_b) = PrivateKey::generate(&mut rng);
    let s = setup(
        &SetupIn {
            vault: VAULT,
            device: A,
            device_sign: public_key(&Secret::new([0xa1; 32])),
            device_slot: slot_a,
            password: PASSWORD,
            retyped: PASSWORD,
            argon: argon2::FLOOR,
        },
        &mut rng,
    )
    .unwrap();
    let keys1 = keys_of(|k| *s.keys.get(k).expose(), 1);
    let sign = |parent: &SlotTable, keys: &Keys, t: &SlotTable| {
        sign_with_secrets(
            &VAULT,
            parent,
            keys,
            PASSWORD,
            &s.printed,
            &t.hash(&VAULT).unwrap(),
        )
        .unwrap()
    };

    let t1 = s.table.clone();
    let t2 = enroll(
        &EnrollIn {
            vault: VAULT,
            parent: &t1,
            device: B,
            device_sign: public_key(&Secret::new([0xb2; 32])),
            device_slot: slot_b,
            keys: &keys1,
        },
        &mut rng,
    )
    .unwrap()
    .table;
    let sigs2 = sign(&t1, &keys1, &t2);

    let rot = rotate(
        &RotateIn {
            vault: VAULT,
            parent: &t2,
            revoke: &[B],
            password: PASSWORD,
            cut: Vv::new(vec![(A, 1)]),
            resplit: None,
            commit: None,
        },
        &mut rng,
    )
    .unwrap();
    let mut sigs3 = sign(&t2, &keys1, &rot.table);
    sigs3.push(rot.signer_sig.clone());
    let keys2 = copy_keys(&rot.keys);
    let t3 = rot.table;

    // the rotation opened a checkpoint already, so the next table is its commit: floor at the new epoch, the revoked device retired
    let t4 = checkpoint::commit(&VAULT, &t3, vec![], None).unwrap();
    let sigs4 = sign(&t3, &keys2, &t4);

    // and one more checkpoint opened on top of it
    let t5 = checkpoint::open(&VAULT, &t4, &Vv::new(vec![(A, 2)])).unwrap();
    let sigs5 = sign(&t4, &keys2, &t5);
    let t5b = checkpoint::open(&VAULT, &t4, &Vv::new(vec![(A, 3)])).unwrap();
    let sigs5b = sign(&t4, &keys2, &t5b);

    Built {
        tables: vec![
            (t1, vec![]),
            (t2, sigs2),
            (t3, sigs3),
            (t4, sigs4),
            (t5, sigs5),
        ],
        fork: (t5b, sigs5b),
    }
}

fn build() -> Files {
    let b = build_chain();
    let mut files: Files = Vec::new();
    let mut order = Vec::new();
    for (t, sigs) in b.tables.iter().chain([&b.fork]) {
        let bytes = t.to_bytes(&VAULT).unwrap();
        let h = hex(&name(&bytes));
        for s in sigs {
            let sb = s.to_bytes(&VAULT).unwrap();
            files.push((format!("sigs/{h}/{}", hex(&name(&sb))), sb));
        }
        files.push((format!("tables/{h}"), bytes));
        order.push(h);
    }
    let mut ex = String::new();
    writeln!(ex, "vault {}", hex(&VAULT)).unwrap();
    let fork = order.pop().unwrap();
    writeln!(ex, "chain {}", order.join(" ")).unwrap();
    writeln!(ex, "fork {fork}").unwrap();
    writeln!(ex, "revoked {}", hex(&B)).unwrap();
    files.push(("expect.txt".into(), ex.into_bytes()));
    files.sort();
    files
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use crate::chain::{Chain, Offer, Placement};
    use crate::summary::Ack;
    use std::path::{Path, PathBuf};

    fn dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/spec/vectors/chain")
    }

    #[test]
    fn the_files_in_the_chain_directory_are_what_this_builds() {
        crate::testutil::sync_vector_dir(&dir(), &build());
    }

    #[test]
    fn a_chain_takes_every_table_in_order_and_the_commit_needs_the_ack() {
        let b = build_chain();
        let first = b.tables[0].0.to_bytes(&VAULT).unwrap();
        let mut chain = Chain::anchor(&VAULT, &first).unwrap();
        let offer = |chain: &mut Chain, i: usize| {
            let (t, sigs) = &b.tables[i];
            chain.offer(&t.to_bytes(&VAULT).unwrap(), sigs).unwrap()
        };
        assert_eq!(offer(&mut chain, 1), Offer::Accepted(Placement::Current));
        assert_eq!(offer(&mut chain, 2), Offer::Accepted(Placement::Current));
        // the commit waits for this device's ack of the checkpoint the rotation opened, then goes in
        assert!(matches!(offer(&mut chain, 3), Offer::Waiting(_)));
        let next = b.tables[2].0.next.clone().unwrap();
        chain.set_ack(Some(Ack {
            next: next.hash().unwrap(),
            live: vec![],
        }));
        assert_eq!(offer(&mut chain, 3), Offer::Accepted(Placement::Current));
        assert_eq!(offer(&mut chain, 4), Offer::Accepted(Placement::Current));
        assert!(chain.is_revoked(&B));
        assert_eq!(chain.current().retired, vec![B]);
    }

    #[test]
    fn the_tables_in_any_order_end_at_the_same_current_and_a_missing_signature_holds_one_back() {
        let b = build_chain();
        let first = b.tables[0].0.to_bytes(&VAULT).unwrap();
        let last = b.tables[4].0.hash(&VAULT).unwrap();
        let next = b.tables[2].0.next.clone().unwrap();
        let ack = Ack {
            next: next.hash().unwrap(),
            live: vec![],
        };
        // newest first, 5 passes
        let mut chain = Chain::anchor(&VAULT, &first).unwrap();
        chain.set_ack(Some(ack.clone()));
        for _ in 0..5 {
            for (t, sigs) in b.tables[1..].iter().rev() {
                chain.offer(&t.to_bytes(&VAULT).unwrap(), sigs).unwrap();
            }
        }
        assert_eq!(chain.current().hash(&VAULT).unwrap(), last);

        // table 3 missing a signature stays out, and so does everything after it
        let mut chain = Chain::anchor(&VAULT, &first).unwrap();
        chain.set_ack(Some(ack));
        for (n, (t, sigs)) in b.tables.iter().enumerate().skip(1) {
            let sigs = if n == 2 { &sigs[1..] } else { sigs };
            chain.offer(&t.to_bytes(&VAULT).unwrap(), sigs).unwrap();
        }
        assert_eq!(
            chain.current().hash(&VAULT).unwrap(),
            b.tables[1].0.hash(&VAULT).unwrap()
        );
    }

    #[test]
    fn the_second_checkpoint_on_table_4_is_kept_as_a_fork() {
        let b = build_chain();
        let first = b.tables[0].0.to_bytes(&VAULT).unwrap();
        let next = b.tables[2].0.next.clone().unwrap();
        let mut chain = Chain::anchor(&VAULT, &first).unwrap();
        chain.set_ack(Some(Ack {
            next: next.hash().unwrap(),
            live: vec![],
        }));
        for (t, sigs) in &b.tables[1..] {
            chain.offer(&t.to_bytes(&VAULT).unwrap(), sigs).unwrap();
        }
        let (fork, sigs) = &b.fork;
        assert_eq!(
            chain.offer(&fork.to_bytes(&VAULT).unwrap(), sigs),
            Ok(Offer::Accepted(Placement::Fork))
        );
        assert_eq!(chain.forks(), vec![fork.hash(&VAULT).unwrap()]);
        assert_eq!(
            chain.current().hash(&VAULT).unwrap(),
            b.tables[4].0.hash(&VAULT).unwrap()
        );
    }
}
