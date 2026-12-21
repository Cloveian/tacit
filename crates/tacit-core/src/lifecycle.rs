// two devices through a whole checkpoint, over the real pieces: vaults, chains, peers, summaries and the admin signatures
use std::collections::BTreeMap;

use crate::admin::sign_with_secrets;
use crate::argon2;
use crate::chain::{Chain, Offer, Placement};
use crate::enroll::{EnrollIn, enroll};
use crate::entry::Entry;
use crate::error::Error;
use crate::hpke::PrivateKey;
use crate::keys::KeyKind;
use crate::object::{ObjectId, VaultId};
use crate::open::{Keys, open_seals};
use crate::peers::{Peer, Peers};
use crate::rotate::{RotateIn, rotate};
use crate::secret::Secret;
use crate::setup::{Setup, SetupIn, setup};
use crate::summary::{Ack, Summary};
use crate::table::{Floor, Next, SlotTable};
use crate::tablesig::{TableSig, public_key};
use crate::testutil::Fixed;
use crate::trigger::Retirable;
use crate::vault::Vault;
use crate::vv::DeviceId;

const VAULT: VaultId = [0x31; 16];
const A: DeviceId = [0xa1; 16];
const B: DeviceId = [0xb2; 16];
const PASSWORD: &[u8] = b"correct horse";

struct Pair {
    setup: Setup,
    keys: Keys,
    a: Vault,
    b: Vault,
    chain_a: Chain,
    chain_b: Chain,
    peers_a: Peers,
    peers_b: Peers,
    // the table both hold
    table: SlotTable,
    // b's slot key, to show what a revoked device can't open
    sk_b: PrivateKey,
}

fn keys_of(s: &Setup) -> Keys {
    KeyKind::ALL
        .into_iter()
        .map(|k| ((1, k), Secret::new(*s.keys.get(k).expose())))
        .collect()
}

fn admin(p: &Pair, parent: &SlotTable, t: &SlotTable) -> (Vec<u8>, Vec<TableSig>) {
    let hash = t.hash(&VAULT).unwrap();
    let sigs =
        sign_with_secrets(&VAULT, parent, &p.keys, PASSWORD, &p.setup.printed, &hash).unwrap();
    (t.to_bytes(&VAULT).unwrap(), sigs)
}

// the vault is made, a second device enrolled, and both devices hold the enrolment table
fn pair() -> Pair {
    let mut rng = Fixed(0x1234);
    let (_, slot_a) = PrivateKey::generate(&mut rng);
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
    let keys = keys_of(&s);
    let (sk_b, slot_b) = PrivateKey::generate(&mut rng);
    let made = enroll(
        &EnrollIn {
            vault: VAULT,
            parent: &s.table,
            device: B,
            device_sign: public_key(&Secret::new([0xb2; 32])),
            device_slot: slot_b,
            keys: &keys,
        },
        &mut rng,
    )
    .unwrap();
    let mut p = Pair {
        a: Vault::new(
            VAULT,
            made.table.clone(),
            keys_of(&s),
            A,
            Secret::new([0xa1; 32]),
            0,
        ),
        b: Vault::new(
            VAULT,
            made.table.clone(),
            keys_of(&s),
            B,
            Secret::new([0xb2; 32]),
            0,
        ),
        // both started from the genesis table and take the enrolment like any other
        chain_a: Chain::anchor(&VAULT, &s.table.to_bytes(&VAULT).unwrap()).unwrap(),
        chain_b: Chain::anchor(&VAULT, &s.table.to_bytes(&VAULT).unwrap()).unwrap(),
        peers_a: Peers::default(),
        peers_b: Peers::default(),
        table: made.table,
        sk_b,
        setup: s,
        keys,
    };
    let parent = p.setup.table.clone();
    let (bytes, sigs) = admin(&p, &parent, &p.table);
    for c in [&mut p.chain_a, &mut p.chain_b] {
        assert_eq!(
            c.offer(&bytes, &sigs),
            Ok(Offer::Accepted(Placement::Current))
        );
    }
    p
}

// everything each holds goes to the other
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

fn say(v: &mut Vault, id: u8, field: &str, plain: &[u8], rng: &mut Fixed) {
    let kind = if field == "title" {
        KeyKind::Index
    } else {
        KeyKind::Session
    };
    v.put([id; 16], &[(field, kind, plain)], rng).unwrap();
}

fn summary(who: DeviceId, seed: u8, n: u64, tab: ObjectId, ack: Option<Ack>) -> Summary {
    Summary::sign(&Secret::new([seed; 32]), &VAULT, who, n, tab, ack, 0).unwrap()
}

fn child(of: &SlotTable) -> SlotTable {
    let mut t = of.clone();
    t.ver += 1;
    t.parent = Some(of.hash(&VAULT).unwrap());
    t
}

#[test]
fn two_devices_open_ack_commit_and_prune_a_checkpoint_and_stay_in_step() {
    let mut p = pair();
    let mut rng = Fixed(0x77);
    say(&mut p.a, 1, "title", b"bank", &mut rng);
    say(&mut p.a, 1, "password", b"hunter2", &mut rng);
    say(&mut p.a, 2, "title", b"old wifi", &mut rng);
    say(&mut p.a, 3, "title", b"mail", &mut rng);
    sync(&mut p.a, &mut p.b);
    say(&mut p.b, 1, "password", b"hunter3", &mut rng);
    p.a.delete([2; 16]).unwrap();
    sync(&mut p.a, &mut p.b);
    let before = Retirable::of(&p.a, &p.chain_a).unwrap();
    assert!(before.tombstones > 0 && before.tables > 0);

    // opened at what a has merged, no rotation so the checkpoint is at the table's own epoch
    let parent = p.table.clone();
    let mut open = child(&parent);
    open.next = Some(Next {
        ep: open.epoch,
        cut: p.a.cut(),
    });
    let next = open.next.clone().unwrap();
    let (bytes, sigs) = admin(&p, &parent, &open);
    for c in [&mut p.chain_a, &mut p.chain_b] {
        assert_eq!(
            c.offer(&bytes, &sigs),
            Ok(Offer::Accepted(Placement::Current))
        );
    }
    for v in [&mut p.a, &mut p.b] {
        v.adopt(open.clone(), BTreeMap::new());
    }

    // the same manifest on both, acked in a summary each, and nothing holds the commit up
    let chunks = p.a.manifest(&next).unwrap();
    assert_eq!(chunks, p.b.manifest(&next).unwrap());
    let ack = p.a.ack(&next).unwrap();
    assert_eq!(ack, p.b.ack(&next).unwrap());
    let tab = open.hash(&VAULT).unwrap();
    let sums = [
        summary(A, 0xa1, p.a.counter() + 1, tab, Some(ack.clone())),
        summary(B, 0xb2, p.b.counter() + 1, tab, Some(ack.clone())),
    ];
    for peers in [&mut p.peers_a, &mut p.peers_b] {
        for s in &sums {
            assert_eq!(peers.offer(s.clone(), &VAULT, &open), Ok(Peer::Latest));
        }
    }
    let progress = p.peers_a.progress(&open, &next).unwrap();
    assert!(progress.blocking.is_empty());
    assert_eq!(progress.live.as_ref(), Some(&ack.live));

    // the commit moves the floor, each device checks it against its own ack
    let mut commit = child(&open);
    commit.floor = Floor {
        ep: next.ep,
        cut: next.cut.clone(),
        live: progress.live.unwrap(),
    };
    commit.next = None;
    let (bytes, sigs) = admin(&p, &open, &commit);
    let mut other = commit.clone();
    other.floor.live.clear();
    let (other_bytes, other_sigs) = admin(&p, &open, &other);
    for c in [&mut p.chain_a, &mut p.chain_b] {
        assert_eq!(
            c.offer(&bytes, &sigs),
            Ok(Offer::Waiting(crate::chain::Wait::Ack))
        );
        c.set_ack(Some(ack.clone()));
        // a commit naming another live list than the one acked waits too
        assert_eq!(
            c.offer(&other_bytes, &other_sigs),
            Ok(Offer::Waiting(crate::chain::Wait::Ack))
        );
        assert_eq!(
            c.offer(&bytes, &sigs),
            Ok(Offer::Accepted(Placement::Current))
        );
    }
    let stale: Vec<Entry> = p.a.entries().cloned().collect();
    for v in [&mut p.a, &mut p.b] {
        let more = v
            .apply_commit(commit.clone(), BTreeMap::new(), &chunks, &mut rng)
            .unwrap();
        assert!(more.is_empty());
        let r = v.get(&[1; 16]).unwrap().unwrap();
        let pw = r.fields.iter().find(|f| f.name == "password").unwrap();
        assert_eq!(&**pw.plain, b"hunter3");
        assert_eq!(v.ids(), vec![[1; 16], [3; 16]]);
        assert_eq!(v.tombstone_bytes().unwrap(), 0);
        for old in &stale {
            // what the commit threw away stays out, and what it kept is already held
            assert!(matches!(
                v.accept(old.clone()).unwrap(),
                crate::vault::Accept::Frozen | crate::vault::Accept::Known
            ));
        }
    }
    assert_eq!(p.a.entries().count(), p.b.entries().count());
    assert!(p.a.entries().count() < stale.len());

    // both name the commit, so everything older goes
    let at = commit.hash(&VAULT).unwrap();
    // one still at the checkpoint's table holds the prune back
    let lag = summary(A, 0xa1, 98, at, None);
    p.peers_a.offer(lag, &VAULT, &commit).unwrap();
    let tabs = p.peers_a.tabs(&commit).unwrap();
    assert_eq!(p.chain_a.prune_point(&tabs), None);
    for peers in [&mut p.peers_a, &mut p.peers_b] {
        for (who, seed) in [(A, 0xa1), (B, 0xb2)] {
            peers
                .offer(summary(who, seed, 99, at, None), &VAULT, &commit)
                .unwrap();
        }
    }
    for (c, peers) in [(&mut p.chain_a, &p.peers_a), (&mut p.chain_b, &p.peers_b)] {
        let tabs = peers.tabs(&commit).unwrap();
        assert_eq!(c.prune_point(&tabs), Some(at));
        c.prune(at).unwrap();
        assert_eq!(c.old_table_bytes().unwrap(), 0);
    }
    let after = Retirable::of(&p.a, &p.chain_a).unwrap();
    assert_eq!((after.tombstones, after.tables), (0, 0));

    // and it carries on: a write on one side reaches the other
    say(&mut p.b, 4, "title", b"after", &mut rng);
    sync(&mut p.a, &mut p.b);
    assert_eq!(p.a.ids(), vec![[1; 16], [3; 16], [4; 16]]);
    assert_eq!(p.a.ids(), p.b.ids());
}

#[test]
fn a_device_that_missed_the_delete_holds_the_commit_up_until_it_has_it() {
    let mut p = pair();
    let mut rng = Fixed(0x99);
    say(&mut p.a, 2, "title", b"old wifi", &mut rng);
    sync(&mut p.a, &mut p.b);
    let live_entries: Vec<Entry> = p.b.entries().cloned().collect();
    // b is offline from here, a deletes
    p.a.delete([2; 16]).unwrap();

    let parent = p.table.clone();
    let mut open = child(&parent);
    open.next = Some(Next {
        ep: open.epoch,
        cut: p.a.cut(),
    });
    let next = open.next.clone().unwrap();
    let (bytes, sigs) = admin(&p, &parent, &open);
    for c in [&mut p.chain_a, &mut p.chain_b] {
        assert_eq!(
            c.offer(&bytes, &sigs),
            Ok(Offer::Accepted(Placement::Current))
        );
    }
    for v in [&mut p.a, &mut p.b] {
        v.adopt(open.clone(), BTreeMap::new());
    }
    let tab = open.hash(&VAULT).unwrap();

    // b's manifest still has the value the delete removes, so the acks *dih*sagree and the commit waits
    let (ack_a, ack_b) = (p.a.ack(&next).unwrap(), p.b.ack(&next).unwrap());
    assert_ne!(ack_a.live, ack_b.live);
    for s in [
        summary(A, 0xa1, 50, tab, Some(ack_a.clone())),
        summary(B, 0xb2, 51, tab, Some(ack_b)),
    ] {
        p.peers_a.offer(s, &VAULT, &open).unwrap();
    }
    let stuck = p.peers_a.progress(&open, &next).unwrap();
    assert_eq!(stuck.blocking.len(), 1);
    assert!(stuck.live.is_none());
    // an ack of some other checkpoint doesn't count even with a's live list
    let elsewhere = Ack {
        next: tab,
        live: ack_a.live.clone(),
    };
    p.peers_a
        .offer(summary(B, 0xb2, 52, tab, Some(elsewhere)), &VAULT, &open)
        .unwrap();
    assert_eq!(p.peers_a.progress(&open, &next).unwrap().blocking.len(), 1);

    // b gets the delete, acks again, and the commit can go
    sync(&mut p.a, &mut p.b);
    let ack_b = p.b.ack(&next).unwrap();
    assert_eq!(ack_a, ack_b);
    p.peers_a
        .offer(summary(B, 0xb2, 53, tab, Some(ack_b)), &VAULT, &open)
        .unwrap();
    let ready = p.peers_a.progress(&open, &next).unwrap();
    assert!(ready.blocking.is_empty());

    let mut commit = child(&open);
    commit.floor = Floor {
        ep: next.ep,
        cut: next.cut.clone(),
        live: ready.live.unwrap(),
    };
    commit.next = None;
    let (bytes, sigs) = admin(&p, &open, &commit);
    let chunks = p.a.manifest(&next).unwrap();
    for (c, v) in [(&mut p.chain_a, &mut p.a), (&mut p.chain_b, &mut p.b)] {
        c.set_ack(Some(ack_a.clone()));
        assert_eq!(
            c.offer(&bytes, &sigs),
            Ok(Offer::Accepted(Placement::Current))
        );
        v.apply_commit(commit.clone(), BTreeMap::new(), &chunks, &mut rng)
            .unwrap();
        // the value b held before the delete is replayed by a relay: it stays gone
        for e in &live_entries {
            assert_eq!(v.accept(e.clone()).unwrap(), crate::vault::Accept::Frozen);
        }
        assert!(v.ids().is_empty());
    }
}

#[test]
fn a_checkpoint_that_never_committed_is_replaced_and_only_the_new_one_commits() {
    let mut p = pair();
    let mut rng = Fixed(0x5a);
    say(&mut p.a, 1, "title", b"bank", &mut rng);
    sync(&mut p.a, &mut p.b);

    let parent = p.table.clone();
    let first = crate::checkpoint::open(&VAULT, &parent, &p.a.cut()).unwrap();
    let (bytes, sigs) = admin(&p, &parent, &first);
    assert_eq!(
        p.chain_a.offer(&bytes, &sigs),
        Ok(Offer::Accepted(Placement::Current))
    );

    // it never gets its acks, a writes more and opens a later one over it
    say(&mut p.a, 2, "title", b"mail", &mut rng);
    sync(&mut p.a, &mut p.b);
    let second = crate::checkpoint::open(&VAULT, &first, &p.a.cut()).unwrap();
    let (bytes, sigs) = admin(&p, &first, &second);
    assert_eq!(
        p.chain_a.offer(&bytes, &sigs),
        Ok(Offer::Accepted(Placement::Current))
    );
    let (old, next) = (first.next.clone().unwrap(), second.next.clone().unwrap());
    assert_ne!(old.hash().unwrap(), next.hash().unwrap());
    for v in [&mut p.a, &mut p.b] {
        v.adopt(second.clone(), BTreeMap::new());
    }
    let tab = second.hash(&VAULT).unwrap();

    // acks of the replaced one don't count
    for (n, (who, seed, v)) in [(A, 0xa1, &p.a), (B, 0xb2, &p.b)].into_iter().enumerate() {
        let stale = summary(who, seed, 60 + n as u64, tab, Some(v.ack(&old).unwrap()));
        p.peers_a.offer(stale, &VAULT, &second).unwrap();
    }
    assert_eq!(
        p.peers_a.progress(&second, &next).unwrap().blocking.len(),
        2
    );

    let ack = p.a.ack(&next).unwrap();
    assert_eq!(ack, p.b.ack(&next).unwrap());
    for (n, (who, seed)) in [(A, 0xa1), (B, 0xb2)].into_iter().enumerate() {
        let s = summary(who, seed, 70 + n as u64, tab, Some(ack.clone()));
        p.peers_a.offer(s, &VAULT, &second).unwrap();
    }
    let ready = p.peers_a.progress(&second, &next).unwrap();
    assert!(ready.blocking.is_empty());

    let mut commit = child(&second);
    commit.floor = Floor {
        ep: next.ep,
        cut: next.cut.clone(),
        live: ready.live.unwrap(),
    };
    commit.next = None;
    p.chain_a.set_ack(Some(ack));
    let mut stale = commit.clone();
    stale.floor.cut = old.cut.clone();
    let (bytes, sigs) = admin(&p, &second, &stale);
    assert_eq!(
        p.chain_a.offer(&bytes, &sigs),
        Err(Error::Malformed("the floor isn't the open checkpoint"))
    );
    let (bytes, sigs) = admin(&p, &second, &commit);
    assert_eq!(
        p.chain_a.offer(&bytes, &sigs),
        Ok(Offer::Accepted(Placement::Current))
    );
}

#[test]
fn revoking_a_device_rotates_the_keys_and_the_commit_after_it_retires_the_device() {
    let mut p = pair();
    let mut rng = Fixed(0x55);
    say(&mut p.a, 1, "title", b"bank", &mut rng);
    say(&mut p.a, 1, "password", b"hunter2", &mut rng);
    say(&mut p.a, 2, "title", b"mail", &mut rng);
    sync(&mut p.a, &mut p.b);
    say(&mut p.b, 1, "password", b"hunter3", &mut rng);
    sync(&mut p.a, &mut p.b);
    let old_entries: Vec<Entry> = p.a.entries().cloned().collect();

    // a rotates and revokes b. the parent's rule signs it, and so does the new password signer
    let parent = p.table.clone();
    let rot = rotate(
        &RotateIn {
            vault: VAULT,
            parent: &parent,
            revoke: &[B],
            password: PASSWORD,
            cut: p.a.cut(),
            resplit: None,
        },
        &mut rng,
    )
    .unwrap();
    let (bytes, mut sigs) = admin(&p, &parent, &rot.table);
    sigs.push(rot.signer_sig.clone());
    assert_eq!(
        p.chain_a.offer(&bytes, &sigs),
        Ok(Offer::Accepted(Placement::Current))
    );
    assert!(p.chain_a.is_revoked(&B));
    // without the new password signer's signature the table waits (rule 6)
    let (_, only_admin) = admin(&p, &parent, &rot.table);
    assert!(matches!(
        p.chain_b.offer(&bytes, &only_admin),
        Ok(Offer::Waiting(_))
    ));

    // b's slot has no seal for the new epoch, and what b writes from here is refused
    let b_slot = rot.table.devices.iter().find(|d| d.id == B).unwrap().slots[0];
    assert!(open_seals(&rot.table, &VAULT, &b_slot, &p.sk_b, &rot.seals).is_err());
    let mut keys2 = keys_of(&p.setup);
    keys2.extend(rot.keys.iter().map(|(k, v)| (*k, Secret::new(*v.expose()))));
    p.a.adopt(rot.table.clone(), rot.keys);
    let late =
        p.b.put([9; 16], &[("title", KeyKind::Index, b"late")], &mut rng)
            .unwrap();
    assert_eq!(p.a.accept(late).unwrap(), crate::vault::Accept::Revoked);

    // a re-seals everything into the new epoch, acks, and nothing else is waited for
    let next = rot.table.next.clone().unwrap();
    assert_eq!(next.ep, 2);
    assert!(!p.a.reseal(next.ep, None, &mut rng).unwrap().is_empty());
    let ack = p.a.ack(&next).unwrap();
    let chunks = p.a.manifest(&next).unwrap();
    let tab = rot.hash;
    p.peers_a
        .offer(
            summary(A, 0xa1, p.a.counter() + 1, tab, Some(ack.clone())),
            &VAULT,
            &rot.table,
        )
        .unwrap();
    let progress = p.peers_a.progress(&rot.table, &next).unwrap();
    assert!(
        progress.blocking.is_empty(),
        "b is revoked and isn't waited for"
    );

    // the commit retires b, signed by the table that rotated (its password signer is the new one)
    let mut commit = child(&rot.table);
    commit.floor = Floor {
        ep: next.ep,
        cut: next.cut.clone(),
        live: progress.live.unwrap(),
    };
    commit.next = None;
    commit.epochs.retain(|e| e.n >= next.ep);
    commit.devices.retain(|d| d.id != B);
    commit.retired.push(B);
    let hash = commit.hash(&VAULT).unwrap();
    let sigs = sign_with_secrets(
        &VAULT,
        &rot.table,
        &keys2,
        PASSWORD,
        &p.setup.printed,
        &hash,
    )
    .unwrap();
    p.chain_a.set_ack(Some(ack));
    assert_eq!(
        p.chain_a.offer(&commit.to_bytes(&VAULT).unwrap(), &sigs),
        Ok(Offer::Accepted(Placement::Current))
    );
    p.a.apply_commit(commit.clone(), BTreeMap::new(), &chunks, &mut rng)
        .unwrap();

    // everything is readable under the new epoch only, b is retired, and what it signed before stays out
    let r = p.a.get(&[1; 16]).unwrap().unwrap();
    let pw = r.fields.iter().find(|f| f.name == "password").unwrap();
    assert_eq!(&**pw.plain, b"hunter3");
    assert!(p.chain_a.is_revoked(&B));
    assert_eq!(p.chain_a.current().retired, vec![B]);
    for old in old_entries {
        assert!(matches!(
            p.a.accept(old).unwrap(),
            crate::vault::Accept::Frozen | crate::vault::Accept::Known
        ));
    }
}

#[test]
fn a_password_change_is_followed_by_a_device_that_was_offline_and_not_by_the_old_password() {
    let mut p = pair();
    let mut rng = Fixed(0x66);
    let new = b"battery staple horse";
    let parent = p.table.clone();
    // a changes the password, nothing is revoked. the old password and the printed keys sign it
    let rot = rotate(
        &RotateIn {
            vault: VAULT,
            parent: &parent,
            revoke: &[],
            password: new,
            cut: p.a.cut(),
            resplit: Some(new),
        },
        &mut rng,
    )
    .unwrap();
    let (bytes, mut sigs) = admin(&p, &parent, &rot.table);
    sigs.push(rot.signer_sig.clone());
    // b never saw anything after the enrolment table, and takes it like a
    for c in [&mut p.chain_a, &mut p.chain_b] {
        assert_eq!(
            c.offer(&bytes, &sigs),
            Ok(Offer::Accepted(Placement::Current))
        );
    }
    assert_eq!(p.chain_b.current().recovery.generation, 2);
    let b_slot = rot.table.devices.iter().find(|d| d.id == B).unwrap().slots[0];
    assert!(open_seals(&rot.table, &VAULT, &b_slot, &p.sk_b, &rot.seals).is_ok());

    // the old password and both printed keys, even with a device's keys of the new epoch, sign nothing alone
    let mut keys2 = keys_of(&p.setup);
    keys2.extend(rot.keys.iter().map(|(k, v)| (*k, Secret::new(*v.expose()))));
    let mut next = child(&rot.table);
    next.next = None;
    let hash = next.hash(&VAULT).unwrap();
    let old_pw = sign_with_secrets(
        &VAULT,
        &rot.table,
        &keys2,
        PASSWORD,
        &p.setup.printed,
        &hash,
    )
    .unwrap();
    assert!(matches!(
        p.chain_b.offer(&next.to_bytes(&VAULT).unwrap(), &old_pw),
        Ok(Offer::Waiting(_))
    ));
    // and without the new epoch's keys there is no password signature to make at all
    assert!(
        sign_with_secrets(
            &VAULT,
            &rot.table,
            &p.keys,
            PASSWORD,
            &p.setup.printed,
            &hash
        )
        .is_err()
    );
    // the new password with the printed keys does
    let ok = sign_with_secrets(&VAULT, &rot.table, &keys2, new, &p.setup.printed, &hash).unwrap();
    assert_eq!(
        p.chain_b.offer(&next.to_bytes(&VAULT).unwrap(), &ok),
        Ok(Offer::Accepted(Placement::Current))
    );
}
