// a few devices doing random things in temp directories (add, remove, sync, open, checkpoint, commit, revoke) and ending up with the same logins
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use tacit_core::secret::Secret;
use zeroize::Zeroizing;

use crate::ceremony::{
    NewDevice, Opened, commit, make_device, open_checkpoint_on, recovered_keys, revoke,
};
use crate::opening::{Open, open_pin, save};
use crate::{Res, make_vault, put, store, write_vault};

const PASSWORD: &str = "correct horse battery";
const SHARED: [u8; 16] = [0xee; 16];
const SHARED_TITLE: &str = "shared";
const PINS: [&str; 4] = ["1111", "2222", "3333", "4444"];

struct World {
    dirs: Vec<PathBuf>,
    printed: Vec<Secret<32>>,
    // logins each device added and hasn't removed, id and title
    own: Vec<BTreeMap<[u8; 16], String>>,
    // what every device should end up listing
    alive: BTreeSet<String>,
    revoked: Option<usize>,
    // changes once
    password: String,
    seed: u64,
    commits: usize,
}

impl World {
    // xorshift, the sequence only has to be the same on every run
    fn next(&mut self, below: usize) -> usize {
        self.seed ^= self.seed << 13;
        self.seed ^= self.seed >> 7;
        self.seed ^= self.seed << 17;
        (self.seed % below as u64) as usize
    }

    fn open(&self, d: usize) -> Res<Open> {
        open_pin(&self.dirs[d], PINS[d].as_bytes())
    }
}

fn titles_of(o: &Open) -> Res<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    for id in o.vault.ids() {
        if let Some(r) = o.vault.get(&id)? {
            out.insert(crate::first(&r, "title").unwrap_or_default());
        }
    }
    Ok(out)
}

fn shared_of(o: &Open) -> Res<BTreeSet<String>> {
    let r = o.vault.get(&SHARED)?.ok_or("the shared login is gone")?;
    Ok(r.fields
        .iter()
        .filter(|f| f.name == "password")
        .map(|f| String::from_utf8_lossy(&f.plain).into_owned())
        .collect())
}

fn world(tag: &str) -> Res<World> {
    let base = std::env::temp_dir().join(format!("tacitctl-sim-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let dirs: Vec<PathBuf> = (0..3).map(|i| base.join(format!("dev{i}"))).collect();
    let (vault, made) = make_vault(&dirs[0], PINS[0].as_bytes(), PASSWORD.as_bytes(), None)?;
    write_vault(&dirs[0], &vault, &made)?;
    for i in 1..3 {
        // each enrolment is a table on top of the last one
        let (parent, keys) = recovered_keys(&dirs[0], PASSWORD.as_bytes(), &made.printed, false)?;
        let new = NewDevice {
            root: &dirs[i],
            pin: PINS[i],
            tcti: None,
        };
        make_device(&dirs[0], &new, &parent, &keys, PASSWORD, &made.printed)?;
    }
    let w = World {
        dirs,
        printed: made.printed.iter().map(|k| k.copied()).collect(),
        own: vec![BTreeMap::new(); 3],
        alive: BTreeSet::from([SHARED_TITLE.to_string()]),
        revoked: None,
        password: PASSWORD.to_string(),
        // TACIT_SIM_SEED tries another run
        seed: std::env::var("TACIT_SIM_SEED")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0x2545_f491_4f6c_dd1d),
        commits: 0,
    };
    // one login every device edits, so the run has concurrent edits to settle
    let mut o = w.open(0)?;
    let fields = [
        (
            "title",
            tacit_core::keys::KeyKind::Index,
            Zeroizing::new(SHARED_TITLE.as_bytes().to_vec()),
        ),
        (
            "password",
            tacit_core::keys::KeyKind::Session,
            Zeroizing::new(b"start".to_vec()),
        ),
    ];
    put(&mut o, SHARED, &fields)?;
    Ok(w)
}

impl World {
    fn add(&mut self, d: usize, n: usize) -> Res<()> {
        let mut o = self.open(d)?;
        let mut id = [0u8; 16];
        id[0] = d as u8 + 1;
        id[1..9].copy_from_slice(&(n as u64).to_be_bytes());
        let title = format!("login {d}-{n}");
        let fields = [(
            "title",
            tacit_core::keys::KeyKind::Index,
            Zeroizing::new(title.clone().into_bytes()),
        )];
        put(&mut o, id, &fields)?;
        self.own[d].insert(id, title.clone());
        if self.revoked != Some(d) {
            self.alive.insert(title);
        }
        Ok(())
    }

    fn remove_one(&mut self, d: usize) -> Res<()> {
        let Some((&id, title)) = self.own[d].iter().next() else {
            return Ok(());
        };
        let title = title.clone();
        let mut o = self.open(d)?;
        let e = o.vault.delete(id)?;
        save(&o, &e)?;
        self.own[d].remove(&id);
        if self.revoked != Some(d) {
            self.alive.remove(&title);
        }
        Ok(())
    }

    // every device writes its own password for the shared login, so two of them can edit it while apart
    fn edit_shared(&mut self, d: usize, n: usize) -> Res<()> {
        let mut o = self.open(d)?;
        let fields = [(
            "password",
            tacit_core::keys::KeyKind::Session,
            Zeroizing::new(format!("from {d} #{n}").into_bytes()),
        )];
        put(&mut o, SHARED, &fields)
    }

    // the passwords the shared login shows, a conflict lists each
    fn shared_values(&self, d: usize) -> Res<BTreeSet<String>> {
        shared_of(&self.open(d)?)
    }

    // a fourth device joins, with whatever came before: commits, a retired device, a new password, maybe an open checkpoint
    fn join(&mut self) -> Res<()> {
        // it can only list what the others have all merged by then
        self.settle()?;
        let dir = self.dirs[0].with_file_name("dev3");
        let (parent, keys) = recovered_keys(
            &self.dirs[0],
            self.password.as_bytes(),
            &self.printed,
            false,
        )?;
        let new = NewDevice {
            root: &dir,
            pin: PINS[3],
            tcti: None,
        };
        make_device(
            &self.dirs[0],
            &new,
            &parent,
            &keys,
            &self.password,
            &self.printed,
        )?;
        self.dirs.push(dir);
        self.own.push(BTreeMap::new());
        // it starts from the table it was handed and gets the files
        store::sync(&self.dirs[0], &self.dirs[3])?;
        let o = self.open(3)?;
        let got = titles_of(&o)?;
        if got != self.alive {
            return Err(format!("the new device lists {got:?}, want {:?}", self.alive).into());
        }
        Ok(())
    }

    // renames the first login this device added
    fn edit_one(&mut self, d: usize) -> Res<()> {
        let Some((&id, title)) = self.own[d].iter().next() else {
            return Ok(());
        };
        let (old, new) = (title.clone(), format!("{title}+"));
        let mut o = self.open(d)?;
        let fields = [(
            "title",
            tacit_core::keys::KeyKind::Index,
            Zeroizing::new(new.clone().into_bytes()),
        )];
        put(&mut o, id, &fields)?;
        self.own[d].insert(id, new.clone());
        if self.revoked != Some(d) {
            self.alive.remove(&old);
            self.alive.insert(new);
        }
        Ok(())
    }

    // a new password, which splits the recovery secret again and rotates everything
    fn passwd(&mut self) -> Res<()> {
        self.settle()?;
        let mut o = self.open(0)?;
        let new = "battery staple horse";
        crate::ceremony::rotation(&mut o, None, Some(new), &self.password, &self.printed)?;
        self.password = new.to_string();
        self.same("right after the password change")
    }

    // every pair trades files, then every device that isn't revoked opens (which acks and tidies)
    fn settle(&self) -> Res<()> {
        for _ in 0..2 {
            for a in 0..self.dirs.len() {
                for b in a + 1..self.dirs.len() {
                    store::sync(&self.dirs[a], &self.dirs[b])?;
                }
            }
            for d in 0..self.dirs.len() {
                if self.revoked != Some(d) {
                    self.open(d)?;
                }
            }
        }
        Ok(())
    }

    fn same(&self, when: &str) -> Res<()> {
        for d in 0..self.dirs.len() {
            if self.revoked != Some(d) {
                let got = self.titles(d)?;
                if got != self.alive {
                    return Err(format!(
                        "{when}: device {d} lists {got:?}, want {:?} (dirs kept in {:?})",
                        self.alive,
                        self.dirs[0].parent().unwrap()
                    )
                    .into());
                }
            }
        }
        Ok(())
    }

    fn same_shared(&self, when: &str) -> Res<()> {
        let live: Vec<usize> = (0..self.dirs.len())
            .filter(|d| self.revoked != Some(*d))
            .collect();
        let first = self.shared_values(live[0])?;
        for &d in &live[1..] {
            let got = self.shared_values(d)?;
            if got != first {
                return Err(format!(
                    "{when}: the shared login shows {got:?} on device {d}, {first:?} on device {}",
                    live[0]
                )
                .into());
            }
        }
        Ok(())
    }

    fn titles(&self, d: usize) -> Res<BTreeSet<String>> {
        titles_of(&self.open(d)?)
    }

    // device 0 opens a checkpoint, everyone settles, device 0 commits
    fn checkpoint(&mut self) -> Res<()> {
        self.settle()?;
        let o = self.open(0)?;
        // a password change or a revocation already opened one
        if o.vault.table().next.is_none() {
            open_checkpoint_on(&o, &self.password, &self.printed)?;
        }
        self.settle()?;
        self.same("before the commit")?;
        commit(&self.dirs[0], &self.password, &self.printed)?;
        self.commits += 1;
        self.settle()?;
        self.same("after the commit")
    }

    // two logins, a checkpoint that every device acked, and its `next`
    fn acked_checkpoint(&mut self) -> Res<tacit_core::table::Next> {
        self.add(0, 1)?;
        self.add(2, 2)?;
        self.settle()?;
        open_checkpoint_on(&self.open(0)?, &self.password, &self.printed)?;
        self.settle()?;
        Ok(self
            .open(0)?
            .vault
            .table()
            .next
            .clone()
            .ok_or("no checkpoint open")?)
    }

    fn revoke_last(&mut self) -> Res<()> {
        self.settle()?;
        let mut o = self.open(0)?;
        let victim = tacit_core::vv::DeviceId::from(crate::device::ids(&self.dirs[2])?.1);
        revoke(
            &mut o,
            &crate::hex(&victim)[..8],
            &self.password,
            &self.printed,
        )?;
        self.revoked = Some(2);
        self.same("right after the revoke")?;
        self.settle()?;
        self.same("after the revoke settled")
    }
}

#[test]
fn devices_doing_random_things_end_up_with_the_same_logins() {
    let mut w = world("random").unwrap();
    let mut n = 0;
    // password change, revoke and join steps come from the seed (a join that lands on another step runs at the end)
    let (passwd_at, revoke_at, join_at) = (3 + w.next(8), 12 + w.next(10), 2 + w.next(22));
    for step in 0..26 {
        let d = w.next(w.dirs.len());
        // a revoked device can still read, but it has no key to write with
        let can_write = w.revoked != Some(d);
        match (w.next(9), step) {
            (_, s) if s == passwd_at => w.passwd().unwrap(),
            (_, s) if s == revoke_at => w.revoke_last().unwrap(),
            (_, s) if s == join_at => w.join().unwrap(),
            (0..=2, _) if can_write => {
                n += 1;
                w.add(d, n).unwrap();
            }
            (3, _) if can_write => w.remove_one(d).unwrap(),
            (7, _) if can_write => {
                n += 1;
                // n is also the edit's tag, its parity picks the login
                if n % 2 == 0 {
                    w.edit_one(d).unwrap()
                } else {
                    w.edit_shared(d, n).unwrap()
                }
            }
            (4 | 5, _) => {
                let e = w.next(w.dirs.len());
                store::sync(&w.dirs[d], &w.dirs[e]).unwrap_or_default();
            }
            (6, _) => {
                w.open(d).unwrap();
            }
            _ if w.revoked.is_none() && step > 8 => w.checkpoint().unwrap(),
            _ => {
                w.open(d).unwrap();
            }
        }
    }
    w.settle().unwrap();
    // what the revocation opened is committed too, so the revoked device is retired
    if w.revoked.is_some() {
        w.same("before the final commit").unwrap();
        commit(&w.dirs[0], &w.password, &w.printed).unwrap();
        w.commits += 1;
        w.settle().unwrap();
    }
    w.same("at the end").unwrap();
    w.same_shared("at the end").unwrap();
    if w.dirs.len() == 3 {
        w.join().unwrap();
    }
    w.same("with the fourth device").unwrap();
    w.same_shared("with the fourth device").unwrap();
    // at least one commit, or the seed stopped recahing them (other seeds may skip the revocation)
    assert!(w.commits >= 1, "only {} commits", w.commits);
    let _ = std::fs::remove_dir_all(w.dirs[0].parent().unwrap());
}

#[test]
fn a_login_from_the_second_device_survives_two_checkpoints_a_revocation_and_the_commit_after_it() {
    let mut w = world("script").unwrap();
    w.add(0, 1).unwrap();
    w.add(1, 3).unwrap();
    w.checkpoint().unwrap();
    w.checkpoint().unwrap();
    w.revoke_last().unwrap();
    w.add(0, 5).unwrap();
    w.settle().unwrap();
    w.same("before the final commit").unwrap();
    commit(&w.dirs[0], PASSWORD, &w.printed).unwrap();
    w.settle().unwrap();
    w.same("after the final commit").unwrap();
    let _ = std::fs::remove_dir_all(w.dirs[0].parent().unwrap());
}

#[test]
fn a_device_that_acks_the_next_checkpoint_before_the_others_see_the_commit_still_opens() {
    let mut w = world("taken").unwrap();
    w.add(0, 1).unwrap();
    w.settle().unwrap();
    open_checkpoint_on(&w.open(0).unwrap(), &w.password, &w.printed).unwrap();
    w.settle().unwrap();
    commit(&w.dirs[0], &w.password, &w.printed).unwrap();
    // device 0 takes the commit, the others haven't opened since, so the prune point stays below it
    w.add(0, 2).unwrap();
    open_checkpoint_on(&w.open(0).unwrap(), &w.password, &w.printed).unwrap();
    let newest = w.open(0).unwrap().vault.table().ver;
    // that open acked the new one, and a fresh read of the chain still takes the commit under it
    assert_eq!(w.open(0).unwrap().vault.table().ver, newest);
    w.settle().unwrap();
    w.same("after the second checkpoint").unwrap();
    let _ = std::fs::remove_dir_all(w.dirs[0].parent().unwrap());
}

#[test]
fn a_checkpoint_that_commits_and_opens_in_one_table_keeps_every_device_in_step() {
    let mut w = world("one-table").unwrap();
    w.add(0, 1).unwrap();
    w.settle().unwrap();
    open_checkpoint_on(&w.open(0).unwrap(), &w.password, &w.printed).unwrap();
    w.settle().unwrap();
    w.add(0, 2).unwrap();
    let opened = open_checkpoint_on(&w.open(0).unwrap(), &w.password, &w.printed).unwrap();
    assert!(matches!(opened, Opened::Committed { reopened: true, .. }));
    // device 0 takes it and acks the new one before the others see it, then reads the chain again
    let newest = w.open(0).unwrap().vault.table().ver;
    assert_eq!(w.open(0).unwrap().vault.table().ver, newest);
    w.settle().unwrap();
    w.same("after the commit that opened the next").unwrap();
    commit(&w.dirs[0], &w.password, &w.printed).unwrap();
    w.settle().unwrap();
    w.same("after the second commit").unwrap();
    let _ = std::fs::remove_dir_all(w.dirs[0].parent().unwrap());
}

#[test]
fn a_revocation_over_a_checkpoint_everyone_acked_commits_it_too() {
    let mut w = world("rotate-commit").unwrap();
    let next = w.acked_checkpoint().unwrap();
    w.revoke_last().unwrap();
    let t = w.open(0).unwrap().vault.table().clone();
    assert_eq!((t.floor.ep, &t.floor.cut), (next.ep, &next.cut));
    assert_eq!(t.epoch, next.ep + 1);
    w.settle().unwrap();
    w.same("after the revocation that committed").unwrap();
    let _ = std::fs::remove_dir_all(w.dirs[0].parent().unwrap());
}

#[test]
fn a_password_change_over_a_checkpoint_everyone_acked_commits_it_too() {
    let mut w = world("passwd-commit").unwrap();
    let next = w.acked_checkpoint().unwrap();
    w.passwd().unwrap();
    w.settle().unwrap();
    // each device took the commit through its own chain
    for d in 0..3 {
        let t = w.open(d).unwrap().vault.table().clone();
        assert_eq!(
            (t.floor.ep, &t.floor.cut, t.epoch),
            (next.ep, &next.cut, next.ep + 1),
            "device {d}"
        );
    }
    w.same("after the password change that committed").unwrap();
    let _ = std::fs::remove_dir_all(w.dirs[0].parent().unwrap());
}
