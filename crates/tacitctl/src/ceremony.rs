// the admin ceremonies, signed with the password and both printed keys: recover, enrol, join, revoke, new password, checkpoint, commit
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use tacit_core::admin::sign_with_secrets;
use tacit_core::chain::{Chain, Offer};
use tacit_core::checkpoint;
use tacit_core::enroll::{EnrollIn, enroll};
use tacit_core::open::{Keys, copy_keys};
use tacit_core::peers::{Peers, Progress};
use tacit_core::rotate::{RotateIn, rotate};
use tacit_core::secret::Secret;
use tacit_core::table::{DeviceState, Next, SlotTable};
use tacit_core::tablesig::TableSig;
use tacit_core::tablesig::public_key;
use tacit_core::vault::Vault;
use tacit_core::vv::DeviceId;
use tacit_core::words;
use zeroize::Zeroizing;

use crate::opening::{
    Open, Start, device_start, freeze_to_floor, load_entries, open_pin, recovered_chain, save,
};
use crate::{Opts, Res, device, hex, is_free, pin, store, term};

use crate::device::Local;
use crate::rng::SysRng;

// the vault password, then the two printed keys as words
pub(crate) fn ask_password_and_keys() -> Res<(Zeroizing<String>, Vec<Secret<32>>)> {
    let password = term::secret("vault password: ", Some("TACIT_PASSWORD"))?;
    let mut printed = Vec::new();
    for (i, var) in ["TACIT_RECOVERY_1", "TACIT_RECOVERY_2"]
        .into_iter()
        .enumerate()
    {
        let typed = term::secret(&format!("recovery key {} (24 words): ", i + 1), Some(var))?;
        if let Some(at) = words::first_unknown(&typed) {
            return Err(format!("word {at} of key {} isn't in the list", i + 1).into());
        }
        printed.push(words::from_words(&typed)?);
    }
    Ok((password, printed))
}

// the folder for an admin ceremony, taken once its secrets are typed: a tacitd serving it pauses and lets go (tacitd.md,
// Socket API), then the lock. fields drop in order, so the lock goes before the connection that holds tacitd paused
struct Folder {
    _held: fs::File,
    _paused: Option<UnixStream>,
}

fn take_folder(root: &Path) -> Res<Folder> {
    let paused = crate::client::pause_for(root)?;
    Ok(Folder {
        _held: device::hold(root)?,
        _paused: paused,
    })
}

// the vault folder an admin ceremony works on, checked before anything is typed
fn admin_root(o: &Opts) -> Res<PathBuf> {
    let root = o.dir()?;
    device::ids(&root)?;
    Ok(root)
}

// tried now, so a wrong PIN shows before 48 words are typed. it only reads this device's own key files, which tacitd
// never rewrites, and the vault opens again under the lock
fn checked_pin(root: &Path) -> Res<Zeroizing<String>> {
    let pin = pin()?;
    crate::opening::unlock(root, pin.as_bytes())?;
    Ok(pin)
}

pub(crate) fn recovered_keys(
    root: &Path,
    password: &[u8],
    printed: &[Secret<32>],
    newest: bool,
) -> Res<(SlotTable, Keys)> {
    let (chain, keys) = recovered_chain(root, password, printed, newest)?;
    Ok((chain.current().clone(), keys))
}

pub(crate) fn open_recovered(root: &Path, password: &[u8], printed: &[Secret<32>]) -> Res<Vault> {
    let vault_id = store::vault_of(root)?;
    let (table, keys) = recovered_keys(root, password, printed, true)?;
    // read only, so there is no signing key and no device to speak of
    let mut vault = Vault::new(vault_id, table, keys, [0; 16], Secret::new([0; 32]), 0);
    freeze_to_floor(root, &mut vault)?;
    load_entries(
        &mut vault,
        store::read_entries(root, &vault_id)?,
        &BTreeSet::new(),
    )?;
    Ok(vault)
}

// a second device: the admin ceremony (the password and both printed keys, there is no security key at this step) lists it
pub(crate) fn enroll_device(o: &Opts) -> Res<()> {
    let root = admin_root(o)?;
    let new_root = PathBuf::from(o.pos.get(1).ok_or("where should the new device live?")?);
    if !is_free(&new_root) {
        return Err("that directory already has something in it".into());
    }
    let (password, printed) = ask_password_and_keys()?;
    let pin = term::new_secret("PIN for the new device", "TACIT_NEW_PIN")?;
    let _folder = take_folder(&root)?;
    let (parent, keys) = recovered_keys(&root, password.as_bytes(), &printed, false)?;
    let tcti = device::tpm_conf();
    let new = NewDevice {
        root: &new_root,
        pin: &pin,
        tcti: tcti.as_deref(),
    };
    let made = make_device(&root, &new, &parent, &keys, &password, &printed);
    match made {
        Ok(id) => {
            println!(
                "enrolled device {} in {}",
                &hex(&id)[..8],
                new_root.display()
            );
            Ok(())
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&new_root);
            Err(e)
        }
    }
}

// on the new computer, in the folder Syncthing filled: it has the vault's objects and no device yet, and becomes this
// device's folder, sealed to this computer's TPM when TACIT_TPM is set. the new table syncs back to the others
pub(crate) fn join(o: &Opts) -> Res<()> {
    let root = o.dir()?;
    if root.join("local").exists() {
        return Err("this folder already has a device".into());
    }
    let (password, printed) = ask_password_and_keys()?;
    let (parent, keys) = recovered_keys(&root, password.as_bytes(), &printed, true)?;
    let pin = term::new_secret("PIN for this device", "TACIT_NEW_PIN")?;
    let tcti = device::tpm_conf();
    let new = NewDevice {
        root: &root,
        pin: &pin,
        tcti: tcti.as_deref(),
    };
    // fails for a second join at the same time, so the cleanup below only ever takes this one's files
    fs::create_dir(root.join("local"))?;
    match make_device(&root, &new, &parent, &keys, &password, &printed) {
        Ok(id) => {
            println!("this folder is device {} now", &hex(&id)[..8]);
            Ok(())
        }
        Err(e) => {
            // only the device's own files, the vault's objects stay as they were synced
            let _ = fs::remove_dir_all(root.join("local"));
            Err(e)
        }
    }
}

// the device being made: its directory, its PIN, and the TPM its key is sealed to, if any
pub(crate) struct NewDevice<'a> {
    pub root: &'a Path,
    pub pin: &'a str,
    pub tcti: Option<&'a str>,
}

pub(crate) fn make_device(
    root: &Path,
    new: &NewDevice,
    parent: &SlotTable,
    keys: &Keys,
    password: &str,
    printed: &[Secret<32>],
) -> Res<DeviceId> {
    let mut rng = SysRng;
    let vault = store::vault_of(root)?;
    let (local, un) = Local::create(
        new.root,
        Some(vault),
        new.pin.as_bytes(),
        new.tcti,
        &mut rng,
    )?;
    let index = device::create_index(new.root, new.tcti, &mut rng)?;
    let made = enroll(
        &EnrollIn {
            vault,
            parent,
            device: local.device,
            device_sign: public_key(&un.sign),
            device_slot: un.slot_pub,
            device_index: Some(index),
            keys,
        },
        &mut rng,
    )?;
    let sigs = sign_with_secrets(
        &vault,
        parent,
        keys,
        password.as_bytes(),
        printed,
        &made.hash,
    )?;
    // what every other device will do with it, before anything is written
    let mut chain = Chain::anchor(&vault, &parent.to_bytes(&vault)?)?;
    match chain.offer(&made.table.to_bytes(&vault)?, &sigs)? {
        Offer::Accepted(_) => {}
        _ => return Err("the password and keys don't satisfy the admin rule".into()),
    }
    for seal in &made.seals {
        store::write_seal(root, &vault, seal)?;
    }
    for s in &sigs {
        store::write_sig(root, &vault, s)?;
    }
    store::sync(root, new.root)?;
    device::write_anchor(new.root, &made.hash)?;
    // table last, after the sync (it carries tables too) and the anchor. a failure before here leaves seals and sigs nobody refers to, never a table naming a device whose key the error path deletes
    store::write_table(new.root, &vault, &made.table)?;
    store::write_table(root, &vault, &made.table)?;
    Ok(local.device)
}

// revoke a device: the keys rotate without it, and every other device re-seals into the new epoch next time it opens
pub(crate) fn revoke_device(o: &Opts) -> Res<()> {
    let root = admin_root(o)?;
    let which = o.name()?.to_lowercase();
    let pin = checked_pin(&root)?;
    let (password, printed) = ask_password_and_keys()?;
    let _folder = take_folder(&root)?;
    let mut on_this_device = open_pin(&root, pin.as_bytes())?;
    let r = rotation(&mut on_this_device, Some(&which), None, &password, &printed)?;
    let victim = r.victim.ok_or("no device was revoked")?;
    println!(
        "revoked device {}, the keys moved to epoch {}. a commit retires the old epoch once every other device has re-sealed",
        &hex(&victim)[..8],
        r.epoch
    );
    say_committed(&r);
    Ok(())
}

// returns the revoked device and the epoch the keys moved to. `which` is the start of its ID
pub(crate) fn revoke(
    on_this_device: &mut Open,
    which: &str,
    password: &str,
    printed: &[Secret<32>],
) -> Res<(DeviceId, u64)> {
    let r = rotation(on_this_device, Some(which), None, password, printed)?;
    Ok((r.victim.ok_or("no device was revoked")?, r.epoch))
}

// a new password: the recovery secret is split again and every key rotates
pub(crate) fn change_password(o: &Opts) -> Res<()> {
    let root = admin_root(o)?;
    let pin = checked_pin(&root)?;
    let (password, printed) = ask_password_and_keys()?;
    let new = term::new_secret("new vault password", "TACIT_NEW_PASSWORD")?;
    let _folder = take_folder(&root)?;
    let mut on_this_device = open_pin(&root, pin.as_bytes())?;
    let r = rotation(&mut on_this_device, None, Some(&new), &password, &printed)?;
    println!(
        "the password is changed, the keys moved to epoch {}. the old password stops opening the recovery slot, and the paper keys' old shares go with it. a commit retires the old epoch once every other device has re-sealed",
        r.epoch
    );
    say_committed(&r);
    Ok(())
}

fn say_committed(r: &Rotation) {
    if let Some((ep, gone)) = r.committed {
        println!(
            "the checkpoint every device had acked is committed in the same table: epochs below {ep} and {gone} revoked device(s) retire when each device next opens"
        );
    }
}

pub(crate) struct Rotation {
    pub victim: Option<DeviceId>,
    // the epoch the keys moved to
    pub epoch: u64,
    // the floor's epoch and how many devices retire, when the rotation also committed a ready checkpoint
    pub committed: Option<(u64, usize)>,
}

// one rotation, signed with the password and printed keys: revokes the device `which` starts (if any) and changes the
// password (if `new_password`). returns the revoked device and the new epoch
pub(crate) fn rotation(
    on_this_device: &mut Open,
    which: Option<&str>,
    new_password: Option<&str>,
    password: &str,
    printed: &[Secret<32>],
) -> Res<Rotation> {
    let root = on_this_device.root.clone();
    let root = root.as_path();
    let (chain, keys) = recovered_chain(root, password.as_bytes(), printed, false)?;
    let parent = chain.current();
    // revoking cant be undone, so the ID start has to be long enough and name exactly one device
    let victim = which
        .map(|w| {
            let hits: Vec<DeviceId> = parent
                .devices
                .iter()
                .filter(|d| d.state == DeviceState::Active && hex(&d.id).starts_with(w))
                .map(|d| d.id)
                .collect();
            match hits.as_slice() {
                _ if w.len() < 4 => Err("give at least 4 characters of the device ID"),
                [one] => Ok(*one),
                [] => Err("no active device starts with that"),
                _ => Err("several devices start with that, give more of the ID"),
            }
        })
        .transpose()?;
    if victim == Some(on_this_device.vault.device()) {
        return Err("this is the device being revoked, run it from another one".into());
    }
    let vault = on_this_device.vault.id();
    // a ready checkpoint commits with the rotation, the new `next` would drop its acks
    // a device that never held the opener can't build that commit, and a revocation can't wait for one that can
    let ready = match chain.retiring() {
        Some(_) => ready(root, &chain)?,
        None => None,
    };
    let rot = rotate(
        &RotateIn {
            vault,
            parent,
            revoke: victim.as_slice(),
            password: new_password.unwrap_or(password).as_bytes(),
            cut: on_this_device.vault.cut(),
            resplit: new_password.map(str::as_bytes),
            commit: ready,
        },
        &mut SysRng,
    )?;
    let mut sigs = sign_with_secrets(
        &vault,
        parent,
        &keys,
        password.as_bytes(),
        printed,
        &rot.hash,
    )?;
    sigs.push(rot.signer_sig.clone());
    admit_table(root, parent, &rot.table, &sigs)?;
    for seal in &rot.seals {
        store::write_seal(root, &vault, seal)?;
    }
    // what this device merged from the revoked one goes into the new epoch now, since the revoked device's own entries
    // are skipped from here on and a reload wouldn't have them
    let new_keys = copy_keys(&rot.keys);
    on_this_device.vault.adopt(rot.table.clone(), new_keys);
    for e in on_this_device
        .vault
        .reseal(rot.table.epoch, None, &mut SysRng)?
    {
        save(on_this_device, &e)?;
    }
    // measured against the table the rotation was built on
    let committed = (rot.table.floor != parent.floor).then(|| {
        (
            rot.table.floor.ep,
            rot.table.retired.len().saturating_sub(parent.retired.len()),
        )
    });
    Ok(Rotation {
        victim,
        epoch: rot.table.epoch,
        committed,
    })
}

// the table goes through the same check the other devices make, then it and its signatures are written
fn admit_table(root: &Path, parent: &SlotTable, table: &SlotTable, sigs: &[TableSig]) -> Res<()> {
    let (vault, device) = device::ids(root)?;
    let mut chain = Chain::anchor(&vault, &parent.to_bytes(&vault)?)?;
    // with this device's own ack, so a commit gets the same check the other devices will make
    if let Start::Device(ack) = device_start(root, &vault, &device)? {
        chain.set_ack(ack);
    }
    if !matches!(
        chain.offer(&table.to_bytes(&vault)?, sigs)?,
        Offer::Accepted(_)
    ) {
        return Err("the table doesn't pass: the password and keys don't satisfy the admin rule, or a commit's acks aren't all in".into());
    }
    store::write_table(root, &vault, table)?;
    for s in sigs {
        store::write_sig(root, &vault, s)?;
    }
    Ok(())
}

// open a checkpoint without a rotation: every device then re-seals what is under it and acks, and `commit` retires the rest
pub(crate) fn open_checkpoint(o: &Opts) -> Res<()> {
    let root = admin_root(o)?;
    let pin = checked_pin(&root)?;
    let (password, printed) = ask_password_and_keys()?;
    let _folder = take_folder(&root)?;
    let this = open_pin(&root, pin.as_bytes())?;
    match open_checkpoint_on(&this, &password, &printed)? {
        Opened::Fresh => {}
        Opened::Replaced => {
            println!("the open checkpoint is replaced by one over what this device has now")
        }
        Opened::Committed { reopened, gone } => {
            println!(
                "the open checkpoint was ready, so it's committed in the same table: {gone} revoked device(s) retire when each device next opens"
            );
            if !reopened {
                println!("nothing newer came in, so no new one opens");
                return Ok(());
            }
        }
    }
    println!(
        "a checkpoint is open. each device acks it when it next opens, then `commit` retires what it covers"
    );
    Ok(())
}

pub(crate) enum Opened {
    Fresh,
    // an open one that never committed, over a different cut (the same `next` again keeps its acks)
    Replaced,
    // the open one was ready, so the same table commits it, and opens a new one if anything newer came in
    Committed { reopened: bool, gone: usize },
}

pub(crate) fn open_checkpoint_on(
    this: &Open,
    password: &str,
    printed: &[Secret<32>],
) -> Res<Opened> {
    let root = this.root.as_path();
    let (chain, keys) = recovered_chain(root, password.as_bytes(), printed, false)?;
    let parent = chain.current();
    let vault = this.vault.id();
    let cut = this.vault.cut();
    // replacing one every device acked would throw the acks away, so it commits in this table
    let (table, opened) = match ready(root, &chain)? {
        Some(ready) => {
            let t = checkpoint::commit(&vault, parent, &ready, Some(&cut))?;
            let reopened = t.next.is_some();
            let gone = t.retired.len() - parent.retired.len();
            (t, Opened::Committed { reopened, gone })
        }
        None => {
            let t = checkpoint::open(&vault, parent, &cut)?;
            let replaced = parent.next.is_some() && parent.next != t.next;
            (
                t,
                if replaced {
                    Opened::Replaced
                } else {
                    Opened::Fresh
                },
            )
        }
    };
    let sigs = sign_with_secrets(
        &vault,
        parent,
        &keys,
        password.as_bytes(),
        printed,
        &table.hash(&vault)?,
    )?;
    admit_table(root, parent, &table, &sigs)?;
    Ok(opened)
}

// commit the open checkpoint, when every device that isn't revoked has acked the same manifest
pub(crate) fn commit_checkpoint(o: &Opts) -> Res<()> {
    let root = admin_root(o)?;
    let (password, printed) = ask_password_and_keys()?;
    let _folder = take_folder(&root)?;
    let (ep, gone) = commit(&root, &password, &printed)?;
    println!(
        "committed: epochs below {ep} and {gone} revoked device(s) retire when each device next opens"
    );
    Ok(())
}

// who has acked `next` from the summaries on disk
fn progress(root: &Path, table: &SlotTable, next: &Next) -> Res<Progress> {
    let (vault, _) = device::ids(root)?;
    let mut peers = Peers::default();
    for s in store::read_summaries(root, &vault)? {
        // a summary that doesn't verify isn't counted, so a planted one can't hold a commit up
        let _ = peers.offer(s, &vault, table);
    }
    Ok(peers.progress(table, next)?)
}

// the current table's checkpoint when every device acked it, with what its commit retires
fn ready(root: &Path, chain: &Chain) -> Res<Option<checkpoint::Ready>> {
    let table = chain.current();
    let Some(next) = &table.next else {
        return Ok(None);
    };
    let Some(live) = progress(root, table, next)?.live else {
        return Ok(None);
    };
    Ok(Some(checkpoint::Ready {
        live,
        retire: retiring(chain)?,
    }))
}

fn retiring(chain: &Chain) -> Res<Vec<DeviceId>> {
    chain.retiring().ok_or_else(|| {
        "this device doesn't hold the table that opened the checkpoint (it joined or was restored since), so it can't \
         tell which revoked devices the commit retires. commit it from a device that was there when it opened"
            .into()
    })
}

// returns the floor's epoch and how many devices retire
pub(crate) fn commit(root: &Path, password: &str, printed: &[Secret<32>]) -> Res<(u64, usize)> {
    let (chain, keys) = recovered_chain(root, password.as_bytes(), printed, false)?;
    let table = chain.current();
    let (vault, _) = device::ids(root)?;
    let next = table.next.clone().ok_or("no checkpoint is open")?;
    let progress = progress(root, table, &next)?;
    for dev in &progress.blocking {
        println!(
            "device {} hasn't acked this checkpoint yet (open it once, or revoke it)",
            &hex(dev)[..8]
        );
    }
    let live = progress.live.ok_or("the checkpoint can't commit yet")?;
    let ready = checkpoint::Ready {
        live,
        retire: retiring(&chain)?,
    };
    let commit = checkpoint::commit(&vault, table, &ready, None)?;
    let gone = commit.retired.len() - table.retired.len();
    let hash = commit.hash(&vault)?;
    let sigs = sign_with_secrets(&vault, table, &keys, password.as_bytes(), printed, &hash)?;
    admit_table(root, table, &commit, &sigs)?;
    Ok((next.ep, gone))
}
