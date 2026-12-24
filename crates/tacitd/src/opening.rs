// opening a vault directory: the chain of tables, the entries, and what a device does when it wakes
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use tacit_core::chain::{Chain, Offer};
use tacit_core::entry::Entry;
use tacit_core::object::{ObjectId, VaultId};
use tacit_core::open::{Keys, open_seals, recovery_slot_key};
use tacit_core::peers::Peers;
use tacit_core::secret::Secret;
use tacit_core::slot::{SlotId, SlotKind};
use tacit_core::summary::{Ack, Summary};
use tacit_core::table::{DeviceState, Floor, SlotTable};
use tacit_core::tablesig::public_key;
use tacit_core::vault::{Accept, Flag, Vault};
use tacit_core::vv::DeviceId;
use tacit_core::vv::Vv;

use crate::{Res, device, hex, now, store};

use crate::device::Local;
use crate::rng::SysRng;

// a vault opened with this device's PIN
pub struct Open {
    pub root: PathBuf,
    pub vault: Vault,
}

// offered again until a pass adds nothing: an entry waits for others it names, whatever order the files came in
// returns the entries the table's floor threw out, which the caller can delete from its disk
pub fn load_entries(
    vault: &mut Vault,
    mut entries: Vec<Entry>,
    merged: &BTreeSet<ObjectId>,
) -> Res<Vec<Entry>> {
    let mut thrown = Vec::new();
    let mut why_waiting = "";
    loop {
        let before = entries.len();
        let mut waiting = Vec::new();
        for e in entries {
            let mut got = vault.accept(e.clone());
            // a revoked device's entry that was merged before stays, the re-seal needs it
            if got == Ok(Accept::Revoked) && merged.contains(&e.hash(&vault.id())?) {
                got = vault.accept_merged_before(e.clone());
            }
            // one bad entry (a flipped byte, a counter it shouldn't have) is skipped, it doesn't stop the open
            let got = match got {
                Ok(got) => got,
                Err(why) => {
                    eprintln!(
                        "!! ignored an entry from device {}: {why}",
                        &hex(&e.dev)[..8]
                    );
                    continue;
                }
            };
            match got {
                Accept::Waiting(why) => {
                    why_waiting = why;
                    waiting.push(e)
                }
                Accept::Frozen => thrown.push(e),
                _ => {}
            }
        }
        entries = waiting;
        if entries.is_empty() || entries.len() == before {
            break;
        }
    }
    if !entries.is_empty() {
        eprintln!(
            "{} entries are waiting for something that isn't here yet ({why_waiting})",
            entries.len()
        );
    }
    warn(vault.flags());
    Ok(thrown)
}

// rule 0 of the table's floor first, so what it threw out is told apart on arrival
pub fn freeze_to_floor(root: &Path, vault: &mut Vault) -> Res<()> {
    let floor = vault.table().floor.clone();
    if !floor_is_start(&floor) {
        vault.freeze(&store::read_manifests(root, &floor.live)?)?;
    }
    Ok(())
}

fn warn(flags: &[Flag]) {
    let short = |d: &[u8]| hex(d).chars().take(8).collect::<String>();
    for f in flags {
        match f {
            Flag::CounterReused { dev, n } => eprintln!(
                "!! device {} used counter {n} twice, most likely a restore from backup",
                short(dev)
            ),
            Flag::Restored { n } => {
                eprintln!("!! this device was restored from a backup, its counter was behind {n}")
            }
            Flag::ResealChanged {
                entry, field, dev, ..
            } => eprintln!(
                "!! {field} of {} changed while device {} was re-sealing it",
                short(entry),
                short(dev)
            ),
        }
    }
}

// the current table: every table on disk offered to a chain that starts at this device's anchor, until a pass adds nothing
fn current_table(root: &Path, vault: &VaultId, start: &Start) -> Res<SlotTable> {
    Ok(load_chain(root, vault, start)?.current().clone())
}

// where a chain starts. a device starts from the table it was handed and needs its own latest ack to take a commit (rule 8).
// a recovery has neither, so it takes the newet table by version with no chain check. opening the recovery slot doesn't vouch for it, a planted table can copy that slot, so recovery is a read-only view that a planted table could rewind or hide entries from
pub enum Start {
    Device(Option<Ack>),
    Newest,
}

fn latest_of<'a>(summaries: &'a [Summary], device: &DeviceId) -> Option<&'a Summary> {
    summaries
        .iter()
        .filter(|s| s.dev == *device)
        .max_by_key(|s| s.n)
}

// this device's latest ack, from the summaries it has written
fn own_start(summaries: &[Summary], device: &DeviceId) -> Start {
    // the latest ack it published, a later summary without one (nothing was open) doesn't take it back
    let acked = summaries
        .iter()
        .filter(|s| s.dev == *device && s.ack.is_some())
        .max_by_key(|s| s.n);
    Start::Device(acked.and_then(|s| s.ack.clone()))
}

// own_start for a ceremony with no device key at hand: only summaries signed with the key its anchor table lists count, so a planted one can't move its ack
pub fn device_start(root: &Path, vault: &VaultId, device: &DeviceId) -> Res<Start> {
    let pk = anchor_key(root, vault, device)?;
    let mut summaries = store::read_summaries(root, vault)?;
    summaries.retain(|s| s.dev != *device || s.verify(vault, &pk).is_ok());
    Ok(own_start(&summaries, device))
}

// this device's signing key, as the table it started from lists it
fn anchor_key(root: &Path, vault: &VaultId, device: &DeviceId) -> Res<[u8; 32]> {
    let anchor = device::read_anchor(root)?;
    let first = store::read_tables(root, vault)?
        .into_iter()
        .find(|t| t.hash(vault).is_ok_and(|h| h == anchor))
        .ok_or("the table this device started from isn't here")?;
    // a prune point anchor still lists it, the anchor only moves up while the device holds the current epoch
    first
        .devices
        .iter()
        .find(|d| d.id == *device)
        .map(|d| d.sign)
        .ok_or_else(|| "this device isn't in the table it started from".into())
}

// the chain and every key the recovery slot holds, from the password and the printed keys. `newest` for a folder
// with no device of its own yet (joining, a copy being recoverd), where the tables say which vault it is
pub fn recovered_chain(
    root: &Path,
    password: &[u8],
    printed: &[Secret<32>],
    newest: bool,
) -> Res<(Chain, Keys)> {
    let (vault_id, start) = if newest {
        (store::vault_of(root)?, Start::Newest)
    } else {
        let (vault_id, device) = device::ids(root)?;
        (vault_id, device_start(root, &vault_id, &device)?)
    };
    let chain = load_chain(root, &vault_id, &start)?;
    let table = chain.current();
    let sk = recovery_slot_key(table, &vault_id, printed, password)
        .map_err(|_| "the password and keys don't open this vault")?;
    let slot = table
        .slots
        .iter()
        .find(|s| s.kind == SlotKind::Recovery)
        .map(|s| s.id)
        .ok_or("no recovery slot")?;
    let keys = open_seals(
        table,
        &vault_id,
        &slot,
        &sk,
        &store::read_seals(root, &vault_id)?,
    )?;
    Ok((chain, keys))
}

pub fn load_chain(root: &Path, vault: &VaultId, start: &Start) -> Res<Chain> {
    let mut tables = Vec::new();
    for t in store::read_tables(root, vault)? {
        tables.push((t.hash(vault)?, t.to_bytes(vault)?, t.ver));
    }
    tables.sort_by_key(|t| t.2);
    let anchor = match start {
        Start::Device(_) => device::read_anchor(root)?,
        Start::Newest => tables.last().ok_or("no slot table")?.0,
    };
    let first = tables
        .iter()
        .find(|t| t.0 == anchor)
        .ok_or("the table this device started from isn't here")?;
    let mut chain = Chain::anchor(vault, &first.1)?;
    // an anchor that is a prune point knows older branches are below it
    if matches!(start, Start::Device(_)) && device::read_pruned(root) == Some(anchor) {
        chain.prune(anchor)?;
    }
    if let Start::Device(ack) = start {
        chain.set_ack(ack.clone());
        chain.set_taken(device::read_taken(root)?);
    }
    let mut left: Vec<_> = tables.into_iter().filter(|t| t.0 != anchor).collect();
    loop {
        let before = left.len();
        let mut waiting = Vec::new();
        for (hash, bytes, ver) in left {
            let sigs = store::read_sigs(root, vault, &hash)?;
            // a table that is refused outright is just left out
            if let Ok(Offer::Waiting(_)) = chain.offer(&bytes, &sigs) {
                waiting.push((hash, bytes, ver));
            }
        }
        left = waiting;
        if left.is_empty() || left.len() == before {
            break;
        }
    }
    if matches!(start, Start::Device(_)) {
        device::write_taken(root, &chain.taken())?;
    }
    if !chain.forks().is_empty() {
        eprintln!("!! the slot tables have forked, this device keeps using the one it has");
    }
    // a branch that forked before the last checkpoint is never accepted, but it is shown
    for d in chain.dropped() {
        store::say_once(
            &hex(&d.hash),
            &format!(
                "a slot table from before the last checkpoint was dropped (forked from {}), it revokes {} device(s), {}",
                d.parent
                    .map_or("nothing".to_string(), |p| hex(&p)[..8].to_string()),
                d.revoked.len(),
                if d.applied {
                    "already applied"
                } else {
                    "not applied"
                }
            ),
        );
    }
    if chain.dropped_unshown() > 0 {
        store::say_once(
            "dropped-more",
            &format!(
                "{} more dropped branches aren't listed",
                chain.dropped_unshown()
            ),
        );
    }
    Ok(chain)
}

// the table this device is on, and the summaries that count: a summary someone planted under this device's id would move
// its counter and ack, so only ones it signed do
fn current(
    root: &Path,
    vault: &VaultId,
    device: &DeviceId,
    pk: &[u8; 32],
) -> Res<(SlotTable, Vec<Summary>)> {
    let mut summaries = store::read_summaries(root, vault)?;
    summaries.retain(|s| s.dev != *device || s.verify(vault, pk).is_ok());
    let table = current_table(root, vault, &own_start(&summaries, device))?;
    if table.retired.contains(device) {
        return Err("this device was revoked".into());
    }
    Ok((table, summaries))
}

// this device's slot of a kind: device-pin for the PIN, device for the index alone
fn device_slot(table: &SlotTable, me: &DeviceId, kind: SlotKind) -> Res<SlotId> {
    let mine = table
        .devices
        .iter()
        .find(|d| d.id == *me)
        .ok_or("this device isn't in the table")?;
    table
        .slots
        .iter()
        .find(|s| s.kind == kind && mine.slots.contains(&s.id))
        .map(|s| s.id)
        .ok_or_else(|| format!("this device has no {} slot", kind.as_str()).into())
}

// what the PIN opens: the keys this device's slot holds in the current table, and the device's signing seed
pub fn unlock(root: &Path, pin: &[u8]) -> Res<(Keys, Secret<32>)> {
    let local = Local::load(root)?;
    let un = local.unlock(pin)?;
    let (table, _) = current(root, &local.vault, &local.device, &public_key(&un.sign))?;
    let slot = device_slot(&table, &local.device, SlotKind::DevicePin)?;
    let keys = open_seals(
        &table,
        &local.vault,
        &slot,
        &un.slot_sk,
        &store::read_seals(root, &local.vault)?,
    )
    .map_err(|_| "wrong PIN")?;
    Ok((keys, un.sign))
}

// this device's index slot, no PIN. None for a device made before index slots
pub fn open_index_slot(root: &Path) -> Res<Option<Keys>> {
    let Some(sk) = device::index_key(root)? else {
        return Ok(None);
    };
    let (vault, me) = device::ids(root)?;
    let (table, _) = current(root, &vault, &me, &anchor_key(root, &vault, &me)?)?;
    let slot = device_slot(&table, &me, SlotKind::Device)?;
    let keys = open_seals(
        &table,
        &vault,
        &slot,
        &sk,
        &store::read_seals(root, &vault)?,
    )
    .map_err(|_| "the index slot doesn't open, local/index.* doesn't match the table")?;
    Ok(Some(keys))
}

pub fn open_pin(root: &Path, pin: &[u8]) -> Res<Open> {
    let (keys, sign) = unlock(root, pin)?;
    open_with(root, keys, Some(sign))
}

// with keys already in hand, as tacitd holds them. without the signing seed it only reads: the wake-up work (the floor's
// re-seal, the checkpoint ack, the summary) waits for a request that has it, and a write would be refused as unsigned
pub fn open_with(root: &Path, keys: Keys, sign: Option<Secret<32>>) -> Res<Open> {
    let (vault_id, me) = device::ids(root)?;
    let pk = match &sign {
        Some(s) => public_key(s),
        None => anchor_key(root, &vault_id, &me)?,
    };
    let (table, summaries) = current(root, &vault_id, &me, &pk)?;
    // the counter file could be lost, the entries this device already wrote say how far it got
    let entries = store::read_entries(root, &vault_id)?;
    // only what this device signed can say how far it got, a planted file with its ID and a huge n mustn't move the counter
    let own = entries
        .iter()
        .filter(|e| e.dev == me && e.verify(&vault_id, &pk).is_ok())
        .map(|e| e.n)
        .chain(summaries.iter().filter(|s| s.dev == me).map(|s| s.n))
        .max()
        .unwrap_or(0);
    let n = device::read_counter(root)?.max(own);
    let revoked = table
        .devices
        .iter()
        .any(|d| d.id == me && d.state == DeviceState::Revoked);
    let signs = sign.is_some();
    let seed = sign.unwrap_or_else(|| Secret::random(&mut SysRng));
    let mut vault = Vault::new(vault_id, table, keys, me, seed, n);
    freeze_to_floor(root, &mut vault)?;
    let merged = device::read_merged(root)?;
    for e in load_entries(&mut vault, entries, &merged)? {
        store::delete_entry(root, &vault_id, &e)?;
    }
    if revoked {
        eprintln!(
            "!! this device was revoked, it reads what it already had keys for and nothing newer"
        );
    }
    let mut open = Open {
        root: root.to_path_buf(),
        vault,
    };
    if signs {
        keep_up(&mut open, &summaries)?;
    }
    device::write_merged(root, open.vault.held_hashes())?;
    Ok(open)
}

fn floor_is_start(f: &Floor) -> bool {
    f.ep == 1 && f.live.is_empty() && f.cut == Vv::default()
}

// what a device does when it wakes, the way a daemon would between requests: take a commit's floor, re-seal into an open
// checkpoint and say so in a summary (only when it has something new to say)
fn keep_up(o: &mut Open, summaries: &[Summary]) -> Res<()> {
    let table = o.vault.table().clone();
    let vault_id = o.vault.id();
    let mut rng = SysRng;
    if !floor_is_start(&table.floor) {
        let chunks = store::read_manifests(&o.root, &table.floor.live)?;
        let resealed = o
            .vault
            .apply_commit(table.clone(), Keys::new(), &chunks, &mut rng)?;
        for e in &resealed {
            save(o, e)?;
        }
        store::drop_seals_below(&o.root, table.floor.ep)?;
    }
    // without the current epoch's keys (revoked) there is nothing to say
    if !o.vault.holds_epoch(table.epoch) {
        return Ok(());
    }
    let tab = table.hash(&vault_id)?;
    let mut ack = None;
    if let Some(next) = &table.next {
        // a revoked device has no key at the new epoch and can't ack
        if o.vault.holds_epoch(next.ep) {
            for e in o.vault.reseal(next.ep, None, &mut rng)? {
                save(o, &e)?;
            }
            let chunks = o.vault.manifest(next)?;
            for c in &chunks {
                store::write_manifest(&o.root, c)?;
            }
            ack = o.vault.ack(next).ok();
        }
    }
    let latest = latest_of(summaries, &o.vault.device());
    if !latest.is_some_and(|s| s.tab == tab && s.ack == ack) {
        let s = o.vault.summarize(tab, ack, now())?;
        device::write_counter(&o.root, o.vault.counter())?;
        store::write_summary(&o.root, &vault_id, &s)?;
    }
    tidy(o)
}

// what nothing needs any more goes from the disk: older summaries, manifests no floor or ack names, and the tables below the
// prune point (the device's anchor moves up to it, so nothing older is looked for)
fn tidy(o: &Open) -> Res<()> {
    let root = &o.root;
    let vault = o.vault.id();
    let table = o.vault.table();
    store::keep_latest_summaries(root, &vault, table)?;
    let latest = store::read_summaries(root, &vault)?;
    let mut keep: Vec<ObjectId> = table.floor.live.clone();
    keep.extend(
        latest
            .iter()
            .filter_map(|s| s.ack.as_ref())
            .flat_map(|a| a.live.clone()),
    );
    store::drop_manifests_except(root, &keep)?;

    let mut peers = Peers::default();
    let mut verified = Vec::new();
    for s in latest {
        // a summary that doesn't verify just isn't counted
        if peers.offer(s.clone(), &vault, table).is_ok() {
            verified.push(s);
        }
    }
    let Some(tabs) = peers.tabs(table) else {
        return Ok(());
    };
    // own ack from the ones the device signed only, same as when it opened
    let me = o.vault.device();
    let chain = load_chain(root, &vault, &own_start(&verified, &me))?;
    if let Some(point) = chain.prune_point(&tabs) {
        let ver = store::read_tables(root, &vault)?
            .into_iter()
            .find(|t| t.hash(&vault).is_ok_and(|h| h == point))
            .map(|t| t.ver);
        if let Some(ver) = ver {
            // pruned first, a crash between the two leaves a stale one that is ignored and the next tidy redoes both
            device::write_pruned(root, &point)?;
            device::write_anchor(root, &point)?;
            // after the anchor, a crash in between leaves the list too long, never too short
            device::write_taken(root, &chain.taken_above(&point))?;
            store::drop_tables_below(root, &vault, ver)?;
        }
    }
    Ok(())
}

// the counter goes to disk before the entry does
pub fn save(o: &Open, e: &Entry) -> Res<()> {
    device::write_counter(&o.root, o.vault.counter())?;
    store::write_entry(&o.root, &o.vault.id(), e)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tacit_core::secret::Secret;
    use tacit_core::summary::Ack;

    #[test]
    fn a_summary_planted_under_this_devices_id_doesnt_move_its_ack() {
        let root = std::env::temp_dir().join(format!("tacitd-start-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (vault, made) = crate::make_vault(&root, b"1234", b"password", None).unwrap();
        crate::write_vault(&root, &vault, &made).unwrap();
        let (_, device) = device::ids(&root).unwrap();
        let own = Ack {
            next: [5; 32],
            live: vec![],
        };
        let sign = Local::load(&root).unwrap().unlock(b"1234").unwrap().sign;
        let s = Summary::sign(&sign, &vault, device, 1, [0; 32], Some(own.clone()), 0).unwrap();
        store::write_summary(&root, &vault, &s).unwrap();
        let planted = Ack {
            next: [7; 32],
            live: vec![],
        };
        let s = Summary::sign(
            &Secret::new([9; 32]),
            &vault,
            device,
            99,
            [0; 32],
            Some(planted.clone()),
            0,
        )
        .unwrap();
        store::write_summary(&root, &vault, &s).unwrap();
        // read unchecked it would be this device's latest ack
        let all = store::read_summaries(&root, &vault).unwrap();
        assert!(matches!(own_start(&all, &device), Start::Device(Some(a)) if a == planted));
        assert!(matches!(
            device_start(&root, &vault, &device).unwrap(),
            Start::Device(Some(a)) if a == own
        ));
        let _ = std::fs::remove_dir_all(&root);
    }
}
