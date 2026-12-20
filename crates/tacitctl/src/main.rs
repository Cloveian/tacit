// tacitctl: a vault in a directory, from the terminal (the step 2 demo, one device, no deamon)
mod demo;
mod device;
mod login;
mod rng;
#[cfg(test)]
mod sim;
mod store;
mod term;

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rand_core::Rng;
use tacit_core::admin::sign_with_secrets;
use tacit_core::argon2::FLOOR;
use tacit_core::chain::{Chain, Offer};
use tacit_core::checkpoint;
use tacit_core::enroll::{EnrollIn, enroll};
use tacit_core::entry::{Entry, EntryId};
use tacit_core::keys::KeyKind;
use tacit_core::object::{ObjectId, VaultId};
use tacit_core::open::{Keys, open_seals, recovery_slot_key};
use tacit_core::peers::Peers;
use tacit_core::rotate::{RotateIn, rotate};
use tacit_core::secret::Secret;
use tacit_core::setup::{Setup, SetupIn, setup};
use tacit_core::slot::SlotKind;
use tacit_core::summary::{Ack, Summary};
use tacit_core::table::{DeviceState, Floor, SlotTable};
use tacit_core::tablesig::TableSig;
use tacit_core::tablesig::public_key;
use tacit_core::totp;
use tacit_core::trigger::{self, Retirable};
use tacit_core::vault::{Accept, Flag, Record, Vault};
use tacit_core::vv::DeviceId;
use tacit_core::vv::Vv;
use tacit_core::words;
use zeroize::Zeroizing;

use crate::device::Local;
use crate::login::FIELDS;
use crate::rng::SysRng;

pub type Res<T> = Result<T, Box<dyn Error>>;

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.is_ascii() || s.len() % 2 != 0 {
        return None;
    }
    (0..s.len() / 2)
        .map(|i| {
            s.get(2 * i..2 * i + 2)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
        })
        .collect()
}

const SWITCHES: [&str; 7] = [
    "show",
    "no-confirm",
    "export",
    "generate",
    "auto",
    "fast",
    "keep",
];
// --password and --totp land in ps and shell history, fine for the demo
const VALUES: [&str; 7] = [
    "title", "username", "url", "password", "totp", "notes", "length",
];

#[derive(Default)]
struct Opts {
    pos: Vec<String>,
    values: BTreeMap<String, String>,
    switches: BTreeSet<String>,
}

fn parse(args: &[String]) -> Res<Opts> {
    let mut o = Opts::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.strip_prefix("--") {
            Some(f) if SWITCHES.contains(&f) => {
                o.switches.insert(f.to_string());
            }
            Some(f) if VALUES.contains(&f) => {
                let v = it.next().ok_or(format!("--{f} needs a value"))?;
                o.values.insert(f.to_string(), v.clone());
            }
            Some(f) => return Err(format!("unknown flag --{f}").into()),
            None => o.pos.push(a.clone()),
        }
    }
    Ok(o)
}

impl Opts {
    fn dir(&self) -> Res<PathBuf> {
        self.pos
            .first()
            .map(PathBuf::from)
            .ok_or_else(|| "which vault directory?".into())
    }

    fn name(&self) -> Res<&str> {
        self.pos
            .get(1)
            .map(String::as_str)
            .ok_or_else(|| "which login (title or id)?".into())
    }
}

// a vault opened with this device's PIN
struct Open {
    root: PathBuf,
    vault: Vault,
}

// offered again until a pass adds nothing: an entry waits for others it names, whatever order the files came in
// returns the entries the table's floor threw out, which the caller can delete from its disk
fn load_entries(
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
fn freeze_to_floor(root: &Path, vault: &mut Vault) -> Res<()> {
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
enum Start {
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

fn load_chain(root: &Path, vault: &VaultId, start: &Start) -> Res<Chain> {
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

fn open_device(root: &Path) -> Res<Open> {
    let pin = term::secret("PIN: ", Some("TACIT_PIN"))?;
    open_pin(root, pin.as_bytes())
}

fn open_pin(root: &Path, pin: &[u8]) -> Res<Open> {
    let local = Local::load(root)?;
    let un = local.unlock(pin)?;
    // a summary someone planted under this device's id would move its counter and ack, so only ones it signed count
    let pk = public_key(&un.sign);
    let mut summaries = store::read_summaries(root, &local.vault)?;
    summaries.retain(|s| s.dev != local.device || s.verify(&local.vault, &pk).is_ok());
    let table = current_table(root, &local.vault, &own_start(&summaries, &local.device))?;
    if table.retired.contains(&local.device) {
        return Err("this device was revoked".into());
    }
    let slot = table
        .devices
        .iter()
        .find(|d| d.id == local.device)
        .and_then(|d| d.slots.first())
        .ok_or("this device isn't in the table")?;
    let keys = open_seals(
        &table,
        &local.vault,
        slot,
        &un.slot_sk,
        &store::read_seals(root, &local.vault)?,
    )
    .map_err(|_| "wrong PIN")?;
    // the counter file could be lost, the entries this device already wrote say how far it got
    let entries = store::read_entries(root, &local.vault)?;
    // only what this device signed can say how far it got, a planted file with its ID and a huge n mustn't move the counter
    let own = entries
        .iter()
        .filter(|e| e.dev == local.device && e.verify(&local.vault, &pk).is_ok())
        .map(|e| e.n)
        .chain(
            summaries
                .iter()
                .filter(|s| s.dev == local.device)
                .map(|s| s.n),
        )
        .max()
        .unwrap_or(0);
    let n = device::read_counter(root)?.max(own);
    let revoked = table
        .devices
        .iter()
        .any(|d| d.id == local.device && d.state == DeviceState::Revoked);
    let mut vault = Vault::new(local.vault, table, keys, local.device, un.sign, n);
    freeze_to_floor(root, &mut vault)?;
    let merged = device::read_merged(root)?;
    for e in load_entries(&mut vault, entries, &merged)? {
        store::delete_entry(root, &local.vault, &e)?;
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
    keep_up(&mut open, &summaries)?;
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
            store::drop_tables_below(root, &vault, ver)?;
        }
    }
    Ok(())
}

// the counter goes to disk before the entry does
fn save(o: &Open, e: &Entry) -> Res<()> {
    device::write_counter(&o.root, o.vault.counter())?;
    store::write_entry(&o.root, &o.vault.id(), e)
}

fn first(r: &Record, name: &str) -> Option<String> {
    r.fields
        .iter()
        .find(|f| f.name == name)
        .map(|f| String::from_utf8_lossy(&f.plain).into_owned())
}

fn find(v: &Vault, name: &str) -> Res<(EntryId, Record)> {
    let mut hits = Vec::new();
    let lower = name.to_lowercase();
    for id in v.ids() {
        if let Some(r) = v.get(&id)? {
            let title = first(&r, "title").unwrap_or_default();
            let by_id = name.len() >= 4 && hex(&id).starts_with(&lower);
            if title.eq_ignore_ascii_case(name) || by_id {
                hits.push((id, r));
            }
        }
    }
    match hits.len() {
        0 => Err(format!("no login called {name}").into()),
        1 => hits.pop().ok_or_else(|| "no login".into()),
        _ => Err("several logins match, use the id from `list`".into()),
    }
}

// field name, the key it sits under, the plaintext
type Given = (&'static str, KeyKind, Zeroizing<Vec<u8>>);

fn given(o: &Opts) -> Res<Vec<Given>> {
    let mut out = Vec::new();
    for (name, kind) in FIELDS {
        let mut value = o.values.get(name).cloned();
        if name == "password" && o.switches.contains("generate") {
            let len = o
                .values
                .get("length")
                .map_or(Ok(20), |l| l.parse::<usize>())?;
            let pw = login::generate(len, &mut SysRng);
            println!("generated password: {pw}");
            value = Some(pw);
        }
        if name == "totp" {
            if let Some(seed) = &value {
                totp::code(&totp::seed_from_base32(seed)?, totp::DEFAULT, 0)?;
            }
        }
        if let Some(v) = value {
            out.push((name, kind, Zeroizing::new(v.into_bytes())));
        }
    }
    Ok(out)
}

fn put(o: &mut Open, id: EntryId, fields: &[Given]) -> Res<()> {
    let refs: Vec<(&str, KeyKind, &[u8])> = fields
        .iter()
        .map(|(n, k, v)| (*n, *k, v.as_slice()))
        .collect();
    let e = o.vault.put(id, &refs, &mut SysRng)?;
    save(o, &e)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn code_line(seed: &str) -> Res<String> {
    let t = now();
    let code = totp::code(&totp::seed_from_base32(seed)?, totp::DEFAULT, t)?;
    Ok(format!(
        "{code} ({} s left)",
        totp::remaining(totp::DEFAULT, t)
    ))
}

fn print_list(v: &Vault) -> Res<()> {
    let mut rows = Vec::new();
    for id in v.ids() {
        if let Some(r) = v.get(&id)? {
            rows.push((
                first(&r, "title").unwrap_or_default(),
                first(&r, "username").unwrap_or_default(),
                id,
            ));
        }
    }
    rows.sort();
    for (title, user, id) in &rows {
        println!("{}  {title:<24} {user}", &hex(id)[..8]);
    }
    println!(
        "{} login{}",
        rows.len(),
        if rows.len() == 1 { "" } else { "s" }
    );
    Ok(())
}

fn print_export(v: &Vault) -> Res<()> {
    let mut all = Vec::new();
    for id in v.ids() {
        if let Some(r) = v.get(&id)? {
            let mut m = serde_json::Map::new();
            m.insert("id".into(), hex(&id).into());
            for (name, _) in FIELDS {
                if let Some(val) = first(&r, name) {
                    m.insert(name.into(), val.into());
                }
            }
            if !r.conflicts.is_empty() {
                m.insert("conflicts".into(), r.conflicts.clone().into());
            }
            if !r.unreadable.is_empty() {
                m.insert("unreadable".into(), r.unreadable.clone().into());
            }
            all.push(serde_json::Value::Object(m));
        }
    }
    println!("{}", serde_json::to_string_pretty(&all)?);
    Ok(())
}

fn init(o: &Opts) -> Res<()> {
    let root = o.dir()?;
    if !is_free(&root) {
        return Err("that directory already has something in it".into());
    }
    let made = run_init(&root, o);
    if made.is_err() {
        // the directory was new or empty when this started
        let _ = fs::remove_dir_all(&root);
    }
    made
}

// the device files are written, the vault objects wait for write_vault (a key not confirmed keeps nothing)
fn make_vault(root: &Path, pin: &[u8], password: &[u8]) -> Res<(VaultId, Setup)> {
    let mut rng = SysRng;
    let local = Local::create(root, None, &mut rng)?;
    let un = local.unlock(pin)?;
    let made = setup(
        &SetupIn {
            vault: local.vault,
            device: local.device,
            device_sign: public_key(&un.sign),
            device_slot: un.slot_pub,
            password,
            retyped: password,
            argon: FLOOR,
        },
        &mut rng,
    )?;
    Ok((local.vault, made))
}

fn write_vault(root: &Path, vault: &VaultId, made: &Setup) -> Res<()> {
    store::write_table(root, vault, &made.table)?;
    device::write_anchor(root, &made.table.hash(vault)?)?;
    for seal in &made.seals {
        store::write_seal(root, vault, seal)?;
    }
    Ok(())
}

// only a missing or readable-and-empty directory is ours to clean up after
fn is_free(root: &Path) -> bool {
    match fs::read_dir(root) {
        Ok(mut d) => d.next().is_none(),
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    }
}

fn run_init(root: &Path, o: &Opts) -> Res<()> {
    let pin = term::new_secret("new PIN", "TACIT_PIN")?;
    let password = term::new_secret("vault password", "TACIT_PASSWORD")?;
    let (vault, made) = make_vault(root, pin.as_bytes(), password.as_bytes())?;

    println!(
        "\nTwo recovery keys. With the password they open this vault if every device is lost."
    );
    println!("Write each on paper and keep the two apart. They are shown once.\n");
    for (i, secret) in made.printed.iter().enumerate() {
        println!("Recovery key {} of 2", i + 1);
        for row in key_rows(secret) {
            println!("  {row}");
        }
        println!();
    }
    if !o.switches.contains("no-confirm") {
        for (i, secret) in made.printed.iter().enumerate() {
            confirm_key(i, secret)?;
        }
    }

    write_vault(root, &vault, &made)?;
    println!("vault made in {}", root.display());
    Ok(())
}

// the 24 words, numbered, six to a row
fn key_rows(secret: &Secret<32>) -> Vec<String> {
    let w = words::to_words(secret);
    let all: Vec<&str> = w.split(' ').collect();
    all.chunks(6)
        .enumerate()
        .map(|(row, chunk)| {
            let line: Vec<String> = chunk
                .iter()
                .enumerate()
                .map(|(j, word)| format!("{:>2} {word:<8}", row * 6 + j + 1))
                .collect();
            line.join(" ")
        })
        .collect()
}

// the saved key typed back, three tries
fn confirm_key(i: usize, secret: &Secret<32>) -> Res<()> {
    for _ in 0..3 {
        let typed = term::secret(
            &format!("type recovery key {} back (24 words): ", i + 1),
            None,
        )?;
        match words::from_words(&typed) {
            Ok(back) if back.ct_eq(secret) => return Ok(()),
            _ => eprintln!("that isn't it, try again"),
        }
    }
    Err("recovery key not confirmed, nothing was kept".into())
}

fn add(o: &Opts) -> Res<()> {
    let mut open = open_device(&o.dir()?)?;
    if !o.values.contains_key("title") {
        return Err("add needs --title".into());
    }
    let mut id = [0u8; 16];
    SysRng.fill_bytes(&mut id);
    put(&mut open, id, &given(o)?)?;
    println!("added {}", &hex(&id)[..8]);
    Ok(())
}

fn edit(o: &Opts) -> Res<()> {
    let mut open = open_device(&o.dir()?)?;
    let (id, _) = find(&open.vault, o.name()?)?;
    let fields = given(o)?;
    if fields.is_empty() {
        return Err(
            "nothing to change, give some of --title --username --url --password --totp --notes"
                .into(),
        );
    }
    put(&mut open, id, &fields)?;
    println!("changed {}", &hex(&id)[..8]);
    Ok(())
}

fn remove(o: &Opts) -> Res<()> {
    let mut open = open_device(&o.dir()?)?;
    let (id, _) = find(&open.vault, o.name()?)?;
    let e = open.vault.delete(id)?;
    save(&open, &e)?;
    println!("removed {}", &hex(&id)[..8]);
    Ok(())
}

fn show(o: &Opts) -> Res<()> {
    let open = open_device(&o.dir()?)?;
    let (id, r) = find(&open.vault, o.name()?)?;
    println!("id:       {}", hex(&id));
    for (name, _) in FIELDS {
        for f in r.fields.iter().filter(|f| f.name == name) {
            let text = String::from_utf8_lossy(&f.plain);
            let shown = match name {
                "password" if !o.switches.contains("show") => {
                    "********  (--show to print)".to_string()
                }
                "totp" => code_line(&text)?,
                _ => text.into_owned(),
            };
            println!("{name:<9} {shown}");
        }
    }
    for c in &r.conflicts {
        println!("!! {c} has concurrent values, write one over them");
    }
    for f in &r.unreadable {
        println!("!! {f} can't be opened, its key isn't held here or the data is damaged");
    }
    for (f, dev) in &r.reused {
        println!(
            "!! {f} was written twice under one counter by device {}, most likely a restore from backup",
            &hex(dev)[..8]
        );
    }
    Ok(())
}

fn code(o: &Opts) -> Res<()> {
    let open = open_device(&o.dir()?)?;
    let (_, r) = find(&open.vault, o.name()?)?;
    let seed = first(&r, "totp").ok_or("that login has no totp seed")?;
    println!("{}", code_line(&seed)?);
    Ok(())
}

fn list(o: &Opts) -> Res<()> {
    let root = o.dir()?;
    let open = open_device(&root)?;
    print_list(&open.vault)?;
    // on stderr like the other notes, so a piped list stays a list
    if checkpoint_due(&root, &open.vault)? {
        eprintln!(
            "\na checkpoint is due, `tacitctl checkpoint` retires what deletes and old tables left"
        );
    }
    Ok(())
}

// what a commit would retire has grown past the limit, and none is open already
fn checkpoint_due(root: &Path, vault: &Vault) -> Res<bool> {
    if vault.table().next.is_some() {
        return Ok(false);
    }
    let (vault_id, device) = device::ids(root)?;
    let start = own_start(&store::read_summaries(root, &vault_id)?, &device);
    let chain = load_chain(root, &vault_id, &start)?;
    Ok(Retirable::of(vault, &chain)?.due(trigger::DEFAULT_LIMIT))
}

fn export(o: &Opts) -> Res<()> {
    print_export(&open_device(&o.dir()?)?.vault)
}

// no device key at all: the password and two printed keys
fn recover(o: &Opts) -> Res<()> {
    let root = o.dir()?;
    device::ids(&root)?;
    let (password, printed) = ask_password_and_keys()?;
    let vault = open_recovered(&root, password.as_bytes(), &printed)?;
    eprintln!("opened with the password and two printed keys, no device key used\n");
    if o.switches.contains("export") {
        print_export(&vault)
    } else {
        print_list(&vault)
    }
}

// the vault password, then the two printed keys as words
fn ask_password_and_keys() -> Res<(Zeroizing<String>, Vec<Secret<32>>)> {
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

// the current table and every key the recovery slot holds, from the password and the printed keys
fn recovered_keys(
    root: &Path,
    password: &[u8],
    printed: &[Secret<32>],
    newest: bool,
) -> Res<(SlotTable, Keys)> {
    let (vault_id, device) = device::ids(root)?;
    let start = if newest {
        Start::Newest
    } else {
        own_start(&store::read_summaries(root, &vault_id)?, &device)
    };
    let table = current_table(root, &vault_id, &start)?;
    let sk = recovery_slot_key(&table, &vault_id, printed, password)
        .map_err(|_| "the password and keys don't open this vault")?;
    let slot = table
        .slots
        .iter()
        .find(|s| s.kind == SlotKind::Recovery)
        .map(|s| s.id)
        .ok_or("no recovery slot")?;
    let keys = open_seals(
        &table,
        &vault_id,
        &slot,
        &sk,
        &store::read_seals(root, &vault_id)?,
    )?;
    Ok((table, keys))
}

fn open_recovered(root: &Path, password: &[u8], printed: &[Secret<32>]) -> Res<Vault> {
    let (vault_id, _) = device::ids(root)?;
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
fn enroll_device(o: &Opts) -> Res<()> {
    let root = o.dir()?;
    let new_root = PathBuf::from(o.pos.get(1).ok_or("where should the new device live?")?);
    if !is_free(&new_root) {
        return Err("that directory already has something in it".into());
    }
    let (password, printed) = ask_password_and_keys()?;
    let (parent, keys) = recovered_keys(&root, password.as_bytes(), &printed, false)?;
    let pin = term::new_secret("PIN for the new device", "TACIT_NEW_PIN")?;
    let made = make_device(&root, &new_root, &parent, &keys, &password, &printed, &pin);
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

fn make_device(
    root: &Path,
    new_root: &Path,
    parent: &SlotTable,
    keys: &Keys,
    password: &str,
    printed: &[Secret<32>],
    pin: &str,
) -> Res<DeviceId> {
    let mut rng = SysRng;
    let (vault, _) = device::ids(root)?;
    let local = Local::create(new_root, Some(vault), &mut rng)?;
    let un = local.unlock(pin.as_bytes())?;
    let made = enroll(
        &EnrollIn {
            vault,
            parent,
            device: local.device,
            device_sign: public_key(&un.sign),
            device_slot: un.slot_pub,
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
    store::write_table(root, &vault, &made.table)?;
    for seal in &made.seals {
        store::write_seal(root, &vault, seal)?;
    }
    for s in &sigs {
        store::write_sig(root, &vault, s)?;
    }
    store::sync(root, new_root)?;
    device::write_anchor(new_root, &made.hash)?;
    Ok(local.device)
}

// revoke a device: the keys rotate without it, and every other device re-seals into the new epoch next time it opens
fn revoke_device(o: &Opts) -> Res<()> {
    let root = o.dir()?;
    let which = o.name()?.to_lowercase();
    let mut on_this_device = open_device(&root)?;
    let (password, printed) = ask_password_and_keys()?;
    let (victim, epoch) = revoke(&mut on_this_device, &which, &password, &printed)?;
    println!(
        "revoked device {}, the keys moved to epoch {}. a commit retires the old epoch once every other device has re-sealed",
        &hex(&victim)[..8],
        epoch
    );
    Ok(())
}

// returns the revoked device and the epoch the keys moved to. `which` is the start of its ID
fn revoke(
    on_this_device: &mut Open,
    which: &str,
    password: &str,
    printed: &[Secret<32>],
) -> Res<(DeviceId, u64)> {
    let (victim, epoch) = rotation(on_this_device, Some(which), None, password, printed)?;
    Ok((victim.ok_or("no device was revoked")?, epoch))
}

// a new password: the recovery secret is split again and every key rotates
fn change_password(o: &Opts) -> Res<()> {
    let root = o.dir()?;
    let mut on_this_device = open_device(&root)?;
    let (password, printed) = ask_password_and_keys()?;
    let new = term::new_secret("new vault password", "TACIT_NEW_PASSWORD")?;
    let (_, epoch) = rotation(&mut on_this_device, None, Some(&new), &password, &printed)?;
    println!(
        "the password is changed, the keys moved to epoch {epoch}. the old password stops opening the recovery slot, and the paper keys' old shares go with it. a commit retires the old epoch once every other device has re-sealed"
    );
    Ok(())
}

// one rotation, signed with the password and printed keys: revokes the device `which` starts (if any) and changes the
// password (if `new_password`). returns the revoked device and the new epoch
fn rotation(
    on_this_device: &mut Open,
    which: Option<&str>,
    new_password: Option<&str>,
    password: &str,
    printed: &[Secret<32>],
) -> Res<(Option<DeviceId>, u64)> {
    let root = on_this_device.root.clone();
    let root = root.as_path();
    let (parent, keys) = recovered_keys(root, password.as_bytes(), printed, false)?;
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
    let rot = rotate(
        &RotateIn {
            vault,
            parent: &parent,
            revoke: victim.as_slice(),
            password: new_password.unwrap_or(password).as_bytes(),
            cut: on_this_device.vault.cut(),
            resplit: new_password.map(str::as_bytes),
        },
        &mut SysRng,
    )?;
    let mut sigs = sign_with_secrets(
        &vault,
        &parent,
        &keys,
        password.as_bytes(),
        printed,
        &rot.hash,
    )?;
    sigs.push(rot.signer_sig.clone());
    admit_table(root, &parent, &rot.table, &sigs)?;
    for seal in &rot.seals {
        store::write_seal(root, &vault, seal)?;
    }
    // what this device merged from the revoked one goes into the new epoch now, since the revoked device's own entries
    // are skipped from here on and a reload wouldn't have them
    let new_keys = rot
        .keys
        .iter()
        .map(|(k, v)| (*k, Secret::new(*v.expose())))
        .collect();
    on_this_device.vault.adopt(rot.table.clone(), new_keys);
    for e in on_this_device
        .vault
        .reseal(rot.table.epoch, None, &mut SysRng)?
    {
        save(on_this_device, &e)?;
    }
    Ok((victim, rot.table.epoch))
}

// the table goes through the same check the other devices make, then it and its signatures are written
fn admit_table(root: &Path, parent: &SlotTable, table: &SlotTable, sigs: &[TableSig]) -> Res<()> {
    let (vault, _) = device::ids(root)?;
    let mut chain = Chain::anchor(&vault, &parent.to_bytes(&vault)?)?;
    if !matches!(
        chain.offer(&table.to_bytes(&vault)?, sigs)?,
        Offer::Accepted(_)
    ) {
        return Err("the password and keys don't satisfy the admin rule".into());
    }
    store::write_table(root, &vault, table)?;
    for s in sigs {
        store::write_sig(root, &vault, s)?;
    }
    Ok(())
}

// open a checkpoint without a rotation: every device then re-seals what is under it and acks, and `commit` retires the rest
fn open_checkpoint(o: &Opts) -> Res<()> {
    let root = o.dir()?;
    let this = open_device(&root)?;
    let (password, printed) = ask_password_and_keys()?;
    open_checkpoint_on(&this, &password, &printed)?;
    println!(
        "a checkpoint is open. each device acks it when it next opens, then `commit` retires what it covers"
    );
    Ok(())
}

fn open_checkpoint_on(this: &Open, password: &str, printed: &[Secret<32>]) -> Res<()> {
    let root = this.root.as_path();
    let (parent, keys) = recovered_keys(root, password.as_bytes(), printed, false)?;
    let vault = this.vault.id();
    let table = checkpoint::open(&vault, &parent, &this.vault.cut())?;
    let sigs = sign_with_secrets(
        &vault,
        &parent,
        &keys,
        password.as_bytes(),
        printed,
        &table.hash(&vault)?,
    )?;
    admit_table(root, &parent, &table, &sigs)
}

// commit the open checkpoint, when every device that isn't revoked has acked the same manifest
fn commit_checkpoint(o: &Opts) -> Res<()> {
    let root = o.dir()?;
    let (password, printed) = ask_password_and_keys()?;
    let (ep, gone) = commit(&root, &password, &printed)?;
    println!(
        "committed: epochs below {ep} and {gone} revoked device(s) retire when each device next opens"
    );
    Ok(())
}

// returns the floor's epoch and how many devices retire
fn commit(root: &Path, password: &str, printed: &[Secret<32>]) -> Res<(u64, usize)> {
    let (table, keys) = recovered_keys(root, password.as_bytes(), printed, false)?;
    let (vault, _) = device::ids(root)?;
    let next = table.next.clone().ok_or("no checkpoint is open")?;
    let mut peers = Peers::default();
    for s in store::read_summaries(root, &vault)? {
        // a summary that doesn't verify isn't counted, so a planted one can't hold a commit up
        let _ = peers.offer(s, &vault, &table);
    }
    let progress = peers.progress(&table, &next)?;
    for dev in &progress.blocking {
        println!(
            "device {} hasn't acked this checkpoint yet (open it once, or revoke it)",
            &hex(dev)[..8]
        );
    }
    let live = progress.live.ok_or("the checkpoint can't commit yet")?;
    let mut commit = table.clone();
    commit.ver += 1;
    commit.parent = Some(table.hash(&vault)?);
    commit.floor = Floor {
        ep: next.ep,
        cut: next.cut.clone(),
        live,
    };
    commit.next = None;
    commit.epochs.retain(|e| e.n >= next.ep);
    // the devices revoked when this checkpoint opened leave the table for `retired`
    let gone: Vec<DeviceId> = table
        .devices
        .iter()
        .filter(|d| d.state == DeviceState::Revoked)
        .map(|d| d.id)
        .collect();
    commit.devices.retain(|d| !gone.contains(&d.id));
    commit.retired.extend(gone.iter().copied());
    commit.well_formed()?;
    let hash = commit.hash(&vault)?;
    let sigs = sign_with_secrets(&vault, &table, &keys, password.as_bytes(), printed, &hash)?;
    // the same check the other devices will make, with this device's own ack
    let mut chain = Chain::anchor(&vault, &table.to_bytes(&vault)?)?;
    if let Start::Device(ack) =
        own_start(&store::read_summaries(root, &vault)?, &device::ids(root)?.1)
    {
        chain.set_ack(ack);
    }
    if !matches!(
        chain.offer(&commit.to_bytes(&vault)?, &sigs)?,
        Offer::Accepted(_)
    ) {
        return Err("the commit doesn't pass the rules yet".into());
    }
    store::write_table(root, &vault, &commit)?;
    for s in &sigs {
        store::write_sig(root, &vault, s)?;
    }
    Ok((next.ep, gone.len()))
}

// what a carrier does between two devices' directories
fn sync_dirs(o: &Opts) -> Res<()> {
    let a = o.dir()?;
    let b = PathBuf::from(o.pos.get(1).ok_or("sync which other directory?")?);
    let (to_b, to_a) = store::sync(&a, &b)?;
    println!("{to_b} files went to {}, {to_a} came back", b.display());
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.split_first() {
        Some((cmd, rest)) => parse(rest).and_then(|o| match cmd.as_str() {
            "init" => init(&o),
            "add" => add(&o),
            "edit" => edit(&o),
            "rm" => remove(&o),
            "get" => show(&o),
            "totp" => code(&o),
            "list" => list(&o),
            "export" => export(&o),
            "recover" => recover(&o),
            "enroll" => enroll_device(&o),
            "sync" => sync_dirs(&o),
            "revoke" => revoke_device(&o),
            "passwd" => change_password(&o),
            "checkpoint" => open_checkpoint(&o),
            "commit" => commit_checkpoint(&o),
            "demo" => demo::run(&o.switches),
            other => Err(format!("unknown command {other}").into()),
        }),
        None => Err(
            "usage: tacitctl init|add|edit|rm|get|totp|list|export|recover|enroll|sync|revoke|commit|passwd|checkpoint DIR [NAME|OTHER] [flags], or demo"
                .into(),
        ),
    };
    if let Err(e) = result {
        eprintln!("tacitctl: {e}");
        std::process::exit(1);
    }
}
