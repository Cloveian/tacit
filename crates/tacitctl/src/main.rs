// tacitctl: a vault in a directory, from the terminal (the step 2 demo, one device, no deamon)
mod ceremony;
mod demo;
mod device;
mod login;
mod opening;
mod rng;
#[cfg(test)]
mod sim;
mod store;
mod term;
mod tpm;

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rand_core::Rng;
use tacit_core::argon2::FLOOR;
use tacit_core::entry::EntryId;
use tacit_core::keys::KeyKind;
use tacit_core::object::VaultId;
use tacit_core::secret::Secret;
use tacit_core::setup::{Setup, SetupIn, setup};
use tacit_core::tablesig::public_key;
use tacit_core::totp;
use tacit_core::trigger::{self, Retirable};
use tacit_core::vault::{Record, Vault};
use tacit_core::words;
use zeroize::Zeroizing;

use crate::ceremony::{
    ask_password_and_keys, change_password, commit_checkpoint, enroll_device, open_checkpoint,
    open_recovered, revoke_device,
};
use crate::device::Local;
use crate::login::FIELDS;
use crate::opening::{Open, load_chain, open_device, own_start, save};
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
fn make_vault(
    root: &Path,
    pin: &[u8],
    password: &[u8],
    tcti: Option<&str>,
) -> Res<(VaultId, Setup)> {
    let mut rng = SysRng;
    let (local, un) = Local::create(root, None, pin, tcti, &mut rng)?;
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
    let tcti = device::tpm_conf();
    let (vault, made) = make_vault(root, pin.as_bytes(), password.as_bytes(), tcti.as_deref())?;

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
