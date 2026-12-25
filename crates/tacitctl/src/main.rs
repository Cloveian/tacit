// tacitctl: a vault in a directory, from the terminal (the step 2 demo), through tacitd when its serving the folder
mod ceremony;
mod client;
mod demo;
mod login;
#[cfg(test)]
mod sim;
mod term;

pub use tacitd::{
    PASSKEY_EDIT, Res, device, field_text, first, hex, is_passkey, label, make_vault, now, opening,
    rng, shown_fields, store, unhex, write_vault,
};

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use base64ct::{Base64UrlUnpadded, Encoding};
use rand_core::Rng;
use tacit_core::entry::EntryId;
use tacit_core::keys::KeyKind;
use tacit_core::object::VaultId;
use tacit_core::passkey::{self, Passkey};
use tacit_core::secret::Secret;
use tacit_core::totp;
use tacit_core::trigger::{self, Retirable};
use tacit_core::vault::{Record, Vault};
use tacit_core::words;
use zeroize::{Zeroize, Zeroizing};

use crate::ceremony::{
    ask_password_and_keys, change_password, commit_checkpoint, enroll_device, join,
    open_checkpoint, open_recovered, recovered_keys, revoke_device,
};
use crate::login::FIELDS;
use crate::opening::{Open, device_start, load_chain, open_pin, save};
use crate::rng::SysRng;

const SWITCHES: [&str; 8] = [
    "show",
    "plain",
    "no-confirm",
    "export",
    "generate",
    "auto",
    "fast",
    "keep",
];
const VALUES: [&str; 8] = [
    "title", "username", "url", "password", "totp", "notes", "length", "to",
];
// these land in ps and the shell's history, so `-` asks for them instead
const SECRET_VALUES: [&str; 2] = ["password", "totp"];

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

fn find(v: &Vault, name: &str) -> Res<(EntryId, Record)> {
    let mut hits = Vec::new();
    let lower = name.to_lowercase();
    for id in v.ids() {
        if let Some(r) = v.get(&id)? {
            let by_id = name.len() >= 4 && hex(&id).starts_with(&lower);
            if label(&r).1.eq_ignore_ascii_case(name) || by_id {
                hits.push((id, r));
            }
        }
    }
    match hits.len() {
        0 => Err(format!("nothing called {name}").into()),
        1 => hits.pop().ok_or_else(|| "nothing found".into()),
        _ => Err("several items match, use the id from `list`".into()),
    }
}

// field name, the key it sits under, the plaintext
type Given = (&'static str, KeyKind, Zeroizing<Vec<u8>>);

fn given(o: &Opts) -> Res<Vec<Given>> {
    let mut out = Vec::new();
    for (name, kind) in FIELDS {
        let mut value = match o.values.get(name).map(String::as_str) {
            Some("-") if SECRET_VALUES.contains(&name) => {
                Some(term::secret(&format!("{name}: "), None)?)
            }
            v => v.map(|v| Zeroizing::new(v.to_string())),
        };
        if name == "password" && o.switches.contains("generate") {
            let len = o
                .values
                .get("length")
                .map_or(Ok(20), |l| l.parse::<usize>())?;
            let pw = login::generate(len, &mut SysRng);
            println!("generated password: {}", *pw);
            value = Some(pw);
        }
        if name == "totp" {
            if let Some(seed) = &value {
                totp::code(&totp::seed_from_base32(seed)?, totp::DEFAULT, 0)?;
            }
        }
        if let Some(v) = value {
            out.push((name, kind, Zeroizing::new(v.as_bytes().to_vec())));
        }
    }
    Ok(out)
}

fn changes(o: &Opts) -> Res<Vec<Given>> {
    let fields = given(o)?;
    if fields.is_empty() {
        return Err(
            "nothing to change, give some of --title --username --url --password --totp --notes"
                .into(),
        );
    }
    Ok(fields)
}

fn put(o: &mut Open, id: EntryId, fields: &[Given]) -> Res<()> {
    let refs: Vec<(&str, KeyKind, &[u8])> = fields
        .iter()
        .map(|(n, k, v)| (*n, *k, v.as_slice()))
        .collect();
    let e = o.vault.put(id, &refs, &mut SysRng)?;
    save(o, &e)
}

fn pin() -> Res<Zeroizing<String>> {
    Ok(term::secret("PIN: ", Some("TACIT_PIN"))?)
}

fn open_device(root: &Path) -> Res<Open> {
    open_pin(root, pin()?.as_bytes())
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
            let (passkey, title, user) = label(&r);
            rows.push((title, user, id, passkey));
        }
    }
    rows.sort();
    for (title, user, id, passkey) in &rows {
        let mark = if *passkey { " (passkey)" } else { "" };
        println!(
            "{}  {:<24} {}",
            &hex(id)[..8],
            client::safe(&format!("{title}{mark}")),
            client::safe(user)
        );
    }
    println!(
        "{} item{}",
        rows.len(),
        if rows.len() == 1 { "" } else { "s" }
    );
    Ok(())
}

// typed twice, or left empty for eight BIP-39 words (88 bits) like age -p does. the file can be guessed at offline, about a second a guess
fn export_passphrase() -> Res<Zeroizing<String>> {
    let first = term::secret(
        "export passphrase (empty for one made up for you): ",
        Some("TACIT_EXPORT_PASSPHRASE"),
    )?;
    if first.is_empty() {
        // stderr into a log, or into the export file itself (&>), keeps it next to the ciphertext
        if !std::io::IsTerminal::is_terminal(&std::io::stderr()) {
            return Err("a made-up passphrase is only shown on a terminal, give one".into());
        }
        let made = words::passphrase(8, &mut SysRng);
        eprintln!(
            "the export's passphrase, write it down, it is shown once:\n  {}",
            *made
        );
        return Ok(made);
    }
    let again = term::secret("export passphrase again: ", Some("TACIT_EXPORT_PASSPHRASE"))?;
    if *first != *again {
        return Err("the two typings of the export passphrase differ".into());
    }
    Ok(first)
}

enum To {
    Passphrase(Zeroizing<String>),
    // an age1... public key
    Recipient(String),
}

fn age_armored(plain: &[u8], to: &To) -> Res<Vec<u8>> {
    let encryptor = match to {
        To::Recipient(to) => {
            // deprecated for new keys in favour of pq, but most age keys out there are X25519 and age keeps existing ones working
            #[allow(deprecated)]
            let x25519 = to.parse::<age::x25519::Recipient>();
            let pq = to.parse::<age::pq::Recipient>();
            let r: &dyn age::Recipient = match (&x25519, &pq) {
                (Ok(r), _) => r,
                (_, Ok(r)) => r,
                _ => return Err("--to takes an age recipient (age1...)".into()),
            };
            age::Encryptor::with_recipients(std::iter::once(r))?
        }
        To::Passphrase(p) => {
            age::Encryptor::with_user_passphrase(age::secrecy::SecretString::from(p.to_string()))
        }
    };
    let armor = age::armor::ArmoredWriter::wrap_output(Vec::new(), age::armor::Format::AsciiArmor)?;
    let mut w = encryptor.wrap_output(armor)?;
    std::io::Write::write_all(&mut w, plain)?;
    Ok(w.finish()?.finish()?)
}

// before anything is asked for
pub(crate) fn export_flags(o: &Opts) -> Res<()> {
    if o.switches.contains("plain") && o.values.contains_key("to") {
        return Err("--plain and --to say opposite things, give one".into());
    }
    Ok(())
}

// every item a vault opened here holds
fn records(v: &Vault) -> Res<Vec<(EntryId, Record)>> {
    let mut out = Vec::new();
    for id in v.ids() {
        if let Some(r) = v.get(&id)? {
            out.push((id, r));
        }
    }
    Ok(out)
}

// strings only, map keys stay (field names)
fn wipe_json(v: &mut serde_json::Value) {
    match v {
        serde_json::Value::String(s) => s.zeroize(),
        serde_json::Value::Array(a) => a.iter_mut().for_each(wipe_json),
        serde_json::Value::Object(m) => m.values_mut().for_each(wipe_json),
        _ => {}
    }
}

// counted first, so the buffer is allocated once and never frees a grown copy of the export
fn pretty(v: &serde_json::Value) -> Res<Zeroizing<Vec<u8>>> {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0 += b.len();
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut size = Count(0);
    serde_json::to_writer_pretty(&mut size, v)?;
    let mut out = Zeroizing::new(Vec::with_capacity(size.0));
    serde_json::to_writer_pretty(&mut *out, v)?;
    Ok(out)
}

// armored age on stdout, --plain is the labelled choice (design.md, Export)
pub(crate) fn print_export(vault: &VaultId, records: &[(EntryId, Record)], o: &Opts) -> Res<()> {
    let items: Vec<_> = records.iter().map(|(id, r)| export_item(id, r)).collect();
    // exporterRpId is tacit's relying party id, not picked yet (todo)
    let mut header = serde_json::json!({
        "version": { "major": 1, "minor": 0 },
        "exporterRpId": "",
        "exporterDisplayName": "Tacit",
        "timestamp": now(),
        "accounts": [{
            "id": Base64UrlUnpadded::encode_string(vault),
            "username": "",
            "email": "",
            "collections": [],
            "items": items,
        }],
    });
    let json = pretty(&header);
    wipe_json(&mut header);
    let json = json?;
    if o.switches.contains("plain") {
        eprintln!(
            "!! a plaintext export: everything in it, passwords and passkey keys included, is readable by anyone with the file"
        );
        let mut out = std::io::stdout();
        std::io::Write::write_all(&mut out, &json)?;
        std::io::Write::write_all(&mut out, b"\n")?;
        return Ok(());
    }
    let to = match o.values.get("to") {
        Some(to) => To::Recipient(to.clone()),
        None => To::Passphrase(export_passphrase()?),
    };
    std::io::Write::write_all(&mut std::io::stdout(), &age_armored(&json, &to)?)?;
    eprintln!("the export is age-encrypted, `age -d` opens it");
    Ok(())
}

fn set(v: &mut serde_json::Value, key: &str, to: serde_json::Value) {
    if let Some(o) = v.as_object_mut() {
        o.insert(key.into(), to);
    }
}

// one CXF Item (review draft of 2025-03-13). the rest of the entry, every value of a conflict included, goes in a `tacit` extension as base64url
fn export_item(id: &EntryId, r: &Record) -> serde_json::Value {
    use base32ct::{Base32UpperUnpadded, Encoding as _};
    use serde_json::{Value, json};
    let b64 = |b: &[u8]| Base64UrlUnpadded::encode_string(b);
    let field = |kind: &str, v: String| json!({ "fieldType": kind, "value": v });
    let mut written = BTreeSet::new();
    let mut credentials = Vec::new();
    let mut item = serde_json::Map::new();
    item.insert("id".into(), b64(id).into());
    match Passkey::from_fields(&r.fields) {
        Some(mut p) => {
            item.insert("title".into(), p.rp.clone().into());
            let key = r.fields.iter().find(|f| f.name == "key");
            let der = key
                .filter(|k| k.plain.len() == 32)
                .and_then(|k| passkey::pkcs8(&Secret::build(|b| b.copy_from_slice(&k.plain))).ok());
            // no key, no CXF passkey
            if let Some(der) = der {
                credentials.push(json!({
                    "type": "passkey",
                    "credentialId": b64(&p.cred),
                    "rpId": std::mem::take(&mut p.rp),
                    "username": std::mem::take(&mut p.username),
                    "userDisplayName": std::mem::take(&mut p.display),
                    "userHandle": b64(&p.user),
                    "key": b64(&der),
                }));
                written.extend(["rp", "cred", "user", "username", "display", "key"]);
            }
            // what didn't move into the tree
            p.rp.zeroize();
            p.user.zeroize();
            p.username.zeroize();
            p.display.zeroize();
        }
        None => {
            // from_utf8_lossy loses bytes, String::from_utf8 leaves an unwiped copy of a field that isn't UTF-8
            let mut text = |name: &'static str| {
                let f = r.fields.iter().find(|f| f.name == name)?;
                let s = std::str::from_utf8(&f.plain).ok()?.to_string();
                written.insert(name);
                Some(s)
            };
            // a passkey with a conflicted rp, cred or user lands here too, titled like list shows it
            let title = text("title").or_else(|| is_passkey(r).then(|| first(r, "rp")).flatten());
            item.insert("title".into(), title.unwrap_or_default().into());
            // these two get copied into the tree, wiped on drop
            let username = text("username").map(Zeroizing::new);
            let password = text("password");
            let seed = text("totp").map(Zeroizing::new);
            let (notes, url) = (text("notes"), text("url"));
            if username.is_some() || password.is_some() {
                let mut c = json!({ "type": "basic-auth" });
                if let Some(u) = &username {
                    set(&mut c, "username", field("string", u.to_string()));
                }
                if let Some(pw) = password {
                    set(&mut c, "password", field("concealed-string", pw));
                }
                credentials.push(c);
            }
            match seed.map(|s| totp::seed_from_base32(&s)) {
                Some(Ok(seed)) => {
                    // the totp field is read with totp::DEFAULT
                    let algorithm = match totp::DEFAULT.algorithm {
                        totp::Algorithm::Sha1 => "sha1",
                        totp::Algorithm::Sha256 => "sha256",
                        totp::Algorithm::Sha512 => "sha512",
                    };
                    let mut c = json!({
                        "type": "totp",
                        "secret": Base32UpperUnpadded::encode_string(&seed),
                        "period": totp::DEFAULT.period,
                        "digits": totp::DEFAULT.digits,
                        "algorithm": algorithm,
                    });
                    if let Some(u) = &username {
                        set(&mut c, "username", u.to_string().into());
                    }
                    credentials.push(c);
                }
                Some(Err(_)) => {
                    written.remove("totp");
                }
                None => {}
            }
            if let Some(notes) = notes {
                credentials.push(json!({ "type": "note", "content": field("string", notes) }));
            }
            if let Some(url) = url {
                item.insert("scope".into(), json!({ "urls": [url], "androidApps": [] }));
            }
        }
    }
    item.insert("credentials".into(), credentials.into());
    let mut rest: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for f in &r.fields {
        if !written.contains(f.name.as_str()) || r.conflicts.contains(&f.name) {
            rest.entry(&f.name).or_default().push(b64(&f.plain));
        }
    }
    let mut ext = serde_json::Map::new();
    if !rest.is_empty() {
        let rest = rest.into_iter().map(|(k, v)| (k.to_string(), v.into()));
        ext.insert("fields".into(), serde_json::Map::from_iter(rest).into());
    }
    if !r.conflicts.is_empty() {
        ext.insert("conflicts".into(), r.conflicts.clone().into());
    }
    if !r.unreadable.is_empty() {
        ext.insert("unreadable".into(), r.unreadable.clone().into());
    }
    // deleted on one device and edited on another, and fields written twice under one counter: kept so a round trip
    // back into Tacit still shows them
    if r.delete_vs_edit {
        ext.insert("deletedElsewhere".into(), true.into());
    }
    if !r.reused.is_empty() {
        let reused: Vec<serde_json::Value> = r
            .reused
            .iter()
            .map(|(f, dev)| serde_json::json!({ "field": f, "device": hex(dev) }))
            .collect();
        ext.insert("reusedCounter".into(), reused.into());
    }
    // empty optional arrays left out. past `name` the shape is a guess, probably fine since CXF leaves the rest to each extension, but not sure (todo)
    if !ext.is_empty() {
        ext.insert("name".into(), "tacit".into());
        item.insert("extensions".into(), json!([Value::Object(ext)]));
    }
    Value::Object(item)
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
    let (id, r) = find(&open.vault, o.name()?)?;
    if is_passkey(&r) {
        return Err(PASSKEY_EDIT.into());
    }
    put(&mut open, id, &changes(o)?)?;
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

// the lines get prints for an item
fn field_lines(r: &Record, show_password: bool) -> Res<Vec<Zeroizing<String>>> {
    let mut out = Vec::new();
    for name in shown_fields().filter(|n| tacitd::shown(r, n)) {
        for f in r.fields.iter().filter(|f| f.name == name) {
            let text = Zeroizing::new(field_text(r, f));
            let shown = Zeroizing::new(match name {
                "password" if !show_password => "********  (--show to print)".into(),
                "totp" => code_line(&text)?,
                // a passkey's names come from the site
                _ => client::safe(&text),
            });
            out.push(Zeroizing::new(format!("{name:<9} {}", *shown)));
        }
    }
    Ok(out)
}

fn show(o: &Opts) -> Res<()> {
    let open = open_device(&o.dir()?)?;
    let (id, r) = find(&open.vault, o.name()?)?;
    println!("id:       {}", hex(&id));
    for l in field_lines(&r, o.switches.contains("show"))? {
        println!("{}", *l);
    }
    for c in &r.conflicts {
        println!(
            "!! {} has concurrent values, write one over them",
            client::safe(c)
        );
    }
    for f in &r.unreadable {
        println!(
            "!! {} can't be opened, its key isn't held here or the data is damaged",
            client::safe(f)
        );
    }
    for (f, dev) in &r.reused {
        println!(
            "!! {} was written twice under one counter by device {}, most likely a restore from backup",
            client::safe(f),
            &hex(dev)[..8]
        );
    }
    Ok(())
}

fn code(o: &Opts) -> Res<()> {
    let open = open_device(&o.dir()?)?;
    let (_, r) = find(&open.vault, o.name()?)?;
    let seed = Zeroizing::new(first(&r, "totp").ok_or("that login has no totp seed")?);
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
    let start = device_start(root, &vault_id, &device)?;
    let chain = load_chain(root, &vault_id, &start)?;
    Ok(Retirable::of(vault, &chain)?.due(trigger::DEFAULT_LIMIT))
}

// admin action (design.md, Export): password and both printed keys till security keys work, recovery path 1. only a gate, the PIN already opens every key it reads
fn export(o: &Opts) -> Res<()> {
    export_flags(o)?;
    let root = o.dir()?;
    let open = open_device(&root)?;
    let (password, printed) = ask_password_and_keys()?;
    recovered_keys(&root, password.as_bytes(), &printed, false).map_err(
        |_| "exporting needs the vault password and both recovery keys, and these don't open it",
    )?;
    print_export(&open.vault.id(), &records(&open.vault)?, o)
}

// no device key at all: the password and two printed keys
fn recover(o: &Opts) -> Res<()> {
    let root = o.dir()?;
    // a copy of the folder with no device in it will do
    store::vault_of(&root)?;
    if o.switches.contains("export") {
        export_flags(o)?;
    }
    let (password, printed) = ask_password_and_keys()?;
    let vault = open_recovered(&root, password.as_bytes(), &printed)?;
    eprintln!("opened with the password and two printed keys, no device key used\n");
    if o.switches.contains("export") {
        print_export(&vault.id(), &records(&vault)?, o)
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

fn dispatch(cmd: &str, o: &Opts) -> Res<()> {
    match cmd {
        "init" => init(o),
        "add" => add(o),
        "edit" => edit(o),
        "rm" => remove(o),
        "get" => show(o),
        "totp" => code(o),
        "list" => list(o),
        "export" => export(o),
        "recover" => recover(o),
        "enroll" => enroll_device(o),
        "join" => join(o),
        "sync" => sync_dirs(o),
        "revoke" => revoke_device(o),
        "passwd" => change_password(o),
        "checkpoint" => open_checkpoint(o),
        "commit" => commit_checkpoint(o),
        "demo" => demo::run(&o.switches),
        other => Err(format!("unknown command {other}").into()),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.split_first() {
        Some((cmd, _)) if matches!(cmd.as_str(), "status" | "lock" | "log") => client::control(cmd),
        Some((cmd, rest)) => parse(rest).and_then(|o| {
            if client::THROUGH_TACITD.contains(&cmd.as_str()) {
                if let Some(s) = client::tacitd_for(&o.dir()?)? {
                    return client::run(cmd, &o, s);
                }
            }
            // init, demo and join make the device. a carrier only adds object files, which a running tacitd reads like any sync
            // recover only reads, from a copy with no local/ too
            let _held = match cmd.as_str() {
                "init" | "demo" | "sync" | "join" | "recover" => None,
                // they take it themselves once their secrets are typed, pausing tacitd if it serves the folder
                "enroll" | "revoke" | "passwd" | "checkpoint" | "commit" => None,
                _ => Some(device::hold(&o.dir()?)?),
            };
            dispatch(cmd, &o)
        }),
        None => Err(
            "usage: tacitctl init|add|edit|rm|get|totp|list|export|recover|enroll|join|sync|revoke|commit|passwd|checkpoint DIR [NAME|OTHER] [flags], or status, lock, log, demo"
                .into(),
        ),
    };
    if let Err(e) = result {
        eprintln!("tacitctl: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tacit_core::vault::Field;

    fn opened(armored: &[u8], id: &dyn age::Identity) -> Vec<u8> {
        use std::io::Read;
        let d = age::Decryptor::new(age::armor::ArmoredReader::new(armored)).unwrap();
        let mut out = Vec::new();
        d.decrypt(std::iter::once(id))
            .unwrap()
            .read_to_end(&mut out)
            .unwrap();
        out
    }

    #[test]
    #[allow(deprecated)]
    fn an_export_opens_with_its_passphrase_or_its_recipient_and_nothing_is_in_the_clear() {
        let json = br#"[{"type":"login","password":"hunter2"}]"#;
        let by_pass = age_armored(
            json,
            &To::Passphrase(Zeroizing::new("long passphrase".into())),
        )
        .unwrap();
        assert!(by_pass.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----"));
        assert!(!by_pass.windows(7).any(|w| w == b"hunter2"));
        let pass = age::scrypt::Identity::new(age::secrecy::SecretString::from(
            "long passphrase".to_string(),
        ));
        assert_eq!(opened(&by_pass, &pass), json);
        let key = age::x25519::Identity::generate();
        let to = To::Recipient(key.to_public().to_string());
        assert_eq!(opened(&age_armored(json, &to).unwrap(), &key), json);
        let pq = age::pq::Identity::generate();
        let to = To::Recipient(pq.to_public().to_string());
        assert_eq!(opened(&age_armored(json, &to).unwrap(), &pq), json);
        assert!(age_armored(json, &To::Recipient("not a key".into())).is_err());
    }

    fn record(fields: &[(&str, &[u8])], conflicts: &[&str]) -> Record {
        Record {
            fields: fields
                .iter()
                .map(|(name, v)| Field {
                    name: (*name).into(),
                    plain: Zeroizing::new(v.to_vec()),
                })
                .collect(),
            conflicts: conflicts.iter().map(|c| (*c).into()).collect(),
            delete_vs_edit: false,
            unreadable: Vec::new(),
            reused: Vec::new(),
        }
    }

    #[test]
    fn get_shows_a_passkeys_names_escaped_its_ids_as_hex_and_never_its_key_or_unknown_fields() {
        let lines = |r: &Record, show: bool| -> Vec<String> {
            field_lines(r, show)
                .unwrap()
                .iter()
                .map(|l| l.to_string())
                .collect()
        };
        let passkey = record(
            &[
                ("rp", b"example.com"),
                ("cred", &[0xab; 16]),
                ("user", b"u1"),
                ("username", b"al\x1b[2Jice"),
                ("key", &[1; 32]),
                ("col\x1bour", b"blue"),
                ("notes", b"a login field"),
            ],
            &[],
        );
        let got = lines(&passkey, false);
        assert_eq!(got[0], "username  al\\u{1b}[2Jice");
        assert_eq!(got[1], "rp        example.com");
        assert_eq!(got[2], format!("cred      {}", "ab".repeat(16)));
        assert_eq!(got[3], "user      7531");
        assert_eq!(got.len(), 4);
        // still a passkey with its rp conflicted
        let two = record(
            &[
                ("rp", b"a.example"),
                ("rp", b"b.example"),
                ("cred", &[0xab; 16]),
            ],
            &["rp"],
        );
        assert_eq!(
            lines(&two, false)[..2],
            ["rp        a.example", "rp        b.example"]
        );
        let login = record(
            &[("title", b"bank"), ("password", b"hunter2"), ("rp", b"x")],
            &[],
        );
        assert!(lines(&login, false)[1].contains("********"));
        assert_eq!(lines(&login, true), ["title     bank", "password  hunter2"]);
    }

    #[test]
    fn the_export_json_is_written_in_one_allocation_and_wiped_after() {
        let mut v =
            serde_json::json!({ "items": [{ "password": "hunter2", "n": 1 }], "title": "bank" });
        let out = pretty(&v).unwrap();
        assert_eq!(out.capacity(), out.len());
        assert_eq!(*out, serde_json::to_vec_pretty(&v).unwrap());
        wipe_json(&mut v);
        assert_eq!(
            v,
            serde_json::json!({ "items": [{ "password": "", "n": 1 }], "title": "" })
        );
    }

    #[test]
    fn a_passkey_exports_as_a_cxf_passkey_and_a_conflicted_one_still_gets_its_key_out() {
        let key = Secret::build(|b| b[31] = 1);
        let b64 = |b: &[u8]| Base64UrlUnpadded::encode_string(b);
        let mut fields: Vec<(&str, &[u8])> = vec![
            ("rp", b"example.com"),
            ("cred", &[7; 16]),
            ("user", b"u1"),
            ("username", b"alice"),
            ("key", key.expose()),
        ];
        let p = export_item(&[1; 16], &record(&fields, &[]));
        let c = &p["credentials"][0];
        assert_eq!(
            (c["type"].as_str(), p["title"].as_str()),
            (Some("passkey"), Some("example.com"))
        );
        assert_eq!(c["credentialId"], b64(&[7; 16]));
        assert_eq!(c["key"], b64(&passkey::pkcs8(&key).unwrap()));
        assert!(p.get("extensions").is_none());

        // conflicted, it reads as a login: the name goes out as basic-auth, the rest in the extension
        fields.push(("rp", b"example.org"));
        let c = export_item(&[1; 16], &record(&fields, &["rp"]));
        assert_eq!(c["title"], "example.com");
        assert_eq!(c["credentials"][0]["type"], "basic-auth");
        assert_eq!(c["credentials"][0]["username"]["value"], "alice");
        let ext = &c["extensions"][0];
        assert_eq!(ext["name"], "tacit");
        assert_eq!(ext["fields"]["key"][0], b64(key.expose()));
        assert_eq!(ext["fields"]["rp"][1], b64(b"example.org"));
        assert!(ext["fields"].get("username").is_none());
    }

    #[test]
    fn a_login_exports_as_basic_auth_totp_and_a_note_with_its_url_as_the_scope() {
        let fields: Vec<(&str, &[u8])> = vec![
            ("title", b"bank"),
            ("username", b"me"),
            ("password", b"hunter2"),
            ("totp", b"jbsw y3dp ehpk 3pxp"),
            ("notes", b"pin is on the card"),
            ("url", b"https://bank.example"),
        ];
        let l = export_item(&[2; 16], &record(&fields, &[]));
        assert_eq!(l["title"], "bank");
        assert_eq!(l["scope"]["urls"][0], "https://bank.example");
        let cs = l["credentials"].as_array().unwrap();
        let types: Vec<&str> = cs.iter().map(|c| c["type"].as_str().unwrap()).collect();
        assert_eq!(types, ["basic-auth", "totp", "note"]);
        assert_eq!(cs[0]["password"]["fieldType"], "concealed-string");
        assert_eq!(cs[0]["password"]["value"], "hunter2");
        assert_eq!(
            (cs[1]["digits"].as_u64(), cs[1]["algorithm"].as_str()),
            (Some(6), Some("sha1"))
        );
        assert_eq!(cs[1]["secret"], "JBSWY3DPEHPK3PXP");
        assert_eq!(cs[2]["content"]["value"], "pin is on the card");
        assert!(l.get("extensions").is_none());
    }

    #[test]
    fn what_cxf_cant_carry_goes_in_the_extension_whole() {
        let b64 = |b: &[u8]| Base64UrlUnpadded::encode_string(b);
        let fields: Vec<(&str, &[u8])> = vec![
            ("title", b"bank"),
            ("password", &[0xff, 0xfe]),
            ("totp", b"not base32!"),
        ];
        let l = export_item(&[3; 16], &record(&fields, &[]));
        assert_eq!(l["credentials"].as_array().map(Vec::len), Some(0));
        let ext = &l["extensions"][0];
        assert_eq!(ext["fields"]["password"][0], b64(&[0xff, 0xfe]));
        assert_eq!(ext["fields"]["totp"][0], b64(b"not base32!"));
        assert!(ext["fields"].get("title").is_none());

        // a passkey with no key
        let fields: Vec<(&str, &[u8])> =
            vec![("rp", b"example.com"), ("cred", &[7; 16]), ("user", b"u1")];
        let p = export_item(&[4; 16], &record(&fields, &[]));
        assert_eq!(p["credentials"].as_array().map(Vec::len), Some(0));
        assert_eq!(p["extensions"][0]["fields"]["rp"][0], b64(b"example.com"));
    }
}
