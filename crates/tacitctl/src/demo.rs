// tacitctl demo: one guided run of the real code on a throwaway vault, the point made on screen
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand_core::Rng;
use tacit_core::words;

use crate::ceremony::{NewDevice, commit, make_device, open_recovered, recovered_keys, revoke};
use crate::opening::{Open, open_pin};
use crate::rng::SysRng;
use crate::store;
use crate::{Given, Res, find, first, hex, key_rows, make_vault, put};
use crate::{code_line, write_vault};
use tacit_core::login::FIELDS;
use zeroize::Zeroizing;

const PIN: &str = "2468";
const PASSWORD: &str = "correct horse battery";
// the usual example seed from the TOTP docs
const SEED: &str = "JBSWY3DPEHPK3PXP";
const PHONE_PIN: &str = "1357";

// (title, username, url, password, totp, notes)
type Row = [&'static str; 6];
const LOGINS: [Row; 3] = [
    [
        "GitHub",
        "thisisausername",
        "https://github.com",
        "tr0ub4dor&3",
        SEED,
        "",
    ],
    [
        "Bank",
        "jane.doe",
        "https://bank.example",
        "hunter2-but-longer",
        "",
        "branch 12",
    ],
    [
        "Home wifi",
        "router",
        "",
        "purple-monkey-dishwasher",
        "",
        "",
    ],
];

enum Pace {
    // wait for enter
    Keys,
    // timed, for recording
    Auto,
    // none, for tests
    Fast,
}

struct Screen {
    color: bool,
    pace: Pace,
}

impl Screen {
    fn paint(&self, code: &str, s: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    fn say(&self, s: &str) {
        println!("  {s}");
    }

    fn gap(&self) {
        println!();
    }

    fn act(&self, n: u32, title: &str) {
        self.gap();
        println!("{}", self.paint("1;36", &format!("{n}. {title}")));
        println!(
            "{}",
            self.paint("36", &"-".repeat(title.chars().count() + 3))
        );
    }

    fn ok(&self, s: &str) {
        println!("  {}", self.paint("32", s));
    }

    fn refused(&self, s: &str) {
        println!("  {}", self.paint("31", s));
    }

    fn dim(&self, s: &str) {
        println!("  {}", self.paint("2", s));
    }

    // a pause between acts
    fn beat(&self) {
        match self.pace {
            Pace::Keys => {
                self.gap();
                print!("  {}", self.paint("2", "[enter]"));
                let _ = io::stdout().flush();
                let _ = io::stdin().read_line(&mut String::new());
            }
            Pace::Auto => sleep(Duration::from_secs(3)),
            Pace::Fast => {}
        }
    }

    // a short wait inside an act
    fn wait(&self, ms: u64) {
        if !matches!(self.pace, Pace::Fast) {
            sleep(Duration::from_millis(ms));
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn fields(row: &Row) -> Vec<Given> {
    FIELDS
        .iter()
        .zip(row)
        .filter(|(_, v)| !v.is_empty())
        .map(|((name, kind), v)| (*name, *kind, Zeroizing::new(v.as_bytes().to_vec())))
        .collect()
}

// every file under tables, seals and entries: what a cloud drive or a sync server would hold
fn synced_files(root: &Path) -> Res<Vec<PathBuf>> {
    let mut out = Vec::new();
    let mut todo: Vec<PathBuf> = ["tables", "seals", "entries"]
        .iter()
        .map(|d| root.join(d))
        .collect();
    while let Some(p) = todo.pop() {
        if p.is_dir() {
            for e in fs::read_dir(&p)? {
                todo.push(e?.path());
            }
        } else {
            out.push(p);
        }
    }
    out.sort();
    Ok(out)
}

// (its directory, its one file)
fn entry_file(root: &Path, id: &[u8; 16]) -> Res<(PathBuf, PathBuf)> {
    let dir = root.join("entries").join(hex(id));
    let file = fs::read_dir(&dir)?.next().ok_or("no entry file")??.path();
    Ok((dir, file))
}

fn contains(hay: &[u8], needle: &str) -> bool {
    hay.windows(needle.len()).any(|w| w == needle.as_bytes())
}

fn hex_rows(bytes: &[u8], rows: usize) -> Vec<String> {
    bytes
        .chunks(12)
        .take(rows)
        .map(|c| {
            c.iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect()
}

fn title_card(s: &Screen) {
    s.gap();
    println!("  {}", s.paint("1", "T A C I T"));
    s.say("a vault for passwords, 2FA codes and passkeys that is just noise to anyone but you");
    s.gap();
    s.say("*  everything is encrypted on your own device before it is saved or synced");
    s.say("*  a stolen disk, a cloud drive or a sync server only ever holds noise");
    s.say("*  two devices edit on their own and their changes meet without losing either");
    s.say("*  lose every device? the password and two paper keys still get it all back");
    s.gap();
    s.dim("what follows is the real code on a throwaway vault, about four minutes");
}

fn make(s: &Screen, root: &Path) -> Res<tacit_core::setup::Setup> {
    s.act(1, "make a vault");
    s.say(&format!(
        "a PIN ({PIN}) that unlocks this device, a password ({PASSWORD:?}) for the day it is gone"
    ));
    s.say("both get stretched with Argon2id, 256 MiB of RAM each time, so guessing them is slow");
    let t = Instant::now();
    let (vault, made) = make_vault(root, PIN.as_bytes(), PASSWORD.as_bytes(), None)?;
    s.ok(&format!(
        "vault made ({:.1} s of stretching)",
        t.elapsed().as_secs_f32()
    ));
    s.gap();
    s.say("and two recovery keys, 24 words each, to be written on paper and kept apart:");
    for (i, secret) in made.printed.iter().enumerate() {
        s.gap();
        println!("  {}", s.paint("1", &format!("recovery key {}", i + 1)));
        for row in key_rows(secret) {
            println!("    {row}");
        }
    }
    s.gap();
    s.say("the vault can be opened by this device with its PIN, or by the password plus BOTH keys");
    write_vault(root, &vault, &made)?;
    Ok(made)
}

fn save_logins(s: &Screen, root: &Path) -> Res<(Open, [u8; 16])> {
    s.act(2, "save some logins");
    let t = Instant::now();
    let mut open = open_pin(root, PIN.as_bytes())?;
    s.say(&format!(
        "PIN checked ({:.1} s), now the vault is open on this device",
        t.elapsed().as_secs_f32()
    ));
    let mut github = [0u8; 16];
    for (i, row) in LOGINS.iter().enumerate() {
        let mut id = [0u8; 16];
        SysRng.fill_bytes(&mut id);
        if i == 0 {
            github = id;
        }
        put(&mut open, id, &fields(row))?;
        s.ok(&format!(
            "saved {}{}",
            row[0],
            if !row[4].is_empty() {
                " (with a 2FA seed)"
            } else {
                ""
            }
        ));
        s.wait(300);
    }
    s.gap();
    for line in list_lines(&open.vault)? {
        s.say(&line);
    }
    Ok((open, github))
}

fn list_lines(v: &tacit_core::vault::Vault) -> Res<Vec<String>> {
    let mut rows = Vec::new();
    for id in v.ids() {
        if let Some(r) = v.get(&id)? {
            rows.push(format!(
                "{:<12} {}",
                first(&r, "title").unwrap_or_default(),
                first(&r, "username").unwrap_or_default()
            ));
        }
    }
    rows.sort();
    Ok(rows)
}

fn thief(s: &Screen, root: &Path, github: &[u8; 16]) -> Res<()> {
    s.act(3, "what a thief, or the cloud, gets");
    let files = synced_files(root)?;
    let size: u64 = files
        .iter()
        .map(|p| fs::metadata(p).map_or(0, |m| m.len()))
        .sum();
    s.say(&format!(
        "syncing means copying {} files ({} bytes) to wherever the vault is kept. take the GitHub login:",
        files.len(),
        size
    ));
    s.gap();
    let (_, file) = entry_file(root, github)?;
    let bytes = fs::read(&file)?;
    let left = [
        "title      GitHub".to_string(),
        "username   thisisausername".to_string(),
        "password   tr0ub4dor&3".to_string(),
        format!("2FA seed   {SEED}"),
        String::new(),
        String::new(),
    ];
    let right = hex_rows(&bytes, left.len());
    println!(
        "  {}   {}",
        s.paint("1;32", &format!("{:<36}", "you see")),
        s.paint("1;31", "the file holds")
    );
    for (l, r) in left.iter().zip(&right) {
        println!(
            "  {}   {}",
            s.paint("32", &format!("{l:<36}")),
            s.paint("31", r)
        );
    }
    s.dim(&format!(
        "(the first {} of {} bytes in that one file)",
        (right.len() * 12).min(bytes.len()),
        bytes.len()
    ));
    s.gap();
    s.say("searching every one of those files for the words that should be in them:");
    let mut all = Vec::new();
    for f in &files {
        all.push(fs::read(f)?);
    }
    for needle in [
        "GitHub",
        "thisisausername",
        "tr0ub4dor",
        SEED,
        "Bank",
        "jane.doe",
        "wifi",
    ] {
        let hits = all.iter().filter(|b| contains(b, needle)).count();
        let line = format!("{needle:<18} found in {hits} of {} files", files.len());
        if hits == 0 {
            s.ok(&line);
        } else {
            s.refused(&line);
            return Err(format!("{needle} is readable on disk").into());
        }
        s.wait(150);
    }
    s.gap();
    s.say("no titles, no usernames, no sites. only whoever holds a key can read any of it.");
    Ok(())
}

fn use_it(s: &Screen, open: &Open) -> Res<()> {
    s.act(4, "use it");
    let (_, r) = find(&open.vault, "GitHub")?;
    let seed = first(&r, "totp").ok_or("no seed")?;
    s.say("a login on this device, the 2FA code worked out from the stored seed:");
    s.gap();
    let ticks = if matches!(s.pace, Pace::Fast) { 1 } else { 5 };
    for _ in 0..ticks {
        print!(
            "\r    GitHub code   {}   ",
            s.paint("1;32", &code_line(&seed)?)
        );
        let _ = io::stdout().flush();
        s.wait(1000);
    }
    println!();
    s.gap();
    s.say("the same six digits any authenticator app shows for that seed, and it keeps counting");
    s.dim(&format!("(unix time {})", unix_now()));
    Ok(())
}

// wifi password set to one value
fn password_edit(open: &mut Open, id: tacit_core::entry::EntryId, to: &str) -> Res<()> {
    let fields = vec![(
        "password",
        tacit_core::keys::KeyKind::Session,
        Zeroizing::new(to.as_bytes().to_vec()),
    )];
    put(open, id, &fields)
}

// one device's view of the wifi login's password
fn password_line(s: &Screen, who: &str, root: &Path, pin: &str) -> Res<()> {
    let open = open_pin(root, pin.as_bytes())?;
    let (_, r) = find(&open.vault, "Home wifi")?;
    let values: Vec<String> = r
        .fields
        .iter()
        .filter(|f| f.name == "password")
        .map(|f| format!("{:?}", String::from_utf8_lossy(&f.plain)))
        .collect();
    let note = if r.conflicts.is_empty() {
        String::new()
    } else {
        format!("   <- {} values, both kept", values.len())
    };
    s.say(&format!("{who:<8} password {}{note}", values.join(" and ")));
    Ok(())
}

// a phone joins, and both devices change one password while apart
fn second_device(
    s: &Screen,
    laptop: &Path,
    phone: &Path,
    printed: &[tacit_core::secret::Secret<32>],
) -> Res<()> {
    s.act(5, "a second device");
    s.say("a phone joins. a new device is a change to the vault's slot table, and a change like that has to be signed by the password and both paper keys");
    s.dim("(a security key would stand in for the paper keys, it isn't part of this demo)");
    let t = Instant::now();
    let (parent, keys) = recovered_keys(laptop, PASSWORD.as_bytes(), printed, false)?;
    let new = NewDevice {
        root: phone,
        pin: PHONE_PIN,
        tcti: None,
    };
    make_device(laptop, &new, &parent, &keys, PASSWORD, printed)?;
    s.ok(&format!(
        "the phone is in the table with its own PIN ({PHONE_PIN}) and its own device key ({:.1} s)",
        t.elapsed().as_secs_f32()
    ));
    s.say("the files were copied over the way a shared folder or a relay would, and it opens the same logins:");
    s.gap();
    let on_phone = open_pin(phone, PHONE_PIN.as_bytes())?;
    for line in list_lines(&on_phone.vault)? {
        s.say(&line);
    }
    s.beat();
    s.gap();
    s.say("now both are offline, and both change the wifi password:");
    let mut on_laptop = open_pin(laptop, PIN.as_bytes())?;
    let (wifi, _) = find(&on_laptop.vault, "Home wifi")?;
    password_edit(&mut on_laptop, wifi, "typed on the laptop")?;
    let mut on_phone = open_pin(phone, PHONE_PIN.as_bytes())?;
    password_edit(&mut on_phone, wifi, "typed on the phone")?;
    let (to_phone, to_laptop) = store::sync(laptop, phone)?;
    s.ok(&format!(
        "back online, a sync trades what each wrote ({to_phone} + {to_laptop} files)"
    ));
    s.gap();
    password_line(s, "laptop", laptop, PIN)?;
    password_line(s, "phone", phone, PHONE_PIN)?;
    s.say("neither change overwrote the other. both are kept and shown, so nothing is lost, and you pick one.");
    s.gap();
    s.say("the laptop picks:");
    let mut on_laptop = open_pin(laptop, PIN.as_bytes())?;
    password_edit(&mut on_laptop, wifi, "settled")?;
    store::sync(laptop, phone)?;
    password_line(s, "laptop", laptop, PIN)?;
    password_line(s, "phone", phone, PHONE_PIN)?;
    Ok(())
}

// the phone is stolen, the laptop revokes it and a commit retires its keys
fn stolen_phone(
    s: &Screen,
    laptop: &Path,
    phone: &Path,
    printed: &[tacit_core::secret::Secret<32>],
) -> Res<()> {
    s.act(6, "the phone is stolen");
    s.say("the thief has the phone's files and a PIN to guess. the way out is to take its place in the vault away, from the laptop, with the password and both paper keys:");
    let id = hex(&crate::device::ids(phone)?.1);
    let t = Instant::now();
    let (_, epoch) = revoke(
        &mut open_pin(laptop, PIN.as_bytes())?,
        &id[..8],
        PASSWORD,
        printed,
    )?;
    s.ok(&format!(
        "revoked {}, every key rotated to epoch {epoch} and sealed to the laptop only ({:.1} s)",
        &id[..8],
        t.elapsed().as_secs_f32()
    ));
    s.say("the laptop already re-sealed everything it holds into the new keys, and says so in a summary when it opens. then a commit retires the old ones:");
    open_pin(laptop, PIN.as_bytes())?;
    let (ep, gone) = commit(laptop, PASSWORD, printed)?;
    s.ok(&format!(
        "committed: keys below epoch {ep} are dropped, {gone} device retired"
    ));
    let mut on_laptop = open_pin(laptop, PIN.as_bytes())?;
    let (wifi, _) = find(&on_laptop.vault, "Home wifi")?;
    password_edit(&mut on_laptop, wifi, "changed after the theft")?;
    store::sync(laptop, phone)?;
    s.gap();
    s.say("the laptop changes the password again and the folders sync. what the phone can read:");
    password_line(s, "laptop", laptop, PIN)?;
    password_line(s, "phone", phone, PHONE_PIN)?;
    s.say(
        "the phone never gets the new keys, so what was written after the theft stays shut to it.",
    );
    Ok(())
}

// an opened vault skips a changed entry, so the login must be gone from it
fn shown_or_not(s: &Screen, root: &Path, github: &[u8; 16], line: &str) -> Res<()> {
    let open = open_pin(root, PIN.as_bytes())?;
    if open.vault.get(github)?.is_some() {
        return Err("a changed entry was accepted".into());
    }
    s.refused(line);
    Ok(())
}

// a flipped byte, then a flipped byte with the file renamed to match, both refused
fn tamper(s: &Screen, root: &Path, github: &[u8; 16]) -> Res<()> {
    s.act(7, "change one byte");
    s.say("somebody with the files, a cloud or a thief, edits the GitHub login on disk:");
    let (dir, file) = entry_file(root, github)?;
    let good = fs::read(&file)?;
    let mut bad = good.clone();
    if let Some(b) = bad.get_mut(good.len() / 2) {
        *b ^= 1;
    }
    fs::write(&file, &bad)?;
    s.gap();
    shown_or_not(
        s,
        root,
        github,
        "refused: the edited entry is ignored, the login isn't shown",
    )?;
    s.gap();
    s.say("files are named by a hash of their bytes, so that one is caught right away. a smarter edit renames it to match:");
    let renamed = dir.join(hex(&tacit_core::object::name(&bad)));
    fs::rename(&file, &renamed)?;
    shown_or_not(
        s,
        root,
        github,
        "refused: bad signature, ignored and the login isn't shown",
    )?;
    s.gap();
    s.say("still ignored: every entry is signed by the device that wrote it, so a changed one is thrown out, never shown as if it were right.");
    fs::remove_file(&renamed)?;
    fs::write(&file, &good)?;
    Ok(())
}

fn lose_device(s: &Screen, root: &Path, printed: &[tacit_core::secret::Secret<32>; 2]) -> Res<()> {
    s.act(8, "lose the device");
    s.say(
        "the laptop goes in a lake. its device key is gone, and so is anything its PIN could open:",
    );
    fs::remove_file(root.join("local").join("device.key"))?;
    if open_pin(root, PIN.as_bytes()).is_ok() {
        return Err("opened without the device key".into());
    }
    s.refused("refused: no device key, so there is nothing for the PIN to unlock");
    s.beat();
    s.gap();
    s.say("the files are still in the cloud. new device, nothing on it, only the paper and the password in your head.");
    let [k1, k2] = printed;
    let w1 = words::to_words(k1);
    let w2 = words::to_words(k2);
    let key = words::from_words;
    s.gap();
    s.say("with only the password and ONE paper key:");
    let t = Instant::now();
    match open_recovered(root, PASSWORD.as_bytes(), &[key(&w1)?]) {
        Err(e) => s.refused(&format!("refused: {e}")),
        Ok(_) => return Err("opened with one key".into()),
    }
    s.say("with the password and the SAME key twice:");
    match open_recovered(root, PASSWORD.as_bytes(), &[key(&w1)?, key(&w1)?]) {
        Err(e) => s.refused(&format!("refused: {e}")),
        Ok(_) => return Err("opened with a repeated key".into()),
    }
    s.say("with both keys but a wrong password:");
    match open_recovered(root, b"correct horse staple", &[key(&w1)?, key(&w2)?]) {
        Err(e) => s.refused(&format!("refused: {e}")),
        Ok(_) => return Err("opened with a wrong password".into()),
    }
    s.gap();
    s.say("with the password and both paper keys, typed back in as 24 words each:");
    let vault = open_recovered(root, PASSWORD.as_bytes(), &[key(&w1)?, key(&w2)?])?;
    s.ok(&format!(
        "open ({:.1} s for four tries). every login came back:",
        t.elapsed().as_secs_f32()
    ));
    s.gap();
    for line in list_lines(&vault)? {
        s.say(&line);
    }
    Ok(())
}

fn end_card(s: &Screen) {
    s.gap();
    println!("  {}", s.paint("1", "what was real"));
    s.say("Argon2id (256 MiB) on the PIN and password, XChaCha20-Poly1305 on everything stored,");
    s.say("HPKE (X25519) for the key seals, Ed25519 signatures on every change,");
    s.say("and the recovery secret split three ways (Shamir over GF(2^8)): the password and each paper key is one share, all three needed.");
    s.gap();
    println!("  {}", s.paint("1", "what is a stand-in, or not here yet"));
    s.say("the device key is a file here. the real one lives in a TPM or the phone's keystore.");
    s.say("sync is copying files here, there is no relay yet, and no passkeys and no apps. this is the core, working.");
    s.say("unaudited. don't put anything you can't lose in it yet.");
    s.gap();
}

pub fn run(switches: &BTreeSet<String>) -> Res<()> {
    let s = Screen {
        color: io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none(),
        pace: if switches.contains("fast") {
            Pace::Fast
        } else if switches.contains("auto") {
            Pace::Auto
        } else {
            Pace::Keys
        },
    };
    let root =
        std::env::temp_dir().join(format!("tacit-demo-{}-{}", std::process::id(), unix_now()));
    let ran = story(&s, &root);
    if switches.contains("keep") {
        s.dim(&format!("the vault is still in {}", root.display()));
    } else {
        let _ = fs::remove_dir_all(&root);
    }
    ran
}

fn story(s: &Screen, base: &Path) -> Res<()> {
    let (laptop, phone) = (base.join("laptop"), base.join("phone"));
    let root = laptop.as_path();
    title_card(s);
    s.beat();
    let made = make(s, root)?;
    s.beat();
    let (open, github) = save_logins(s, root)?;
    s.beat();
    thief(s, root, &github)?;
    s.beat();
    use_it(s, &open)?;
    s.beat();
    second_device(s, root, &phone, &made.printed)?;
    s.beat();
    stolen_phone(s, root, &phone, &made.printed)?;
    s.beat();
    tamper(s, root, &github)?;
    s.beat();
    lose_device(s, root, &made.printed)?;
    end_card(s);
    Ok(())
}
