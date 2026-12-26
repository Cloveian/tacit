// the vault folder on one device: objects on disk, this device's own files and keys, and opening it all into a Vault.
// tacitd holds it open, tacitctl uses the same code on the folder directly
pub mod client;
pub mod device;
pub mod opening;
pub mod rng;
pub mod store;
pub mod tpm;
pub mod wire;

use std::error::Error;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use tacit_core::argon2::FLOOR;
use tacit_core::login::FIELDS;
use tacit_core::object::VaultId;
use tacit_core::setup::{Setup, SetupIn, setup};
use tacit_core::tablesig::public_key;
use tacit_core::vault::{Field, Record};

use crate::device::Local;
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

// a field's first value as text
pub fn first(r: &Record, name: &str) -> Option<String> {
    r.fields
        .iter()
        .find(|f| f.name == name)
        .map(|f| String::from_utf8_lossy(&f.plain).into_owned())
}

// conflicted ones too, Passkey::from_fields gives up on those
pub fn is_passkey(r: &Record) -> bool {
    r.fields.iter().any(|f| f.name == "cred")
}

// what a list shows for an item: whether it's a passkey, its title (a passkey's relying party) and its user name
pub fn label(r: &Record) -> (bool, String, String) {
    let passkey = is_passkey(r);
    let title = first(r, if passkey { "rp" } else { "title" }).unwrap_or_default();
    (passkey, title, first(r, "username").unwrap_or_default())
}

// edit's answer for a passkey, with tacitd or without
pub const PASSKEY_EDIT: &str = "passkeys are only changed through the browser";

// a second pause's answer, tacitctl waits on it
pub const ALREADY_PAUSED: &str = "tacitd is already paused for another admin command";

// besides username, which a login has too
const PASSKEY_SHOWN: [&str; 4] = ["rp", "display", "cred", "user"];

// only the fields its kind has, never a passkey's key or one only a newer version knows
pub fn shown(r: &Record, name: &str) -> bool {
    if is_passkey(r) {
        name == "username" || PASSKEY_SHOWN.contains(&name)
    } else {
        FIELDS.iter().any(|(n, _)| *n == name)
    }
}

// the order get shows them in: a login's fields, then a passkey's
pub fn shown_fields() -> impl Iterator<Item = &'static str> {
    FIELDS.iter().map(|f| f.0).chain(PASSKEY_SHOWN)
}

// a field as get shows it, a passkey's cred and user as hex since they're bytes
pub fn field_text(r: &Record, f: &Field) -> String {
    if is_passkey(r) && (f.name == "cred" || f.name == "user") {
        hex(&f.plain)
    } else {
        String::from_utf8_lossy(&f.plain).into_owned()
    }
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

// a bidi override, isolate or mark, which reorders how the text around it shows
pub fn bidi(c: char) -> bool {
    matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}')
}

// the device files are written, the vault objects wait for write_vault (a key not confirmed keeps nothing)
pub fn make_vault(
    root: &Path,
    pin: &[u8],
    password: &[u8],
    tcti: Option<&str>,
) -> Res<(VaultId, Setup)> {
    let mut rng = SysRng;
    let (local, un) = Local::create(root, None, pin, tcti, &mut rng)?;
    let index = device::create_index(root, tcti, &mut rng)?;
    let made = setup(
        &SetupIn {
            vault: local.vault,
            device: local.device,
            device_sign: public_key(&un.sign),
            device_slot: un.slot_pub,
            device_index: Some(index),
            password,
            retyped: password,
            argon: FLOOR,
        },
        &mut rng,
    )?;
    Ok((local.vault, made))
}

pub fn write_vault(root: &Path, vault: &VaultId, made: &Setup) -> Res<()> {
    store::write_table(root, vault, &made.table)?;
    device::write_anchor(root, &made.table.hash(vault)?)?;
    for seal in &made.seals {
        store::write_seal(root, vault, seal)?;
    }
    Ok(())
}

// where tacitd listens (tacitd.md, Socket API)
pub fn socket_path() -> Res<std::path::PathBuf> {
    let run = std::env::var("XDG_RUNTIME_DIR").map_err(|_| "XDG_RUNTIME_DIR isn't set")?;
    Ok(Path::new(&run).join("tacit").join("tacitd.sock"))
}

// who is on the other end of a unix socket (SO_PEERCRED)
pub fn peer(s: &std::os::unix::net::UnixStream) -> Option<libc::ucred> {
    use std::os::fd::AsRawFd;
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: cred and len are valid for the call and sized for SO_PEERCRED
    let r = unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &raw mut len,
        )
    };
    (r == 0).then_some(cred)
}

pub fn my_uid() -> u32 {
    // SAFETY: getuid has no preconditions
    unsafe { libc::getuid() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tacit_core::vault::Field;
    use zeroize::Zeroizing;

    fn record(fields: &[(&str, &[u8])]) -> Record {
        Record {
            fields: fields
                .iter()
                .map(|(n, v)| Field {
                    name: (*n).into(),
                    plain: Zeroizing::new(v.to_vec()),
                })
                .collect(),
            conflicts: vec![],
            delete_vs_edit: false,
            unreadable: vec![],
            reused: vec![],
        }
    }

    #[test]
    fn a_passkey_is_labelled_by_its_site_and_a_login_by_its_title() {
        let key = [1u8; 32];
        let passkey = record(&[
            ("rp", b"example.com"),
            ("cred", &[7; 16]),
            ("user", b"u1"),
            ("username", b"alice"),
            ("key", &key),
        ]);
        assert_eq!(
            label(&passkey),
            (true, "example.com".into(), "alice".into())
        );
        // two rp values, Passkey::from_fields gives up on this one
        let conflicted = record(&[
            ("rp", b"example.com"),
            ("rp", b"example.org"),
            ("cred", &[7; 16]),
            ("username", b"alice"),
        ]);
        assert!(
            is_passkey(&conflicted) && shown(&conflicted, "rp") && !shown(&conflicted, "title")
        );
        assert_eq!(label(&conflicted).1, "example.com");
        let login = record(&[("title", b"bank"), ("username", b"me")]);
        assert_eq!(label(&login), (false, "bank".into(), "me".into()));
    }
}
