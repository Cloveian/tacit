// the vault folder on one device: objects on disk, this device's own files and keys, and opening it all into a Vault.
// tacitd holds it open, tacitctl uses the same code on the folder directly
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
use tacit_core::object::VaultId;
use tacit_core::setup::{Setup, SetupIn, setup};
use tacit_core::tablesig::public_key;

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
