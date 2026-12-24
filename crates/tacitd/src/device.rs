// this device's own files, and how the PIN unlocks it.
// with TACIT_TPM the device secret is sealed to the TPM (tpm.rs). without it, DEMO STAND-IN: the secret is a file in the vault directory, so whoever holds the directory and the PIN is this device, and the PIN alone is only Argon2 work against a copy of it
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use rand_core::CryptoRng;
use tacit_core::argon2::{self, FLOOR};
use tacit_core::chain::Taken;
use tacit_core::hpke::{PrivateKey, PublicKey};
use tacit_core::kdf::hkdf;
use tacit_core::object::{ObjectId, VaultId};
use tacit_core::secret::Secret;
use tacit_core::vv::DeviceId;
use zeroize::Zeroizing;

use crate::Res;
use crate::hex;
use crate::tpm::{self, Sealed};

pub struct Local {
    pub vault: VaultId,
    pub device: DeviceId,
    key: Key,
}

// where the device secret is kept
enum Key {
    // salt and secret in local/device.key, the PIN through Argon2 joined with it
    File { salt: [u8; 16], secret: Secret<32> },
    // sealed in local/device.tpm, the PIN is the TPM object's authValue and nothing else is mixed with it
    Tpm(Sealed),
}

// what the PIN opens: this device's slot key and its entry signing seed
pub struct Unlocked {
    pub slot_sk: PrivateKey,
    pub slot_pub: PublicKey,
    pub sign: Secret<32>,
}

// the TPM to use, from TACIT_TPM as a tcti string ("device:/dev/tpmrm0", "swtpm:port=2321"). only init, enroll and join seal with it, the demo and tests stay on the file
pub fn tpm_conf() -> Option<String> {
    std::env::var("TACIT_TPM").ok().filter(|t| !t.is_empty())
}

// what a sealed key opens with when TACIT_TPM isn't set
fn this_tpm() -> String {
    tpm_conf().unwrap_or_else(|| "device:/dev/tpmrm0".into())
}

fn dir(root: &Path) -> PathBuf {
    root.join("local")
}

// owner only, and never over a key that's already there
fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut out = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    io::Write::write_all(&mut out, bytes)
}

// the vault and device IDs, without the device key (recovery has no use for it)
pub fn ids(root: &Path) -> Res<(VaultId, DeviceId)> {
    let text = fs::read_to_string(dir(root).join("vault"))
        .map_err(|_| "not a vault directory (no local/vault)")?;
    let mut ids = text
        .lines()
        .filter_map(|l| l.split_once(' '))
        .map(|(_, h)| crate::unhex(h));
    match (ids.next().flatten(), ids.next().flatten()) {
        (Some(v), Some(d)) => Ok((
            v.try_into().map_err(|_| "local/vault is damaged")?,
            d.try_into().map_err(|_| "local/vault is damaged")?,
        )),
        _ => Err("local/vault is damaged".into()),
    }
}

impl Local {
    // a new vault, or with `vault` another device of an existing one. sealed to a TPM when there's a tcti
    pub fn create(
        root: &Path,
        vault: Option<VaultId>,
        pin: &[u8],
        tcti: Option<&str>,
        rng: &mut impl CryptoRng,
    ) -> Res<(Local, Unlocked)> {
        let mut device = [0u8; 16];
        let vault = vault.unwrap_or_else(|| {
            let mut id = [0u8; 16];
            rng.fill_bytes(&mut id);
            id
        });
        rng.fill_bytes(&mut device);
        let secret = Secret::<32>::random(rng);
        // sealed just now, the secret is still in hand and the TPM isn't asked again
        let (key, file, bytes, sealed_un) = match tcti {
            Some(conf) => {
                let sealed = tpm::seal(conf, secret.expose(), pin)?;
                let bytes = Zeroizing::new(tpm::to_bytes(&sealed));
                (
                    Key::Tpm(sealed),
                    "device.tpm",
                    bytes,
                    Some(derive(&secret)?),
                )
            }
            None => {
                let mut salt = [0u8; 16];
                rng.fill_bytes(&mut salt);
                let bytes = Zeroizing::new([&salt[..], &secret.expose()[..]].concat());
                (Key::File { salt, secret }, "device.key", bytes, None)
            }
        };
        let local = Local { vault, device, key };
        fs::create_dir_all(dir(root))?;
        fs::write(
            dir(root).join("vault"),
            format!("vault {}\ndevice {}\n", hex(&vault), hex(&device)),
        )?;
        write_new(&dir(root).join(file), &bytes)?;
        let un = match sealed_un {
            Some(un) => un,
            None => local.unlock(pin)?,
        };
        Ok((local, un))
    }

    pub fn load(root: &Path) -> Res<Local> {
        let (vault, device) = ids(root)?;
        let key = match fs::read(dir(root).join("device.tpm")) {
            Ok(bytes) => Key::Tpm(tpm::from_bytes(&bytes)?),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let key = Zeroizing::new(fs::read(dir(root).join("device.key"))?);
                let damaged = "local/device.key is damaged";
                let (salt, secret) = key.split_at_checked(16).ok_or(damaged)?;
                if secret.len() != 32 {
                    return Err(damaged.into());
                }
                Key::File {
                    salt: salt.try_into().map_err(|_| damaged)?,
                    secret: Secret::build(|out| out.copy_from_slice(secret)),
                }
            }
            Err(e) => return Err(e.into()),
        };
        Ok(Local { vault, device, key })
    }

    pub fn unlock(&self, pin: &[u8]) -> Res<Unlocked> {
        match &self.key {
            // Argon2id of the PIN joined with the device secret
            Key::File { salt, secret } => {
                let stretched = argon2::argon2id(pin, salt, &FLOOR)?;
                let ikm = Secret::<64>::build(|out| {
                    let (a, b) = out.split_at_mut(32);
                    a.copy_from_slice(secret.expose());
                    b.copy_from_slice(stretched.expose());
                });
                derive(&hkdf::<32>(ikm.expose(), b"tacitctl demo unlock")?)
            }
            Key::Tpm(sealed) => derive(&tpm::unseal(&this_tpm(), sealed, pin)?),
        }
    }
}

// the index slot's key, no PIN so the list and the browsers' silent checks work from the start
pub fn create_index(root: &Path, tcti: Option<&str>, rng: &mut impl CryptoRng) -> Res<PublicKey> {
    let secret = Secret::<32>::random(rng);
    let (file, bytes) = match tcti {
        Some(conf) => (
            "index.tpm",
            Zeroizing::new(tpm::to_bytes(&tpm::seal_no_pin(conf, secret.expose())?)),
        ),
        None => ("index.key", Zeroizing::new(secret.expose().to_vec())),
    };
    write_new(&dir(root).join(file), &bytes)?;
    Ok(index_pair(&secret)?.1)
}

// None for a device made before index slots, which opens its index with the PIN
pub fn index_key(root: &Path) -> Res<Option<PrivateKey>> {
    let secret = match fs::read(dir(root).join("index.tpm")) {
        Ok(bytes) => tpm::unseal(&this_tpm(), &tpm::from_bytes(&bytes)?, b"")?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            match fs::read(dir(root).join("index.key")) {
                Ok(b) => {
                    let b = Zeroizing::new(b);
                    if b.len() != 32 {
                        return Err("local/index.key is damaged".into());
                    }
                    Secret::build(|out| out.copy_from_slice(&b))
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e.into()),
            }
        }
        Err(e) => return Err(e.into()),
    };
    Ok(Some(index_pair(&secret)?.0))
}

fn index_pair(secret: &Secret<32>) -> Res<(PrivateKey, PublicKey)> {
    Ok(PrivateKey::from_scalar(&hkdf::<32>(
        secret.expose(),
        b"tacit device index slot",
    )?)?)
}

// one key each for the slot and for signing
fn derive(unlock: &Secret<32>) -> Res<Unlocked> {
    let (slot_sk, slot_pub) =
        PrivateKey::from_scalar(&hkdf::<32>(unlock.expose(), b"tacitctl demo slot")?)?;
    let sign = hkdf::<32>(unlock.expose(), b"tacitctl demo sign")?;
    Ok(Unlocked {
        slot_sk,
        slot_pub,
        sign,
    })
}

// the last object counter this device used, kept before the object is written
pub fn read_counter(root: &Path) -> Res<u64> {
    match fs::read_to_string(dir(root).join("counter")) {
        Ok(t) => Ok(t.trim().parse()?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(e.into()),
    }
}

pub fn write_counter(root: &Path, n: u64) -> Res<()> {
    crate::store::write_atomic(&dir(root).join("counter"), n.to_string().as_bytes())
}

// hashes of the entries this device had merged at its last open, so a later revocation can't take back what it already had
pub fn read_merged(root: &Path) -> Res<BTreeSet<ObjectId>> {
    read_hashes(root, "merged")
}

pub fn write_merged<'a>(root: &Path, hashes: impl Iterator<Item = &'a ObjectId>) -> Res<()> {
    write_hashes(root, "merged", hashes)
}

// the commits this device took and their vers, for Chain::set_taken: local/taken, 32-byte hash then 8-byte big-endian ver.
// a device from before vers has local/commits, bare hashes, read as ver 0 (unknown) and replaced on the next write
pub fn read_taken(root: &Path) -> Res<Taken> {
    match fs::read(dir(root).join("taken")) {
        Ok(b) => Ok(b
            .chunks_exact(40)
            .filter_map(|c| {
                let (h, v) = c.split_at(32);
                Some((h.try_into().ok()?, u64::from_be_bytes(v.try_into().ok()?)))
            })
            .collect()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(read_hashes(root, "commits")?
            .into_iter()
            .map(|h| (h, 0))
            .collect()),
        Err(e) => Err(e.into()),
    }
}

pub fn write_taken(root: &Path, taken: &Taken) -> Res<()> {
    let bytes: Vec<u8> = taken
        .iter()
        .flat_map(|(h, v)| h.iter().copied().chain(v.to_be_bytes()))
        .collect();
    crate::store::write_atomic(&dir(root).join("taken"), &bytes)?;
    match fs::remove_file(dir(root).join("commits")) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

fn read_hashes(root: &Path, file: &str) -> Res<BTreeSet<ObjectId>> {
    match fs::read(dir(root).join(file)) {
        Ok(b) => Ok(b
            .chunks_exact(32)
            .filter_map(|c| c.try_into().ok())
            .collect()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(BTreeSet::new()),
        Err(e) => Err(e.into()),
    }
}

fn write_hashes<'a>(
    root: &Path,
    file: &str,
    hashes: impl Iterator<Item = &'a ObjectId>,
) -> Res<()> {
    let bytes: Vec<u8> = hashes.flatten().copied().collect();
    crate::store::write_atomic(&dir(root).join(file), &bytes)
}

// the table this device started from, handed to it by a trusted path (made here, or given at enrolment)
pub fn write_anchor(root: &Path, hash: &ObjectId) -> Res<()> {
    crate::store::write_atomic(&dir(root).join("anchor"), hex(hash).as_bytes())
}

// set when the anchor moved up to a prune point, so the chain built from it knows older branches are below the point
pub fn write_pruned(root: &Path, hash: &ObjectId) -> Res<()> {
    crate::store::write_atomic(&dir(root).join("pruned"), hex(hash).as_bytes())
}

pub fn read_pruned(root: &Path) -> Option<ObjectId> {
    let text = fs::read_to_string(dir(root).join("pruned")).ok()?;
    crate::unhex(text.trim()).and_then(|b| b.try_into().ok())
}

pub fn read_anchor(root: &Path) -> Res<ObjectId> {
    let text = fs::read_to_string(dir(root).join("anchor"))
        .map_err(|_| "no local/anchor, this device never got a first table")?;
    crate::unhex(text.trim())
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| "local/anchor is damaged".into())
}

// one writer per folder (tacitd.md, Processes): held until the File drops. two would reuse the device counter
pub fn hold(root: &Path) -> Res<fs::File> {
    use std::os::fd::AsRawFd;
    if !dir(root).is_dir() {
        return Err("not a vault folder with a device in it (no local/)".into());
    }
    // the device's own files, the request log and the counters are nobody else's to read, checked on every open
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let local = dir(root);
        let m = fs::metadata(&local)?;
        if m.permissions().mode() & 0o077 != 0 {
            if let Err(e) = fs::set_permissions(&local, fs::Permissions::from_mode(0o700)) {
                // SAFETY: geteuid has no preconditions
                if m.uid() != unsafe { libc::geteuid() } {
                    return Err(format!(
                        "{} belongs to another user, who can change this device's files",
                        local.display()
                    )
                    .into());
                }
                // a filesystem with no modes (FAT, some FUSE mounts), nothing on it is private anyway
                eprintln!("!! couldn't make {} private: {e}", local.display());
            }
        }
    }
    let f = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir(root).join("lock"))?;
    // SAFETY: flock takes an open descriptor and plain flags
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(
            "another tacitd or tacitctl has this folder open (with tacitd running, use tacitctl's everyday commands or stop it)"
                .into(),
        );
    }
    Ok(f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_taken_list_keeps_its_vers_and_an_old_one_reads_as_ver_0() {
        let root = std::env::temp_dir().join(format!("tacitd-taken-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(dir(&root)).unwrap();
        // a device from before vers: bare hashes in local/commits
        fs::write(dir(&root).join("commits"), [[1u8; 32], [2; 32]].concat()).unwrap();
        let old = read_taken(&root).unwrap();
        assert_eq!(old, [([1; 32], 0), ([2; 32], 0)].into());
        let new: Taken = [([1; 32], 4), ([3; 32], 9)].into();
        write_taken(&root, &new).unwrap();
        assert!(!dir(&root).join("commits").exists());
        assert_eq!(read_taken(&root).unwrap(), new);
        let _ = fs::remove_dir_all(&root);
    }
}
