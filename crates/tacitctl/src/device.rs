// this device's own files, and how the PIN unlocks it.
// DEMO STAND-IN: the real device key sits in a TPM or the platform keystore (roadmap step 1). here it is a file in the vault directory, so whoever holds the directory and the PIN is this device, and the PIN alone is only Argon2 work against a copy of it
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use rand_core::CryptoRng;
use tacit_core::argon2::{self, FLOOR};
use tacit_core::hpke::{PrivateKey, PublicKey};
use tacit_core::kdf::hkdf;
use tacit_core::object::{ObjectId, VaultId};
use tacit_core::secret::Secret;
use tacit_core::vv::DeviceId;
use zeroize::Zeroizing;

use crate::Res;
use crate::hex;

pub struct Local {
    pub vault: VaultId,
    pub device: DeviceId,
    salt: [u8; 16],
    secret: Secret<32>,
}

// what the PIN opens: this device's slot key and its entry signing seed
pub struct Unlocked {
    pub slot_sk: PrivateKey,
    pub slot_pub: PublicKey,
    pub sign: Secret<32>,
}

fn dir(root: &Path) -> PathBuf {
    root.join("local")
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
    // a new vault, or with `vault` another device of an existing one
    pub fn create(root: &Path, vault: Option<VaultId>, rng: &mut impl CryptoRng) -> Res<Local> {
        let mut device = [0u8; 16];
        let mut salt = [0u8; 16];
        let vault = vault.unwrap_or_else(|| {
            let mut id = [0u8; 16];
            rng.fill_bytes(&mut id);
            id
        });
        rng.fill_bytes(&mut device);
        rng.fill_bytes(&mut salt);
        let local = Local {
            vault,
            device,
            salt,
            secret: Secret::random(rng),
        };
        fs::create_dir_all(dir(root))?;
        fs::write(
            dir(root).join("vault"),
            format!("vault {}\ndevice {}\n", hex(&vault), hex(&device)),
        )?;
        let mut key = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir(root).join("device.key"))?;
        let bytes = Zeroizing::new([&salt[..], &local.secret.expose()[..]].concat());
        io::Write::write_all(&mut key, &bytes)?;
        Ok(local)
    }

    pub fn load(root: &Path) -> Res<Local> {
        let (vault, device) = ids(root)?;
        let key = Zeroizing::new(fs::read(dir(root).join("device.key"))?);
        let (salt, secret) = key
            .split_at_checked(16)
            .ok_or("local/device.key is damaged")?;
        Ok(Local {
            vault,
            device,
            salt: salt.try_into().map_err(|_| "local/device.key is damaged")?,
            secret: Secret::new(
                secret
                    .try_into()
                    .map_err(|_| "local/device.key is damaged")?,
            ),
        })
    }

    // Argon2id of the PIN joined with the device secret, then one key each for the slot and for signing
    pub fn unlock(&self, pin: &[u8]) -> Res<Unlocked> {
        let stretched = argon2::argon2id(pin, &self.salt, &FLOOR)?;
        let ikm = Secret::<64>::build(|out| {
            let (a, b) = out.split_at_mut(32);
            a.copy_from_slice(self.secret.expose());
            b.copy_from_slice(stretched.expose());
        });
        let unlock = hkdf::<32>(ikm.expose(), b"tacitctl demo unlock")?;
        let (slot_sk, slot_pub) =
            PrivateKey::from_scalar(&hkdf::<32>(unlock.expose(), b"tacitctl demo slot")?)?;
        let sign = hkdf::<32>(unlock.expose(), b"tacitctl demo sign")?;
        Ok(Unlocked {
            slot_sk,
            slot_pub,
            sign,
        })
    }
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
    match fs::read(dir(root).join("merged")) {
        Ok(b) => Ok(b
            .chunks_exact(32)
            .filter_map(|c| c.try_into().ok())
            .collect()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(BTreeSet::new()),
        Err(e) => Err(e.into()),
    }
}

pub fn write_merged<'a>(root: &Path, hashes: impl Iterator<Item = &'a ObjectId>) -> Res<()> {
    let bytes: Vec<u8> = hashes.flatten().copied().collect();
    crate::store::write_atomic(&dir(root).join("merged"), &bytes)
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
