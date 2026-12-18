// objects on disk in the spec's layout: tables/<hash>, seals/<slot>/<epoch>-<kind>.<hash>, entries/<entry>/<hash>
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use tacit_core::entry::Entry;
use tacit_core::keyseal::KeySeal;
use tacit_core::object::{VaultId, name};
use tacit_core::table::SlotTable;

use crate::{Res, hex};

// the temp file is renamed over, so a reader never sees hafl of one
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Res<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    let mut f = fs::File::create(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    fs::rename(&tmp, path)?;
    Ok(())
}

// every file in one directory, or none when it isn't there yet. a .tmp is a write that died before its rename
fn files(dir: &Path) -> Res<Vec<PathBuf>> {
    match fs::read_dir(dir) {
        Ok(rd) => {
            let all: Vec<PathBuf> = rd.map(|e| e.map(|e| e.path())).collect::<Result<_, _>>()?;
            Ok(all
                .into_iter()
                .filter(|p| p.extension().is_none_or(|x| x != "tmp"))
                .collect())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(vec![]),
        Err(e) => Err(e.into()),
    }
}

// a file is named by the hash of its bytes, so a different one under that name is damage
fn read_named(path: &Path, hash_in_name: &str) -> Res<Vec<u8>> {
    let bytes = fs::read(path)?;
    if hex(&name(&bytes)) != hash_in_name {
        return Err(format!("{} doesn't match its name", path.display()).into());
    }
    Ok(bytes)
}

fn hash_part(path: &Path) -> String {
    let file = path.file_name().and_then(|f| f.to_str()).unwrap_or("");
    file.rsplit('.').next().unwrap_or(file).to_string()
}

pub fn write_table(root: &Path, vault: &VaultId, t: &SlotTable) -> Res<()> {
    let bytes = t.to_bytes(vault)?;
    write_atomic(&root.join("tables").join(hex(&name(&bytes))), &bytes)
}

pub fn read_tables(root: &Path, vault: &VaultId) -> Res<Vec<SlotTable>> {
    let mut out = Vec::new();
    for p in files(&root.join("tables"))? {
        let hash = p
            .file_name()
            .and_then(|f| f.to_str())
            .unwrap_or("")
            .to_string();
        out.push(SlotTable::from_bytes(&read_named(&p, &hash)?, vault)?);
    }
    Ok(out)
}

pub fn write_seal(root: &Path, vault: &VaultId, s: &KeySeal) -> Res<()> {
    let bytes = s.to_bytes(vault)?;
    let file = format!("{}-{}.{}", s.epoch, s.kind as u64, hex(&name(&bytes)));
    write_atomic(&root.join("seals").join(hex(&s.slot)).join(file), &bytes)
}

pub fn read_seals(root: &Path, vault: &VaultId) -> Res<Vec<KeySeal>> {
    let mut out = Vec::new();
    for slot_dir in files(&root.join("seals"))? {
        for p in files(&slot_dir)? {
            out.push(KeySeal::from_bytes(
                &read_named(&p, &hash_part(&p))?,
                vault,
            )?);
        }
    }
    Ok(out)
}

pub fn write_entry(root: &Path, vault: &VaultId, e: &Entry) -> Res<()> {
    let bytes = e.to_bytes(vault)?;
    write_atomic(
        &root
            .join("entries")
            .join(hex(&e.id))
            .join(hex(&name(&bytes))),
        &bytes,
    )
}

pub fn read_entries(root: &Path, vault: &VaultId) -> Res<Vec<Entry>> {
    let mut out = Vec::new();
    for entry_dir in files(&root.join("entries"))? {
        for p in files(&entry_dir)? {
            out.push(Entry::from_bytes(&read_named(&p, &hash_part(&p))?, vault)?);
        }
    }
    Ok(out)
}
