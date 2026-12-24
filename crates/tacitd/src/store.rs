// objects on disk in the spec's layout: tables/<hash>, seals/<slot>/<epoch>-<kind>.<hash>, entries/<entry>/<hash>
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use tacit_core::entry::Entry;
use tacit_core::keyseal::KeySeal;
use tacit_core::object::{ObjectId, VaultId, name};
use tacit_core::summary::Summary;
use tacit_core::table::SlotTable;
use tacit_core::tablesig::TableSig;
use tacit_core::vv::DeviceId;

use crate::{Res, hex};

// the temp file is renamed over, so a reader never sees hafl of one
// a leftover or planted temp name goes first (a link, not its target), and create_new never follows one
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Res<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    match fs::remove_file(&tmp) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    fs::rename(&tmp, path)?;
    Ok(())
}

// write_atomic under root, refuses when a directory on the way is a link
fn write_synced(root: &Path, rel: &Path, bytes: &[u8]) -> Res<()> {
    let mut at = root.to_path_buf();
    let dirs = rel.parent().into_iter().flat_map(|p| p.components());
    for c in dirs {
        at.push(c);
        if fs::symlink_metadata(&at).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(format!("{} is a link, not writing through it", at.display()).into());
        }
    }
    write_atomic(&root.join(rel), bytes)
}

// every file or directory in one directory, or none when it isn't there yet. symlinks are skipped (a carrier could point one at local/), a .tmp is a write that died before its rename
fn files(dir: &Path) -> Res<Vec<PathBuf>> {
    match fs::symlink_metadata(dir) {
        Ok(m) if m.file_type().is_symlink() => return Ok(vec![]),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(e.into()),
        Ok(m) if !m.is_dir() => return Ok(vec![]),
        Ok(_) => {}
    }
    let mut all = Vec::new();
    for e in fs::read_dir(dir)? {
        let e = e?;
        if !e.file_type()?.is_symlink() {
            all.push(e.path());
        }
    }
    Ok(all
        .into_iter()
        .filter(|p| p.extension().is_none_or(|x| x != "tmp"))
        .collect())
}

// a synced file, read so a carrier can't wedge tacitd: no links (one to /dev/zero never ends), nonblocking (a fifo hangs the open), at most 1 MiB
pub fn read_synced(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !f.metadata()?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    let mut bytes = Vec::new();
    f.take(tacit_core::cbor::MAX_OBJECT as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > tacit_core::cbor::MAX_OBJECT {
        return Err(std::io::Error::other("over 1 MiB"));
    }
    Ok(bytes)
}

// a file is named by the hash of its bytes, so a *dih*ferent one under that name is damage
fn read_named(path: &Path, hash_in_name: &str) -> Res<Vec<u8>> {
    let bytes = read_synced(path)?;
    if hex(&name(&bytes)) != hash_in_name {
        return Err(format!("{} doesn't match its name", path.display()).into());
    }
    Ok(bytes)
}

// a warning once per process for each key. capped, or a carrier planting new junk names grows it for as long as tacitd runs
pub fn say_once(key: &str, msg: &str) {
    const MAX: usize = 1000;
    static SAID: std::sync::Mutex<BTreeSet<String>> = std::sync::Mutex::new(BTreeSet::new());
    let Ok(mut said) = SAID.lock() else { return };
    if said.len() >= MAX {
        if said.insert(String::new()) {
            eprintln!("!! more than {MAX} things to say once, the rest aren't said");
        }
        return;
    }
    if said.insert(key.to_string()) {
        eprintln!("!! {msg}");
    }
}

// a file that doesn't decode or doesn't match its name is the carrier's junk or damage: skipped and said once. a disk error (permission denied) still surfaces
fn read_object<T>(
    path: &Path,
    hash_in_name: &str,
    decode: impl FnOnce(&[u8]) -> Res<T>,
) -> Res<Option<T>> {
    let bytes = match read_synced(path) {
        Ok(b) => b,
        // gone between the listing and the read
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        // a link (ELOOP), a socket (ENXIO), a directory, fifo, device or file over 1 MiB is the carrier's, skipped like a damaged one
        Err(e)
            if matches!(e.raw_os_error(), Some(libc::ELOOP | libc::ENXIO))
                || e.kind() == std::io::ErrorKind::Other =>
        {
            say_once(
                &path.display().to_string(),
                &format!("ignored {}: {e}", path.display()),
            );
            return Ok(None);
        }
        Err(e) => return Err(e.into()),
    };
    let got = if hex(&name(&bytes)) != hash_in_name {
        Err("doesn't match its name".into())
    } else {
        decode(&bytes)
    };
    match got {
        Ok(t) => Ok(Some(t)),
        Err(e) => {
            say_once(
                &path.display().to_string(),
                &format!("ignored {}: {e}", path.display()),
            );
            Ok(None)
        }
    }
}

fn hash_part(path: &Path) -> String {
    let file = path.file_name().and_then(|f| f.to_str()).unwrap_or("");
    file.rsplit('.').next().unwrap_or(file).to_string()
}

pub fn write_table(root: &Path, vault: &VaultId, t: &SlotTable) -> Res<()> {
    let bytes = t.to_bytes(vault)?;
    write_synced(root, &Path::new("tables").join(hex(&name(&bytes))), &bytes)
}

pub fn read_tables(root: &Path, vault: &VaultId) -> Res<Vec<SlotTable>> {
    let mut out = Vec::new();
    for p in files(&root.join("tables"))? {
        let hash = p
            .file_name()
            .and_then(|f| f.to_str())
            .unwrap_or("")
            .to_string();
        out.extend(read_object(&p, &hash, |b| {
            Ok(SlotTable::from_bytes(b, vault)?)
        })?);
    }
    Ok(out)
}

// the vault a folder with no device yet belongs to, from its tables. they all have to agree, one planted from another vault is an error
pub fn vault_of(root: &Path) -> Res<VaultId> {
    let mut found: Option<VaultId> = None;
    for p in files(&root.join("tables"))? {
        let Ok(bytes) = read_synced(&p) else { continue };
        let Ok(id) = tacit_core::object::vault_of(&bytes) else {
            continue;
        };
        if found.is_some_and(|f| f != id) {
            return Err("the tables here are from more than one vault".into());
        }
        found = Some(id);
    }
    found.ok_or_else(|| "no slot tables here, sync the vault folder first".into())
}

pub fn write_seal(root: &Path, vault: &VaultId, s: &KeySeal) -> Res<()> {
    let bytes = s.to_bytes(vault)?;
    let file = format!("{}-{}.{}", s.epoch, s.kind as u64, hex(&name(&bytes)));
    write_synced(
        root,
        &Path::new("seals").join(hex(&s.slot)).join(file),
        &bytes,
    )
}

pub fn read_seals(root: &Path, vault: &VaultId) -> Res<Vec<KeySeal>> {
    let mut out = Vec::new();
    for slot_dir in files(&root.join("seals"))? {
        for p in files(&slot_dir)? {
            out.extend(read_object(&p, &hash_part(&p), |b| {
                Ok(KeySeal::from_bytes(b, vault)?)
            })?);
        }
    }
    Ok(out)
}

pub fn write_entry(root: &Path, vault: &VaultId, e: &Entry) -> Res<()> {
    let bytes = e.to_bytes(vault)?;
    write_synced(
        root,
        &Path::new("entries")
            .join(hex(&e.id))
            .join(hex(&name(&bytes))),
        &bytes,
    )
}

pub fn read_entries(root: &Path, vault: &VaultId) -> Res<Vec<Entry>> {
    let mut out = Vec::new();
    for entry_dir in files(&root.join("entries"))? {
        for p in files(&entry_dir)? {
            out.extend(read_object(&p, &hash_part(&p), |b| {
                Ok(Entry::from_bytes(b, vault)?)
            })?);
        }
    }
    Ok(out)
}

pub fn write_sig(root: &Path, vault: &VaultId, s: &TableSig) -> Res<()> {
    let bytes = s.to_bytes(vault)?;
    write_synced(
        root,
        &Path::new("sigs")
            .join(hex(&s.table))
            .join(hex(&name(&bytes))),
        &bytes,
    )
}

// the signatures held for one table
pub fn read_sigs(root: &Path, vault: &VaultId, table: &ObjectId) -> Res<Vec<TableSig>> {
    let mut out = Vec::new();
    for p in files(&root.join("sigs").join(hex(table)))? {
        out.extend(read_object(&p, &hash_part(&p), |b| {
            Ok(TableSig::from_bytes(b, vault)?)
        })?);
    }
    Ok(out)
}

// every file under the synced directories, relative to the root
fn synced_paths(root: &Path) -> Res<Vec<PathBuf>> {
    let mut out = Vec::new();
    let mut todo: Vec<PathBuf> = [
        "tables",
        "sigs",
        "seals",
        "entries",
        "summaries",
        "manifests",
    ]
    .iter()
    .map(PathBuf::from)
    .collect();
    while let Some(rel) = todo.pop() {
        // a symlink is skipped, it could point at local/ or anywhere else
        let kind = match fs::symlink_metadata(root.join(&rel)) {
            Ok(m) => m.file_type(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        if kind.is_dir() {
            todo.extend(
                files(&root.join(&rel))?
                    .iter()
                    .filter_map(|p| p.strip_prefix(root).ok().map(Path::to_path_buf)),
            );
        } else if kind.is_file() {
            out.push(rel);
        }
    }
    out.sort();
    Ok(out)
}

// what a carrier does: afterwards both directories hold every object either had. returns how many files went each way
pub fn sync(a: &Path, b: &Path) -> Res<(usize, usize)> {
    let mut sent = (0, 0);
    for (from, to, count) in [(a, b, &mut sent.0), (b, a, &mut sent.1)] {
        for rel in synced_paths(from)? {
            let target = to.join(&rel);
            if !target.exists() {
                // a damaged file isn't copied, so it doesn't spread to the device on the other side
                if let Some(bytes) =
                    read_object(&from.join(&rel), &hash_part(&rel), |b| Ok(b.to_vec()))?
                {
                    write_synced(to, &rel, &bytes)?;
                    *count += 1;
                }
            }
        }
    }
    Ok(sent)
}

pub fn write_summary(root: &Path, vault: &VaultId, s: &Summary) -> Res<()> {
    let bytes = s.to_bytes(vault)?;
    write_synced(
        root,
        &Path::new("summaries")
            .join(hex(&s.dev))
            .join(hex(&name(&bytes))),
        &bytes,
    )
}

pub fn read_summaries(root: &Path, vault: &VaultId) -> Res<Vec<Summary>> {
    let mut out = Vec::new();
    for dev_dir in files(&root.join("summaries"))? {
        for p in files(&dev_dir)? {
            out.extend(read_object(&p, &hash_part(&p), |b| {
                Ok(Summary::from_bytes(b, vault)?)
            })?);
        }
    }
    Ok(out)
}

pub fn write_manifest(root: &Path, bytes: &[u8]) -> Res<()> {
    write_synced(root, &Path::new("manifests").join(hex(&name(bytes))), bytes)
}

// the chunks a floor names, in the order asked for
pub fn read_manifests(root: &Path, hashes: &[ObjectId]) -> Res<Vec<Vec<u8>>> {
    hashes
        .iter()
        .map(|h| {
            let p = root.join("manifests").join(hex(h));
            read_named(&p, &hex(h)).map_err(|_| format!("manifest {} isn't here", hex(h)).into())
        })
        .collect()
}

// the seals of epochs below the floor went with the commit
pub fn drop_seals_below(root: &Path, epoch: u64) -> Res<()> {
    for slot_dir in files(&root.join("seals"))? {
        for p in files(&slot_dir)? {
            let file = p.file_name().and_then(|f| f.to_str()).unwrap_or("");
            let ep = file.split('-').next().and_then(|e| e.parse::<u64>().ok());
            if ep.is_some_and(|e| e < epoch) {
                fs::remove_file(&p)?;
            }
        }
    }
    Ok(())
}

fn remove(path: &Path) -> Res<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

// an entry the floor threw out, its file goes (and the directory when it was the last)
pub fn delete_entry(root: &Path, vault: &VaultId, e: &Entry) -> Res<()> {
    let dir = root.join("entries").join(hex(&e.id));
    remove(&dir.join(hex(&name(&e.to_bytes(vault)?))))?;
    let _ = fs::remove_dir(&dir);
    Ok(())
}

// each device's highest-n summary stays, and the latest one with an ack (rule 8 reads it after a later one without).
// only ones the table's device signed count, a planted one with a big n mustn't push the real ones out
pub fn keep_latest_summaries(root: &Path, vault: &VaultId, table: &SlotTable) -> Res<()> {
    // grouped by the device that signed them, whatever folder a copy sits in
    let mut by_device: BTreeMap<DeviceId, Vec<(u64, bool, PathBuf)>> = BTreeMap::new();
    for dev_dir in files(&root.join("summaries"))? {
        for p in files(&dev_dir)? {
            let Some(s) = read_object(&p, &hash_part(&p), |b| Ok(Summary::from_bytes(b, vault)?))?
            else {
                continue;
            };
            let signed = table
                .devices
                .iter()
                .find(|d| d.id == s.dev)
                .is_some_and(|d| s.verify(vault, &d.sign).is_ok());
            if signed {
                by_device
                    .entry(s.dev)
                    .or_default()
                    .push((s.n, s.ack.is_some(), p));
            }
        }
    }
    for mut all in by_device.into_values() {
        all.sort();
        let newest_acked = all.last().is_some_and(|(_, a, _)| *a);
        all.pop();
        // the latest ack is kept unless the newest summary carries one
        let acked = all
            .iter()
            .rposition(|(_, a, _)| *a)
            .filter(|_| !newest_acked);
        for (i, (_, _, p)) in all.into_iter().enumerate() {
            if Some(i) != acked {
                remove(&p)?;
            }
        }
    }
    Ok(())
}

// tables below `ver` and their signatures
pub fn drop_tables_below(root: &Path, vault: &VaultId, ver: u64) -> Res<()> {
    for p in files(&root.join("tables"))? {
        let hash = p
            .file_name()
            .and_then(|f| f.to_str())
            .unwrap_or("")
            .to_string();
        let Some(t) = read_object(&p, &hash, |b| Ok(SlotTable::from_bytes(b, vault)?))? else {
            continue;
        };
        if t.ver < ver {
            remove(&p)?;
            let sigs = root.join("sigs").join(&hash);
            for s in files(&sigs)? {
                remove(&s)?;
            }
            let _ = fs::remove_dir(&sigs);
        }
    }
    Ok(())
}

// manifests nothing refers to any more
pub fn drop_manifests_except(root: &Path, keep: &[ObjectId]) -> Res<()> {
    let keep: Vec<String> = keep.iter().map(|h| hex(h)).collect();
    for p in files(&root.join("manifests"))? {
        let file = p.file_name().and_then(|f| f.to_str()).unwrap_or("");
        if !keep.iter().any(|k| k == file) {
            remove(&p)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tacit_core::secret::Secret;
    use tacit_core::table::{Device, DeviceState};
    use tacit_core::tablesig::public_key;

    #[test]
    fn a_link_a_fifo_a_socket_or_a_file_too_big_is_never_read_through() {
        let d = std::env::temp_dir().join(format!("tacitd-synced-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        std::os::unix::fs::symlink("/dev/zero", d.join("zero")).unwrap();
        assert_eq!(
            read_synced(&d.join("zero")).unwrap_err().raw_os_error(),
            Some(libc::ELOOP)
        );
        let big = fs::File::create(d.join("big")).unwrap();
        big.set_len(tacit_core::cbor::MAX_OBJECT as u64 + 1)
            .unwrap();
        assert!(read_synced(&d.join("big")).is_err());
        let fifo =
            std::ffi::CString::new(d.join("fifo").into_os_string().into_encoded_bytes()).unwrap();
        // SAFETY: a valid C string and a mode
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert_eq!(
            read_synced(&d.join("fifo")).unwrap_err().kind(),
            std::io::ErrorKind::Other
        );
        let _sock = std::os::unix::net::UnixListener::bind(d.join("sock")).unwrap();
        assert_eq!(
            read_synced(&d.join("sock")).unwrap_err().raw_os_error(),
            Some(libc::ENXIO)
        );
        fs::write(d.join("small"), b"ok").unwrap();
        assert_eq!(read_synced(&d.join("small")).unwrap(), b"ok");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_copy_of_one_devices_summary_in_anothers_folder_costs_neither_its_newest() {
        let base = std::env::temp_dir().join(format!("tacitd-store-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let (vault, made) =
            crate::make_vault(&base.join("dev"), b"1234", b"password", None).unwrap();
        let (seed_a, seed_b) = (Secret::new([1; 32]), Secret::new([2; 32]));
        let mut table = made.table;
        table.devices = [([0xa; 16], &seed_a), ([0xb; 16], &seed_b)]
            .map(|(id, seed)| Device {
                id,
                sign: public_key(seed),
                slots: vec![],
                state: DeviceState::Active,
            })
            .to_vec();
        let root = base.join("synced");
        for n in 1..=2 {
            for (id, seed) in [([0xa; 16], &seed_a), ([0xb; 16], &seed_b)] {
                let s = Summary::sign(seed, &vault, id, n, [0; 32], None, 0).unwrap();
                write_summary(&root, &vault, &s).unwrap();
            }
        }
        // a's newest, copied into b's folder
        let a_newest = Summary::sign(&seed_a, &vault, [0xa; 16], 2, [0; 32], None, 0).unwrap();
        let hash = hex(&name(&a_newest.to_bytes(&vault).unwrap()));
        let b_dir = root.join("summaries").join(hex(&[0xb; 16]));
        fs::copy(
            root.join("summaries").join(hex(&[0xa; 16])).join(&hash),
            b_dir.join(&hash),
        )
        .unwrap();
        keep_latest_summaries(&root, &vault, &table).unwrap();
        let left = read_summaries(&root, &vault).unwrap();
        for id in [[0xa; 16], [0xb; 16]] {
            let ns: Vec<u64> = left.iter().filter(|s| s.dev == id).map(|s| s.n).collect();
            assert!(ns.contains(&2), "{id:?} kept {ns:?}");
        }
        let _ = fs::remove_dir_all(&base);
    }
}
