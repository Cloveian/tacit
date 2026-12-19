// the composite vault of the test vectors, built from fixed seeds. TACIT_WRITE_VECTORS=1 rewrites docs/spec/vectors/composite,
// otherwise the files there have to match what this builds
use std::fmt::Write as _;

use crate::argon2;
use crate::entry::Entry;
use crate::hpke::PrivateKey;
use crate::keys::KeyKind;
use crate::object::{VaultId, name};
use crate::secret::Secret;
use crate::setup::{Setup, SetupIn, setup};
use crate::summary::Summary;
use crate::tablesig::public_key;
use crate::testutil::{Fixed, hex};
use crate::vault::Vault;
use crate::vv::DeviceId;

const VAULT: VaultId = [0x11; 16];
const DEVICE: DeviceId = [0x22; 16];
const DEVICE_SIGN: [u8; 32] = [0x33; 32];
const DEVICE_SLOT: [u8; 32] = [0x44; 32];
const PASSWORD: &[u8] = b"correct horse battery staple";
const TS: u64 = 1_700_000_000;

// path under the vector directory -> bytes
type Files = Vec<(String, Vec<u8>)>;

fn made() -> (Setup, PrivateKey) {
    let (sk, slot_pub) = PrivateKey::from_scalar(&Secret::new(DEVICE_SLOT)).unwrap();
    let inp = SetupIn {
        vault: VAULT,
        device: DEVICE,
        device_sign: public_key(&Secret::new(DEVICE_SIGN)),
        device_slot: slot_pub,
        password: PASSWORD,
        retyped: PASSWORD,
        argon: argon2::FLOOR,
    };
    (setup(&inp, &mut Fixed(0x5eed)).unwrap(), sk)
}

const BANK: [u8; 16] = [0xb0; 16];
const MAIL: [u8; 16] = [0xb1; 16];

// two logins, an edit of one password and a delete of the other
fn written(s: &Setup) -> (Vault, Vec<Entry>) {
    let keys = KeyKind::ALL
        .into_iter()
        .map(|k| ((1, k), Secret::new(*s.keys.get(k).expose())))
        .collect();
    let mut v = Vault::new(
        VAULT,
        s.table.clone(),
        keys,
        DEVICE,
        Secret::new(DEVICE_SIGN),
        0,
    );
    let rng = &mut Fixed(0xbeef);
    let bank = [
        ("title", KeyKind::Index, &b"Bank"[..]),
        ("username", KeyKind::Index, b"me@example.com"),
        ("password", KeyKind::Session, b"hunter2"),
        ("totp", KeyKind::Session, b"JBSWY3DPEHPK3PXP"),
    ];
    let mail = [
        ("title", KeyKind::Index, &b"Mail"[..]),
        ("password", KeyKind::Session, b"swordfish"),
    ];
    let es = vec![
        v.put(BANK, &bank, rng).unwrap(),
        v.put(MAIL, &mail, rng).unwrap(),
        v.put(BANK, &[("password", KeyKind::Session, b"hunter3")], rng)
            .unwrap(),
        v.delete(MAIL).unwrap(),
    ];
    (v, es)
}

// everything the vault holds as files in the carriers' layout, and what a reader should find in them
fn build() -> Files {
    let (s, _) = made();
    let (v, entries) = written(&s);
    let mut files: Files = Vec::new();

    let table = s.table.to_bytes(&VAULT).unwrap();
    let table_hash = name(&table);
    files.push((format!("tables/{}", hex(&table_hash)), table));
    for seal in &s.seals {
        let bytes = seal.to_bytes(&VAULT).unwrap();
        let file = format!("{}-{}.{}", seal.epoch, seal.kind as u64, hex(&name(&bytes)));
        files.push((format!("seals/{}/{file}", hex(&seal.slot)), bytes));
    }
    for e in &entries {
        let bytes = e.to_bytes(&VAULT).unwrap();
        files.push((
            format!("entries/{}/{}", hex(&e.id), hex(&name(&bytes))),
            bytes,
        ));
    }
    let n = v.counter() + 1;
    let seed = Secret::new(DEVICE_SIGN);
    let sum = Summary::sign(&seed, &VAULT, DEVICE, n, table_hash, None, TS).unwrap();
    let bytes = sum.to_bytes(&VAULT).unwrap();
    files.push((
        format!("summaries/{}/{}", hex(&DEVICE), hex(&name(&bytes))),
        bytes,
    ));
    let items = crate::manifest::items(v.entries(), &v.cut(), None).unwrap();
    for chunk in crate::manifest::chunks(&VAULT, &items, crate::manifest::CHUNK_MAX).unwrap() {
        files.push((format!("manifests/{}", hex(&name(&chunk))), chunk));
    }
    files.push(("expect.txt".into(), expect(&s).into_bytes()));
    files.sort();
    files
}

// the secrets and plaintexts a reader checks the files against. these are test values, nothing here is a real secret
fn expect(s: &Setup) -> String {
    let mut t = String::new();
    let mut line = |l: String| writeln!(t, "{l}").unwrap();
    line(format!("vault {}", hex(&VAULT)));
    line(format!("device {}", hex(&DEVICE)));
    line(format!("device-sign-seed {}", hex(&DEVICE_SIGN)));
    line(format!("device-slot-scalar {}", hex(&DEVICE_SLOT)));
    line(format!("password {}", String::from_utf8_lossy(PASSWORD)));
    for (i, k) in s.printed.iter().enumerate() {
        line(format!(
            "recovery-key {} {}",
            i + 1,
            *crate::words::to_words(k)
        ));
    }
    for kind in KeyKind::ALL {
        line(format!(
            "key 1 {} {}",
            kind as u64,
            hex(s.keys.get(kind).expose())
        ));
    }
    line(format!("value {} title Bank", hex(&BANK)));
    line(format!("value {} username me@example.com", hex(&BANK)));
    line(format!("value {} password hunter3", hex(&BANK)));
    line(format!("value {} totp JBSWY3DPEHPK3PXP", hex(&BANK)));
    line(format!("deleted {}", hex(&MAIL)));
    t
}

// the one place the core's tests touch files, the vector directory (the no-I/O rule is about the library)
#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::{Path, PathBuf};

    fn dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/spec/vectors/composite")
    }

    // every file under `at`, relative, without the .diag twins
    fn on_disk(at: &Path, rel: &Path, out: &mut Vec<String>) {
        let Ok(rd) = fs::read_dir(at) else { return };
        for e in rd.flatten() {
            let (p, r) = (e.path(), rel.join(e.file_name()));
            if p.is_dir() {
                on_disk(&p, &r, out);
            } else if p.extension().is_none_or(|x| x != "diag") {
                out.push(r.to_string_lossy().into_owned());
            }
        }
    }

    #[test]
    fn the_files_in_the_vector_directory_are_what_this_builds() {
        let files = build();
        if std::env::var_os("TACIT_WRITE_VECTORS").is_some() {
            let _ = fs::remove_dir_all(dir());
            for (p, b) in &files {
                let to = dir().join(p);
                fs::create_dir_all(to.parent().unwrap()).unwrap();
                fs::write(to, b).unwrap();
            }
        }
        for (p, b) in &files {
            let got = fs::read(dir().join(p)).unwrap_or_default();
            assert!(got == *b, "{p} differs, TACIT_WRITE_VECTORS=1 rewrites it");
        }
        let mut have = Vec::new();
        on_disk(&dir(), Path::new(""), &mut have);
        have.sort();
        let want: Vec<String> = files.iter().map(|(p, _)| p.clone()).collect();
        assert_eq!(have, want);
    }

    fn read(sub: &str) -> Vec<(String, Vec<u8>)> {
        let mut names = Vec::new();
        on_disk(&dir().join(sub), Path::new(""), &mut names);
        names.sort();
        names
            .into_iter()
            .map(|n| (n.clone(), fs::read(dir().join(sub).join(&n)).unwrap()))
            .collect()
    }

    #[test]
    fn the_files_decode_open_and_re_encode_byte_for_byte() {
        use crate::keyseal::KeySeal;
        use crate::manifest;
        use crate::open::{open_seals, recovery_slot_key};
        use crate::slot::SlotKind;
        use crate::table::SlotTable;

        let (s, sk) = made();
        let tables = read("tables");
        assert_eq!(tables.len(), 1);
        let table = SlotTable::from_bytes(&tables[0].1, &VAULT).unwrap();
        assert_eq!(table.to_bytes(&VAULT).unwrap(), tables[0].1);
        assert_eq!(tables[0].0, hex(&name(&tables[0].1)));
        assert_eq!((table.floor.ep, table.next.is_none()), (1, true));

        let seals: Vec<KeySeal> = read("seals")
            .iter()
            .map(|(_, b)| {
                let seal = KeySeal::from_bytes(b, &VAULT).unwrap();
                assert_eq!(&seal.to_bytes(&VAULT).unwrap(), b);
                seal
            })
            .collect();
        let device_slot = table.devices[0].slots[0];
        let by_device = open_seals(&table, &VAULT, &device_slot, &sk, &seals).unwrap();
        let rsk = recovery_slot_key(&table, &VAULT, &s.printed, PASSWORD).unwrap();
        let recovery = table
            .slots
            .iter()
            .find(|x| x.kind == SlotKind::Recovery)
            .unwrap();
        let by_recovery = open_seals(&table, &VAULT, &recovery.id, &rsk, &seals).unwrap();
        for kind in KeyKind::ALL {
            let want = s.keys.get(kind).expose();
            assert_eq!(by_recovery.get(&(1, kind)).unwrap().expose(), want);
            // the device slot holds the three content keys, not the vault secret
            if let Some(k) = by_device.get(&(1, kind)) {
                assert_eq!(k.expose(), want);
            }
        }
        assert_eq!(by_device.len(), 3);

        let mut v = Vault::new(VAULT, table, by_recovery, [0; 16], Secret::new([0; 32]), 0);
        for (_, b) in read("entries") {
            let e = Entry::from_bytes(&b, &VAULT).unwrap();
            assert_eq!(e.to_bytes(&VAULT).unwrap(), b);
            assert_eq!(v.accept(e).unwrap(), crate::vault::Accept::Merged);
        }
        let got = v.get(&BANK).unwrap().unwrap();
        let text = |f: &str| {
            let r = got.fields.iter().find(|x| x.name == f).unwrap();
            String::from_utf8(r.plain.to_vec()).unwrap()
        };
        assert_eq!(text("password"), "hunter3");
        assert_eq!(text("title"), "Bank");
        assert!(v.get(&MAIL).unwrap().is_none());

        let sums = read("summaries");
        let sum = Summary::from_bytes(&sums[0].1, &VAULT).unwrap();
        assert_eq!(sum.to_bytes(&VAULT).unwrap(), sums[0].1);
        sum.verify(&VAULT, &v.table().devices[0].sign).unwrap();
        assert_eq!(sum.tab, name(&v.table().to_bytes(&VAULT).unwrap()));

        let chunks = read("manifests");
        let items = manifest::parse(&chunks[0].1, &VAULT).unwrap();
        assert_eq!(items.len(), 4);
        assert_eq!(
            manifest::chunks(&VAULT, &items, manifest::CHUNK_MAX).unwrap(),
            vec![chunks[0].1.clone()]
        );
    }

    // what decoding hands back has to encode to the same bytes, and nothing may panic on the way
    fn decodes_canonically(path: &str, b: &[u8]) -> bool {
        use crate::keyseal::KeySeal;
        use crate::manifest;
        use crate::table::SlotTable;
        let dir = path.split('/').next().unwrap_or("");
        match dir {
            "tables" => SlotTable::from_bytes(b, &VAULT).map(|t| t.to_bytes(&VAULT).unwrap() == b),
            "seals" => KeySeal::from_bytes(b, &VAULT).map(|t| t.to_bytes(&VAULT).unwrap() == b),
            "entries" => Entry::from_bytes(b, &VAULT).map(|t| t.to_bytes(&VAULT).unwrap() == b),
            "summaries" => Summary::from_bytes(b, &VAULT).map(|t| t.to_bytes(&VAULT).unwrap() == b),
            _ => manifest::parse(b, &VAULT).map(|items| {
                manifest::chunks(&VAULT, &items, manifest::CHUNK_MAX).unwrap() == [b.to_vec()]
            }),
        }
        .unwrap_or(true)
    }

    #[test]
    fn damaged_objects_are_refused_or_still_canonical_and_never_panic() {
        use rand_core::Rng;
        let mut rng = Fixed(0xdead_beef);
        let mut tried = 0;
        for (path, good) in build().iter().filter(|(p, _)| p != "expect.txt") {
            assert!(decodes_canonically(path, good), "{path} as built");
            for _ in 0..300 {
                let mut b = good.clone();
                let at = (rng.next_u32() as usize) % b.len();
                match rng.next_u32() % 5 {
                    0 => b[at] ^= 1 << (rng.next_u32() % 8),
                    1 => b.truncate(at),
                    2 => {
                        b.remove(at);
                    }
                    3 => b.insert(at, rng.next_u32() as u8),
                    _ => {
                        let other = (rng.next_u32() as usize) % b.len();
                        b.swap(at, other);
                    }
                }
                if b == *good {
                    continue;
                }
                assert!(decodes_canonically(path, &b), "{path} took damaged bytes");
                tried += 1;
            }
        }
        assert!(tried > 1000);
    }
}
