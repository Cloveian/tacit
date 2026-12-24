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
// the device's index slot (tacitd.md, Session) and a passkey's P-256 scalar
const DEVICE_INDEX: [u8; 32] = [0x66; 32];
const PASSKEY_KEY: [u8; 32] = [0x55; 32];
// a request-log line (tacitd.md, Request log)
const LOG_TIME: u64 = 1_700_000_100;
const PASSWORD: &[u8] = b"correct horse battery staple";
const TS: u64 = 1_700_000_000;

// path under the vector directory -> bytes
type Files = Vec<(String, Vec<u8>)>;

fn made() -> (Setup, PrivateKey) {
    let (sk, slot_pub) = PrivateKey::from_scalar(&Secret::new(DEVICE_SLOT)).unwrap();
    let (_, index_pub) = PrivateKey::from_scalar(&Secret::new(DEVICE_INDEX)).unwrap();
    let inp = SetupIn {
        vault: VAULT,
        device: DEVICE,
        device_sign: public_key(&Secret::new(DEVICE_SIGN)),
        device_slot: slot_pub,
        device_index: Some(index_pub),
        password: PASSWORD,
        retyped: PASSWORD,
        argon: argon2::FLOOR,
    };
    (setup(&inp, &mut Fixed(0x5eed)).unwrap(), sk)
}

const BANK: [u8; 16] = [0xb0; 16];
const MAIL: [u8; 16] = [0xb1; 16];
const PASSKEY: [u8; 16] = [0xb2; 16];

fn passkey() -> crate::passkey::Passkey {
    crate::passkey::Passkey {
        rp: "example.com".into(),
        cred: [0xc5; 16],
        user: b"user-1".to_vec(),
        username: "me@example.com".into(),
        display: "Me".into(),
    }
}

// two logins, an edit of one password, a delete of the other, and a passkey marked UV
fn written(s: &Setup) -> (Vault, Vec<Entry>) {
    let keys = KeyKind::ALL
        .into_iter()
        .map(|k| ((1, k), s.keys.get(k).copied()))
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
        v.put(
            PASSKEY,
            &passkey().fields(&Secret::new(PASSKEY_KEY), true),
            rng,
        )
        .unwrap(),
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
    line(format!("device-index-scalar {}", hex(&DEVICE_INDEX)));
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
    let p = passkey();
    line(format!("value {} rp {}", hex(&PASSKEY), p.rp));
    line(format!("value-hex {} cred {}", hex(&PASSKEY), hex(&p.cred)));
    line(format!("value-hex {} user {}", hex(&PASSKEY), hex(&p.user)));
    line(format!("value {} username {}", hex(&PASSKEY), p.username));
    line(format!("value {} display {}", hex(&PASSKEY), p.display));
    line(format!(
        "value-hex {} key {}",
        hex(&PASSKEY),
        hex(&PASSKEY_KEY)
    ));
    // a log line as tacitd writes it: time request client outcome epoch, then the sealed detail and what it opens to
    let l = crate::reqlog::Line {
        time: LOG_TIME,
        request: "get",
        client: "tacitctl",
        outcome: "ok",
    };
    let sealed = crate::reqlog::seal(
        &VAULT,
        1,
        s.keys.get(KeyKind::Index),
        &l,
        "Bank",
        &mut Fixed(0x10),
    )
    .unwrap();
    line(format!(
        "log {LOG_TIME} get tacitctl ok 1 {} Bank",
        hex(&sealed)
    ));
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

    #[test]
    fn the_files_in_the_vector_directory_are_what_this_builds() {
        crate::testutil::sync_vector_dir(&dir(), &build());
    }

    fn read(sub: &str) -> Vec<(String, Vec<u8>)> {
        crate::testutil::files_under(&dir().join(sub))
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
        let slot_of = |kind: SlotKind| {
            table
                .slots
                .iter()
                .find(|x| x.kind == kind && table.devices[0].slots.contains(&x.id))
                .unwrap()
                .id
        };
        let by_device =
            open_seals(&table, &VAULT, &slot_of(SlotKind::DevicePin), &sk, &seals).unwrap();
        let (index_sk, _) = PrivateKey::from_scalar(&Secret::new(DEVICE_INDEX)).unwrap();
        let by_index = open_seals(
            &table,
            &VAULT,
            &slot_of(SlotKind::Device),
            &index_sk,
            &seals,
        )
        .unwrap();
        assert_eq!(
            by_index.keys().map(|k| k.1).collect::<Vec<_>>(),
            [KeyKind::Index]
        );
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
        let pk = v.get(&PASSKEY).unwrap().unwrap();
        assert_eq!(
            crate::passkey::Passkey::from_fields(&pk.fields),
            Some(passkey())
        );

        let sums = read("summaries");
        let sum = Summary::from_bytes(&sums[0].1, &VAULT).unwrap();
        assert_eq!(sum.to_bytes(&VAULT).unwrap(), sums[0].1);
        sum.verify(&VAULT, &v.table().devices[0].sign).unwrap();
        assert_eq!(sum.tab, name(&v.table().to_bytes(&VAULT).unwrap()));

        let chunks = read("manifests");
        let items = manifest::parse(&chunks[0].1, &VAULT).unwrap();
        // the bank's four fields and the passkey's six
        assert_eq!(items.len(), 10);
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
