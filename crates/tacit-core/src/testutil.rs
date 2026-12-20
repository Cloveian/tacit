// helpers for tests only
use rand_core::{Infallible, TryCryptoRng, TryRng};

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks(2)
        .map(|c| u8::from_str_radix(core::str::from_utf8(c).unwrap(), 16).unwrap())
        .collect()
}

// hands out these bytes first, then zeros
pub struct Replay(pub Vec<u8>);

impl TryRng for Replay {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        for b in dst {
            *b = if self.0.is_empty() {
                0
            } else {
                self.0.remove(0)
            };
        }
        Ok(())
    }
}

impl TryCryptoRng for Replay {}

// xorshift so tests repeat, never anything else
pub struct Fixed(pub u64);

impl TryRng for Fixed {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(self.try_next_u64()? as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        Ok(self.0)
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        for b in dst {
            *b = self.try_next_u64()? as u8;
        }
        Ok(())
    }
}

impl TryCryptoRng for Fixed {}

// stands in for a security key: a WebAuthn assertion over the table hash, EdDSA, UP and UV set
pub fn software_fido(
    seed: &crate::secret::Secret<32>,
    signer: [u8; 16],
    rp: &str,
    table: &crate::object::ObjectId,
) -> crate::tablesig::TableSig {
    use base64ct::{Base64UrlUnpadded, Encoding};
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};
    let mut ad = Sha256::digest(rp.as_bytes()).to_vec();
    ad.extend([0x05, 0, 0, 0, 1]);
    let cd = format!(
        r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://{rp}"}}"#,
        Base64UrlUnpadded::encode_string(table)
    )
    .into_bytes();
    let mut signed = ad.clone();
    signed.extend(Sha256::digest(&cd));
    let sig = SigningKey::from_bytes(seed.expose())
        .sign(&signed)
        .to_bytes()
        .to_vec();
    crate::tablesig::TableSig {
        table: *table,
        signer,
        how: crate::tablesig::How::Fido { ad, cd },
        sig,
    }
}

// every file under `at`, relative to it, sorted, without the .diag twins. the one place the core's tests touch files (the no-I/O rule is about the library)
#[allow(clippy::disallowed_methods)]
pub fn files_under(at: &std::path::Path) -> Vec<String> {
    use std::path::Path;
    fn walk(at: &Path, rel: &Path, out: &mut Vec<String>) {
        let Ok(rd) = std::fs::read_dir(at) else {
            return;
        };
        for e in rd.flatten() {
            let (p, r) = (e.path(), rel.join(e.file_name()));
            if p.is_dir() {
                walk(&p, &r, out);
            } else if p.extension().is_none_or(|x| x != "diag") {
                out.push(r.to_string_lossy().into_owned());
            }
        }
    }
    let mut out = Vec::new();
    walk(at, Path::new(""), &mut out);
    out.sort();
    out
}

// the vector directory has to hold exactly these files. TACIT_WRITE_VECTORS=1 rewrites it first
#[allow(clippy::disallowed_methods)]
pub fn sync_vector_dir(dir: &std::path::Path, files: &[(String, Vec<u8>)]) {
    use std::fs;
    if std::env::var_os("TACIT_WRITE_VECTORS").is_some() {
        let _ = fs::remove_dir_all(dir);
        // the .diag twins go with it, check_composite.py --diag writes them again
        for (p, b) in files {
            let to = dir.join(p);
            fs::create_dir_all(to.parent().unwrap()).unwrap();
            fs::write(to, b).unwrap();
        }
    }
    for (p, b) in files {
        let got = fs::read(dir.join(p)).unwrap_or_default();
        assert!(got == *b, "{p} differs, TACIT_WRITE_VECTORS=1 rewrites it");
    }
    let want: Vec<String> = files.iter().map(|(p, _)| p.clone()).collect();
    assert_eq!(files_under(dir), want);
}
