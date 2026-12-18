// content encryption: XChaCha20-Poly1305 plus a key-committing tag over nonce and ciphertext
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use ciborium::value::Value;
use hmac::{Hmac, Mac};
use rand_core::CryptoRng;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::kdf::hkdf;
use crate::object::Fields;
use crate::secret::Secret;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Sealed {
    pub n: [u8; 24],
    // includes the Poly1305 tag
    pub ct: Vec<u8>,
    pub c: [u8; 32],
}

impl Sealed {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Text("n".into()), Value::Bytes(self.n.to_vec())),
            (Value::Text("ct".into()), Value::Bytes(self.ct.clone())),
            (Value::Text("c".into()), Value::Bytes(self.c.to_vec())),
        ])
    }

    pub fn from_value(v: Value) -> Result<Sealed> {
        let mut f = Fields::new(v)?;
        let s = Sealed {
            n: f.bytes("n")?,
            ct: f.bytes_vec("ct")?,
            c: f.bytes("c")?,
        };
        f.finish()?;
        Ok(s)
    }
}

// aad and commit_info are encoded labels (Content and ContentCommit)
pub fn seal(
    key: &Secret<32>,
    aad: &[u8],
    commit_info: &[u8],
    pt: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<Sealed> {
    let mut n = [0u8; 24];
    rng.fill_bytes(&mut n);
    seal_with_nonce(key, aad, commit_info, pt, n)
}

fn seal_with_nonce(
    key: &Secret<32>,
    aad: &[u8],
    commit_info: &[u8],
    pt: &[u8],
    n: [u8; 24],
) -> Result<Sealed> {
    let ct = XChaCha20Poly1305::new(key.expose().into())
        .encrypt(&n.into(), Payload { msg: pt, aad })
        .map_err(|_| Error::Limit("plaintext too long"))?;
    let c = commitment(key, commit_info, &n, &ct)?
        .finalize()
        .into_bytes()
        .into();
    Ok(Sealed { n, ct, c })
}

// the commitment is checked first, in constant time, then it decrypts
pub fn open(
    key: &Secret<32>,
    aad: &[u8],
    commit_info: &[u8],
    s: &Sealed,
) -> Result<Zeroizing<Vec<u8>>> {
    commitment(key, commit_info, &s.n, &s.ct)?
        .verify_slice(&s.c)
        .map_err(|_| Error::Open)?;
    XChaCha20Poly1305::new(key.expose().into())
        .decrypt(&s.n.into(), Payload { msg: &s.ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| Error::Open)
}

// the HMAC key, keys::ck hashes it for the table
pub(crate) fn commit_key(key: &Secret<32>, commit_info: &[u8]) -> Result<Secret<32>> {
    hkdf::<32>(key.expose(), commit_info)
}

fn commitment(
    key: &Secret<32>,
    commit_info: &[u8],
    n: &[u8; 24],
    ct: &[u8],
) -> Result<Hmac<Sha256>> {
    let ck = commit_key(key, commit_info)?;
    let mut mac = Hmac::<Sha256>::new_from_slice(ck.expose()).map_err(|_| Error::Open)?;
    mac.update(n);
    mac.update(ct);
    Ok(mac)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{Fixed, unhex};

    fn key() -> Secret<32> {
        Secret::new(core::array::from_fn(|i| i as u8))
    }

    fn nonce() -> [u8; 24] {
        core::array::from_fn(|i| 0x40 + i as u8)
    }

    // ct and c from an independent python (HChaCha20, cryptography's ChaCha20Poly1305, hmac) that matched draft-irtf-cfrg-xchacha A.3.1 first
    #[test]
    fn matches_the_independent_implementation() {
        let s = seal_with_nonce(&key(), b"aad", b"commit info", b"hello vault", nonce()).unwrap();
        assert_eq!(
            s.ct,
            unhex("bc5c691cbfc00f77fa98f346ca23f55a1049db366576e3cdcd3a0d")
        );
        assert_eq!(
            s.c.to_vec(),
            unhex("69f019410f1c515bb7d19f6d73dedf1dcefdfdb303f39fdaee113f62210a165c")
        );
    }

    #[test]
    fn value_form_round_trips() {
        let s = seal_with_nonce(&key(), b"aad", b"commit info", b"hello vault", nonce()).unwrap();
        let back = Sealed::from_value(s.to_value()).unwrap();
        assert_eq!((back.n, back.ct, back.c), (s.n, s.ct, s.c));
        assert!(Sealed::from_value(Value::Map(vec![])).is_err());
    }

    #[test]
    fn round_trips() {
        let s = seal(
            &key(),
            b"aad",
            b"commit info",
            b"hello vault",
            &mut Fixed(3),
        )
        .unwrap();
        assert_eq!(
            &**open(&key(), b"aad", b"commit info", &s).unwrap(),
            b"hello vault"
        );
        let again = seal(
            &key(),
            b"aad",
            b"commit info",
            b"hello vault",
            &mut Fixed(3),
        )
        .unwrap();
        assert_eq!(s.n, again.n);
        let other = seal(
            &key(),
            b"aad",
            b"commit info",
            b"hello vault",
            &mut Fixed(4),
        )
        .unwrap();
        assert_ne!(s.n, other.n);
    }

    #[test]
    fn every_failure_is_the_same_error() {
        let s = seal_with_nonce(&key(), b"aad", b"commit info", b"hello vault", nonce()).unwrap();
        let wrong_key = Secret::new([9u8; 32]);
        assert_eq!(
            open(&wrong_key, b"aad", b"commit info", &s).err(),
            Some(Error::Open)
        );
        assert_eq!(
            open(&key(), b"other", b"commit info", &s).err(),
            Some(Error::Open)
        );
        assert_eq!(open(&key(), b"aad", b"other", &s).err(), Some(Error::Open));
        let flipped = |f: &dyn Fn(&mut Sealed, usize), len: usize| {
            for at in 0..len {
                let mut bad = Sealed {
                    n: s.n,
                    ct: s.ct.clone(),
                    c: s.c,
                };
                f(&mut bad, at);
                assert_eq!(
                    open(&key(), b"aad", b"commit info", &bad).err(),
                    Some(Error::Open)
                );
            }
        };
        flipped(&|b, at| b.ct[at] ^= 1, s.ct.len());
        flipped(&|b, at| b.n[at] ^= 1, 24);
        flipped(&|b, at| b.c[at] ^= 1, 32);
        let short = Sealed {
            n: s.n,
            ct: vec![1, 2],
            c: s.c,
        };
        assert_eq!(
            open(&key(), b"aad", b"commit info", &short).err(),
            Some(Error::Open)
        );
    }
}
