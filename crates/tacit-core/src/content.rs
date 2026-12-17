// entry field encryption, bound to vault, epoch, key kind, entry and field name
use ciborium::value::Value;
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::aead::{self, Sealed};
use crate::error::Result;
use crate::keys::{KeyKind, commit_label};
use crate::label::{self, Purpose};
use crate::object::VaultId;
use crate::secret::Secret;

pub struct Place<'a> {
    pub vault: &'a VaultId,
    pub epoch: u64,
    pub kind: KeyKind,
    pub entry: &'a [u8; 16],
    pub field: &'a str,
}

impl Place<'_> {
    fn aad(&self) -> Result<Vec<u8>> {
        label::encode(
            Purpose::Content,
            vec![
                Value::Bytes(self.vault.to_vec()),
                Value::from(self.epoch),
                Value::from(self.kind as u64),
                Value::Bytes(self.entry.to_vec()),
                Value::Text(self.field.into()),
            ],
        )
    }
}

pub fn encrypt(
    at: &Place,
    key: &Secret<32>,
    pt: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<Sealed> {
    aead::seal(
        key,
        &at.aad()?,
        &commit_label(at.vault, at.epoch, at.kind)?,
        pt,
        rng,
    )
}

pub fn decrypt(at: &Place, key: &Secret<32>, s: &Sealed) -> Result<Zeroizing<Vec<u8>>> {
    aead::open(
        key,
        &at.aad()?,
        &commit_label(at.vault, at.epoch, at.kind)?,
        s,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Error;
    use crate::testutil::Fixed;

    const VAULT: VaultId = [1; 16];
    const ENTRY: [u8; 16] = [2; 16];

    fn at() -> Place<'static> {
        Place {
            vault: &VAULT,
            epoch: 1,
            kind: KeyKind::Session,
            entry: &ENTRY,
            field: "password",
        }
    }

    #[test]
    fn round_trips() {
        let key = Secret::random(&mut Fixed(1));
        let s = encrypt(&at(), &key, b"hunter2", &mut Fixed(2)).unwrap();
        assert_eq!(&**decrypt(&at(), &key, &s).unwrap(), b"hunter2");
    }

    #[test]
    fn a_ciphertext_cant_be_moved() {
        let key = Secret::random(&mut Fixed(1));
        let s = encrypt(&at(), &key, b"hunter2", &mut Fixed(2)).unwrap();
        let other_entry = [3; 16];
        for moved in [
            Place {
                vault: &[9; 16],
                ..at()
            },
            Place { epoch: 2, ..at() },
            Place {
                kind: KeyKind::Index,
                ..at()
            },
            Place {
                entry: &other_entry,
                ..at()
            },
            Place {
                field: "username",
                ..at()
            },
        ] {
            assert_eq!(decrypt(&moved, &key, &s).err(), Some(Error::Open));
        }
    }
}
