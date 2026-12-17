// the four content keys of an epoch (index, session, UV, vault secret) and their ck
use ciborium::value::Value;
use rand_core::CryptoRng;

use crate::aead;
use crate::error::{Error, Result};
use crate::label::{self, Purpose};
use crate::object::{ObjectId, VaultId, name};
use crate::secret::Secret;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum KeyKind {
    Index = 0,
    Session = 1,
    Uv = 2,
    VaultSecret = 3,
}

impl KeyKind {
    pub const ALL: [KeyKind; 4] = [
        KeyKind::Index,
        KeyKind::Session,
        KeyKind::Uv,
        KeyKind::VaultSecret,
    ];

    pub fn from_u64(n: u64) -> Result<KeyKind> {
        KeyKind::ALL
            .into_iter()
            .find(|k| *k as u64 == n)
            .ok_or(Error::Malformed("key kind over 3"))
    }
}

// all four are made together, none derives from another or from an older epoch
pub struct EpochKeys([Secret<32>; 4]);

impl EpochKeys {
    pub fn generate(rng: &mut impl CryptoRng) -> EpochKeys {
        EpochKeys(core::array::from_fn(|_| Secret::random(rng)))
    }

    pub fn get(&self, kind: KeyKind) -> &Secret<32> {
        let [index, session, uv, vault_secret] = &self.0;
        match kind {
            KeyKind::Index => index,
            KeyKind::Session => session,
            KeyKind::Uv => uv,
            KeyKind::VaultSecret => vault_secret,
        }
    }
}

// the table's per-kind check value: SHA-256 of the commit key
pub fn ck(vault: &VaultId, epoch: u64, kind: KeyKind, key: &Secret<32>) -> Result<ObjectId> {
    let info = commit_label(vault, epoch, kind)?;
    Ok(name(aead::commit_key(key, &info)?.expose()))
}

pub(crate) fn commit_label(vault: &VaultId, epoch: u64, kind: KeyKind) -> Result<Vec<u8>> {
    label::encode(
        Purpose::ContentCommit,
        vec![
            Value::Bytes(vault.to_vec()),
            Value::from(epoch),
            Value::from(kind as u64),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{Fixed, hex};

    #[test]
    fn kinds_round_trip_and_stop_at_3() {
        for k in KeyKind::ALL {
            assert_eq!(KeyKind::from_u64(k as u64), Ok(k));
        }
        assert!(KeyKind::from_u64(4).is_err());
    }

    #[test]
    fn epoch_keys_are_four_dihfrent_keys() {
        let e = EpochKeys::generate(&mut Fixed(9));
        for a in KeyKind::ALL {
            for b in KeyKind::ALL {
                assert_eq!(e.get(a).ct_eq(e.get(b)), a == b);
            }
        }
    }

    // expected from a python hmac loop and sha256, kind 2 so it isn't the all-zero byte
    #[test]
    fn ck_matches_the_independent_one() {
        let key = Secret::new(core::array::from_fn(|i| i as u8));
        assert_eq!(
            hex(&ck(&[1; 16], 1, KeyKind::Uv, &key).unwrap()),
            "2b1916e32faa0370f470bdde0d0027fa038ce2b0adf619520dd8c4cc4b7de264"
        );
    }

    #[test]
    fn ck_depends_on_everything() {
        let key = Secret::new([5u8; 32]);
        let base = ck(&[1; 16], 1, KeyKind::Index, &key).unwrap();
        assert_ne!(base, ck(&[2; 16], 1, KeyKind::Index, &key).unwrap());
        assert_ne!(base, ck(&[1; 16], 2, KeyKind::Index, &key).unwrap());
        assert_ne!(base, ck(&[1; 16], 1, KeyKind::Session, &key).unwrap());
        assert_ne!(
            base,
            ck(&[1; 16], 1, KeyKind::Index, &Secret::new([6u8; 32])).unwrap()
        );
    }
}
