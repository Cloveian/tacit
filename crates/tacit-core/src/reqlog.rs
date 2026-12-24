// what a request to tacitd was about, sealed under the index key for its log (tacitd.md, Request log)
// the rest of the line stays readable and goes in the AAD, so a sealed detail can't be moved to another line or have its line edited
use ciborium::value::Value;
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::aead::{self, Sealed};
use crate::cbor;
use crate::error::Result;
use crate::keys::{KeyKind, commit_label};
use crate::label::{self, Purpose};
use crate::object::VaultId;
use crate::secret::Secret;

// the readable part of a line, as it's written
pub struct Line<'a> {
    pub time: u64,
    pub request: &'a str,
    pub client: &'a str,
    pub outcome: &'a str,
}

fn aad(vault: &VaultId, epoch: u64, line: &Line) -> Result<Vec<u8>> {
    label::encode(
        Purpose::RequestLog,
        vec![
            Value::Bytes(vault.to_vec()),
            Value::from(epoch),
            Value::from(line.time),
            Value::Text(line.request.into()),
            Value::Text(line.client.into()),
            Value::Text(line.outcome.into()),
        ],
    )
}

// the sealed detail as bytes, under the index key of `epoch`
pub fn seal(
    vault: &VaultId,
    epoch: u64,
    index: &Secret<32>,
    line: &Line,
    detail: &str,
    rng: &mut impl CryptoRng,
) -> Result<Vec<u8>> {
    let commit = commit_label(vault, epoch, KeyKind::Index)?;
    let s = aead::seal(
        index,
        &aad(vault, epoch, line)?,
        &commit,
        detail.as_bytes(),
        rng,
    )?;
    cbor::encode(&s.to_value())
}

pub fn open(
    vault: &VaultId,
    epoch: u64,
    index: &Secret<32>,
    line: &Line,
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let s = Sealed::from_value(cbor::decode(sealed)?)?;
    let commit = commit_label(vault, epoch, KeyKind::Index)?;
    aead::open(index, &aad(vault, epoch, line)?, &commit, &s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::Fixed;

    fn line<'a>(time: u64, request: &'a str, client: &'a str, outcome: &'a str) -> Line<'a> {
        Line {
            time,
            request,
            client,
            outcome,
        }
    }

    #[test]
    fn a_detail_opens_only_on_its_own_line() {
        let key = Secret::new([4; 32]);
        let v = [1; 16];
        let own = line(1000, "get", "tacitctl", "ok");
        let sealed = seal(&v, 2, &key, &own, "bank", &mut Fixed(1)).unwrap();
        assert_eq!(*open(&v, 2, &key, &own, &sealed).unwrap(), b"bank");
        for other in [
            line(1001, "get", "tacitctl", "ok"),
            line(1000, "totp", "tacitctl", "ok"),
            line(1000, "get", "firefox", "ok"),
            line(1000, "get", "tacitctl", "no"),
        ] {
            assert!(open(&v, 2, &key, &other, &sealed).is_err());
        }
        assert!(open(&v, 3, &key, &own, &sealed).is_err());
        assert!(open(&v, 2, &Secret::new([5; 32]), &own, &sealed).is_err());
    }
}
