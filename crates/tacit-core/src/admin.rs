// the signatures path 1 of the admin rule asks for: the password and the printed recovery keys
use crate::argon2;
use crate::error::{Error, Result};
use crate::keys::KeyKind;
use crate::object::{ObjectId, VaultId};
use crate::open::Keys;
use crate::secret::Secret;
use crate::table::{SignerKind, SlotTable};
use crate::tablesig::{TableSig, password_seed, public_key, recovery_key_seed};

// every signature these secrets can make on `table_hash` for a change to `parent`. a printed key that matchs no signer in it makes none
pub fn sign_with_secrets(
    vault: &VaultId,
    parent: &SlotTable,
    keys: &Keys,
    password: &[u8],
    printed: &[Secret<32>],
    table_hash: &ObjectId,
) -> Result<Vec<TableSig>> {
    let vs = keys
        .get(&(parent.epoch, KeyKind::VaultSecret))
        .ok_or(Error::Open)?;
    let mut out = Vec::new();
    let pw = parent
        .signers
        .iter()
        .find(|s| s.kind == SignerKind::Password);
    if let Some(signer) = pw {
        let stretched = argon2::argon2id(password, &parent.pwd.salt, &parent.pwd.argon)?;
        let seed = password_seed(&stretched, vs, vault)?;
        // a wrong password makes a key that isn't the signer's, which the chain would only ignore
        if public_key(&seed).as_slice() == signer.pub_key {
            out.push(TableSig::sign(&seed, signer.id, false, vault, table_hash)?);
        }
    }
    for secret in printed {
        let seed = recovery_key_seed(secret, vault)?;
        let pk = public_key(&seed);
        let signer = parent
            .signers
            .iter()
            .find(|s| s.kind == SignerKind::RecoveryKey && s.pub_key == pk);
        if let Some(signer) = signer {
            out.push(TableSig::sign(&seed, signer.id, false, vault, table_hash)?);
        }
    }
    Ok(out)
}
