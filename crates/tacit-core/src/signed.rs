// objects a device signs (entry, summary): Ed25519 over the body without `sig`, hashed, under the object's purpose
use ciborium::value::Value;

use crate::error::Result;
use crate::label::Purpose;
use crate::object::{self, ObjectId, VaultId, name};
use crate::secret::Secret;
use crate::tablesig::{ed25519_sign, ed25519_verify, message};

pub(crate) type Body = Vec<(&'static str, Value)>;

fn signed_hash(kind: &str, vault: &VaultId, body: &Body) -> Result<ObjectId> {
    Ok(name(&object::build(kind, vault, body.clone())?))
}

pub(crate) fn sign(
    seed: &Secret<32>,
    purpose: Purpose,
    kind: &str,
    vault: &VaultId,
    body: &Body,
) -> Result<[u8; 64]> {
    Ok(ed25519_sign(
        seed,
        &message(purpose, vault, &signed_hash(kind, vault, body)?)?,
    ))
}

pub(crate) fn verify(
    pk: &[u8],
    purpose: Purpose,
    kind: &str,
    vault: &VaultId,
    body: &Body,
    sig: &[u8; 64],
) -> Result<()> {
    ed25519_verify(
        pk,
        &message(purpose, vault, &signed_hash(kind, vault, body)?)?,
        sig,
    )
}

// the object as published: the body and then the signature
pub(crate) fn to_bytes(
    kind: &str,
    vault: &VaultId,
    mut body: Body,
    sig: &[u8; 64],
) -> Result<Vec<u8>> {
    body.push(("sig", Value::Bytes(sig.to_vec())));
    object::build(kind, vault, body)
}
