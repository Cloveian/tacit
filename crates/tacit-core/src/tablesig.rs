// table-sig objects, Ed25519 and WebAuthn (ES256, EdDSA) signature checks
use base64ct::{Base64UrlUnpadded, Encoding};
use ciborium::value::Value;
use ed25519_dalek::{Signature as EdSignature, Signer, SigningKey, VerifyingKey};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature as EcSignature, VerifyingKey as EcKey};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::kdf::hkdf;
use crate::label::{self, Purpose};
use crate::object::{self, ObjectId, VaultId};
use crate::secret::Secret;
use crate::table::Fido;

const KIND: &str = "table-sig";
// clientDataJSON is a few hundred bytes
const MAX_CLIENT_DATA: usize = 16 * 1024;
const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum How {
    // authenticatorData and clientDataJSON
    Fido { ad: Vec<u8>, cd: Vec<u8> },
    // a password or recovery key signer
    Ed25519,
    // a device's own signning key
    Device,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableSig {
    pub table: ObjectId,
    pub signer: [u8; 16],
    pub how: How,
    pub sig: Vec<u8>,
}

// the key a signature has to verify under, from the table's signers or devices. The variant has to match how the signature was made
pub enum Key<'a> {
    // a password or recovery key signer's pub
    Ed25519(&'a [u8]),
    // a device's sign key
    Device(&'a [u8]),
    Fido(&'a Fido, &'a [u8]),
}

// what an Ed25519 signature covers: the label, the vault and the hash of the signed object
pub(crate) fn message(purpose: Purpose, vault: &VaultId, hash: &ObjectId) -> Result<Vec<u8>> {
    label::encode(
        purpose,
        vec![Value::Bytes(vault.to_vec()), Value::Bytes(hash.to_vec())],
    )
}

pub fn public_key(seed: &Secret<32>) -> [u8; 32] {
    SigningKey::from_bytes(seed.expose())
        .verifying_key()
        .to_bytes()
}

// the password signer's seed. argon_out is Argon2id(password, salt, params) and vs is the epoch's vault secret
pub fn password_seed(
    argon_out: &Secret<32>,
    vs: &Secret<32>,
    vault: &VaultId,
) -> Result<Secret<32>> {
    let ikm = Secret::<64>::build(|out| {
        let (a, b) = out.split_at_mut(32);
        a.copy_from_slice(argon_out.expose());
        b.copy_from_slice(vs.expose());
    });
    hkdf(
        ikm.expose(),
        &label::encode(Purpose::PasswordSigner, vec![Value::Bytes(vault.to_vec())])?,
    )
}

pub fn recovery_key_seed(secret: &Secret<32>, vault: &VaultId) -> Result<Secret<32>> {
    hkdf(
        secret.expose(),
        &label::encode(
            Purpose::RecoveryKeySigner,
            vec![Value::Bytes(vault.to_vec())],
        )?,
    )
}

impl TableSig {
    // cosign is a device's signature, the other is a password or recovery key signer's
    pub fn sign(
        seed: &Secret<32>,
        signer: [u8; 16],
        cosign: bool,
        vault: &VaultId,
        table: &ObjectId,
    ) -> Result<TableSig> {
        let purpose = if cosign {
            Purpose::TableCosign
        } else {
            Purpose::TableSignature
        };
        let sig = ed25519_sign(seed, &message(purpose, vault, table)?);
        let how = if cosign { How::Device } else { How::Ed25519 };
        Ok(TableSig {
            table: *table,
            signer,
            how,
            sig: sig.to_vec(),
        })
    }

    pub fn verify(&self, vault: &VaultId, key: &Key) -> Result<()> {
        match (&self.how, key) {
            (How::Ed25519, Key::Ed25519(pk)) => {
                self.verify_ed25519(vault, Purpose::TableSignature, pk)
            }
            (How::Device, Key::Device(pk)) => self.verify_ed25519(vault, Purpose::TableCosign, pk),
            (How::Fido { ad, cd }, Key::Fido(fido, pk)) => {
                verify_fido(fido, pk, &self.table, ad, cd, &self.sig)
            }
            _ => Err(Error::BadSignature),
        }
    }

    fn verify_ed25519(&self, vault: &VaultId, purpose: Purpose, pk: &[u8]) -> Result<()> {
        ed25519_verify(pk, &message(purpose, vault, &self.table)?, &self.sig)
    }

    pub fn to_bytes(&self, vault: &VaultId) -> Result<Vec<u8>> {
        let (kind, extra) = match &self.how {
            How::Fido { ad, cd } => (
                "fido",
                vec![
                    ("ad", Value::Bytes(ad.clone())),
                    ("cd", Value::Bytes(cd.clone())),
                ],
            ),
            How::Ed25519 => ("ed25519", vec![]),
            How::Device => ("device", vec![]),
        };
        let mut body = vec![
            ("table", Value::Bytes(self.table.to_vec())),
            ("signer", Value::Bytes(self.signer.to_vec())),
            ("kind", Value::Text(kind.into())),
            ("sig", Value::Bytes(self.sig.clone())),
        ];
        body.extend(extra);
        object::build(KIND, vault, body)
    }

    pub fn from_bytes(bytes: &[u8], vault: &VaultId) -> Result<TableSig> {
        let mut o = object::open(bytes, vault)?;
        if o.t != KIND {
            return Err(Error::Malformed("not a table-sig"));
        }
        let f = &mut o.fields;
        let table = f.bytes("table")?;
        let signer = f.bytes("signer")?;
        let how = match f.text("kind")?.as_str() {
            "fido" => How::Fido {
                ad: f.bytes_vec("ad")?,
                cd: f.bytes_vec("cd")?,
            },
            "ed25519" => How::Ed25519,
            "device" => How::Device,
            _ => return Err(Error::Malformed("unknown table-sig kind")),
        };
        let sig = f.bytes_vec("sig")?;
        o.fields.finish()?;
        Ok(TableSig {
            table,
            signer,
            how,
            sig,
        })
    }
}

pub(crate) fn ed25519_sign(seed: &Secret<32>, msg: &[u8]) -> [u8; 64] {
    SigningKey::from_bytes(seed.expose()).sign(msg).to_bytes()
}

// strict, so small-order keys and non-canonical signatures fail
pub(crate) fn ed25519_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
    let pk = <[u8; 32]>::try_from(pk).map_err(|_| Error::BadSignature)?;
    let pk = VerifyingKey::from_bytes(&pk).map_err(|_| Error::BadSignature)?;
    let sig = EdSignature::from_slice(sig).map_err(|_| Error::BadSignature)?;
    pk.verify_strict(msg, &sig).map_err(|_| Error::BadSignature)
}

// cd's origin isn't checked, the rpIdHash is what binds the credential
fn verify_fido(
    fido: &Fido,
    pk: &[u8],
    table: &ObjectId,
    ad: &[u8],
    cd: &[u8],
    sig: &[u8],
) -> Result<()> {
    let bad = || Error::BadSignature;
    if ad.len() < 37 || cd.len() > MAX_CLIENT_DATA {
        return Err(bad());
    }
    let (rp_hash, rest) = ad.split_at(32);
    let flags = rest.first().ok_or_else(bad)?;
    if rp_hash != Sha256::digest(fido.rp.as_bytes()).as_slice()
        || flags & (FLAG_UP | FLAG_UV) != (FLAG_UP | FLAG_UV)
    {
        return Err(bad());
    }
    let client: serde_json::Value = serde_json::from_slice(cd).map_err(|_| bad())?;
    let challenge = Base64UrlUnpadded::encode_string(table);
    if client.get("type").and_then(|t| t.as_str()) != Some("webauthn.get")
        || client.get("challenge").and_then(|c| c.as_str()) != Some(challenge.as_str())
    {
        return Err(bad());
    }
    let mut signed = ad.to_vec();
    signed.extend(Sha256::digest(cd));
    match fido.alg {
        -7 => {
            let point = [&[0x04][..], pk].concat();
            let key = EcKey::from_sec1_bytes(&point).map_err(|_| bad())?;
            let sig = EcSignature::from_der(sig).map_err(|_| bad())?;
            // authenticators don't all emit the low-S form
            let sig = sig.normalize_s();
            key.verify(&signed, &sig).map_err(|_| bad())
        }
        -8 => ed25519_verify(pk, &signed, sig),
        _ => Err(bad()),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::table::Fido;
    use crate::testutil::{hex, unhex};

    const VAULT: VaultId = [1; 16];
    const SEED: [u8; 32] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31,
    ];

    fn seed() -> Secret<32> {
        Secret::new(SEED)
    }

    // all of these from an independent python: cryptography's Ed25519 and a mini cbor label, openssl-backed ecdsa for the webauthn ones
    #[test]
    fn ed25519_matches_the_independent_one() {
        assert_eq!(
            hex(&public_key(&seed())),
            "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"
        );
        let plain = TableSig::sign(&seed(), [2; 16], false, &VAULT, &[7; 32]).unwrap();
        assert_eq!(
            hex(&plain.sig),
            "424781c55087b4e992b117eb54330512565038f44271fa3b25c388cbb8c8170aaaa5d162ddad30bcc4aa6eaec4646bd81995c3e323365d9025e5a1e9944e8e06"
        );
        let cosign = TableSig::sign(&seed(), [2; 16], true, &VAULT, &[7; 32]).unwrap();
        assert_eq!(
            hex(&cosign.sig),
            "b5c0463b89117e9b34f2a80a59bcc87225798ea7c08f153b3c5d6c525bccb69a313138f523fc7cc999ab0ab8c2f9011744e61ed371034963d4bb0c187bfb8906"
        );
    }

    #[test]
    fn a_signature_only_verifies_for_its_own_purpose_key_vault_and_table() {
        let pk = public_key(&seed());
        let plain = TableSig::sign(&seed(), [2; 16], false, &VAULT, &[7; 32]).unwrap();
        plain.verify(&VAULT, &Key::Ed25519(&pk)).unwrap();
        // the same bytes as a device cosign is another purpose
        let as_cosign = TableSig {
            how: How::Device,
            ..plain.clone()
        };
        assert_eq!(
            as_cosign.verify(&VAULT, &Key::Device(&pk)),
            Err(Error::BadSignature)
        );
        // and the key kind has to match how it was made
        assert!(plain.verify(&VAULT, &Key::Device(&pk)).is_err());
        let cosign = TableSig::sign(&seed(), [2; 16], true, &VAULT, &[7; 32]).unwrap();
        cosign.verify(&VAULT, &Key::Device(&pk)).unwrap();
        assert!(cosign.verify(&VAULT, &Key::Ed25519(&pk)).is_err());
        assert!(plain.verify(&[9; 16], &Key::Ed25519(&pk)).is_err());
        assert!(
            TableSig {
                table: [8; 32],
                ..plain.clone()
            }
            .verify(&VAULT, &Key::Ed25519(&pk))
            .is_err()
        );
        let other = public_key(&Secret::new([5; 32]));
        assert!(plain.verify(&VAULT, &Key::Ed25519(&other)).is_err());
        assert!(plain.verify(&VAULT, &Key::Ed25519(&pk[..31])).is_err());
        let mut bent = plain.clone();
        bent.sig[10] ^= 1;
        assert!(bent.verify(&VAULT, &Key::Ed25519(&pk)).is_err());
        bent.sig.truncate(63);
        assert!(bent.verify(&VAULT, &Key::Ed25519(&pk)).is_err());
        let fido = Fido {
            alg: -8,
            cred: vec![],
            rp: "x".into(),
        };
        assert!(plain.verify(&VAULT, &Key::Fido(&fido, &pk)).is_err());
    }

    #[test]
    fn signer_seeds_match_the_independent_one() {
        let argon = Secret::new(SEED);
        let vs = Secret::new(core::array::from_fn(|i| 32 + i as u8));
        let pw = password_seed(&argon, &vs, &VAULT).unwrap();
        assert_eq!(
            hex(pw.expose()),
            "d1b4576b0d81f91c8efb53a095957da19d2aa53cfe4fd1f389d958cbcc3be770"
        );
        assert_eq!(
            hex(&public_key(&pw)),
            "8ba2d6d6d6b6c58eefbe516be1770cb28b8311e553579ffe26580b9c5479a291"
        );
        let rk = recovery_key_seed(&seed(), &VAULT).unwrap();
        assert_eq!(
            hex(rk.expose()),
            "3f5c2215a5e11b8ac9851240c99c5cb271d29bd91c92a5d61d9683ffae62fdaf"
        );
        assert_eq!(
            hex(&public_key(&rk)),
            "829147950699775baf3d6b3bff19de61f8cdfb39a587c23b3bb2a4f03e78ada3"
        );
        // a new vault secret is a new signer
        let vs2 = Secret::new([9; 32]);
        assert_ne!(
            password_seed(&argon, &vs2, &VAULT).unwrap().expose(),
            pw.expose()
        );
    }

    // webauthn assertions from /tmp/vectors/fido2.py, rp "tacit.example"
    pub(crate) const TABLE_HASH: &str =
        "ad875d4bcb7fa0fef5d27aadd709b8ca253b2a10d15e8283d4dc7823bf26918e";
    pub(crate) const ES256_PUB: &str = "8843dffce0ca0cf4ed3bc991968527c108408458f2bfb71b14a1cd61bebe683bf784e47547f5b9004fb29cb1bbd2b5b008247735b70edb79c33bb9c7291263b1";
    pub(crate) const EDDSA_PUB: &str =
        "835ef3c42c3f61291628ad93c1de870998a572419ba3ad165cd5df794b571f6a";
    pub(crate) const ES256_AD: &str =
        "49eeb5d2eaa1d6924e614cc87956226198512a1f235b5920af1b957cd0bb07170500000001";
    pub(crate) const ES256_CD: &str = "7b2274797065223a22776562617574686e2e676574222c226368616c6c656e6765223a22725964645338745f6f503731306e717431776d34796955374b684452586f4b44314e78344937386d6b5934222c226f726967696e223a2268747470733a2f2f74616369742e6578616d706c65222c2263726f73734f726967696e223a66616c73657d";
    pub(crate) const ES256_SIG: &str = "3044021f1d01f2a15139b72551c4a7554c6b4f5245d15db8b098bda359a70e4bd1a4e4022100af816336656e0b006d17ece0514eedeb17c1353ee345b9ac2e723e768094882d";
    pub(crate) const EDDSA_AD: &str =
        "49eeb5d2eaa1d6924e614cc87956226198512a1f235b5920af1b957cd0bb07170500000001";
    pub(crate) const EDDSA_CD: &str = "7b2274797065223a22776562617574686e2e676574222c226368616c6c656e6765223a22725964645338745f6f503731306e717431776d34796955374b684452586f4b44314e78344937386d6b5934222c226f726967696e223a2268747470733a2f2f74616369742e6578616d706c65222c2263726f73734f726967696e223a66616c73657d";
    pub(crate) const EDDSA_SIG: &str = "409b4e82831b81c3d4c17a827f38d5c1b81609a4d135649ef5b114bf34d6342a129a7a01399d6881e950d3c5ace6df75d4bc2438a7581951cfd3aa527f58be0c";
    const NO_UV_AD: &str =
        "49eeb5d2eaa1d6924e614cc87956226198512a1f235b5920af1b957cd0bb07170100000001";
    const NO_UV_CD: &str = "7b2274797065223a22776562617574686e2e676574222c226368616c6c656e6765223a22725964645338745f6f503731306e717431776d34796955374b684452586f4b44314e78344937386d6b5934222c226f726967696e223a2268747470733a2f2f74616369742e6578616d706c65222c2263726f73734f726967696e223a66616c73657d";
    const NO_UV_SIG: &str = "30450221009b2a83c2e51115183cfdc75a75e229c0c8e97554a8e3b826f57d27680c1ea154022030bb96b868a3434a74cceddf48560e1a4d40fcdbed1e374d748e386f8b072163";
    const NO_UP_AD: &str =
        "49eeb5d2eaa1d6924e614cc87956226198512a1f235b5920af1b957cd0bb07170400000001";
    const NO_UP_CD: &str = "7b2274797065223a22776562617574686e2e676574222c226368616c6c656e6765223a22725964645338745f6f503731306e717431776d34796955374b684452586f4b44314e78344937386d6b5934222c226f726967696e223a2268747470733a2f2f74616369742e6578616d706c65222c2263726f73734f726967696e223a66616c73657d";
    const NO_UP_SIG: &str = "304402205696ee0cec4adc9c855fe754e494daa76650a2b7988c7a7bc8da38843bcb52470220331dc0652dc5a4648dacb2c30d55ffee4919ba5b5ed0a2bf84efa6243dff561d";
    const WRONG_TYPE_AD: &str =
        "49eeb5d2eaa1d6924e614cc87956226198512a1f235b5920af1b957cd0bb07170500000001";
    const WRONG_TYPE_CD: &str = "7b2274797065223a22776562617574686e2e637265617465222c226368616c6c656e6765223a22725964645338745f6f503731306e717431776d34796955374b684452586f4b44314e78344937386d6b5934222c226f726967696e223a2268747470733a2f2f74616369742e6578616d706c65222c2263726f73734f726967696e223a66616c73657d";
    const WRONG_TYPE_SIG: &str = "3046022100879f90c635f790635b71359f3ad2949ea9e7e707a5f98861657c92d5f7a173c5022100a5b320fca26c46e1655fbaf10e75e135087a516facaf600c10d6be03c0a38318";
    const WRONG_CHALLENGE_AD: &str =
        "49eeb5d2eaa1d6924e614cc87956226198512a1f235b5920af1b957cd0bb07170500000001";
    const WRONG_CHALLENGE_CD: &str = "7b2274797065223a22776562617574686e2e676574222c226368616c6c656e6765223a225943615457503541336e676a485551374a434c4b4e4f7469346e3564533339367569307850613732313434222c226f726967696e223a2268747470733a2f2f74616369742e6578616d706c65222c2263726f73734f726967696e223a66616c73657d";
    const WRONG_CHALLENGE_SIG: &str = "30450221008cde468c9940fce671707a6e509c731f371aff5fff99672ebffcf5ea504960e5022050ab4572e9f10649778b2dcfb0702d278ea98abe1a61b842b6753836af5fa634";
    const WRONG_RP_AD: &str =
        "9c180de0cd699ee78897c47cfdb3e7ee1d75906e31b7746a4747dea5369098370500000001";
    const WRONG_RP_CD: &str = "7b2274797065223a22776562617574686e2e676574222c226368616c6c656e6765223a22725964645338745f6f503731306e717431776d34796955374b684452586f4b44314e78344937386d6b5934222c226f726967696e223a2268747470733a2f2f74616369742e6578616d706c65222c2263726f73734f726967696e223a66616c73657d";
    const WRONG_RP_SIG: &str = "3046022100852286173d102ac3c5ffd36ba5bf190ec44ae9e871267f2a97612ab0f0bc7a48022100b12c271601a16f52991d9268f7dc4637109e8674a6eead21bf5c9393e06e0e81";
    pub(crate) const PADDED_CHALLENGE_AD: &str =
        "49eeb5d2eaa1d6924e614cc87956226198512a1f235b5920af1b957cd0bb07170500000001";
    pub(crate) const PADDED_CHALLENGE_CD: &str = "7b2274797065223a22776562617574686e2e676574222c226368616c6c656e6765223a22725964645338745f6f503731306e717431776d34796955374b684452586f4b44314e78344937386d6b59343d222c226f726967696e223a2268747470733a2f2f74616369742e6578616d706c65222c2263726f73734f726967696e223a66616c73657d";
    pub(crate) const PADDED_CHALLENGE_SIG: &str = "304402207b3b668aa3f1643b16d713f5af058635a9d9b4b62eee74eefe98843c0cbcfb9d02206838fd293649226d631f7b445fc0df7e695c47e4f1a985085a532dab380f49b2";

    pub(crate) fn es256() -> Fido {
        Fido {
            alg: -7,
            cred: vec![1],
            rp: "tacit.example".into(),
        }
    }

    pub(crate) fn sig(ad: &str, cd: &str, sig: &str) -> TableSig {
        TableSig {
            table: unhex(TABLE_HASH).try_into().unwrap(),
            signer: [3; 16],
            how: How::Fido {
                ad: unhex(ad),
                cd: unhex(cd),
            },
            sig: unhex(sig),
        }
    }

    #[test]
    fn real_looking_assertions_verify() {
        let key = unhex(ES256_PUB);
        sig(ES256_AD, ES256_CD, ES256_SIG)
            .verify(&VAULT, &Key::Fido(&es256(), &key))
            .unwrap();
        let ed = Fido { alg: -8, ..es256() };
        let key = unhex(EDDSA_PUB);
        sig(EDDSA_AD, EDDSA_CD, EDDSA_SIG)
            .verify(&VAULT, &Key::Fido(&ed, &key))
            .unwrap();
    }

    // each of these is validly signed, so only the one check under test can fail
    #[test]
    fn each_webauthn_check_fails_alone() {
        let key = unhex(ES256_PUB);
        let k = Key::Fido(&es256(), &key);
        for (why, s) in [
            ("UV missing", sig(NO_UV_AD, NO_UV_CD, NO_UV_SIG)),
            ("UP missing", sig(NO_UP_AD, NO_UP_CD, NO_UP_SIG)),
            (
                "webauthn.create",
                sig(WRONG_TYPE_AD, WRONG_TYPE_CD, WRONG_TYPE_SIG),
            ),
            (
                "another table's challenge",
                sig(WRONG_CHALLENGE_AD, WRONG_CHALLENGE_CD, WRONG_CHALLENGE_SIG),
            ),
            ("another rp", sig(WRONG_RP_AD, WRONG_RP_CD, WRONG_RP_SIG)),
            (
                "padded base64",
                sig(
                    PADDED_CHALLENGE_AD,
                    PADDED_CHALLENGE_CD,
                    PADDED_CHALLENGE_SIG,
                ),
            ),
        ] {
            assert_eq!(s.verify(&VAULT, &k), Err(Error::BadSignature), "{why}");
        }
    }

    // the same signature in its low-S and high-S forms, authenticators emit either
    #[test]
    fn both_s_forms_verify() {
        let key = unhex(ES256_PUB);
        for form in [
            "3043021f1d01f2a15139b72551c4a7554c6b4f5245d15db8b098bda359a70e4bd1a4e40220507e9cc89a91f50092e8131faeb11214a525c56ec3d1e4d8c5478c4c7bce9d24",
            "3044021f1d01f2a15139b72551c4a7554c6b4f5245d15db8b098bda359a70e4bd1a4e4022100af816336656e0b006d17ece0514eedeb17c1353ee345b9ac2e723e768094882d",
        ] {
            sig(ES256_AD, ES256_CD, form)
                .verify(&VAULT, &Key::Fido(&es256(), &key))
                .unwrap();
        }
    }

    #[test]
    fn a_good_assertion_for_one_table_isnt_good_for_another() {
        let key = unhex(ES256_PUB);
        let mut s = sig(ES256_AD, ES256_CD, ES256_SIG);
        s.table = [1; 32];
        assert!(s.verify(&VAULT, &Key::Fido(&es256(), &key)).is_err());
    }

    #[test]
    fn bent_assertions_and_keys_fail() {
        let key = unhex(ES256_PUB);
        let k = Key::Fido(&es256(), &key);
        let good = sig(ES256_AD, ES256_CD, ES256_SIG);
        let flip = |mut v: Vec<u8>, at: usize| {
            v[at] ^= 1;
            v
        };
        let How::Fido { ad, cd } = good.how.clone() else {
            panic!("fido")
        };
        for how in [
            How::Fido {
                ad: flip(ad.clone(), 40_usize.min(ad.len() - 1)),
                cd: cd.clone(),
            },
            How::Fido {
                ad: ad.clone(),
                cd: flip(cd.clone(), 5),
            },
            How::Fido {
                ad: ad[..36].to_vec(),
                cd: cd.clone(),
            },
            How::Fido {
                ad: ad.clone(),
                cd: b"not json".to_vec(),
            },
            How::Fido {
                ad: ad.clone(),
                cd: vec![b' '; MAX_CLIENT_DATA + 1],
            },
        ] {
            assert!(
                TableSig {
                    how,
                    ..good.clone()
                }
                .verify(&VAULT, &k)
                .is_err()
            );
        }
        assert!(
            TableSig {
                sig: flip(good.sig.clone(), 9),
                ..good.clone()
            }
            .verify(&VAULT, &k)
            .is_err()
        );
        assert!(
            TableSig {
                sig: good.sig[..good.sig.len() - 1].to_vec(),
                ..good.clone()
            }
            .verify(&VAULT, &k)
            .is_err()
        );
        let other = unhex(EDDSA_PUB);
        assert!(good.verify(&VAULT, &Key::Fido(&es256(), &other)).is_err());
        assert!(
            good.verify(&VAULT, &Key::Fido(&Fido { alg: -8, ..es256() }, &other))
                .is_err()
        );
        assert!(
            good.verify(&VAULT, &Key::Fido(&Fido { alg: -9, ..es256() }, &key))
                .is_err()
        );
    }

    #[test]
    fn objects_round_trip_and_reject_the_wrong_shape() {
        for s in [
            sig(ES256_AD, ES256_CD, ES256_SIG),
            TableSig::sign(&seed(), [2; 16], false, &VAULT, &[7; 32]).unwrap(),
            TableSig::sign(&seed(), [2; 16], true, &VAULT, &[7; 32]).unwrap(),
        ] {
            let bytes = s.to_bytes(&VAULT).unwrap();
            assert_eq!(TableSig::from_bytes(&bytes, &VAULT).unwrap(), s);
        }
        let plain = TableSig::sign(&seed(), [2; 16], false, &VAULT, &[7; 32]).unwrap();
        let body = |kind: &str, with_ad: bool| {
            let mut b = vec![
                ("table", Value::Bytes(vec![7; 32])),
                ("signer", Value::Bytes(vec![2; 16])),
                ("kind", Value::Text(kind.into())),
                ("sig", Value::Bytes(plain.sig.clone())),
            ];
            if with_ad {
                b.push(("ad", Value::Bytes(vec![0; 37])));
                b.push(("cd", Value::Bytes(vec![])));
            }
            object::build(KIND, &VAULT, b).unwrap()
        };
        assert!(TableSig::from_bytes(&body("ed25519", false), &VAULT).is_ok());
        assert!(TableSig::from_bytes(&body("fido", true), &VAULT).is_ok());
        assert!(
            TableSig::from_bytes(&body("fido", false), &VAULT).is_err(),
            "fido needs ad and cd"
        );
        assert!(
            TableSig::from_bytes(&body("ed25519", true), &VAULT).is_err(),
            "only fido has ad and cd"
        );
        assert!(TableSig::from_bytes(&body("rsa", false), &VAULT).is_err());
        assert!(TableSig::from_bytes(&plain.to_bytes(&[2; 16]).unwrap(), &VAULT).is_err());
    }
}
