// vault passkeys (vault-format-2.md "What an entry holds"): the fields, a P-256 key pair per passkey, and the bytes a security key signs
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use rand_core::CryptoRng;
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::keys::KeyKind;
use crate::secret::Secret;
use crate::vault::Field;
use zeroize::Zeroizing;

pub const UP: u8 = 0x01;
pub const UV: u8 = 0x04;
pub const BE: u8 = 0x08;
pub const BS: u8 = 0x10;
pub const AT: u8 = 0x40;

// zeros till Tacit has its own (todo)
pub const AAGUID: [u8; 16] = [0; 16];
const MAX_USER: usize = 64;

// what the index holds about a passkey
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Passkey {
    pub rp: String,
    pub cred: [u8; 16],
    pub user: Vec<u8>,
    pub username: String,
    pub display: String,
}

impl zeroize::Zeroize for Passkey {
    fn zeroize(&mut self) {
        self.rp.zeroize();
        self.cred.zeroize();
        self.user.zeroize();
        self.username.zeroize();
        self.display.zeroize();
    }
}

impl Passkey {
    pub fn new(
        rp: &str,
        user: &[u8],
        username: &str,
        display: &str,
        rng: &mut impl CryptoRng,
    ) -> Result<Passkey> {
        if rp.is_empty() || user.is_empty() || user.len() > MAX_USER {
            return Err(Error::Malformed("relying party or user handle"));
        }
        let mut cred = [0; 16];
        rng.fill_bytes(&mut cred);
        Ok(Passkey {
            rp: rp.into(),
            cred,
            user: user.to_vec(),
            username: username.into(),
            display: display.into(),
        })
    }

    // None for an entry that isn't a passkey, or one whose index fields don't fit the spec. two values of rp, cred or user
    // (a conflict) can't be signed for, two of a name only change what a picker shows, so the first is taken
    pub fn from_fields(fields: &[Field]) -> Option<Passkey> {
        let one = |name: &str| {
            let mut found = fields.iter().filter(|f| f.name == name);
            match (found.next(), found.next()) {
                (Some(f), None) => Some(f.plain.as_slice()),
                _ => None,
            }
        };
        fn text(b: &[u8]) -> Option<&str> {
            std::str::from_utf8(b).ok()
        }
        let shown = |name: &str| match fields.iter().find(|f| f.name == name) {
            Some(f) => text(&f.plain),
            None => Some(""),
        };
        // every check before the first copy, one turned down partway leaves nothing unwiped
        let rp = text(one("rp")?)?;
        let user = one("user")?;
        let cred: [u8; 16] = one("cred")?.try_into().ok()?;
        let (username, display) = (shown("username")?, shown("display")?);
        if rp.is_empty() || user.is_empty() || user.len() > MAX_USER {
            return None;
        }
        Some(Passkey {
            rp: rp.into(),
            cred,
            user: user.to_vec(),
            username: username.into(),
            display: display.into(),
        })
    }

    // `key` under the UV key when marked UV
    pub fn fields<'a>(
        &'a self,
        key: &'a Secret<32>,
        uv: bool,
    ) -> Vec<(&'static str, KeyKind, &'a [u8])> {
        let mut out = vec![
            ("rp", KeyKind::Index, self.rp.as_bytes()),
            ("cred", KeyKind::Index, &self.cred[..]),
            ("user", KeyKind::Index, &self.user[..]),
            ("username", KeyKind::Index, self.username.as_bytes()),
        ];
        if !self.display.is_empty() {
            out.push(("display", KeyKind::Index, self.display.as_bytes()));
        }
        let kind = if uv { KeyKind::Uv } else { KeyKind::Session };
        out.push(("key", kind, &key.expose()[..]));
        out
    }
}

// a scalar in [1, n), redrawn on the ~2^-32 chance it isn't
pub fn new_key(rng: &mut impl CryptoRng) -> Secret<32> {
    loop {
        let key = Secret::random(rng);
        if signing_key(&key).is_ok() {
            return key;
        }
    }
}

fn signing_key(key: &Secret<32>) -> Result<SigningKey> {
    SigningKey::from_slice(key.expose()).map_err(|_| Error::Malformed("P-256 private key"))
}

// the COSE_Key of the public half, {1: 2, 3: -7, -1: 1, -2: x, -3: y} in CTAP canonical order. by hand cuz cbor.rs only takes text keys
pub fn cose_public(key: &Secret<32>) -> Result<Vec<u8>> {
    let point = signing_key(key)?.verifying_key().to_sec1_point(false);
    let xy = point
        .as_bytes()
        .get(1..65)
        .ok_or(Error::Malformed("P-256 point"))?;
    let (x, y) = xy.split_at(32);
    let mut out = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
    out.extend_from_slice(x);
    out.extend_from_slice(&[0x22, 0x58, 0x20]);
    out.extend_from_slice(y);
    Ok(out)
}

// the export form, PKCS#8 (RFC 5958 around RFC 5915's ECPrivateKey with the public point). no [0] curve inside, its in the algorithm id, same as openssl
// one fixed 138 byte shape for P-256, so the DER by hand over the pkcs8 crate
pub fn pkcs8(key: &Secret<32>) -> Result<Zeroizing<Vec<u8>>> {
    let point = signing_key(key)?.verifying_key().to_sec1_point(false);
    let mut out = Zeroizing::new(Vec::with_capacity(138));
    out.extend_from_slice(&[
        0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
        0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x6d, 0x30,
        0x6b, 0x02, 0x01, 0x01, 0x04, 0x20,
    ]);
    out.extend_from_slice(key.expose());
    out.extend_from_slice(&[0xa1, 0x44, 0x03, 0x42, 0x00]);
    out.extend_from_slice(point.as_bytes());
    Ok(out)
}

// rpIdHash, flags, a counter that is always 0, and with AT the attested credential
pub fn auth_data(rp: &str, flags: u8, attested: Option<(&[u8; 16], &[u8])>) -> Vec<u8> {
    let mut out = Sha256::digest(rp.as_bytes()).to_vec();
    out.push(flags);
    out.extend_from_slice(&[0; 4]);
    if let Some((cred, cose)) = attested {
        out.extend_from_slice(&AAGUID);
        out.extend_from_slice(&[0, 16]);
        out.extend_from_slice(cred);
        out.extend_from_slice(cose);
    }
    out
}

// ES256 in DER, RFC 6979 so no randomness
pub fn sign(key: &Secret<32>, auth_data: &[u8], client_data_hash: &[u8; 32]) -> Result<Vec<u8>> {
    let msg = [auth_data, &client_data_hash[..]].concat();
    let sig: Signature = signing_key(key)?.sign(&msg);
    Ok(sig.to_der().as_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{hex, unhex};
    use p256::ecdsa::VerifyingKey;
    use p256::ecdsa::signature::Verifier;
    use zeroize::Zeroizing;

    fn one() -> Secret<32> {
        Secret::build(|b| b[31] = 1)
    }

    fn field(name: &str, v: &[u8]) -> Field {
        Field {
            name: name.into(),
            plain: Zeroizing::new(v.to_vec()),
        }
    }

    #[test]
    fn the_public_key_of_scalar_one_is_the_generator() {
        // P-256's base point, SEC 2 section 2.4.2
        assert_eq!(
            hex(&cose_public(&one()).unwrap()),
            "a5010203262001215820\
             6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296\
             225820\
             4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
        );
    }

    #[test]
    fn the_export_form_is_pkcs8_as_python_writes_it() {
        // cryptography's private_bytes(DER, PKCS8, NoEncryption) for the scalar 1
        assert_eq!(
            hex(&pkcs8(&one()).unwrap()),
            "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b0201010420\
             0000000000000000000000000000000000000000000000000000000000000001\
             a14403420004\
             6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296\
             4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
        );
    }

    #[test]
    fn zero_and_the_group_order_are_not_keys() {
        assert!(cose_public(&Secret::new([0; 32])).is_err());
        let n = unhex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
        assert!(cose_public(&Secret::build(|b| b.copy_from_slice(&n))).is_err());
    }

    #[test]
    fn authenticator_data_is_laid_out_as_webauthn_says() {
        let plain = auth_data("example.com", UP | BE | BS, None);
        assert_eq!(
            hex(&plain),
            "a379a6f6eeafb9a55e378c118034e2751e682fab9f2d30ab13d2125586ce1947\
             19\
             00000000"
        );
        let cose = cose_public(&one()).unwrap();
        let made = auth_data(
            "example.com",
            UP | UV | BE | BS | AT,
            Some((&[7; 16], &cose)),
        );
        assert_eq!(made.get(32), Some(&0x5d));
        assert_eq!(made.get(37..53), Some(&AAGUID[..]));
        assert_eq!(made.get(53..55), Some(&[0, 16][..]));
        assert_eq!(made.get(55..71), Some(&[7; 16][..]));
        assert_eq!(made.get(71..), Some(&cose[..]));
    }

    #[test]
    fn a_signature_verifies_over_auth_data_and_the_client_data_hash() {
        let key = one();
        let ad = auth_data("example.com", UP | BE | BS, None);
        let cdh = [9; 32];
        let sig = sign(&key, &ad, &cdh).unwrap();
        let vk = VerifyingKey::from(signing_key(&key).unwrap());
        let parsed = Signature::from_der(&sig).unwrap();
        vk.verify(&[&ad[..], &cdh[..]].concat(), &parsed).unwrap();
        assert!(
            vk.verify(&[&ad[..], &[8; 32][..]].concat(), &parsed)
                .is_err()
        );
        // RFC 6979, from python's cryptography with deterministic_signing
        assert_eq!(
            hex(&sig),
            "30450221009a7b9aaa07fb8fd81a9e5fa9a79e4e434783217851269a57c0fefeccc1c0cb08\
             02202defa2410c5c34a8a20b7341ea7089e76d39319a68ef2db512ccd07bddffbea8"
        );
    }

    #[test]
    fn the_index_fields_read_back_and_the_key_goes_under_the_kind_asked_for() {
        let mut rng = crate::testutil::Fixed(1);
        let p = Passkey::new("example.com", b"u1", "alice", "", &mut rng).unwrap();
        let key = new_key(&mut rng);
        let fields = p.fields(&key, true);
        assert!(!fields.iter().any(|f| f.0 == "display"));
        assert!(fields.contains(&("key", KeyKind::Uv, &key.expose()[..])));
        assert!(
            p.fields(&key, false)
                .contains(&("key", KeyKind::Session, &key.expose()[..]))
        );
        let read: Vec<Field> = fields
            .iter()
            .filter(|f| f.1 == KeyKind::Index)
            .map(|f| field(f.0, f.2))
            .collect();
        assert_eq!(Passkey::from_fields(&read), Some(p));
    }

    #[test]
    fn a_login_or_a_broken_passkey_isnt_read_as_one() {
        assert_eq!(Passkey::from_fields(&[field("title", b"bank")]), None);
        let with = |cred: &[u8], user: &[u8]| {
            vec![
                field("rp", b"example.com"),
                field("cred", cred),
                field("user", user),
            ]
        };
        assert!(Passkey::from_fields(&with(&[1; 16], b"u1")).is_some());
        assert_eq!(Passkey::from_fields(&with(&[1; 15], b"u1")), None);
        assert_eq!(Passkey::from_fields(&with(&[1; 16], &[1; 65])), None);
        let mut twice = with(&[1; 16], b"u1");
        twice.push(field("rp", b"other.example"));
        assert_eq!(Passkey::from_fields(&twice), None);
        let mut names = with(&[1; 16], b"u1");
        names.push(field("username", b"alice"));
        names.push(field("username", b"alice2"));
        assert_eq!(
            Passkey::from_fields(&names).map(|p| p.username),
            Some("alice".into())
        );
        let mut empty = with(&[1; 16], b"u1");
        empty[0] = field("rp", b"");
        assert_eq!(Passkey::from_fields(&empty), None);
        assert!(
            Passkey::new(
                "example.com",
                &[1; 65],
                "",
                "",
                &mut crate::testutil::Fixed(1)
            )
            .is_err()
        );
    }
}
