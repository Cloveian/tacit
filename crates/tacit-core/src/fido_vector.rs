// FIDO table signatures of the test vectors, ES256 and EdDSA from a software signer
// fixed keys, TACIT_WRITE_VECTORS=1 rewrites docs/spec/vectors/fido. a real authenticator's set is todo
use std::fmt::Write as _;

use base64ct::{Base64UrlUnpadded, Encoding};
use ed25519_dalek::Signer;
use p256::ecdsa::SigningKey as EcKey;
use sha2::{Digest, Sha256};

use crate::object::{ObjectId, VaultId};
use crate::passkey;
use crate::secret::Secret;
use crate::table::Fido;
use crate::tablesig::{How, Key, TableSig};
use crate::testutil::hex;

const VAULT: VaultId = [0x52; 16];
const RP: &str = "tacit.example";
const TABLE: ObjectId = [0x7a; 32];
const ES_SCALAR: [u8; 32] = [0x11; 32];
const ED_SEED: [u8; 32] = [0x22; 32];

struct Case {
    name: &'static str,
    flags: u8,
    challenge: ObjectId,
    rp: &'static str,
    // the one check that refuses it, by check_fido.py's name. None is accepted
    fails: Option<&'static str>,
}

const CASES: [Case; 4] = [
    Case {
        name: "good",
        flags: 0x05,
        challenge: TABLE,
        rp: RP,
        fails: None,
    },
    Case {
        name: "uv-clear",
        flags: 0x01,
        challenge: TABLE,
        rp: RP,
        fails: Some("flags"),
    },
    Case {
        name: "wrong-challenge",
        flags: 0x05,
        challenge: [0x7b; 32],
        rp: RP,
        fails: Some("challenge"),
    },
    Case {
        name: "wrong-rp",
        flags: 0x05,
        challenge: TABLE,
        rp: "other.example",
        fails: Some("rp"),
    },
];

// what an authenticator gives back: authenticatorData, clientDataJSON, and the bytes it signs
fn assertion(c: &Case) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut ad = Sha256::digest(c.rp.as_bytes()).to_vec();
    ad.push(c.flags);
    ad.extend([0, 0, 0, 1]);
    let cd = format!(
        r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://{}"}}"#,
        Base64UrlUnpadded::encode_string(&c.challenge),
        c.rp
    )
    .into_bytes();
    let signed = [&ad[..], &Sha256::digest(&cd)[..]].concat();
    (ad, cd, signed)
}

fn signer(alg: i64) -> (Fido, Vec<u8>, [u8; 16]) {
    let pk = if alg == -7 {
        let point = EcKey::from_slice(&ES_SCALAR)
            .unwrap()
            .verifying_key()
            .to_sec1_point(false);
        point.as_bytes()[1..].to_vec()
    } else {
        ed25519_dalek::SigningKey::from_bytes(&ED_SEED)
            .verifying_key()
            .to_bytes()
            .to_vec()
    };
    let fido = Fido {
        alg,
        cred: vec![if alg == -7 { 0xe5 } else { 0xed }; 16],
        rp: RP.into(),
    };
    (fido, pk, [if alg == -7 { 0x07 } else { 0x08 }; 16])
}

// path under the vector directory -> bytes
type Files = Vec<(String, Vec<u8>)>;
// each case: its name, whether it should be accepted, the signature, the signer's algorithm
type Made = Vec<(String, bool, TableSig, i64)>;

fn build() -> (Files, Made) {
    let mut files = Vec::new();
    let mut made = Vec::new();
    let mut expect = format!("vault {}\ntable {}\nrp {RP}\n", hex(&VAULT), hex(&TABLE));
    for alg in [-7i64, -8] {
        let (fido, pk, id) = signer(alg);
        let alg_name = if alg == -7 { "es256" } else { "eddsa" };
        writeln!(
            expect,
            "signer {alg_name} {} alg {alg} cred {} pub {}",
            hex(&id),
            hex(&fido.cred),
            hex(&pk)
        )
        .unwrap();
        for c in &CASES {
            let (ad, cd, signed) = assertion(c);
            let sig = if alg == -7 {
                passkey::sign(&Secret::new(ES_SCALAR), &ad, &Sha256::digest(&cd).into()).unwrap()
            } else {
                ed25519_dalek::SigningKey::from_bytes(&ED_SEED)
                    .sign(&signed)
                    .to_bytes()
                    .to_vec()
            };
            let ts = TableSig {
                table: TABLE,
                signer: id,
                how: How::Fido { ad, cd },
                sig,
            };
            let name = format!("{alg_name}-{}", c.name);
            files.push((format!("sigs/{name}"), ts.to_bytes(&VAULT).unwrap()));
            match c.fails {
                None => writeln!(expect, "case {name} accept"),
                Some(why) => writeln!(expect, "case {name} reject {why}"),
            }
            .unwrap();
            made.push((name, c.fails.is_none(), ts, alg));
        }
    }
    files.push(("expect.txt".into(), expect.into_bytes()));
    files.sort();
    (files, made)
}

#[test]
fn the_fido_vectors_are_what_the_core_accepts_and_refuses() {
    let (files, made) = build();
    for (name, accept, ts, alg) in &made {
        let (fido, pk, _) = signer(*alg);
        let got = ts.verify(&VAULT, &Key::Fido(&fido, &pk));
        assert_eq!(got.is_ok(), *accept, "{name}");
    }
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/spec/vectors/fido");
    crate::testutil::sync_vector_dir(&dir, &files);
}
