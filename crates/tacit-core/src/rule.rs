// the admin rule: which signatures on a table count, and whether they satisfy an element of a rule
use std::collections::BTreeSet;

use crate::object::{ObjectId, VaultId};
use crate::slot::{Factor, FactorId, FactorKind};
use crate::table::{Element, Signer, SignerKind};
use crate::tablesig::{How, Key, TableSig};

// what the valid signatures on one table add up to
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tally {
    pub password: bool,
    // distinct security-key factors
    pub security_keys: usize,
    // distinct portable factors, 0 when the only one is a recovery key
    pub portable: usize,
}

// one valid signature, by what it adds
enum Counted {
    Password,
    SecurityKey(FactorId),
    RecoveryKey(FactorId),
}

// a signature that doesn't verify against `signers` is skipped and not held against the rest,
// so a relay adding junk next to a good set can't block a table
pub fn tally(
    vault: &VaultId,
    table: &ObjectId,
    signers: &[Signer],
    factors: &[Factor],
    sigs: &[TableSig],
) -> Tally {
    let mut t = Tally::default();
    let mut keys: BTreeSet<FactorId> = BTreeSet::new();
    let mut recovery_keys: BTreeSet<FactorId> = BTreeSet::new();
    for sig in sigs {
        match count(vault, table, signers, factors, sig) {
            Some(Counted::Password) => t.password = true,
            Some(Counted::SecurityKey(f)) => {
                keys.insert(f);
            }
            Some(Counted::RecoveryKey(f)) => {
                recovery_keys.insert(f);
            }
            None => {}
        }
    }
    t.security_keys = keys.len();
    // a printed key on its own counts as none, so a set made of one never satisfies anything
    t.portable = if keys.is_empty() && recovery_keys.len() == 1 {
        0
    } else {
        keys.len() + recovery_keys.len()
    };
    t
}

// the signer a signature verifies under, if it does
pub(crate) fn verified<'a>(
    vault: &VaultId,
    table: &ObjectId,
    signers: &'a [Signer],
    sig: &TableSig,
) -> Option<&'a Signer> {
    if sig.table != *table {
        return None;
    }
    let signer = signers.iter().find(|s| s.id == sig.signer)?;
    let key = match (&signer.kind, &signer.fido, &sig.how) {
        (SignerKind::Fido, Some(fido), How::Fido { .. }) => Key::Fido(fido, &signer.pub_key),
        (SignerKind::Password | SignerKind::RecoveryKey, _, How::Ed25519) => {
            Key::Ed25519(&signer.pub_key)
        }
        _ => return None,
    };
    sig.verify(vault, &key).ok()?;
    Some(signer)
}

fn count(
    vault: &VaultId,
    table: &ObjectId,
    signers: &[Signer],
    factors: &[Factor],
    sig: &TableSig,
) -> Option<Counted> {
    let signer = verified(vault, table, signers, sig)?;
    if signer.kind == SignerKind::Password {
        return Some(Counted::Password);
    }
    // the factor's kind has to be the signer's, or a printed key could be listed as a security key
    let factor = factors.iter().find(|f| Some(f.id) == signer.factor)?;
    match (signer.kind, factor.kind) {
        (SignerKind::Fido, FactorKind::SecurityKey) => Some(Counted::SecurityKey(factor.id)),
        (SignerKind::RecoveryKey, FactorKind::RecoveryKey) => Some(Counted::RecoveryKey(factor.id)),
        _ => None,
    }
}

impl Tally {
    // an early revocation from a fork. the password signer was replaced by a rotation since, so it counts as met,
    // and a security key has to be there or photos of two printed keys would pass path 1
    pub fn satisfies_fork(&self, rule: &[Element]) -> bool {
        self.security_keys >= 1 && self.satisfies(rule, true)
    }

    // password_met stands in for the password
    pub fn satisfies(&self, rule: &[Element], password_met: bool) -> bool {
        rule.iter().any(|e| {
            (e.pw == 0 || self.password || password_met)
                && self.security_keys >= e.sk as usize
                && self.portable >= e.port as usize
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::Secret;
    use crate::table::Fido;
    use crate::tablesig::public_key;
    use crate::tablesig::tests::{
        EDDSA_AD, EDDSA_CD, EDDSA_PUB, EDDSA_SIG, ES256_AD, ES256_CD, ES256_PUB, ES256_SIG,
        TABLE_HASH, es256, sig,
    };
    use crate::testutil::unhex;

    const VAULT: VaultId = [1; 16];

    fn table() -> ObjectId {
        unhex(TABLE_HASH).try_into().unwrap()
    }

    fn seed(n: u8) -> Secret<32> {
        Secret::new([n; 32])
    }

    fn factor(n: u8, kind: FactorKind) -> Factor {
        Factor {
            id: [n; 16],
            kind,
            pub_key: [n; 32],
        }
    }

    // security keys 1 and 2, printed keys 3 and 4. fido signers 11 (ES256) and 12 (EdDSA), a second credential for key 1 as 13
    struct World {
        signers: Vec<Signer>,
        factors: Vec<Factor>,
    }

    fn world() -> World {
        let fido = |id: u8, alg: i64, key: Vec<u8>, f: u8| Signer {
            id: [id; 16],
            kind: SignerKind::Fido,
            pub_key: key,
            factor: Some([f; 16]),
            fido: Some(Fido { alg, ..es256() }),
        };
        let ed = |id: u8, kind: SignerKind, s: u8, f: Option<u8>| Signer {
            id: [id; 16],
            kind,
            pub_key: public_key(&seed(s)).to_vec(),
            factor: f.map(|f| [f; 16]),
            fido: None,
        };
        World {
            signers: vec![
                fido(11, -7, unhex(ES256_PUB), 1),
                fido(12, -8, unhex(EDDSA_PUB), 2),
                // a second credential on key 1, the same key as 11's
                fido(13, -8, unhex(EDDSA_PUB), 1),
                ed(21, SignerKind::Password, 21, None),
                ed(31, SignerKind::RecoveryKey, 31, Some(3)),
                ed(32, SignerKind::RecoveryKey, 32, Some(4)),
            ],
            factors: vec![
                factor(1, FactorKind::SecurityKey),
                factor(2, FactorKind::SecurityKey),
                factor(3, FactorKind::RecoveryKey),
                factor(4, FactorKind::RecoveryKey),
            ],
        }
    }

    fn by(signer: u8) -> TableSig {
        let mut s = match signer {
            11 => sig(ES256_AD, ES256_CD, ES256_SIG),
            12 | 13 => sig(EDDSA_AD, EDDSA_CD, EDDSA_SIG),
            n => TableSig::sign(&seed(n), [n; 16], false, &VAULT, &table()).unwrap(),
        };
        s.signer = [signer; 16];
        s
    }

    fn tally_of(w: &World, who: &[u8]) -> Tally {
        let sigs: Vec<_> = who.iter().map(|s| by(*s)).collect();
        tally(&VAULT, &table(), &w.signers, &w.factors, &sigs)
    }

    const EVERYDAY: Element = Element {
        pw: 1,
        sk: 1,
        port: 1,
    };
    const PATH_1: Element = Element {
        pw: 1,
        sk: 0,
        port: 2,
    };
    const PATH_2: Element = Element {
        pw: 0,
        sk: 0,
        port: 3,
    };
    const FLOOR: Element = Element {
        pw: 0,
        sk: 1,
        port: 1,
    };

    fn rule() -> Vec<Element> {
        vec![PATH_2, PATH_1, EVERYDAY]
    }

    #[test]
    fn everyday_is_the_password_and_one_security_key() {
        let w = world();
        assert!(tally_of(&w, &[21, 11]).satisfies(&rule(), false));
        assert!(tally_of(&w, &[21, 12]).satisfies(&rule(), false));
        assert!(!tally_of(&w, &[11]).satisfies(&rule(), false));
        assert!(!tally_of(&w, &[21]).satisfies(&rule(), false));
        assert!(!tally_of(&w, &[]).satisfies(&rule(), false));
    }

    #[test]
    fn path_1_is_the_password_and_two_portable_factors() {
        let w = world();
        assert!(tally_of(&w, &[21, 31, 32]).satisfies(&rule(), false));
        assert!(tally_of(&w, &[21, 11, 31]).satisfies(&[PATH_1], false));
        assert!(!tally_of(&w, &[21, 31]).satisfies(&rule(), false));
        assert!(!tally_of(&w, &[31, 32]).satisfies(&[PATH_1], false));
    }

    #[test]
    fn path_2_is_three_portable_factors_and_needs_a_security_key_to_get_there() {
        let w = world();
        assert!(tally_of(&w, &[11, 12, 31]).satisfies(&[PATH_2], false));
        assert!(tally_of(&w, &[11, 31, 32]).satisfies(&[PATH_2], false));
        // two printed keys and nothing else are two
        assert!(!tally_of(&w, &[31, 32]).satisfies(&[PATH_2], false));
    }

    #[test]
    fn a_lone_printed_key_counts_as_none() {
        let w = world();
        let t = tally_of(&w, &[31]);
        assert_eq!((t.portable, t.security_keys), (0, 0));
        assert!(!t.satisfies(&[FLOOR, EVERYDAY, PATH_1, PATH_2], true));
        assert_eq!(tally_of(&w, &[31, 32]).portable, 2);
        assert_eq!(tally_of(&w, &[31, 11]).portable, 2);
    }

    #[test]
    fn two_credentials_of_one_security_key_count_once() {
        let w = world();
        let t = tally_of(&w, &[11, 13]);
        assert_eq!((t.security_keys, t.portable), (1, 1));
        assert!(!t.satisfies(&[PATH_1], true));
        assert_eq!(tally_of(&w, &[11, 12]).security_keys, 2);
        // the same signature twice is one signer
        assert_eq!(tally_of(&w, &[11, 11]).security_keys, 1);
    }

    #[test]
    fn the_floor_is_one_security_key_alone() {
        let w = world();
        assert!(tally_of(&w, &[12]).satisfies(&[FLOOR], false));
        assert!(!tally_of(&w, &[31, 32]).satisfies(&[FLOOR], false));
    }

    #[test]
    fn junk_next_to_a_good_set_is_ignored_not_held_against_it() {
        let w = world();
        let mut forged = by(11);
        forged.sig[5] ^= 1;
        let device_cosign = TableSig {
            how: How::Device,
            ..by(31)
        };
        let unknown = TableSig {
            signer: [99; 16],
            ..by(31)
        };
        let elsewhere = TableSig {
            table: [5; 32],
            ..by(21)
        };
        let sigs = vec![by(21), by(12), forged, device_cosign, unknown, elsewhere];
        let t = tally(&VAULT, &table(), &w.signers, &w.factors, &sigs);
        assert_eq!((t.security_keys, t.portable), (1, 1));
        assert!(t.satisfies(&rule(), false));
    }

    #[test]
    fn a_signature_is_checked_against_the_signers_it_is_given() {
        let mut w = world();
        // the same password signature, but the table's list has another key under that ID
        w.signers[3].pub_key = public_key(&seed(77)).to_vec();
        let t = tally_of(&w, &[21, 12]);
        assert!(!t.password);
        assert!(!t.satisfies(&rule(), false));
        // a factor of the wrong kind under a signer doesn't count, either way round
        let mut w = world();
        w.signers[4].factor = Some([1; 16]);
        w.signers[0].factor = Some([3; 16]);
        assert_eq!(tally_of(&w, &[31, 11]), Tally::default());
    }

    #[test]
    fn the_fork_check_counts_the_password_as_met() {
        let w = world();
        let t = tally_of(&w, &[12]);
        assert!(!t.satisfies(&rule(), false));
        assert!(t.satisfies(&rule(), true));
        // photos of both printed keys meet path 1 with the password counted, which is why forks also need a security key
        let photos = tally_of(&w, &[31, 32]);
        assert!(photos.satisfies(&rule(), true));
        assert_eq!(photos.security_keys, 0);
        assert!(!photos.satisfies_fork(&rule()));
        assert!(t.satisfies_fork(&rule()));
    }
}
