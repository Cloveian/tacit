// the summary object: a device's latest word on how far it has got (vault-format-2.md "Summaries")
use ciborium::value::Value;

use crate::error::{Error, Result};
use crate::label::Purpose;
use crate::object::{self, Fields, ObjectId, VaultId, ascending, bytes_list, name};
use crate::secret::Secret;
use crate::signed;
use crate::vv::DeviceId;

const KIND: &str = "summary";

// a checkpoint ack: the hash of the `next` object, and the device's manifest chunks in order
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ack {
    pub next: ObjectId,
    pub live: Vec<ObjectId>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    pub dev: DeviceId,
    pub n: u64,
    // hash of the current table
    pub tab: ObjectId,
    pub ack: Option<Ack>,
    // the signer's own clock, advisory
    pub ts: u64,
    pub sig: [u8; 64],
}

impl Ack {
    fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Text("next".into()), Value::Bytes(self.next.to_vec())),
            (
                Value::Text("live".into()),
                Value::Array({
                    let mut live = self.live.clone();
                    live.sort();
                    live.iter().map(|h| Value::Bytes(h.to_vec())).collect()
                }),
            ),
        ])
    }

    fn from_value(v: Value) -> Result<Ack> {
        let mut f = Fields::new(v)?;
        let ack = Ack {
            next: f.bytes("next")?,
            live: bytes_list(f.array("live")?)?,
        };
        f.finish()?;
        if !ascending(&ack.live) {
            return Err(Error::Malformed("ack live not sorted"));
        }
        Ok(ack)
    }
}

impl Summary {
    fn body(&self) -> signed::Body {
        vec![
            ("dev", Value::Bytes(self.dev.to_vec())),
            ("n", Value::from(self.n)),
            ("tab", Value::Bytes(self.tab.to_vec())),
            ("ack", self.ack.as_ref().map_or(Value::Null, Ack::to_value)),
            ("ts", Value::from(self.ts)),
        ]
    }

    pub fn sign(
        seed: &Secret<32>,
        vault: &VaultId,
        dev: DeviceId,
        n: u64,
        tab: ObjectId,
        ack: Option<Ack>,
        ts: u64,
    ) -> Result<Summary> {
        let mut s = Summary {
            dev,
            n,
            tab,
            ack,
            ts,
            sig: [0; 64],
        };
        s.sig = signed::sign(seed, Purpose::SummarySignature, KIND, vault, &s.body())?;
        Ok(s)
    }

    // pk is the device's `sign` key from the accepted table
    pub fn verify(&self, vault: &VaultId, pk: &[u8]) -> Result<()> {
        signed::verify(
            pk,
            Purpose::SummarySignature,
            KIND,
            vault,
            &self.body(),
            &self.sig,
        )
    }

    pub fn to_bytes(&self, vault: &VaultId) -> Result<Vec<u8>> {
        signed::to_bytes(KIND, vault, self.body(), &self.sig)
    }

    pub fn from_bytes(bytes: &[u8], vault: &VaultId) -> Result<Summary> {
        let mut o = object::open(bytes, vault)?;
        if o.t != KIND {
            return Err(Error::Malformed("not a summary"));
        }
        let f = &mut o.fields;
        let s = Summary {
            dev: f.bytes("dev")?,
            n: f.uint("n")?,
            tab: f.bytes("tab")?,
            ack: match f.take("ack")? {
                Value::Null => None,
                v => Some(Ack::from_value(v)?),
            },
            ts: f.uint("ts")?,
            sig: f.bytes("sig")?,
        };
        o.fields.finish()?;
        Ok(s)
    }

    pub fn hash(&self, vault: &VaultId) -> Result<ObjectId> {
        Ok(name(&self.to_bytes(vault)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tablesig::public_key;
    use crate::testutil::hex;

    const VAULT: VaultId = [1; 16];

    fn seed() -> Secret<32> {
        Secret::new(core::array::from_fn(|i| i as u8))
    }

    fn ack() -> Ack {
        Ack {
            next: [8; 32],
            live: vec![[10; 32], [11; 32]],
        }
    }

    fn sample() -> Summary {
        Summary::sign(
            &seed(),
            &VAULT,
            [3; 16],
            5,
            [7; 32],
            Some(ack()),
            1_700_000_000,
        )
        .unwrap()
    }

    // signature and name from /tmp/vectors' python, same way as the entry one
    #[test]
    fn matches_the_independent_one() {
        let s = sample();
        assert_eq!(
            hex(&s.sig),
            "d3adaeb7175c312e76d5d39851380c993f6e3699d418fa9905ca077086fa31fdb43fa39519ac8228ce0938f59e63437637cfa28999daf1879f84bed57b61aa0d"
        );
        assert_eq!(
            hex(&s.hash(&VAULT).unwrap()),
            "db6433a5173f5d70e33e2b5bd977515a5b76a9fd4a3695a0601ed7d0b3e48f11"
        );
    }

    #[test]
    fn round_trips_and_verifies_and_binds_everything() {
        let s = sample();
        let pk = public_key(&seed());
        let back = Summary::from_bytes(&s.to_bytes(&VAULT).unwrap(), &VAULT).unwrap();
        assert_eq!(back, s);
        back.verify(&VAULT, &pk).unwrap();
        assert!(back.verify(&[2; 16], &pk).is_err());
        assert!(
            back.verify(&VAULT, &public_key(&Secret::new([9; 32])))
                .is_err()
        );
        for moved in [
            Summary { n: 6, ..s.clone() },
            Summary {
                tab: [0; 32],
                ..s.clone()
            },
            Summary { ts: 1, ..s.clone() },
            Summary {
                ack: None,
                ..s.clone()
            },
            Summary {
                ack: Some(Ack {
                    live: vec![[10; 32]],
                    ..ack()
                }),
                ..s.clone()
            },
        ] {
            assert!(moved.verify(&VAULT, &pk).is_err());
        }
    }

    #[test]
    fn no_ack_and_an_empty_live_list_round_trip() {
        for ack in [
            None,
            Some(Ack {
                next: [8; 32],
                live: vec![],
            }),
        ] {
            let s = Summary::sign(&seed(), &VAULT, [3; 16], 1, [7; 32], ack, 0).unwrap();
            assert_eq!(
                Summary::from_bytes(&s.to_bytes(&VAULT).unwrap(), &VAULT).unwrap(),
                s
            );
        }
    }

    #[test]
    fn live_is_written_sorted_and_read_back_only_if_it_is() {
        let backwards = Ack {
            next: [8; 32],
            live: vec![[11; 32], [10; 32]],
        };
        let s = Summary::sign(&seed(), &VAULT, [3; 16], 1, [7; 32], Some(backwards), 0).unwrap();
        let back = Summary::from_bytes(&s.to_bytes(&VAULT).unwrap(), &VAULT).unwrap();
        assert_eq!(back.ack.map(|a| a.live), Some(vec![[10; 32], [11; 32]]));
        let mut body = sample().body();
        body.push(("sig", Value::Bytes(vec![0; 64])));
        body[3] = (
            "ack",
            Value::Map(vec![
                (Value::Text("next".into()), Value::Bytes(vec![8; 32])),
                (
                    Value::Text("live".into()),
                    Value::Array(vec![Value::Bytes(vec![11; 32]), Value::Bytes(vec![10; 32])]),
                ),
            ]),
        );
        assert!(Summary::from_bytes(&object::build(KIND, &VAULT, body).unwrap(), &VAULT).is_err());
    }

    #[test]
    fn another_kind_or_a_short_hash_is_rejected() {
        let other = object::build("entry", &VAULT, vec![]).unwrap();
        assert!(Summary::from_bytes(&other, &VAULT).is_err());
        let mut body = sample().body();
        body.push(("sig", Value::Bytes(vec![0; 64])));
        body[2] = ("tab", Value::Bytes(vec![0; 31]));
        assert!(Summary::from_bytes(&object::build(KIND, &VAULT, body).unwrap(), &VAULT).is_err());
    }
}
