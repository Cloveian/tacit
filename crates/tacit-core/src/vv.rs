// version vectors: [[device ID, counter], ...] sorted by device ID, zero counters left out
use ciborium::value::Value;

use crate::error::{Error, Result};
use crate::object::{as_bytes, as_uint};

pub type DeviceId = [u8; 16];

// Ord is only a sort order (lexicograhic), not causal: at_most is the causal one, and `<=` / .le() / .max() here are the sort order
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Vv(Vec<(DeviceId, u64)>);

impl Vv {
    pub fn new(mut pairs: Vec<(DeviceId, u64)>) -> Vv {
        pairs.retain(|(_, n)| *n != 0);
        pairs.sort();
        pairs.dedup_by(|b, a| {
            let same = a.0 == b.0;
            if same {
                a.1 = a.1.max(b.1);
            }
            same
        });
        Vv(pairs)
    }

    pub fn pairs(&self) -> impl Iterator<Item = (DeviceId, u64)> + '_ {
        self.0.iter().copied()
    }

    // the larger counter per device
    pub fn join(&self, other: &Vv) -> Vv {
        Vv::new(self.pairs().chain(other.pairs()).collect())
    }

    pub fn with(&self, dev: DeviceId, n: u64) -> Vv {
        Vv::new(self.pairs().chain([(dev, n)]).collect())
    }

    // every counter in self is at most the same counter in other. both sorted, so one walk (a table can hold 100k pairs)
    pub fn at_most(&self, other: &Vv) -> bool {
        let mut theirs = other.0.iter();
        self.0.iter().all(|(d, n)| {
            theirs
                .find(|(od, _)| od >= d)
                .is_some_and(|(od, on)| od == d && n <= on)
        })
    }

    pub fn to_value(&self) -> Value {
        Value::Array(
            self.0
                .iter()
                .map(|(d, n)| Value::Array(vec![Value::Bytes(d.to_vec()), Value::from(*n)]))
                .collect(),
        )
    }

    // sorted strictly by device ID with no zero counters, so one vector has one encoding
    pub fn from_value(v: Value) -> Result<Vv> {
        let Value::Array(items) = v else {
            return Err(Error::Malformed("vv is an array"));
        };
        let mut pairs = Vec::with_capacity(items.len());
        for item in items {
            let Value::Array(pair) = item else {
                return Err(Error::Malformed("vv entry is a pair"));
            };
            let [id, n] =
                <[Value; 2]>::try_from(pair).map_err(|_| Error::Malformed("vv entry is a pair"))?;
            pairs.push((as_bytes(id)?, as_uint(n)?));
        }
        if pairs.iter().any(|(_, n)| *n == 0)
            || !pairs
                .windows(2)
                .all(|w| matches!(w, [(a, _), (b, _)] if a < b))
        {
            return Err(Error::Malformed("vv not sorted or has a zero counter"));
        }
        Ok(Vv(pairs))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor;

    fn vv(p: &[(u8, u64)]) -> Vv {
        Vv::new(p.iter().map(|(d, n)| ([*d; 16], *n)).collect())
    }

    #[test]
    fn new_sorts_drops_zeros_and_keeps_the_larger_of_a_repeat() {
        assert_eq!(vv(&[(3, 1), (1, 5), (2, 0), (1, 2)]), vv(&[(1, 5), (3, 1)]));
    }

    #[test]
    fn join_takes_the_larger_counter_and_with_bumps_one() {
        let a = vv(&[(1, 2), (2, 5)]);
        let b = vv(&[(2, 3), (3, 1)]);
        assert_eq!(a.join(&b), vv(&[(1, 2), (2, 5), (3, 1)]));
        assert_eq!(a.join(&b), b.join(&a));
        assert_eq!(a.with([2; 16], 6), vv(&[(1, 2), (2, 6)]));
        assert_eq!(a.with([9; 16], 1), vv(&[(1, 2), (2, 5), (9, 1)]));
        assert_eq!(a.with([2; 16], 1), a);
    }

    #[test]
    fn at_most_is_per_counter() {
        let a = vv(&[(1, 2), (2, 3)]);
        assert!(Vv::default().at_most(&a));
        assert!(a.at_most(&a));
        assert!(a.at_most(&vv(&[(1, 2), (2, 4), (3, 1)])));
        assert!(!a.at_most(&vv(&[(1, 2)])));
        assert!(!a.at_most(&vv(&[(1, 1), (2, 9)])));
        assert!(!vv(&[(9, 1)]).at_most(&Vv::default()));
        assert!(vv(&[(2, 1)]).at_most(&vv(&[(1, 5), (2, 1)])));
    }

    #[test]
    fn round_trips_and_an_empty_one_is_the_empty_array() {
        let a = vv(&[(1, 2), (2, 3)]);
        assert_eq!(Vv::from_value(a.to_value()).unwrap(), a);
        assert_eq!(cbor::encode(&Vv::default().to_value()).unwrap(), [0x80]);
    }

    #[test]
    fn rejects_the_non_canonical() {
        let pair = |d: u8, n: u64| Value::Array(vec![Value::Bytes(vec![d; 16]), Value::from(n)]);
        assert!(Vv::from_value(Value::Array(vec![pair(2, 1), pair(1, 1)])).is_err());
        assert!(Vv::from_value(Value::Array(vec![pair(1, 1), pair(1, 2)])).is_err());
        assert!(Vv::from_value(Value::Array(vec![pair(1, 0)])).is_err());
        assert!(Vv::from_value(Value::Array(vec![Value::Array(vec![Value::from(1)])])).is_err());
        assert!(Vv::from_value(Value::Array(vec![Value::Bytes(vec![0; 16])])).is_err());
        assert!(Vv::from_value(Value::from(1)).is_err());
    }
}
