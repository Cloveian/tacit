// Argon2id v1.3, 32-byte output, no secret or associated data. floor and cap checked first, the parameters come from the object
use argon2::{Algorithm, Argon2, Block, Params as Argon2Params, Version};
use ciborium::value::Value;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::object::as_uint;
use crate::secret::Secret;

// m in KiB
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    pub m: u32,
    pub t: u32,
    pub p: u32,
}

// 256 MiB, 3 passes, 1 lane (a guess until the prototypes, see the spec)
pub const FLOOR: Params = Params {
    m: 256 * 1024,
    t: 3,
    p: 1,
};
pub const CAP: Params = Params {
    m: 1024 * 1024,
    t: 10,
    p: 8,
};

impl Params {
    // [m, t, p], the way the table writes it
    pub fn to_value(&self) -> Value {
        Value::Array(vec![
            Value::from(self.m as u64),
            Value::from(self.t as u64),
            Value::from(self.p as u64),
        ])
    }

    pub fn from_value(v: Value) -> Result<Params> {
        let Value::Array(items) = v else {
            return Err(Error::Malformed("argon is [m, t, p]"));
        };
        let n = items
            .into_iter()
            .map(|i| {
                as_uint(i)
                    .and_then(|n| u32::try_from(n).map_err(|_| Error::Malformed("argon over u32")))
            })
            .collect::<Result<Vec<_>>>()?;
        match n[..] {
            [m, t, p] => Ok(Params { m, t, p }),
            _ => Err(Error::Malformed("argon is [m, t, p]")),
        }
    }

    pub(crate) fn check(&self) -> Result<()> {
        if self.m < FLOOR.m || self.t < FLOOR.t || self.p < FLOOR.p {
            return Err(Error::Limit("argon2 parameters under the floor"));
        }
        if self.m > CAP.m || self.t > CAP.t || self.p > CAP.p {
            return Err(Error::Limit("argon2 parameters over the cap"));
        }
        Ok(())
    }
}

pub fn argon2id(password: &[u8], salt: &[u8; 16], params: &Params) -> Result<Secret<32>> {
    params.check()?;
    run(password, salt, params)
}

// no floor, so the tests can use small memory
fn run(password: &[u8], salt: &[u8; 16], params: &Params) -> Result<Secret<32>> {
    const FAIL: Error = Error::Limit("argon2 parameters");
    let p = Argon2Params::new(params.m, params.t, params.p, Some(32)).map_err(|_| FAIL)?;
    // own blocks so they get wiped, the library frees its own without
    let mut blocks = Zeroizing::new(Vec::<Block>::new());
    blocks
        .try_reserve_exact(p.block_count())
        .map_err(|_| FAIL)?;
    blocks.resize(p.block_count(), Block::new());
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);
    Secret::fill(|out| {
        argon
            .hash_password_into_with_memory(password, salt, out, blocks.as_mut_slice())
            .is_ok()
    })
    .ok_or(FAIL)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::hex;

    const SALT: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

    // expected values from python's cryptography Argon2id (OpenSSL), which gives the RFC 9106 vector for its inputs
    #[test]
    fn small_memory_matches_the_independent_one() {
        let got = run(b"correct horse", &SALT, &Params { m: 64, t: 3, p: 1 }).unwrap();
        assert_eq!(
            hex(got.expose()),
            "a1dc6a57c61d5fb470584e24085ea3216fd369c61bcd5f845745f9cb0ed02fca"
        );
    }

    #[test]
    fn more_lanes_match_too() {
        let two = run(b"correct horse", &SALT, &Params { m: 64, t: 3, p: 2 }).unwrap();
        assert_eq!(
            hex(two.expose()),
            "20afd2eda971d75513038ad373070dd2c85315f3c4d58f2f444632cfa5c40af1"
        );
        let eight = run(b"correct horse", &SALT, &Params { m: 256, t: 3, p: 8 }).unwrap();
        assert_eq!(
            hex(eight.expose()),
            "b72ddb6b5e15d117b89a4abf9d26c6e9c1790d590940900a3573155c913bc9e6"
        );
    }

    #[test]
    fn the_floor_runs() {
        let got = argon2id(b"correct horse", &SALT, &FLOOR).unwrap();
        assert_eq!(
            hex(got.expose()),
            "eebe26b451a68d4c43a23f45a8df1386550eeacb028ed6209232f2875f938676"
        );
    }

    #[test]
    fn floor_and_cap_are_enforced_before_any_work() {
        for bad in [
            Params {
                m: FLOOR.m - 1,
                ..FLOOR
            },
            Params {
                t: FLOOR.t - 1,
                ..FLOOR
            },
            Params { p: 0, ..FLOOR },
            Params {
                m: CAP.m + 1,
                ..FLOOR
            },
            Params {
                t: CAP.t + 1,
                ..FLOOR
            },
            Params {
                p: CAP.p + 1,
                ..FLOOR
            },
        ] {
            assert!(argon2id(b"pw", &SALT, &bad).is_err(), "{bad:?}");
        }
        assert!(CAP.check().is_ok());
        assert!(FLOOR.check().is_ok());
    }
}
