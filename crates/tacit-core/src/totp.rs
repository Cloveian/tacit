// TOTP codes (RFC 6238)
use base32ct::{Base32UpperUnpadded, Encoding};
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    pub algorithm: Algorithm,
    pub digits: u32,
    pub period: u64,
}

// what authenticator apps default to
pub const DEFAULT: Params = Params {
    algorithm: Algorithm::Sha1,
    digits: 6,
    period: 30,
};

fn mac<M: Mac + KeyInit>(seed: &[u8], counter: u64) -> Result<Vec<u8>> {
    let mut m = <M as KeyInit>::new_from_slice(seed).map_err(|_| Error::Malformed("totp seed"))?;
    m.update(&counter.to_be_bytes());
    Ok(m.finalize().into_bytes().to_vec())
}

pub fn code(seed: &[u8], p: Params, now: u64) -> Result<String> {
    if seed.is_empty() || !(1..=9).contains(&p.digits) || p.period == 0 {
        return Err(Error::Malformed(
            "totp needs a seed, 1 to 9 digits and a period",
        ));
    }
    let counter = now / p.period;
    let h = match p.algorithm {
        Algorithm::Sha1 => mac::<Hmac<Sha1>>(seed, counter)?,
        Algorithm::Sha256 => mac::<Hmac<Sha256>>(seed, counter)?,
        Algorithm::Sha512 => mac::<Hmac<Sha512>>(seed, counter)?,
    };
    // dynamic truncation, RFC 4226 section 5.3
    let off = usize::from(h.last().copied().unwrap_or(0) & 0xf);
    let word = h
        .get(off..off + 4)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .ok_or(Error::Malformed("totp truncation"))?;
    let n = u32::from_be_bytes(word) & 0x7fff_ffff;
    Ok(format!(
        "{:0w$}",
        n % 10u32.pow(p.digits),
        w = p.digits as usize
    ))
}

// seconds left in the current code
pub fn remaining(p: Params, now: u64) -> u64 {
    now.checked_rem(p.period).map_or(0, |r| p.period - r)
}

// base32 as an authenticator app shows it, spaces and dashes and case ignored, padding optional
pub fn seed_from_base32(s: &str) -> Result<Zeroizing<Vec<u8>>> {
    // sized up front, it holds the seed
    let mut spaced = Zeroizing::new(String::with_capacity(s.len()));
    for c in s.chars().filter(|c| !c.is_whitespace() && *c != '-') {
        spaced.push(c.to_ascii_uppercase());
    }
    let clean = spaced.trim_end_matches('=');
    if clean.is_empty() {
        return Err(Error::Malformed("empty totp seed"));
    }
    Base32UpperUnpadded::decode_vec(clean)
        .map(Zeroizing::new)
        .map_err(|_| Error::Malformed("totp seed isn't base32"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const K1: &[u8] = b"12345678901234567890";
    const K256: &[u8] = b"12345678901234567890123456789012";
    const K512: &[u8] = b"1234567890123456789012345678901234567890123456789012345678901234";

    fn p(algorithm: Algorithm, digits: u32) -> Params {
        Params {
            algorithm,
            digits,
            period: 30,
        }
    }

    // RFC 6238 appendix B, and a few more times from python's hmac for the larger ones
    #[test]
    fn matches_the_rfc_and_python() {
        let rows: [(u64, &str, &str, &str); 6] = [
            (59, "94287082", "46119246", "90693936"),
            (1111111109, "07081804", "68084774", "25091201"),
            (1111111111, "14050471", "67062674", "99943326"),
            (1234567890, "89005924", "91819424", "93441116"),
            (2000000000, "69279037", "90698825", "38618901"),
            (20000000000, "65353130", "77737706", "47863826"),
        ];
        for (t, a, b, c) in rows {
            assert_eq!(code(K1, p(Algorithm::Sha1, 8), t).unwrap(), a);
            assert_eq!(code(K256, p(Algorithm::Sha256, 8), t).unwrap(), b);
            assert_eq!(code(K512, p(Algorithm::Sha512, 8), t).unwrap(), c);
        }
    }

    #[test]
    fn six_digits_and_other_periods() {
        assert_eq!(code(K1, DEFAULT, 59).unwrap(), "287082");
        let sixty = Params {
            period: 60,
            ..DEFAULT
        };
        assert_eq!(code(K1, sixty, 90).unwrap(), "287082");
        assert_eq!(
            code(K1, DEFAULT, 59).unwrap(),
            code(K1, DEFAULT, 30).unwrap()
        );
        assert_ne!(
            code(K1, DEFAULT, 59).unwrap(),
            code(K1, DEFAULT, 60).unwrap()
        );
    }

    #[test]
    fn bad_params_are_rejected() {
        assert!(
            code(
                K1,
                Params {
                    digits: 0,
                    ..DEFAULT
                },
                1
            )
            .is_err()
        );
        assert!(
            code(
                K1,
                Params {
                    digits: 10,
                    ..DEFAULT
                },
                1
            )
            .is_err()
        );
        assert!(
            code(
                K1,
                Params {
                    period: 0,
                    ..DEFAULT
                },
                1
            )
            .is_err()
        );
    }

    #[test]
    fn remaining_counts_down_to_the_next_code() {
        assert_eq!(remaining(DEFAULT, 59), 1);
        assert_eq!(remaining(DEFAULT, 60), 30);
        assert_eq!(
            remaining(
                Params {
                    period: 0,
                    ..DEFAULT
                },
                60
            ),
            0
        );
    }

    // GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ is the RFC's 20 byte key in base32
    #[test]
    fn base32_seeds_ignore_spaces_case_and_padding() {
        for s in [
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
            "gezd gnbv gy3t qojq gezd gnbv gy3t qojq",
            "GEZD-GNBV-GY3T-QOJQ-GEZD-GNBV-GY3T-QOJQ",
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ====",
        ] {
            assert_eq!(&seed_from_base32(s).unwrap()[..], K1);
        }
        assert!(seed_from_base32("").is_err());
        assert!(seed_from_base32("====").is_err());
        assert!(seed_from_base32("GEZD=GNBV").is_err());
        assert!(seed_from_base32("not base32 !").is_err());
        assert!(seed_from_base32("1").is_err());
    }
}
