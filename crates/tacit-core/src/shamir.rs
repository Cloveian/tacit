// Shamir over GF(2^8), x^8 + x^4 + x^3 + x + 1, byte by byte on a 32-byte secret. multiply and inverse are constant time with no tables
use rand_core::CryptoRng;

use crate::error::{Error, Result};
use crate::secret::Secret;

pub struct Share {
    pub x: u8,
    pub y: Secret<32>,
}

// only the first argument may be secret. LLVM turns the mask on the second into a branch in release, and it is always an x or a weight
fn mul(secret: u8, public: u8) -> u8 {
    let (mut a, mut b, mut r) = (secret, public, 0u8);
    for _ in 0..8 {
        r ^= a & (b & 1).wrapping_neg();
        a = (a << 1) ^ (0x1b & (a >> 7).wrapping_neg());
        b >>= 1;
    }
    r
}

// a^254, the exponent is public so it can branch. 0 maps to 0
fn inv(a: u8) -> u8 {
    let (mut r, mut base, mut e) = (1u8, a, 254u8);
    for _ in 0..8 {
        if e & 1 == 1 {
            r = mul(r, base);
        }
        base = mul(base, base);
        e >>= 1;
    }
    r
}

// one share per x, any k rebuild. the k-1 coefficients above the secret come fresh from rng
pub fn split(
    secret: &Secret<32>,
    k: usize,
    xs: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<Vec<Share>> {
    check_xs(xs)?;
    if k < 2 || k > xs.len() {
        return Err(Error::Limit("threshold needs 2 up to the number of shares"));
    }
    let coeffs: Vec<Secret<32>> = (1..k).map(|_| Secret::random(rng)).collect();
    Ok(xs
        .iter()
        .map(|&x| {
            let y = Secret::build(|y| {
                // Horner from the top coefficient down, then the secret
                for c in coeffs.iter().rev() {
                    for (yb, cb) in y.iter_mut().zip(c.expose()) {
                        *yb = mul(*yb ^ cb, x);
                    }
                }
                for (yb, sb) in y.iter_mut().zip(secret.expose()) {
                    *yb ^= sb;
                }
            });
            Share { x, y }
        })
        .collect())
}

// interpolates at 0 through all the shares given, so pass exactly k
pub fn combine(shares: &[Share]) -> Result<Secret<32>> {
    let xs: Vec<u8> = shares.iter().map(|s| s.x).collect();
    check_xs(&xs)?;
    Ok(Secret::build(|out| {
        for s in shares {
            // Lagrange weight at 0 for this x
            let (mut num, mut den) = (1u8, 1u8);
            for &xj in xs.iter().filter(|&&xj| xj != s.x) {
                num = mul(num, xj);
                den = mul(den, s.x ^ xj);
            }
            let weight = mul(num, inv(den));
            for (ob, yb) in out.iter_mut().zip(s.y.expose()) {
                *ob ^= mul(*yb, weight);
            }
        }
    }))
}

// x = 0 is the secret itself, a repeated x is one share twice
fn check_xs(xs: &[u8]) -> Result<()> {
    if xs.is_empty() {
        return Err(Error::Malformed("no shares"));
    }
    if xs.contains(&0) {
        return Err(Error::Malformed("share x of 0"));
    }
    let mut seen = [false; 256];
    for &x in xs {
        if core::mem::replace(
            seen.get_mut(x as usize)
                .ok_or(Error::Malformed("share x"))?,
            true,
        ) {
            return Err(Error::Malformed("repeated share x"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{Fixed, Replay, hex};

    // the plain branching version, only to compare against
    fn slow_mul(mut a: u8, mut b: u8) -> u8 {
        let mut r = 0;
        while b != 0 {
            if b & 1 == 1 {
                r ^= a;
            }
            let carry = a & 0x80 != 0;
            a <<= 1;
            if carry {
                a ^= 0x1b;
            }
            b >>= 1;
        }
        r
    }

    #[test]
    fn field_matches_aes() {
        assert_eq!(mul(0x57, 0x83), 0xc1);
        assert_eq!(inv(0x53), 0xca);
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                assert_eq!(mul(a, b), slow_mul(a, b), "{a} * {b}");
            }
        }
        assert_eq!(inv(0), 0);
        for a in 1..=255u8 {
            assert_eq!(mul(a, inv(a)), 1, "{a}");
        }
    }

    fn secret() -> Secret<32> {
        Secret::new(core::array::from_fn(|i| i as u8))
    }

    // from an independent python with a bit-loop GF multiply, same coefficient order
    #[test]
    fn split_matches_the_independent_one() {
        let c1: [u8; 32] = core::array::from_fn(|i| (i * 7 + 1) as u8);
        let c2: [u8; 32] = core::array::from_fn(|i| (i * 13 + 5) as u8);
        let mut rng = Replay([c1, c2].concat());
        let shares = split(&secret(), 3, &[1, 2, 5], &mut rng).unwrap();
        let got: Vec<_> = shares.iter().map(|s| (s.x, hex(s.y.expose()))).collect();
        assert_eq!(
            got,
            vec![
                (
                    1,
                    "041b123920677e555c33cad1f8ffd6adb48b82699097ae858ce3fac1a8af465d".to_string()
                ),
                (
                    2,
                    "1659609fda4e07f8d57aaef1143b12d68b447dd9317eb788a55128f7527db9e6".to_string()
                ),
                (
                    5,
                    "5000c597e9fb95c732c96571499a042a94d2171e028af216e3d91715c0134f5b".to_string()
                ),
            ]
        );
    }

    fn pick(shares: &[Share], at: &[usize]) -> Vec<Share> {
        at.iter()
            .map(|&i| Share {
                x: shares[i].x,
                y: Secret::new(*shares[i].y.expose()),
            })
            .collect()
    }

    #[test]
    fn any_k_rebuild_and_fewer_dont() {
        let xs = [3, 9, 17, 100, 200, 254, 255];
        let k = 4;
        let shares = split(&secret(), k, &xs, &mut Fixed(21)).unwrap();
        for a in 0..xs.len() {
            for b in a + 1..xs.len() {
                for c in b + 1..xs.len() {
                    for d in c + 1..xs.len() {
                        assert!(
                            combine(&pick(&shares, &[a, b, c, d]))
                                .unwrap()
                                .ct_eq(&secret())
                        );
                        // three of four say nothing
                        assert!(
                            !combine(&pick(&shares, &[a, b, c]))
                                .unwrap()
                                .ct_eq(&secret())
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn bad_inputs_are_rejected() {
        let mut rng = Fixed(5);
        assert!(split(&secret(), 3, &[], &mut rng).is_err());
        assert!(split(&secret(), 3, &[1, 0, 2], &mut rng).is_err());
        assert!(split(&secret(), 3, &[1, 2, 2], &mut rng).is_err());
        assert!(split(&secret(), 4, &[1, 2, 3], &mut rng).is_err());
        assert!(split(&secret(), 1, &[1, 2, 3], &mut rng).is_err());
        assert!(split(&secret(), 0, &[1, 2, 3], &mut rng).is_err());
        let s = |x| Share {
            x,
            y: Secret::new([0; 32]),
        };
        assert!(combine(&[]).is_err());
        assert!(combine(&[s(1), s(0)]).is_err());
        assert!(combine(&[s(1), s(1)]).is_err());
    }
}
