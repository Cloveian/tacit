// secret bytes, wiped on drop. no Clone, Debug or Display
use rand_core::CryptoRng;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

pub struct Secret<const N: usize>([u8; N]);

impl<const N: usize> Secret<N> {
    pub fn new(bytes: [u8; N]) -> Self {
        Secret(bytes)
    }

    pub fn random(rng: &mut impl CryptoRng) -> Self {
        let mut s = Secret([0u8; N]);
        rng.fill_bytes(&mut s.0);
        s
    }

    // filled in place so no loose copy of the bytes is left on the stack
    pub(crate) fn fill(f: impl FnOnce(&mut [u8; N]) -> bool) -> Option<Self> {
        let mut s = Secret([0u8; N]);
        f(&mut s.0).then_some(s)
    }

    pub fn expose(&self) -> &[u8; N] {
        &self.0
    }

    pub fn ct_eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl<const N: usize> Drop for Secret<N> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(test)]
pub(crate) mod test_rng {
    use rand_core::{Infallible, TryCryptoRng, TryRng};

    // xorshift so tests repeat, never anything else
    pub struct Fixed(pub u64);

    impl TryRng for Fixed {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Infallible> {
            Ok(self.try_next_u64()? as u32)
        }

        fn try_next_u64(&mut self) -> Result<u64, Infallible> {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            Ok(self.0)
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
            for b in dst {
                *b = self.try_next_u64()? as u8;
            }
            Ok(())
        }
    }

    impl TryCryptoRng for Fixed {}
}

#[cfg(test)]
mod tests {
    use super::test_rng::Fixed;
    use super::*;

    #[test]
    fn random_fills_and_differs() {
        let mut rng = Fixed(1);
        let a = Secret::<32>::random(&mut rng);
        let b = Secret::<32>::random(&mut rng);
        assert!(a.expose().iter().any(|&x| x != 0));
        assert!(!a.ct_eq(&b));
        assert!(a.ct_eq(&Secret::new(*a.expose())));
    }
}
