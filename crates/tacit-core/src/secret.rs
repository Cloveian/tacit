// secret bytes in a box so a move leaves no copy behind, wiped on drop. no Clone, Debug or Display
use rand_core::CryptoRng;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

pub struct Secret<const N: usize>(Box<[u8; N]>);

impl<const N: usize> Secret<N> {
    // only the copy handed in gets wiped, the caller's own array is still theirs to wipe. build where it fits
    pub fn new(mut bytes: [u8; N]) -> Self {
        let s = Self::build(|out| out.copy_from_slice(&bytes));
        bytes.zeroize();
        s
    }

    pub fn random(rng: &mut impl CryptoRng) -> Self {
        Self::build(|out| rng.fill_bytes(out))
    }

    // filled in place
    pub fn build(f: impl FnOnce(&mut [u8; N])) -> Self {
        let mut s = Secret(Box::new([0u8; N]));
        f(&mut s.0);
        s
    }

    // same, for a fill that can fail
    pub(crate) fn fill(f: impl FnOnce(&mut [u8; N]) -> bool) -> Option<Self> {
        let mut s = Secret(Box::new([0u8; N]));
        f(&mut s.0).then_some(s)
    }

    // a second one on purpose (there's no Clone), heap to heap
    pub fn copied(&self) -> Self {
        Self::build(|out| out.copy_from_slice(&*self.0))
    }

    pub fn expose(&self) -> &[u8; N] {
        &self.0
    }

    pub fn ct_eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&*other.0).into()
    }
}

impl<const N: usize> Drop for Secret<N> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::Fixed;

    #[test]
    fn random_fills_and_differs() {
        let mut rng = Fixed(1);
        let a = Secret::<32>::random(&mut rng);
        let b = Secret::<32>::random(&mut rng);
        assert!(a.expose().iter().any(|&x| x != 0));
        assert!(!a.ct_eq(&b));
        assert!(a.ct_eq(&a.copied()));
    }
}
