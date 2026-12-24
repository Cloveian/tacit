// generated passwords, and the login fields from the core
pub use tacit_core::login::FIELDS;
use zeroize::Zeroizing;

// 64 symbols, so a masked random byte has no bias
const ALPHABET: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";

// sized up front so it never reallocates
pub fn generate(len: usize, rng: &mut impl rand_core::CryptoRng) -> Zeroizing<String> {
    let mut bytes = Zeroizing::new(vec![0u8; len]);
    rng.fill_bytes(&mut bytes);
    let mut pw = Zeroizing::new(String::with_capacity(len));
    for b in bytes.iter() {
        if let Some(c) = ALPHABET.get(usize::from(b & 63)) {
            pw.push(char::from(*c));
        }
    }
    pw
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_generated_password_is_the_length_asked_for_and_not_the_same_twice() {
        let mut rng = crate::rng::SysRng;
        let a = generate(20, &mut rng);
        assert_eq!(a.len(), 20);
        assert!(a.bytes().all(|b| ALPHABET.contains(&b)));
        assert_ne!(a, generate(20, &mut rng));
    }
}
