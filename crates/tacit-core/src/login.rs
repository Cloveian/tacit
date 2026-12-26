// the fields of a login and which key each sits under: the index key for what you look up by, the session key for what you only need when using it
use crate::keys::KeyKind;

pub const FIELDS: [(&str, KeyKind); 6] = [
    ("title", KeyKind::Index),
    ("username", KeyKind::Index),
    ("url", KeyKind::Index),
    ("password", KeyKind::Session),
    ("totp", KeyKind::Session),
    ("notes", KeyKind::Session),
];

// 64 symbols, so a masked random byte has no bias
const ALPHABET: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";

// len symbols, sized up front so no reallocation leaves a copy behind
pub fn generate(len: usize, rng: &mut impl rand_core::CryptoRng) -> zeroize::Zeroizing<String> {
    let mut bytes = zeroize::Zeroizing::new(vec![0u8; len]);
    rng.fill_bytes(&mut bytes);
    let mut pw = zeroize::Zeroizing::new(String::with_capacity(len));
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
    use crate::testutil::Fixed;

    #[test]
    fn a_generated_password_is_the_length_asked_for_and_not_the_same_twice() {
        let mut rng = Fixed(7);
        let a = generate(20, &mut rng);
        assert_eq!(a.len(), 20);
        assert!(a.bytes().all(|b| ALPHABET.contains(&b)));
        assert_ne!(a, generate(20, &mut rng));
    }
}
