// the fields of a login and which key each sits under: the index key for what you look up by, the session key for what you only need when using it
use tacit_core::keys::KeyKind;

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

pub fn generate(len: usize, rng: &mut impl rand_core::CryptoRng) -> String {
    let mut bytes = vec![0u8; len];
    rng.fill_bytes(&mut bytes);
    let pw = bytes
        .iter()
        .filter_map(|b| ALPHABET.get(usize::from(b & 63)))
        .map(|c| char::from(*c))
        .collect();
    zeroize::Zeroize::zeroize(&mut bytes);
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
