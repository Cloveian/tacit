// the printed form of a recovery key: 24 words from the BIP-39 English list (vault-format-2.md "Recovery key, printed form")
use std::sync::LazyLock;

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::secret::Secret;

// the list as published, 2048 lines, sorted
static LIST: LazyLock<Vec<&'static str>> =
    LazyLock::new(|| include_str!("words.txt").lines().collect());

// `n` words drawn uniformly from the list, 11 bits each, for a passphrase someone has to type (an export's)
pub fn passphrase(n: usize, rng: &mut impl rand_core::CryptoRng) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::new());
    for i in 0..n {
        let mut b = Zeroizing::new([0u8; 2]);
        rng.fill_bytes(&mut *b);
        let at = usize::from(u16::from_le_bytes(*b) & 0x7ff);
        if i > 0 {
            out.push(' ');
        }
        out.push_str(LIST.get(at).copied().unwrap_or_default());
    }
    out
}

// 256 bits and the first byte of their SHA-256 are 264 bits, which is 24 words of 11
pub fn to_words(secret: &Secret<32>) -> Zeroizing<String> {
    let words = &*LIST;
    let mut buf = Zeroizing::new(secret.expose().to_vec());
    buf.push(
        Sha256::digest(secret.expose())
            .first()
            .copied()
            .unwrap_or(0),
    );
    let mut out = Zeroizing::new(String::new());
    let (mut acc, mut bits) = (0u32, 0u32);
    for &byte in buf.iter() {
        acc = acc << 8 | u32::from(byte);
        bits += 8;
        while bits >= 11 {
            bits -= 11;
            if let Some(w) = words.get(((acc >> bits) & 2047) as usize) {
                if !out.is_empty() {
                    out.push(' ');
                }
                out.push_str(w);
            }
        }
        acc &= (1 << bits) - 1;
    }
    out
}

// the position (from 1) of the first word thats not in the list, so the person typing can be pointed at it
pub fn first_unknown(s: &str) -> Option<usize> {
    s.split_whitespace()
        .position(|w| {
            LIST.binary_search(&w.to_ascii_lowercase().as_str())
                .is_err()
        })
        .map(|i| i + 1)
}

// case and spacing dont matter. the checksum catches a wrong or misordered word 255 times in 256
pub fn from_words(s: &str) -> Result<Secret<32>> {
    let given: Zeroizing<Vec<String>> =
        Zeroizing::new(s.split_whitespace().map(str::to_ascii_lowercase).collect());
    if given.len() != 24 {
        return Err(Error::Malformed("a recovery key is 24 words"));
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(33));
    let (mut acc, mut bits) = (0u32, 0u32);
    for w in given.iter() {
        let i = LIST
            .binary_search(&w.as_str())
            .map_err(|_| Error::Malformed("a word isn't in the list"))?;
        acc = acc << 11 | i as u32;
        bits += 11;
        while bits >= 8 {
            bits -= 8;
            buf.push(((acc >> bits) & 255) as u8);
        }
        acc &= (1 << bits) - 1;
    }
    let (key, check) = buf.split_at(32);
    let want = Sha256::digest(key).first().copied().unwrap_or(0);
    if !bool::from(check.ct_eq(&[want])) {
        return Err(Error::Malformed(
            "the checksum doesn't match, a word is wrong or out of order",
        ));
    }
    Secret::fill(|out| {
        let fits = key.len() == out.len();
        if fits {
            out.copy_from_slice(key);
        }
        fits
    })
    .ok_or(Error::Malformed("recovery key length"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::hex;

    // BIP-39 test vectors (entropy, words), re-derived with python's hashlib from the same list
    const VECTORS: [(&str, &str); 5] = [
        (
            "0000000000000000000000000000000000000000000000000000000000000000",
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
        ),
        (
            "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
            "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title",
        ),
        (
            "8080808080808080808080808080808080808080808080808080808080808080",
            "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless",
        ),
        (
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote",
        ),
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "abandon amount liar amount expire adjust cage candy arch gather drum bullet absurd math era live bid rhythm alien crouch range attend journey unaware",
        ),
    ];

    fn secret(h: &str) -> Secret<32> {
        Secret::new(crate::testutil::unhex(h).try_into().unwrap())
    }

    #[test]
    fn matches_the_bip39_vectors_both_ways() {
        for (h, words) in VECTORS {
            assert_eq!(&*to_words(&secret(h)), words);
            assert_eq!(hex(from_words(words).unwrap().expose()), h);
        }
    }

    #[test]
    fn the_list_is_whole_and_sorted() {
        assert_eq!(LIST.len(), 2048);
        assert!(LIST.windows(2).all(|p| p[0] < p[1]));
    }

    #[test]
    fn case_and_spacing_dont_matter() {
        let (h, words) = VECTORS[1];
        let messy = format!("  {}\n", words.to_uppercase().replace(' ', "  "));
        assert_eq!(hex(from_words(&messy).unwrap().expose()), h);
    }

    #[test]
    fn mistakes_are_caught() {
        let (_, words) = VECTORS[4];
        // too few, too many, a word that isn't there
        let cut = words.rsplit_once(' ').unwrap().0;
        assert!(from_words(cut).is_err());
        assert!(from_words(&format!("{words} zoo")).is_err());
        let bad = format!("{} zzzz", cut);
        assert!(from_words(&bad).is_err());
        assert_eq!(first_unknown(&bad), Some(24));
        assert_eq!(first_unknown(words), None);
        // two words swapped, and a word replaced by another valid one
        let mut w: Vec<&str> = words.split(' ').collect();
        w.swap(0, 1);
        assert!(from_words(&w.join(" ")).is_err());
        let mut w: Vec<&str> = words.split(' ').collect();
        w[5] = "zoo";
        assert!(from_words(&w.join(" ")).is_err());
    }

    #[test]
    fn a_random_key_round_trips() {
        let mut rng = crate::testutil::Fixed(9);
        for _ in 0..50 {
            let k = Secret::<32>::random(&mut rng);
            assert!(from_words(&to_words(&k)).unwrap().ct_eq(&k));
        }
    }

    #[test]
    fn a_passphrase_is_that_many_listed_words() {
        let p = passphrase(8, &mut crate::testutil::Fixed(5));
        let words: Vec<&str> = p.split(' ').collect();
        assert_eq!(words.len(), 8);
        assert!(words.iter().all(|w| LIST.contains(w)));
        assert_ne!(*p, *passphrase(8, &mut crate::testutil::Fixed(6)));
    }
}
