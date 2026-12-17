// HKDF-SHA256 with the salt unset, info is an encoded label
use hkdf::Hkdf;
use sha2::Sha256;

use crate::error::{Error, Result};
use crate::secret::Secret;

pub fn hkdf<const N: usize>(ikm: &[u8], info: &[u8]) -> Result<Secret<N>> {
    Secret::fill(|out| Hkdf::<Sha256>::new(None, ikm).expand(info, out).is_ok())
        .ok_or(Error::Limit("hkdf output over 255 blocks"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    // RFC 5869 test case 3 (empty salt, empty info)
    #[test]
    fn rfc5869_case_3() {
        let okm = hkdf::<42>(&[0x0b; 22], b"").unwrap();
        assert_eq!(
            hex(okm.expose()),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
        );
    }

    // expected value from an independent python hmac loop
    #[test]
    fn with_a_label() {
        let mut info = vec![0x84, 0x77];
        info.extend(b"tacit v1 content commit");
        info.push(0x50);
        info.extend([1u8; 16]);
        info.extend([1, 0]);
        let ikm: Vec<u8> = (0..32).collect();
        assert_eq!(
            hex(hkdf::<32>(&ikm, &info).unwrap().expose()),
            "5690f28f3b630cf987dc13d9887d1afd6132bdd155f207548c78f8025d64c050"
        );
    }

    #[test]
    fn too_long_is_an_error() {
        assert!(hkdf::<8161>(b"k", b"").is_err());
    }
}
