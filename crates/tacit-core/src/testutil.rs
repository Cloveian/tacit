// helpers for tests only
use rand_core::{Infallible, TryCryptoRng, TryRng};

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks(2)
        .map(|c| u8::from_str_radix(core::str::from_utf8(c).unwrap(), 16).unwrap())
        .collect()
}

// hands out these bytes first, then zeros
pub struct Replay(pub Vec<u8>);

impl TryRng for Replay {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        for b in dst {
            *b = if self.0.is_empty() {
                0
            } else {
                self.0.remove(0)
            };
        }
        Ok(())
    }
}

impl TryCryptoRng for Replay {}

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

// stands in for a security key: a WebAuthn assertion over the table hash, EdDSA, UP and UV set
pub fn software_fido(
    seed: &crate::secret::Secret<32>,
    signer: [u8; 16],
    rp: &str,
    table: &crate::object::ObjectId,
) -> crate::tablesig::TableSig {
    use base64ct::{Base64UrlUnpadded, Encoding};
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};
    let mut ad = Sha256::digest(rp.as_bytes()).to_vec();
    ad.extend([0x05, 0, 0, 0, 1]);
    let cd = format!(
        r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://{rp}"}}"#,
        Base64UrlUnpadded::encode_string(table)
    )
    .into_bytes();
    let mut signed = ad.clone();
    signed.extend(Sha256::digest(&cd));
    let sig = SigningKey::from_bytes(seed.expose())
        .sign(&signed)
        .to_bytes()
        .to_vec();
    crate::tablesig::TableSig {
        table: *table,
        signer,
        how: crate::tablesig::How::Fido { ad, cd },
        sig,
    }
}
