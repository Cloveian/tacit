// sealing to an X25519 public key, HPKE base mode (RFC 9180) with the label hash as info and no aad
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::object::name;
use crate::secret::Secret;

pub type PublicKey = [u8; 32];
pub type Enc = [u8; 32];

pub struct PrivateKey(<X25519HkdfSha256 as Kem>::PrivateKey);

impl PrivateKey {
    pub fn generate(rng: &mut impl CryptoRng) -> (PrivateKey, PublicKey) {
        let (sk, pk) = X25519HkdfSha256::gen_keypair_with_rng(rng);
        (PrivateKey(sk), pk_bytes(&pk))
    }

    // for the *dih*rived ones (factor keys, recovery slot), the scalar gets clamped as RFC 7748 says
    pub fn from_scalar(scalar: &Secret<32>) -> Result<(PrivateKey, PublicKey)> {
        let sk = <X25519HkdfSha256 as Kem>::PrivateKey::from_bytes(scalar.expose())
            .map_err(|_| Error::Malformed("x25519 scalar"))?;
        let pk = pk_bytes(&X25519HkdfSha256::sk_to_pk(&sk));
        Ok((PrivateKey(sk), pk))
    }
}

fn pk_bytes(pk: &<X25519HkdfSha256 as Kem>::PublicKey) -> PublicKey {
    let mut out = [0u8; 32];
    pk.write_exact(&mut out);
    out
}

// label is the encoded array from label.rs
pub fn seal(
    pk: &PublicKey,
    label: &[u8],
    pt: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<(Enc, Vec<u8>)> {
    seal_with_info(pk, &name(label), &[], pt, rng)
}

pub fn open(sk: &PrivateKey, enc: &Enc, label: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    open_with_info(sk, enc, &name(label), &[], ct)
}

// a 32-byte secret under a label, 48 bytes with the tag
pub fn seal_secret(
    pk: &PublicKey,
    label: &[u8],
    secret: &Secret<32>,
    rng: &mut impl CryptoRng,
) -> Result<(Enc, [u8; 48])> {
    let (enc, ct) = seal(pk, label, secret.expose(), rng)?;
    let ct = ct
        .try_into()
        .map_err(|_| Error::Malformed("sealed secret length"))?;
    Ok((enc, ct))
}

pub fn open_secret(sk: &PrivateKey, enc: &Enc, label: &[u8], ct: &[u8; 48]) -> Result<Secret<32>> {
    let pt = open(sk, enc, label, ct)?;
    Secret::fill(|out| {
        let ok = pt.len() == out.len();
        if ok {
            out.copy_from_slice(&pt);
        }
        ok
    })
    .ok_or(Error::Open)
}

fn seal_with_info(
    pk: &PublicKey,
    info: &[u8],
    aad: &[u8],
    pt: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<(Enc, Vec<u8>)> {
    let pk = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(pk)
        .map_err(|_| Error::Malformed("x25519 public key"))?;
    let (enc, ct) =
        hpke::single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
            &OpModeS::Base,
            &pk,
            info,
            pt,
            aad,
            rng,
        )
        .map_err(|_| Error::Malformed("hpke seal"))?;
    let mut out = [0u8; 32];
    enc.write_exact(&mut out);
    Ok((out, ct))
}

fn open_with_info(
    sk: &PrivateKey,
    enc: &Enc,
    info: &[u8],
    aad: &[u8],
    ct: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let enc = <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(enc).map_err(|_| Error::Open)?;
    hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
        &OpModeR::Base,
        &sk.0,
        &enc,
        info,
        ct,
        aad,
    )
    .map(Zeroizing::new)
    .map_err(|_| Error::Open)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{Fixed, Replay, unhex};

    // RFC 9180 A.2.1 (X25519, HKDF-SHA256, ChaCha20Poly1305, base mode), encryption 0
    const INFO: &str = "4f6465206f6e2061204772656369616e2055726e";
    const AAD: &str = "436f756e742d30";
    const IKM_E: &str = "909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b";
    const PK_RM: &str = "4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a";
    const SK_RM: &str = "8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb";
    const ENC: &str = "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a";
    const PT: &str = "4265617574792069732074727574682c20747275746820626561757479";
    const CT: &str = "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28";

    fn arr<const N: usize>(hex: &str) -> [u8; N] {
        unhex(hex).try_into().unwrap()
    }

    #[test]
    fn rfc9180_a2_keys() {
        let (_, pk) = PrivateKey::from_scalar(&Secret::new(arr(SK_RM))).unwrap();
        assert_eq!(pk, arr::<32>(PK_RM));
    }

    // the ephemeral key comes from ikmE, so replaying it has to give the RFC's enc and ct
    #[test]
    fn rfc9180_a2_seal_and_open() {
        let (enc, ct) = seal_with_info(
            &arr(PK_RM),
            &unhex(INFO),
            &unhex(AAD),
            &unhex(PT),
            &mut Replay(unhex(IKM_E)),
        )
        .unwrap();
        assert_eq!(enc, arr::<32>(ENC));
        assert_eq!(ct, unhex(CT));
        let (sk, _) = PrivateKey::from_scalar(&Secret::new(arr(SK_RM))).unwrap();
        assert_eq!(
            &**open_with_info(&sk, &enc, &unhex(INFO), &unhex(AAD), &ct).unwrap(),
            &unhex(PT)[..]
        );
    }

    #[test]
    fn round_trips_through_the_label() {
        let (sk, pk) = PrivateKey::generate(&mut Fixed(5));
        let (enc, ct) = seal(&pk, b"label a", b"a key", &mut Fixed(6)).unwrap();
        assert_eq!(ct.len(), 5 + 16);
        assert_eq!(&**open(&sk, &enc, b"label a", &ct).unwrap(), b"a key");
    }

    #[test]
    fn every_failure_is_the_same_error() {
        let (sk, pk) = PrivateKey::generate(&mut Fixed(5));
        let (other, _) = PrivateKey::generate(&mut Fixed(7));
        let (enc, ct) = seal(&pk, b"label a", b"a key", &mut Fixed(6)).unwrap();
        assert_eq!(open(&other, &enc, b"label a", &ct).err(), Some(Error::Open));
        assert_eq!(open(&sk, &enc, b"label b", &ct).err(), Some(Error::Open));
        let mut bad = ct.clone();
        bad[0] ^= 1;
        assert_eq!(open(&sk, &enc, b"label a", &bad).err(), Some(Error::Open));
        assert_eq!(
            open(&sk, &enc, b"label a", &ct[..4]).err(),
            Some(Error::Open)
        );
        let mut bad_enc = enc;
        bad_enc[0] ^= 1;
        assert_eq!(
            open(&sk, &bad_enc, b"label a", &ct).err(),
            Some(Error::Open)
        );
        // low-order enc, the dh comes out all zeros
        assert_eq!(
            open(&sk, &[0u8; 32], b"label a", &ct).err(),
            Some(Error::Open)
        );
    }

    #[test]
    fn low_order_public_key_is_malformed() {
        assert_eq!(
            seal(&[0u8; 32], b"label a", b"a key", &mut Fixed(6)).err(),
            Some(Error::Malformed("hpke seal"))
        );
    }
}
