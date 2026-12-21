// the device secret sealed to a TPM through tacit-tpm, with the `tpm` feature. without it a sealed device says how to get it
use tacit_core::secret::Secret;

use crate::Res;

pub struct Sealed {
    public: Vec<u8>,
    private: Vec<u8>,
    primary: Vec<u8>,
}

const MAGIC: &[u8] = b"tacit-tpm 1\n";

// local/device.tpm: the magic line, then each part as a 4-byte big-endian length and its bytes
pub fn to_bytes(s: &Sealed) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    for part in [&s.public, &s.private, &s.primary] {
        out.extend_from_slice(&(part.len() as u32).to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

pub fn from_bytes(bytes: &[u8]) -> Res<Sealed> {
    let damaged = "local/device.tpm is damaged";
    let mut rest = bytes.strip_prefix(MAGIC).ok_or(damaged)?;
    let mut part = || -> Res<Vec<u8>> {
        let (len, tail) = rest.split_first_chunk::<4>().ok_or(damaged)?;
        let (part, tail) = tail
            .split_at_checked(u32::from_be_bytes(*len) as usize)
            .ok_or(damaged)?;
        rest = tail;
        Ok(part.to_vec())
    };
    let s = Sealed {
        public: part()?,
        private: part()?,
        primary: part()?,
    };
    if !rest.is_empty() {
        return Err(damaged.into());
    }
    Ok(s)
}

#[cfg(feature = "tpm")]
pub fn seal(conf: &str, secret: &[u8; 32], pin: &[u8]) -> Res<Sealed> {
    let s = tacit_tpm::Tpm::open(conf)
        .and_then(|mut t| t.seal(secret, pin))
        .map_err(said)?;
    Ok(Sealed {
        public: s.public,
        private: s.private,
        primary: s.primary,
    })
}

#[cfg(feature = "tpm")]
pub fn unseal(conf: &str, s: &Sealed, pin: &[u8]) -> Res<Secret<32>> {
    let sealed = tacit_tpm::Sealed {
        public: s.public.clone(),
        private: s.private.clone(),
        primary: s.primary.clone(),
    };
    let mut tpm = tacit_tpm::Tpm::open(conf).map_err(said)?;
    let out = match tpm.unseal(&sealed, pin) {
        Err(tacit_tpm::Error::Lockout) => {
            let Ok(l) = tpm.lockout() else {
                return Err(said(tacit_tpm::Error::Lockout));
            };
            return Err(format!(
                "the TPM is locked out after too many wrong PINs, one try comes back every {} min",
                l.interval.div_ceil(60)
            )
            .into());
        }
        r => r.map_err(said)?,
    };
    let bytes: [u8; 32] = out
        .as_slice()
        .try_into()
        .map_err(|_| "local/device.tpm is damaged")?;
    Ok(Secret::new(bytes))
}

#[cfg(feature = "tpm")]
fn said(e: tacit_tpm::Error) -> Box<dyn std::error::Error> {
    match e {
        tacit_tpm::Error::WrongPin => "wrong PIN (the TPM counted it)".into(),
        tacit_tpm::Error::Lockout => "the TPM is locked out after too many wrong PINs".into(),
        tacit_tpm::Error::OtherPrimary => {
            "the TPM's key isn't the one this device was sealed under: the TPM was cleared, or something answers for it".into()
        }
        tacit_tpm::Error::Tpm(m) => format!("TPM: {m}").into(),
    }
}

#[cfg(not(feature = "tpm"))]
pub fn seal(_: &str, _: &[u8; 32], _: &[u8]) -> Res<Sealed> {
    Err("TACIT_TPM is set, but this tacitctl was built without `--features tpm`".into())
}

#[cfg(not(feature = "tpm"))]
pub fn unseal(_: &str, _: &Sealed, _: &[u8]) -> Res<Secret<32>> {
    Err("this device's key is sealed to a TPM, build tacitctl with `--features tpm`".into())
}
