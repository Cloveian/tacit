// the device secret sealed to a TPM through tacit-tpm, with the `tpm` feature. without it a sealed device says how to get it
use tacit_core::secret::Secret;

use crate::Res;

pub struct Sealed {
    public: Vec<u8>,
    private: Vec<u8>,
    primary: Vec<u8>,
}

const MAGIC: &[u8] = b"tacit-tpm 1\n";

// local/device.tpm and index.tpm: the magic line, then each part as a 4-byte big-endian length and its bytes
pub fn to_bytes(s: &Sealed) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    for part in [&s.public, &s.private, &s.primary] {
        out.extend_from_slice(&(part.len() as u32).to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

pub fn from_bytes(bytes: &[u8]) -> Res<Sealed> {
    let damaged = "a TPM-sealed file in local/ is damaged";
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

// least time to try every PIN like the one given. probably 10 years, but not sure (todo)
#[cfg(feature = "tpm")]
const MIN_YEARS: f64 = 10.0;
// PIN length when the TPM doesn't limit guessing. probably 12 characters, but not sure (todo)
#[cfg(feature = "tpm")]
const UNLIMITED_MIN: usize = 12;

#[cfg(feature = "tpm")]
fn check_pin(l: &tacit_tpm::Lockout, pin: &[u8]) -> Res<()> {
    // the smallest set the PIN's characters fit in, so no PIN counts as a bigger space than it is
    let all = |f: fn(&u8) -> bool| pin.iter().all(|c| f(c) || c.is_ascii_digit());
    let alphabet = if all(|_| false) {
        10
    } else if all(u8::is_ascii_lowercase) || all(u8::is_ascii_uppercase) {
        36
    } else if all(u8::is_ascii_alphabetic) {
        62
    } else {
        95
    };
    let years = |len: usize| l.years_to_try_all(alphabet, len as u32);
    match years(pin.len()) {
        None if pin.len() < UNLIMITED_MIN => {
            let why = if l.auth_set {
                "this TPM has no lockout interval, so it doesn't limit wrong PINs"
            } else {
                "this TPM has no lockout password, so anyone who can reach it can reset the count of wrong PINs"
            };
            Err(
                format!("{why}: use a PIN of at least {UNLIMITED_MIN} characters, like a password")
                    .into(),
            )
        }
        Some(y) if y < MIN_YEARS => {
            let need = (pin.len()..64)
                .find(|&n| years(n).is_some_and(|y| y >= MIN_YEARS))
                .unwrap_or(64);
            Err(format!(
                "this TPM allows {} tries, then one every {} min, so every PIN like this one is tried in {y:.1} years: use at least {need} characters",
                l.max_tries,
                l.interval.div_ceil(60)
            )
            .into())
        }
        _ => Ok(()),
    }
}

#[cfg(feature = "tpm")]
pub fn seal(conf: &str, secret: &[u8; 32], pin: &[u8]) -> Res<Sealed> {
    let mut tpm = tacit_tpm::Tpm::open(conf).map_err(said)?;
    check_pin(&tpm.lockout().map_err(said)?, pin)?;
    let s = tpm.seal(secret, pin).map_err(said)?;
    Ok(Sealed {
        public: s.public,
        private: s.private,
        primary: s.primary,
    })
}

// the index slot's secret, no PIN so no PIN length to check
#[cfg(feature = "tpm")]
pub fn seal_no_pin(conf: &str, secret: &[u8; 32]) -> Res<Sealed> {
    let s = tacit_tpm::Tpm::open(conf)
        .and_then(|mut tpm| tpm.seal_no_pin(secret))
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
    if out.len() != 32 {
        return Err("a TPM-sealed file in local/ is damaged".into());
    }
    Ok(Secret::build(|b| b.copy_from_slice(&out)))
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
    Err("TACIT_TPM is set, but this build has no TPM support (`--features tpm`)".into())
}

#[cfg(not(feature = "tpm"))]
pub fn seal_no_pin(_: &str, _: &[u8; 32]) -> Res<Sealed> {
    Err("TACIT_TPM is set, but this build has no TPM support (`--features tpm`)".into())
}

#[cfg(not(feature = "tpm"))]
pub fn unseal(_: &str, _: &Sealed, _: &[u8]) -> Res<Secret<32>> {
    Err("this device's key is sealed to a TPM, and this build has no TPM support (`--features tpm`)".into())
}

#[cfg(all(test, feature = "tpm"))]
mod tests {
    use super::*;

    fn lockout(auth_set: bool) -> tacit_tpm::Lockout {
        tacit_tpm::Lockout {
            max_tries: 32,
            interval: 7200,
            recovery: 86_400,
            counter: 0,
            in_lockout: false,
            auth_set,
        }
    }

    #[test]
    fn a_pin_has_to_hold_ten_years_against_the_tpms_lockout() {
        let err = check_pin(&lockout(true), b"2468").unwrap_err().to_string();
        assert!(
            err.contains("2.3 years") && err.contains("at least 5"),
            "{err}"
        );
        assert!(check_pin(&lockout(true), b"24681").is_ok());
        // letters make each character worth more, but only as many as the PIN shows: one case and digits is 36, both cases 62
        assert!(check_pin(&lockout(true), b"k3x9").is_ok());
        assert!(check_pin(&lockout(true), b"K3X").is_ok());
        assert!(check_pin(&lockout(true), b"kX").is_err());
    }

    #[test]
    fn with_no_lockout_password_it_has_to_be_like_a_password() {
        let err = check_pin(&lockout(false), b"24681357")
            .unwrap_err()
            .to_string();
        assert!(err.contains("like a password"), "{err}");
        assert!(check_pin(&lockout(false), b"a long tpm pin").is_ok());
    }

    #[test]
    fn with_no_lockout_interval_it_has_to_be_like_a_password_too() {
        let l = tacit_tpm::Lockout {
            interval: 0,
            ..lockout(true)
        };
        let err = check_pin(&l, b"24681357").unwrap_err().to_string();
        assert!(
            err.contains("no lockout interval") && err.contains("like a password"),
            "{err}"
        );
    }
}
