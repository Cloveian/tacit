// tacit-tpm: a secret sealed to this machine's TPM behind a PIN, which only crosses the bus inside a salted session
use tss_esapi::attributes::{ObjectAttributesBuilder, SessionAttributesBuilder};
use tss_esapi::constants::response_code::Tss2ResponseCodeKind;
use tss_esapi::constants::{CapabilityType, PropertyTag, SessionType};
use tss_esapi::handles::{KeyHandle, ObjectHandle, SessionHandle};
use tss_esapi::interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm};
use tss_esapi::interface_types::ecc::EccCurve;
use tss_esapi::interface_types::resource_handles::Hierarchy;
use tss_esapi::interface_types::session_handles::AuthSession;
use tss_esapi::structures::{
    Auth, CapabilityData, EccPoint, KeyedHashScheme, Private, Public, PublicBuilder,
    PublicEccParametersBuilder, PublicKeyedHashParameters, SensitiveData, SymmetricDefinition,
    SymmetricDefinitionObject,
};
use tss_esapi::tcti_ldr::TctiNameConf;
use tss_esapi::traits::{Marshall, UnMarshall};
use tss_esapi::{Context, Error as TssError};
use zeroize::Zeroizing;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    // counted against the lockout
    WrongPin,
    // too many wrong PINs, the right one fails too until a try comes back
    Lockout,
    // the primary key isn't the one recorded at sealing: the TPM was cleared, or something between here and the TPM answers for it
    OtherPrimary,
    Tpm(String),
}

pub type Result<T> = std::result::Result<T, Error>;

impl From<TssError> for Error {
    fn from(e: TssError) -> Error {
        match e {
            TssError::Tss2Error(rc) => match rc.kind() {
                Some(Tss2ResponseCodeKind::AuthFail) => Error::WrongPin,
                Some(Tss2ResponseCodeKind::Lockout) => Error::Lockout,
                _ => Error::Tpm(e.to_string()),
            },
            _ => Error::Tpm(e.to_string()),
        }
    }
}

// flushes handle whatever out was, and a failed flush doesn't hide why out failed
fn flushed<T>(ctx: &mut Context, handle: ObjectHandle, out: Result<T>) -> Result<T> {
    let flush = ctx.flush_context(handle);
    let out = out?;
    flush?;
    Ok(out)
}

// what goes on disk: the TPM's wraped object and the name of the primary it was sealed under
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sealed {
    pub public: Vec<u8>,
    pub private: Vec<u8>,
    pub primary: Vec<u8>,
}

// the TPM-wide dictionary-attack settings, which setup reads to pick a PIN length
#[derive(Debug, PartialEq, Eq)]
pub struct Lockout {
    pub max_tries: u32,
    // seconds until one try comes back
    pub interval: u32,
    // seconds a wrong lockout password blocks clearing
    pub recovery: u32,
    pub counter: u32,
    pub in_lockout: bool,
    // when false, anyone who reaches the TPM can reset the counter, so the PIN counts as unlimited guessing
    pub auth_set: bool,
}

impl Lockout {
    // years for someone with the TPM to themselves to try every PIN of `len` symbols from `alphabet`, max_tries then one per interval
    // None when guessing is unlimited, no lockout password or no interval
    pub fn years_to_try_all(&self, alphabet: u32, len: u32) -> Option<f64> {
        if !self.auth_set || self.interval == 0 {
            return None;
        }
        let per_year = 365.0 * 86_400.0 / f64::from(self.interval);
        let all = f64::from(alphabet).powf(f64::from(len));
        Some((all - f64::from(self.max_tries)).max(0.0) / per_year)
    }
}

pub struct Tpm {
    ctx: Context,
}

impl Tpm {
    // "device:/dev/tpmrm0", or "swtpm:host=127.0.0.1,port=2321" for tests
    pub fn open(tcti: &str) -> Result<Tpm> {
        let conf: TctiNameConf = tcti.parse()?;
        Ok(Tpm {
            ctx: Context::new(conf)?,
        })
    }

    pub fn lockout(&mut self) -> Result<Lockout> {
        // TPMA_PERMANENT: bit 2 is lockoutAuthSet, bit 9 inLockout
        let permanent = self.property(PropertyTag::Permanent)?;
        Ok(Lockout {
            max_tries: self.property(PropertyTag::MaxAuthFail)?,
            interval: self.property(PropertyTag::LockoutInterval)?,
            recovery: self.property(PropertyTag::LockoutRecovery)?,
            counter: self.property(PropertyTag::LockoutCounter)?,
            in_lockout: permanent & (1 << 9) != 0,
            auth_set: permanent & (1 << 2) != 0,
        })
    }

    // asked each time: Context::get_tpm_property cahces, and these change
    fn property(&mut self, tag: PropertyTag) -> Result<u32> {
        let (data, _) = self.ctx.execute_without_session(|ctx| {
            ctx.get_capability(CapabilityType::TpmProperties, tag.into(), 1)
        })?;
        match data {
            CapabilityData::TpmProperties(props) => props
                .into_iter()
                .find(|p| p.property() == tag)
                .map(|p| p.value())
                .ok_or_else(|| Error::Tpm(format!("no {tag:?} from the TPM"))),
            _ => Err(Error::Tpm("not a property list".into())),
        }
    }

    // no noDA, every wrong PIN counts against the lockout
    pub fn seal(&mut self, secret: &[u8], pin: &[u8]) -> Result<Sealed> {
        self.seal_with(secret, pin, false)
    }

    // bound to this TPM and nothing else. no PIN to guess, so noDA and a lockout doesn't stop it
    pub fn seal_no_pin(&mut self, secret: &[u8]) -> Result<Sealed> {
        self.seal_with(secret, b"", true)
    }

    fn seal_with(&mut self, secret: &[u8], pin: &[u8], no_da: bool) -> Result<Sealed> {
        let (primary, name) = self.primary()?;
        let out = self.salted(primary, |ctx| {
            let attrs = ObjectAttributesBuilder::new()
                .with_fixed_tpm(true)
                .with_fixed_parent(true)
                .with_user_with_auth(true)
                .with_no_da(no_da)
                .build()?;
            let public = PublicBuilder::new()
                .with_public_algorithm(PublicAlgorithm::KeyedHash)
                .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
                .with_object_attributes(attrs)
                .with_keyed_hash_parameters(PublicKeyedHashParameters::new(KeyedHashScheme::Null))
                .with_keyed_hash_unique_identifier(Default::default())
                .build()?;
            Ok(ctx.create(
                primary,
                public,
                Some(Auth::try_from(pin.to_vec())?),
                Some(SensitiveData::try_from(secret.to_vec())?),
                None,
                None,
            )?)
        });
        let out = flushed(&mut self.ctx, primary.into(), out)?;
        Ok(Sealed {
            public: out.out_public.marshall()?,
            private: out.out_private.value().to_vec(),
            primary: name,
        })
    }

    pub fn unseal(&mut self, sealed: &Sealed, pin: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let (primary, name) = self.primary()?;
        if name != sealed.primary {
            return flushed(&mut self.ctx, primary.into(), Err(Error::OtherPrimary));
        }
        let out = self.salted(primary, |ctx| {
            // before the load, a PIN too long for Auth has nothing to flush
            let auth = Auth::try_from(pin.to_vec())?;
            let object = ctx.load(
                primary,
                Private::try_from(sealed.private.clone())?,
                Public::unmarshall(&sealed.public)?,
            )?;
            let data = ctx
                .tr_set_auth(object.into(), auth)
                .and_then(|()| ctx.unseal(object.into()))
                .map(|d| Zeroizing::new(d.value().to_vec()))
                .map_err(Error::from);
            flushed(ctx, object.into(), data)
        });
        flushed(&mut self.ctx, primary.into(), out)
    }

    // the same template every time, so the owner seed gives the same key back, and its name says so
    fn primary(&mut self) -> Result<(KeyHandle, Vec<u8>)> {
        let attrs = ObjectAttributesBuilder::new()
            .with_fixed_tpm(true)
            .with_fixed_parent(true)
            .with_sensitive_data_origin(true)
            .with_user_with_auth(true)
            .with_no_da(true)
            .with_restricted(true)
            .with_decrypt(true)
            .build()?;
        let public = PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::Ecc)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(attrs)
            .with_ecc_parameters(
                PublicEccParametersBuilder::new_restricted_decryption_key(
                    SymmetricDefinitionObject::AES_128_CFB,
                    EccCurve::NistP256,
                )
                .build()?,
            )
            .with_ecc_unique_identifier(EccPoint::default())
            .build()?;
        let key = self
            .ctx
            // the owner password is empty, so a plain password session
            .execute_with_session(Some(AuthSession::Password), |ctx| {
                ctx.create_primary(Hierarchy::Owner, public, None, None, None, None)
            })?
            .key_handle;
        match self.ctx.tr_get_name(key.into()) {
            Ok(name) => Ok((key, name.value().to_vec())),
            Err(e) => flushed(&mut self.ctx, key.into(), Err(e.into())),
        }
    }

    // runs f with one HMAC session salted to the primary, parameters encrypted both ways
    fn salted<T>(
        &mut self,
        primary: KeyHandle,
        f: impl FnOnce(&mut Context) -> Result<T>,
    ) -> Result<T> {
        let session = self
            .ctx
            .start_auth_session(
                Some(primary),
                None,
                None,
                SessionType::Hmac,
                SymmetricDefinition::AES_128_CFB,
                HashingAlgorithm::Sha256,
            )?
            .ok_or_else(|| Error::Tpm("no session".into()))?;
        let (attrs, mask) = SessionAttributesBuilder::new()
            .with_decrypt(true)
            .with_encrypt(true)
            .with_continue_session(true)
            .build();
        let out = match self.ctx.tr_sess_set_attributes(session, attrs, mask) {
            Ok(()) => self.ctx.execute_with_session(Some(session), f),
            Err(e) => Err(e.into()),
        };
        flushed(&mut self.ctx, SessionHandle::from(session).into(), out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lockout(max_tries: u32, interval: u32, auth_set: bool) -> Lockout {
        Lockout {
            max_tries,
            interval,
            recovery: 86_400,
            counter: 0,
            in_lockout: false,
            auth_set,
        }
    }

    #[test]
    fn the_firmware_tpm_tried_holds_4_digits_2_years_and_6_digits_228() {
        let l = lockout(32, 7200, true);
        let four = l.years_to_try_all(10, 4).unwrap();
        let six = l.years_to_try_all(10, 6).unwrap();
        assert!((2.2..2.3).contains(&four), "{four}");
        assert!((228.0..229.0).contains(&six), "{six}");
    }

    #[test]
    fn without_a_lockout_password_or_an_interval_nothing_limits_guessing() {
        assert_eq!(lockout(32, 7200, false).years_to_try_all(10, 8), None);
        assert_eq!(lockout(32, 0, true).years_to_try_all(10, 8), None);
    }
}
