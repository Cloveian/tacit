// one error type for the crate
use core::fmt;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Malformed(&'static str),
    Limit(&'static str),
    // an open failed, says nothing about why
    Open,
    // a signature or an assertion didn't check out
    BadSignature,
}

pub type Result<T> = core::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Malformed(why) => write!(f, "malformed: {why}"),
            Error::Limit(why) => write!(f, "over a limit: {why}"),
            Error::Open => write!(f, "couldn't open"),
            Error::BadSignature => write!(f, "bad signature"),
        }
    }
}

impl std::error::Error for Error {}
