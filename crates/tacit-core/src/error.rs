// one error type for the crate
use core::fmt;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Malformed(&'static str),
    Limit(&'static str),
}

pub type Result<T> = core::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Malformed(why) => write!(f, "malformed: {why}"),
            Error::Limit(why) => write!(f, "over a limit: {why}"),
        }
    }
}

impl std::error::Error for Error {}
