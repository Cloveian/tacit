// vault format, keys, slots, recovery split, merge. no I/O
#![forbid(unsafe_code)]

pub mod cbor;
pub mod error;
pub mod object;

pub use error::{Error, Result};
