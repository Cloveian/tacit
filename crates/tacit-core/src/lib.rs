// vault format, keys, slots, recovery split, merge. no I/O
#![forbid(unsafe_code)]

pub mod cbor;
pub mod error;
pub mod kdf;
pub mod label;
pub mod object;
pub mod secret;

pub use error::{Error, Result};
