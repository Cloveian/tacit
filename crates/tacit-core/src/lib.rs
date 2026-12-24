// vault format, keys, slots, recovery split, merge. no I/O
#![forbid(unsafe_code)]

pub mod admin;
pub mod aead;
pub mod argon2;
pub mod cbor;
pub mod chain;
pub mod checkpoint;
pub mod content;
pub mod enroll;
pub mod entry;
pub mod error;
pub mod hpke;
pub mod kdf;
pub mod keys;
pub mod keyseal;
pub mod label;
pub mod login;
pub mod manifest;
pub mod merge;
pub mod object;
pub mod open;
pub mod passkey;
pub mod peers;
pub mod recovery;
pub mod reqlog;
pub mod rotate;
pub mod rule;
pub mod secret;
pub mod setup;
pub mod shamir;
pub mod slot;
pub mod summary;
pub mod table;
pub mod tablesig;
pub mod totp;
pub mod trigger;
pub mod vault;
pub mod vv;
pub mod words;

mod signed;

#[cfg(test)]
mod chain_vector;
#[cfg(test)]
mod fido_vector;
#[cfg(test)]
mod lifecycle;
#[cfg(test)]
mod testutil;
#[cfg(test)]
mod vector;

pub use error::{Error, Result};
