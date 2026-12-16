//! Palladin's cryptographic building blocks.
//!
//! Every algorithm Palladin clients use is reached through this crate so that each one has a
//! single implementation, a single set of known-answer tests, and a single dependency pin.
//! Protocol rules (bindings, transcripts, envelope formats) live in `palladin-crypto`.
#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod aead;
pub mod argon2id;
pub mod ed25519;
pub mod es256;
pub mod hash;
pub mod kdf;
pub mod rng;
pub mod sealed_box;
pub mod secretbox;
pub mod wordlist;
pub mod x25519;
pub mod xwing;

use core::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrimitiveError {
    InvalidLength,
    InvalidParameters,
    AuthenticationFailed,
    RandomGenerationFailed,
    InvalidKey,
}

impl fmt::Display for PrimitiveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLength => "cryptographic input has an invalid length",
            Self::InvalidParameters => "cryptographic parameters are invalid",
            Self::AuthenticationFailed => "cryptographic authentication failed",
            Self::RandomGenerationFailed => "cryptographic random generation failed",
            Self::InvalidKey => "cryptographic key is invalid",
        })
    }
}

impl core::error::Error for PrimitiveError {}

pub(crate) fn array<const N: usize>(bytes: &[u8]) -> Result<[u8; N], PrimitiveError> {
    bytes.try_into().map_err(|_| PrimitiveError::InvalidLength)
}

/// Constant-time equality of two byte strings. Lengths are public: different lengths are
/// unequal without comparing contents.
#[must_use]
pub fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len() && bool::from(subtle::ConstantTimeEq::ct_eq(left, right))
}
