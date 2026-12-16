//! ML-DSA-65 (FIPS 204) with a caller-supplied context string, over the vendored mldsa-native
//! v2.1.0 (CBMC- and HOL-Light-verified) and the same C binding the mobile app links.
//!
//! The 32-byte FIPS 204 seed is the only stored private form. The expanded secret key exists
//! only on the C stack for one operation and is wiped there. This is the only crate in the
//! workspace with `unsafe` code: the four FFI calls below.
#![no_std]
#![deny(unsafe_op_in_unsafe_fn, clippy::undocumented_unsafe_blocks)]

extern crate alloc;

use alloc::vec::Vec;
use core::fmt;

use zeroize::Zeroizing;

pub const SEED_BYTES: usize = 32;
pub const PUBLIC_KEY_BYTES: usize = 1952;
pub const EXPANDED_KEY_BYTES: usize = 4032;
pub const SIGNATURE_BYTES: usize = 3309;
pub const RANDOMNESS_BYTES: usize = 32;
pub const MAX_CONTEXT_BYTES: usize = 255;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MlDsaError {
    InvalidSeed,
    InvalidContext,
    RandomGenerationFailed,
    OperationFailed,
}

impl fmt::Display for MlDsaError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidSeed => "invalid ML-DSA-65 seed length",
            Self::InvalidContext => "ML-DSA context exceeds 255 bytes",
            Self::RandomGenerationFailed => "ML-DSA-65 signing randomness unavailable",
            Self::OperationFailed => "ML-DSA-65 operation failed",
        })
    }
}

impl core::error::Error for MlDsaError {}

unsafe extern "C" {
    fn palladin_mldsa65_public_key(pk: *mut u8, seed: *const u8) -> i32;
    fn palladin_mldsa65_sign(
        sig: *mut u8,
        message: *const u8,
        message_length: usize,
        context: *const u8,
        context_length: usize,
        rnd: *const u8,
        seed: *const u8,
    ) -> i32;
    fn palladin_mldsa65_verify(
        sig: *const u8,
        message: *const u8,
        message_length: usize,
        context: *const u8,
        context_length: usize,
        pk: *const u8,
    ) -> i32;
    fn palladin_mldsa65_expanded_key_differs(expanded: *const u8, seed: *const u8) -> i32;
}

/// An ML-DSA-65 signing key held as its FIPS 204 seed.
pub struct SigningKey {
    seed: Zeroizing<[u8; SEED_BYTES]>,
    public_key: [u8; PUBLIC_KEY_BYTES],
}

impl SigningKey {
    /// FIPS 204 `ML-DSA.KeyGen_internal(ξ)`: the same seed always yields the same key pair.
    pub fn from_seed(seed: &[u8]) -> Result<Self, MlDsaError> {
        let seed: [u8; SEED_BYTES] = seed.try_into().map_err(|_| MlDsaError::InvalidSeed)?;
        let seed = Zeroizing::new(seed);
        let mut public_key = [0_u8; PUBLIC_KEY_BYTES];
        // SAFETY: `public_key` is writable for PUBLIC_KEY_BYTES and `seed` readable for
        // SEED_BYTES, the exact sizes the binding reads and writes; neither is retained.
        let status = unsafe { palladin_mldsa65_public_key(public_key.as_mut_ptr(), seed.as_ptr()) };
        if status != 0 {
            return Err(MlDsaError::OperationFailed);
        }
        Ok(Self { seed, public_key })
    }

    /// The raw FIPS 204 public key encoding.
    pub fn public_key(&self) -> Result<[u8; PUBLIC_KEY_BYTES], MlDsaError> {
        Ok(self.public_key)
    }

    /// Whether `expanded` is the FIPS 204 private key encoding this seed expands to.
    #[must_use]
    pub fn matches_expanded(&self, expanded: &[u8]) -> bool {
        if expanded.len() != EXPANDED_KEY_BYTES {
            return false;
        }
        // SAFETY: `expanded` is readable for EXPANDED_KEY_BYTES (checked above) and `seed` for
        // SEED_BYTES, the exact sizes the binding reads; neither is retained.
        let status =
            unsafe { palladin_mldsa65_expanded_key_differs(expanded.as_ptr(), self.seed.as_ptr()) };
        status == 0
    }

    /// Hedged pure ML-DSA-65 `Sign(sk, message, context)` with fresh system randomness.
    pub fn sign(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>, MlDsaError> {
        let mut rnd = Zeroizing::new([0_u8; RANDOMNESS_BYTES]);
        getrandom::fill(rnd.as_mut()).map_err(|_| MlDsaError::RandomGenerationFailed)?;
        self.sign_with(message, context, &rnd)
    }

    /// Pure ML-DSA-65 with explicit `rnd`. An all-zero `rnd` is the FIPS 204 deterministic
    /// variant; production signing uses [`SigningKey::sign`]. Exists to reproduce vectors.
    #[cfg(feature = "test-vectors")]
    pub fn sign_with_randomness(
        &self,
        message: &[u8],
        context: &[u8],
        rnd: &[u8; RANDOMNESS_BYTES],
    ) -> Result<Vec<u8>, MlDsaError> {
        self.sign_with(message, context, rnd)
    }

    fn sign_with(
        &self,
        message: &[u8],
        context: &[u8],
        rnd: &[u8; RANDOMNESS_BYTES],
    ) -> Result<Vec<u8>, MlDsaError> {
        check_context(context)?;
        let mut signature = alloc::vec![0_u8; SIGNATURE_BYTES];
        // SAFETY: `signature` is writable for SIGNATURE_BYTES; `message` and `context` are
        // readable for their lengths (context ≤ 255 was checked); `rnd` and `seed` are readable
        // for 32 bytes. The binding copies what it needs and retains no pointer.
        let status = unsafe {
            palladin_mldsa65_sign(
                signature.as_mut_ptr(),
                message.as_ptr(),
                message.len(),
                context.as_ptr(),
                context.len(),
                rnd.as_ptr(),
                self.seed.as_ptr(),
            )
        };
        if status != 0 {
            return Err(MlDsaError::OperationFailed);
        }
        Ok(signature)
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SigningKey([REDACTED])")
    }
}

/// Pure ML-DSA-65 `Verify(pk, message, signature, context)`. Any malformed input fails closed.
#[must_use]
pub fn verify(public_key: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> bool {
    if public_key.len() != PUBLIC_KEY_BYTES
        || signature.len() != SIGNATURE_BYTES
        || check_context(context).is_err()
    {
        return false;
    }
    // SAFETY: all lengths were checked above against the sizes the binding reads; every slice
    // is live and readable for its length, and nothing is retained after the call.
    let status = unsafe {
        palladin_mldsa65_verify(
            signature.as_ptr(),
            message.as_ptr(),
            message.len(),
            context.as_ptr(),
            context.len(),
            public_key.as_ptr(),
        )
    };
    status == 0
}

fn check_context(context: &[u8]) -> Result<(), MlDsaError> {
    if context.len() > MAX_CONTEXT_BYTES {
        return Err(MlDsaError::InvalidContext);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; SEED_BYTES] = [7; SEED_BYTES];

    fn signed() -> ([u8; PUBLIC_KEY_BYTES], Vec<u8>) {
        let key = SigningKey::from_seed(&SEED).unwrap();
        (
            key.public_key().unwrap(),
            key.sign(b"message", b"context").unwrap(),
        )
    }

    #[test]
    fn signs_and_verifies_with_the_context() {
        let (public_key, signature) = signed();
        assert!(verify(&public_key, b"message", b"context", &signature));
    }

    #[test]
    fn hedged_signatures_differ_but_both_verify() {
        let key = SigningKey::from_seed(&SEED).unwrap();
        let first = key.sign(b"message", b"").unwrap();
        let second = key.sign(b"message", b"").unwrap();
        assert_ne!(first, second);
        assert!(verify(&key.public_key().unwrap(), b"message", b"", &second));
    }

    #[test]
    fn rejects_a_different_or_empty_context() {
        let (public_key, signature) = signed();
        assert!(!verify(&public_key, b"message", b"other", &signature));
        assert!(!verify(&public_key, b"message", b"", &signature));
    }

    #[test]
    fn rejects_a_modified_message_or_signature() {
        let (public_key, mut signature) = signed();
        assert!(!verify(&public_key, b"messagf", b"context", &signature));
        signature[100] ^= 1;
        assert!(!verify(&public_key, b"message", b"context", &signature));
    }

    #[test]
    fn rejects_wrong_lengths() {
        let (public_key, signature) = signed();
        assert!(!verify(
            &public_key[1..],
            b"message",
            b"context",
            &signature
        ));
        assert!(!verify(
            &public_key,
            b"message",
            b"context",
            &signature[1..]
        ));
        assert_eq!(
            SigningKey::from_seed(&[0; 31]).unwrap_err(),
            MlDsaError::InvalidSeed
        );
    }

    #[test]
    fn rejects_an_oversized_context() {
        let (public_key, signature) = signed();
        let context = [0_u8; MAX_CONTEXT_BYTES + 1];
        let key = SigningKey::from_seed(&SEED).unwrap();
        assert_eq!(
            key.sign(b"m", &context).unwrap_err(),
            MlDsaError::InvalidContext
        );
        assert!(!verify(&public_key, b"message", &context, &signature));
    }
}
