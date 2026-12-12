//! Ed25519 (RFC 8032). Private keys are the 32-byte seed; libsodium's 64-byte `seed || pk`
//! form is accepted only when its public half matches the seed.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{PrimitiveError, array, rng};

pub const SEED_BYTES: usize = 32;
pub const PUBLIC_KEY_BYTES: usize = 32;
pub const SIGNATURE_BYTES: usize = 64;

pub fn generate() -> Result<(Zeroizing<[u8; SEED_BYTES]>, [u8; PUBLIC_KEY_BYTES]), PrimitiveError> {
    let seed = rng::array::<SEED_BYTES>()?;
    let public_key = public_key(seed.as_slice())?;
    Ok((seed, public_key))
}

pub fn public_key(private_key: &[u8]) -> Result<[u8; PUBLIC_KEY_BYTES], PrimitiveError> {
    Ok(signing_key(private_key)?.verifying_key().to_bytes())
}

pub fn sign(private_key: &[u8], message: &[u8]) -> Result<[u8; SIGNATURE_BYTES], PrimitiveError> {
    Ok(signing_key(private_key)?.sign(message).to_bytes())
}

/// Strict RFC 8032 verification: canonical `A`, `R` and `S`, no small-order `A` or `R`. Never
/// panics.
#[must_use]
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let (Ok(public_key), Ok(signature)) = (
        array::<PUBLIC_KEY_BYTES>(public_key),
        array::<SIGNATURE_BYTES>(signature),
    ) else {
        return false;
    };
    verify_strict(&public_key, message, &signature).is_ok()
}

/// [`verify`] with typed inputs: `InvalidKey` for an undecodable or non-canonical public key,
/// `AuthenticationFailed` for every other rejection.
pub fn verify_strict(
    public_key: &[u8; PUBLIC_KEY_BYTES],
    message: &[u8],
    signature: &[u8; SIGNATURE_BYTES],
) -> Result<(), PrimitiveError> {
    let key = VerifyingKey::from_bytes(public_key).map_err(|_| PrimitiveError::InvalidKey)?;
    // dalek keeps the caller's encoding; a non-canonical y >= p would otherwise be accepted.
    if key.to_edwards().compress().as_bytes() != public_key {
        return Err(PrimitiveError::InvalidKey);
    }
    // verify_strict rejects non-canonical S, small-order A or R, and (by comparing the
    // recomputed canonical R with the signature bytes) non-canonical R.
    key.verify_strict(message, &Signature::from_bytes(signature))
        .map_err(|_| PrimitiveError::AuthenticationFailed)
}

fn signing_key(private_key: &[u8]) -> Result<SigningKey, PrimitiveError> {
    let seed = Zeroizing::new(array::<SEED_BYTES>(
        private_key
            .get(..SEED_BYTES)
            .ok_or(PrimitiveError::InvalidLength)?,
    )?);
    let key = SigningKey::from_bytes(&seed);
    match private_key.len() {
        SEED_BYTES => Ok(key),
        64 if bool::from(
            key.verifying_key()
                .as_bytes()
                .ct_eq(&private_key[SEED_BYTES..]),
        ) =>
        {
            Ok(key)
        }
        64 => Err(PrimitiveError::InvalidKey),
        _ => Err(PrimitiveError::InvalidLength),
    }
}
