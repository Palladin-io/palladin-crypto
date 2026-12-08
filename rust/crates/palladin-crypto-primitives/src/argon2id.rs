//! Argon2id v1.3 (RFC 9106), byte-identical to `hash-wasm` and libsodium for the same parameters.

use alloc::vec::Vec;

use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

use crate::PrimitiveError;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Argon2idParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub output_bytes: usize,
}

/// Rejects what `hash-wasm` (the previous web implementation) rejects: an empty password, a
/// salt under 8 bytes, zero iterations or lanes, output under 4 bytes and memory under
/// `8 × parallelism` KiB.
pub fn derive(
    password: &[u8],
    salt: &[u8],
    params: Argon2idParams,
) -> Result<Zeroizing<Vec<u8>>, PrimitiveError> {
    if password.is_empty()
        || salt.len() < 8
        || params.iterations < 1
        || params.parallelism < 1
        || params.output_bytes < 4
        || u64::from(params.memory_kib) < 8 * u64::from(params.parallelism)
    {
        return Err(PrimitiveError::InvalidParameters);
    }
    let argon_params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(params.output_bytes),
    )
    .map_err(|_| PrimitiveError::InvalidParameters)?;
    let mut output = Zeroizing::new(alloc::vec![0_u8; params.output_bytes]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params)
        .hash_password_into(password, salt, &mut output)
        .map_err(|_| PrimitiveError::InvalidParameters)?;
    Ok(output)
}
