//! HKDF and HMAC over SHA-256 / SHA-512.

use alloc::vec::Vec;

use hmac::{Hmac, Mac};
use zeroize::Zeroizing;

use crate::PrimitiveError;

/// RFC 5869 HKDF-SHA-256. `length` is at most 255 × 32 bytes.
pub fn hkdf_sha256(
    input_key_material: &[u8],
    salt: &[u8],
    info: &[u8],
    length: usize,
) -> Result<Zeroizing<Vec<u8>>, PrimitiveError> {
    let mut output = Zeroizing::new(alloc::vec![0_u8; length]);
    hkdf::Hkdf::<sha2::Sha256>::new(Some(salt), input_key_material)
        .expand(info, &mut output)
        .map_err(|_| PrimitiveError::InvalidParameters)?;
    Ok(output)
}

/// RFC 5869 HKDF-SHA-512. `length` is at most 255 × 64 bytes.
pub fn hkdf_sha512(
    input_key_material: &[u8],
    salt: &[u8],
    info: &[u8],
    length: usize,
) -> Result<Zeroizing<Vec<u8>>, PrimitiveError> {
    let mut output = Zeroizing::new(alloc::vec![0_u8; length]);
    hkdf::Hkdf::<sha2::Sha512>::new(Some(salt), input_key_material)
        .expand(info, &mut output)
        .map_err(|_| PrimitiveError::InvalidParameters)?;
    Ok(output)
}

pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut mac =
        <Hmac<sha2::Sha256> as Mac>::new_from_slice(key).unwrap_or_else(|_| unreachable!());
    mac.update(message);
    mac.finalize().into_bytes().into()
}

pub fn hmac_sha512(key: &[u8], message: &[u8]) -> [u8; 64] {
    let mut mac =
        <Hmac<sha2::Sha512> as Mac>::new_from_slice(key).unwrap_or_else(|_| unreachable!());
    mac.update(message);
    mac.finalize().into_bytes().into()
}
