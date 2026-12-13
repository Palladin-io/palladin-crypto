//! X25519 (RFC 7748).

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{PrimitiveError, array, rng};

pub const KEY_BYTES: usize = 32;

/// A fresh private key (libsodium `crypto_box_keypair`) and its public key.
pub fn generate() -> Result<(Zeroizing<[u8; KEY_BYTES]>, [u8; KEY_BYTES]), PrimitiveError> {
    let private_key = rng::array::<KEY_BYTES>()?;
    let public_key = public_key(private_key.as_slice())?;
    Ok((private_key, public_key))
}

/// libsodium `crypto_scalarmult_base`.
pub fn public_key(private_key: &[u8]) -> Result<[u8; KEY_BYTES], PrimitiveError> {
    let private_key = Zeroizing::new(array::<KEY_BYTES>(private_key)?);
    Ok(x25519_dalek::x25519(
        *private_key,
        x25519_dalek::X25519_BASEPOINT_BYTES,
    ))
}

/// Raw X25519; an all-zero result (low-order peer key) is rejected as libsodium does.
pub fn diffie_hellman(
    private_key: &[u8],
    peer_public_key: &[u8],
) -> Result<Zeroizing<[u8; KEY_BYTES]>, PrimitiveError> {
    let private_key = Zeroizing::new(array::<KEY_BYTES>(private_key)?);
    let peer: [u8; KEY_BYTES] = array(peer_public_key)?;
    let shared = Zeroizing::new(x25519_dalek::x25519(*private_key, peer));
    if bool::from(shared.ct_eq(&[0_u8; KEY_BYTES])) {
        return Err(PrimitiveError::InvalidKey);
    }
    Ok(shared)
}
