//! XChaCha20-Poly1305 (libsodium `crypto_aead_xchacha20poly1305_ietf`): `ciphertext || tag`.

use alloc::vec::Vec;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};

use crate::{PrimitiveError, array};

pub const KEY_BYTES: usize = 32;
pub const NONCE_BYTES: usize = 24;
pub const TAG_BYTES: usize = 16;

pub fn xchacha20poly1305_seal(
    key: &[u8],
    nonce: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, PrimitiveError> {
    let cipher = cipher(key)?;
    let nonce: [u8; NONCE_BYTES] = array(nonce)?;
    cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| PrimitiveError::InvalidLength)
}

pub fn xchacha20poly1305_open(
    key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, PrimitiveError> {
    let cipher = cipher(key)?;
    let nonce: [u8; NONCE_BYTES] = array(nonce)?;
    if ciphertext.len() < TAG_BYTES {
        return Err(PrimitiveError::InvalidLength);
    }
    cipher
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| PrimitiveError::AuthenticationFailed)
}

fn cipher(key: &[u8]) -> Result<XChaCha20Poly1305, PrimitiveError> {
    XChaCha20Poly1305::new_from_slice(key).map_err(|_| PrimitiveError::InvalidLength)
}
