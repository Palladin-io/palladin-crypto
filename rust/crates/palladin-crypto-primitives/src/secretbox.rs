//! XSalsa20-Poly1305 (libsodium `crypto_secretbox_easy`): `tag || ciphertext`.

use alloc::vec::Vec;

use crypto_secretbox::aead::{Aead, KeyInit};
use crypto_secretbox::{Nonce, XSalsa20Poly1305};

use crate::{PrimitiveError, array};

pub const KEY_BYTES: usize = 32;
pub const NONCE_BYTES: usize = 24;
pub const TAG_BYTES: usize = 16;

pub fn seal(key: &[u8], nonce: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, PrimitiveError> {
    let nonce: [u8; NONCE_BYTES] = array(nonce)?;
    cipher(key)?
        .encrypt(Nonce::from_slice(&nonce), plaintext)
        .map_err(|_| PrimitiveError::InvalidLength)
}

pub fn open(key: &[u8], nonce: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, PrimitiveError> {
    let nonce: [u8; NONCE_BYTES] = array(nonce)?;
    if ciphertext.len() < TAG_BYTES {
        return Err(PrimitiveError::InvalidLength);
    }
    cipher(key)?
        .decrypt(Nonce::from_slice(&nonce), ciphertext)
        .map_err(|_| PrimitiveError::AuthenticationFailed)
}

fn cipher(key: &[u8]) -> Result<XSalsa20Poly1305, PrimitiveError> {
    XSalsa20Poly1305::new_from_slice(key).map_err(|_| PrimitiveError::InvalidLength)
}
