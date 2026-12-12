//! libsodium `crypto_box_seal`: `ephemeral_pk || crypto_box(m, blake2b-24(epk || pk), pk, esk)`.
//!
//! Like libsodium, a Diffie-Hellman result of all zeros (a low-order peer key) is rejected.

use alloc::vec::Vec;

use blake2::Blake2bVar;
use blake2::digest::{Update, VariableOutput};
use crypto_box::aead::Aead;
use crypto_box::{Nonce, PublicKey, SalsaBox, SecretKey};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{PrimitiveError, array, rng};

pub const PUBLIC_KEY_BYTES: usize = 32;
pub const OVERHEAD_BYTES: usize = 48;

pub fn seal(plaintext: &[u8], recipient_public_key: &[u8]) -> Result<Vec<u8>, PrimitiveError> {
    let ephemeral = rng::array::<32>()?;
    seal_with(plaintext, recipient_public_key, &ephemeral)
}

/// `seal` with an explicit ephemeral secret, only to reproduce vectors.
#[cfg(feature = "test-vectors")]
pub fn seal_with_ephemeral(
    plaintext: &[u8],
    recipient_public_key: &[u8],
    ephemeral_secret: &[u8; 32],
) -> Result<Vec<u8>, PrimitiveError> {
    seal_with(plaintext, recipient_public_key, ephemeral_secret)
}

fn seal_with(
    plaintext: &[u8],
    recipient_public_key: &[u8],
    ephemeral_secret: &[u8; 32],
) -> Result<Vec<u8>, PrimitiveError> {
    let recipient: [u8; PUBLIC_KEY_BYTES] = array(recipient_public_key)?;
    let ephemeral_secret = SecretKey::from_bytes(*ephemeral_secret);
    let ephemeral_public = ephemeral_secret.public_key();
    reject_low_order(&ephemeral_secret, &recipient)?;
    let nonce = nonce(ephemeral_public.as_bytes(), &recipient)?;
    let encrypted = SalsaBox::new(&PublicKey::from(recipient), &ephemeral_secret)
        .encrypt(&nonce, plaintext)
        .map_err(|_| PrimitiveError::InvalidLength)?;
    let mut sealed = Vec::with_capacity(PUBLIC_KEY_BYTES + encrypted.len());
    sealed.extend_from_slice(ephemeral_public.as_bytes());
    sealed.extend_from_slice(&encrypted);
    Ok(sealed)
}

pub fn open(
    sealed: &[u8],
    recipient_public_key: &[u8],
    recipient_private_key: &[u8],
) -> Result<Zeroizing<Vec<u8>>, PrimitiveError> {
    if sealed.len() < OVERHEAD_BYTES {
        return Err(PrimitiveError::InvalidLength);
    }
    let recipient_public: [u8; PUBLIC_KEY_BYTES] = array(recipient_public_key)?;
    let secret = SecretKey::from_bytes(*Zeroizing::new(array::<32>(recipient_private_key)?));
    let ephemeral: [u8; PUBLIC_KEY_BYTES] = array(&sealed[..PUBLIC_KEY_BYTES])?;
    reject_low_order(&secret, &ephemeral)?;
    let nonce = nonce(&ephemeral, &recipient_public)?;
    SalsaBox::new(&PublicKey::from(ephemeral), &secret)
        .decrypt(&nonce, &sealed[PUBLIC_KEY_BYTES..])
        .map(Zeroizing::new)
        .map_err(|_| PrimitiveError::AuthenticationFailed)
}

fn reject_low_order(secret: &SecretKey, peer: &[u8; 32]) -> Result<(), PrimitiveError> {
    let secret = Zeroizing::new(secret.to_bytes());
    let shared = Zeroizing::new(x25519_dalek::x25519(*secret, *peer));
    if bool::from(shared.ct_eq(&[0_u8; 32])) {
        return Err(PrimitiveError::InvalidKey);
    }
    Ok(())
}

fn nonce(ephemeral: &[u8; 32], recipient: &[u8; 32]) -> Result<Nonce, PrimitiveError> {
    let mut hasher = Blake2bVar::new(24).map_err(|_| PrimitiveError::InvalidParameters)?;
    hasher.update(ephemeral);
    hasher.update(recipient);
    let mut nonce = Nonce::default();
    hasher
        .finalize_variable(&mut nonce)
        .map_err(|_| PrimitiveError::InvalidParameters)?;
    Ok(nonce)
}
