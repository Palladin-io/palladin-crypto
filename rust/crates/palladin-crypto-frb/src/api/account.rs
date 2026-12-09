//! The account private key wrapper under the MK or RK: `nonce(24) || secretbox`, 72 bytes.

use flutter_rust_bridge::frb;
use palladin_crypto::account_private_key;
use palladin_crypto::key_handle::KeyKind;

use super::error::{CryptoResult, PalladinCryptoException};
use super::handle::SecretKeyHandle;

const WRAPPING_KINDS: [KeyKind; 2] = [KeyKind::MasterKey, KeyKind::RecoveryKey];

fn account_error(error_value: palladin_crypto::CryptoError) -> PalladinCryptoException {
    PalladinCryptoException::new("AccountPrivateKeyError", error_value)
}

#[frb(sync)]
pub fn seal_account_private_key(
    private_key: &SecretKeyHandle,
    wrapping_key: &SecretKeyHandle,
) -> CryptoResult<Vec<u8>> {
    account_private_key::seal_account_private_key(
        private_key.bytes(&[KeyKind::AccountPrivateKey])?,
        wrapping_key.bytes(&WRAPPING_KINDS)?,
    )
    .map_err(account_error)
}

#[frb(sync)]
pub fn open_account_private_key(
    sealed: Vec<u8>,
    wrapping_key: &SecretKeyHandle,
) -> CryptoResult<SecretKeyHandle> {
    let key = account_private_key::open_account_private_key(
        &sealed,
        wrapping_key.bytes(&WRAPPING_KINDS)?,
    )
    .map_err(account_error)?;
    SecretKeyHandle::wrap(KeyKind::AccountPrivateKey, key)
}

/// A fresh account key pair: the 32-byte public key and the private key as a handle.
#[frb(sync)]
pub fn generate_account_key_pair() -> CryptoResult<super::protocol::KeyPairHandle> {
    let (public_key, private_key) = account_private_key::generate_account_key_pair()
        .map_err(|_| PalladinCryptoException::new("Error", "randomness unavailable"))?;
    Ok(super::protocol::KeyPairHandle::new(
        public_key.to_vec(),
        SecretKeyHandle::from_key(private_key),
    ))
}
