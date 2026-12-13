//! The account private key wrapper under the MK or RK: `nonce(24) || secretbox`, 72 bytes.

use flutter_rust_bridge::frb;
use palladin_crypto::account_private_key;

use super::error::{CryptoResult, PalladinCryptoException};
use super::handle::SecretKeyHandle;

fn account_error(error_value: palladin_crypto::CryptoError) -> PalladinCryptoException {
    PalladinCryptoException::new("AccountPrivateKeyError", error_value)
}

/// Wraps the Member private key (X-Wing seed, or the X25519 key of an older account) under
/// the MK or RK.
#[frb(sync)]
pub fn seal_member_private_key(
    private_key: &SecretKeyHandle,
    wrapping_key: &SecretKeyHandle,
) -> CryptoResult<Vec<u8>> {
    account_private_key::seal_member_private_key(private_key.key(), wrapping_key.key())
        .map_err(account_error)
}

#[frb(sync)]
pub fn open_member_private_key(
    sealed: Vec<u8>,
    wrapping_key: &SecretKeyHandle,
) -> CryptoResult<SecretKeyHandle> {
    account_private_key::open_member_private_key(&sealed, wrapping_key.key())
        .map(SecretKeyHandle::from_key)
        .map_err(account_error)
}
