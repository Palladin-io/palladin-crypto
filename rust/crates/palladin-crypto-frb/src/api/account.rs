//! The account private key wrapper under the MK or RK: `nonce(24) || secretbox`, 72 bytes.

use flutter_rust_bridge::frb;
use palladin_crypto::account_private_key;
use zeroize::Zeroizing;

use super::error::{CryptoResult, PalladinCryptoException};

fn account_error(error_value: palladin_crypto::CryptoError) -> PalladinCryptoException {
    PalladinCryptoException::new("AccountPrivateKeyError", error_value)
}

#[frb(sync)]
pub fn seal_account_private_key(
    private_key: Vec<u8>,
    wrapping_key: Vec<u8>,
) -> CryptoResult<Vec<u8>> {
    let private_key = Zeroizing::new(private_key);
    let wrapping_key = Zeroizing::new(wrapping_key);
    account_private_key::seal_account_private_key(&private_key, &wrapping_key)
        .map_err(account_error)
}

#[frb(sync)]
pub fn open_account_private_key(sealed: Vec<u8>, wrapping_key: Vec<u8>) -> CryptoResult<Vec<u8>> {
    let wrapping_key = Zeroizing::new(wrapping_key);
    account_private_key::open_account_private_key(&sealed, &wrapping_key)
        .map(|key| key.to_vec())
        .map_err(account_error)
}
