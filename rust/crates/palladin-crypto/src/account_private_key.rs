//! The account private key wrapper: `nonce(24) || crypto_secretbox(privateKey(32))` under the
//! Master Key (MK) or the Recovery Key (RK). Written at registration, password change and
//! recovery; the current account format, read and written only through this module.

use palladin_crypto_primitives::{rng, secretbox};
use zeroize::Zeroizing;

use crate::CryptoError;

const NONCE_BYTES: usize = 24;
const KEY_BYTES: usize = 32;
const PRIVATE_KEY_BYTES: usize = 32;
/// Nonce, 16-byte Poly1305 tag and the 32-byte private key.
pub const SEALED_BYTES: usize = NONCE_BYTES + 16 + PRIVATE_KEY_BYTES;

/// A new account X25519 key pair: the public key and the private key handle (registration).
pub fn generate_account_key_pair() -> Result<([u8; 32], crate::key_handle::SecretKey), CryptoError>
{
    let (private_key, public_key) = palladin_crypto_primitives::x25519::generate()
        .map_err(|_| CryptoError::RandomGenerationFailed)?;
    let handle = crate::key_handle::SecretKey::new(
        crate::key_handle::KeyKind::AccountPrivateKey,
        Zeroizing::new(private_key.to_vec()),
    )
    .map_err(|_| CryptoError::InvalidLength)?;
    Ok((public_key, handle))
}

/// Wraps a 32-byte account private key under the MK or RK with a fresh nonce.
pub fn seal_account_private_key(
    private_key: &[u8],
    wrapping_key: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let nonce = rng::array::<NONCE_BYTES>().map_err(|_| CryptoError::RandomGenerationFailed)?;
    seal_with(private_key, wrapping_key, &nonce)
}

/// `seal_account_private_key` with an explicit nonce, only to reproduce shared vectors.
#[cfg(feature = "test-vectors")]
pub fn seal_account_private_key_with_nonce(
    private_key: &[u8],
    wrapping_key: &[u8],
    nonce: &[u8; NONCE_BYTES],
) -> Result<Vec<u8>, CryptoError> {
    seal_with(private_key, wrapping_key, nonce)
}

fn seal_with(
    private_key: &[u8],
    wrapping_key: &[u8],
    nonce: &[u8; NONCE_BYTES],
) -> Result<Vec<u8>, CryptoError> {
    if private_key.len() != PRIVATE_KEY_BYTES || wrapping_key.len() != KEY_BYTES {
        return Err(CryptoError::InvalidLength);
    }
    let ciphertext = secretbox::seal(wrapping_key, nonce, private_key)
        .map_err(|_| CryptoError::InvalidLength)?;
    let mut sealed = Vec::with_capacity(SEALED_BYTES);
    sealed.extend_from_slice(nonce);
    sealed.extend_from_slice(&ciphertext);
    Ok(sealed)
}

/// Opens the wrapper with the MK or RK; anything but a 72-byte wrapper of a 32-byte key fails.
pub fn open_account_private_key(
    sealed: &[u8],
    wrapping_key: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if sealed.len() != SEALED_BYTES || wrapping_key.len() != KEY_BYTES {
        return Err(CryptoError::InvalidLength);
    }
    let (nonce, ciphertext) = sealed.split_at(NONCE_BYTES);
    secretbox::open(wrapping_key, nonce, ciphertext)
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::AuthenticationFailed)
}

#[cfg(test)]
mod tests {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use serde_json::Value;

    use super::*;

    fn bytes(value: &Value) -> Vec<u8> {
        URL_SAFE_NO_PAD.decode(value.as_str().unwrap()).unwrap()
    }

    #[test]
    fn libsodium_vectors_open_and_negatives_fail() {
        let document: Value = serde_json::from_str(include_str!(
            "../../../../vectors/local/account-private-key-v1/vectors.json"
        ))
        .unwrap();
        for case in document["positive"].as_array().unwrap() {
            let opened =
                open_account_private_key(&bytes(&case["sealed"]), &bytes(&case["wrappingKey"]))
                    .unwrap();
            assert_eq!(opened.as_slice(), bytes(&case["privateKey"]).as_slice());
            #[cfg(feature = "test-vectors")]
            {
                let nonce: [u8; NONCE_BYTES] = bytes(&case["nonce"]).try_into().unwrap();
                assert_eq!(
                    seal_account_private_key_with_nonce(
                        &bytes(&case["privateKey"]),
                        &bytes(&case["wrappingKey"]),
                        &nonce
                    )
                    .unwrap(),
                    bytes(&case["sealed"])
                );
            }
        }
        for case in document["negative"].as_array().unwrap() {
            let error =
                open_account_private_key(&bytes(&case["sealed"]), &bytes(&case["wrappingKey"]))
                    .unwrap_err();
            let expected = match case["expectedError"].as_str().unwrap() {
                "authentication" => CryptoError::AuthenticationFailed,
                _ => CryptoError::InvalidLength,
            };
            assert_eq!(error, expected, "{}", case["name"]);
        }
    }

    #[test]
    fn a_fresh_wrapper_round_trips_and_rejects_other_lengths() {
        let sealed = seal_account_private_key(&[7; 32], &[1; 32]).unwrap();
        assert_eq!(sealed.len(), SEALED_BYTES);
        assert_eq!(
            open_account_private_key(&sealed, &[1; 32])
                .unwrap()
                .as_slice(),
            &[7; 32]
        );
        assert_eq!(
            seal_account_private_key(&[7; 31], &[1; 32]).unwrap_err(),
            CryptoError::InvalidLength
        );
        assert_eq!(
            seal_account_private_key(&[7; 32], &[1; 16]).unwrap_err(),
            CryptoError::InvalidLength
        );
    }
}
