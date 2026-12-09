use palladin_crypto::account_kdf::{self, IdentityOutputs, SecretKeyError};
use wasm_bindgen::prelude::*;

use crate::error;
use crate::handle::SecretKeyHandle;
use palladin_crypto::key_handle::{KeyHandleError, KeyKind};

/// `[authCredential(32) || masterKey(32)]`.
fn outputs(value: IdentityOutputs) -> Vec<u8> {
    [
        value.auth_credential.as_slice(),
        value.master_key.as_slice(),
    ]
    .concat()
}

fn secret_key_error(error_value: SecretKeyError) -> JsError {
    error("SecretKeyError", error_value.code())
}

#[wasm_bindgen(js_name = identityV1OutputsFromRoot)]
pub fn identity_v1_outputs_from_root(
    root: &[u8],
    account_id: &str,
    salt: &[u8],
) -> Result<Vec<u8>, JsError> {
    account_kdf::derive_v1_outputs_from_root(root, account_id, salt)
        .map(outputs)
        .map_err(|_| error("TypeError", "Identity account ID must be an RFC 4122 UUID"))
}

#[wasm_bindgen(js_name = identityV2Prehash)]
pub fn identity_v2_prehash(password: &[u8], account_secret: &[u8]) -> Result<Vec<u8>, JsError> {
    account_kdf::account_secret_password_prehash(password, account_secret)
        .map(|prehash| prehash.to_vec())
        .map_err(|error_value| error("Error", error_value))
}

#[wasm_bindgen(js_name = identityV2OutputsFromRoot)]
pub fn identity_v2_outputs_from_root(
    root: &[u8],
    account_id: &str,
    salt: &[u8],
) -> Result<Vec<u8>, JsError> {
    account_kdf::derive_v2_outputs_from_root(root, account_id, salt)
        .map(outputs)
        .map_err(|_| error("Error", "UUID must be canonical lowercase RFC 4122 text"))
}

#[wasm_bindgen(js_name = formatSecretKey)]
pub fn format_secret_key(account_id: &str, account_secret: &[u8]) -> Result<String, JsError> {
    account_kdf::format_secret_key(account_id, account_secret)
        .map(|display| display.to_string())
        .map_err(secret_key_error)
}

#[wasm_bindgen(js_name = parseSecretKey)]
pub fn parse_secret_key(account_id: &str, display: &str) -> Result<Vec<u8>, JsError> {
    account_kdf::parse_secret_key(account_id, display)
        .map(|secret| secret.to_vec())
        .map_err(secret_key_error)
}

#[wasm_bindgen(js_name = encodeEmergencyKitQr)]
pub fn encode_emergency_kit_qr(account_id: &str, account_secret: &[u8]) -> Result<String, JsError> {
    account_kdf::encode_emergency_kit_qr(account_id, account_secret)
        .map(|kit| kit.to_string())
        .map_err(secret_key_error)
}

#[wasm_bindgen(js_name = parseEmergencyKitQr)]
pub fn parse_emergency_kit_qr(account_id: &str, payload: &str) -> Result<Vec<u8>, JsError> {
    account_kdf::parse_emergency_kit_qr(account_id, payload)
        .map(|secret| secret.to_vec())
        .map_err(secret_key_error)
}

#[wasm_bindgen(js_name = encodeCrockfordBits)]
#[must_use]
pub fn encode_crockford_bits(bytes: &[u8], bit_length: usize) -> String {
    account_kdf::encode_crockford_bits(bytes, bit_length)
}

/// A new account X25519 key pair (registration).
#[wasm_bindgen(js_name = generateAccountKeyPair)]
pub fn generate_account_key_pair() -> Result<crate::handle::KeyPairHandle, JsError> {
    let (public_key, private_key) =
        palladin_crypto::account_private_key::generate_account_key_pair()
            .map_err(|_| error("Error", "randomness unavailable"))?;
    Ok(crate::handle::KeyPairHandle::new(
        public_key.to_vec(),
        SecretKeyHandle::from_key(private_key),
    ))
}

const WRAPPING_KINDS: [KeyKind; 2] = [KeyKind::MasterKey, KeyKind::RecoveryKey];

/// `nonce || secretbox` of the 32-byte account private key under the MK or RK.
#[wasm_bindgen(js_name = sealAccountPrivateKey)]
pub fn seal_account_private_key(
    private_key: &SecretKeyHandle,
    wrapping_key: &SecretKeyHandle,
) -> Result<Vec<u8>, JsError> {
    palladin_crypto::account_private_key::seal_account_private_key(
        private_key.bytes(&[KeyKind::AccountPrivateKey])?,
        wrapping_key.bytes(&WRAPPING_KINDS)?,
    )
    .map_err(|_| {
        error(
            "RangeError",
            "Account private key and wrapping key must be 32 bytes",
        )
    })
}

#[wasm_bindgen(js_name = openAccountPrivateKey)]
pub fn open_account_private_key(
    sealed: &[u8],
    wrapping_key: &SecretKeyHandle,
) -> Result<SecretKeyHandle, JsError> {
    use palladin_crypto::CryptoError;
    let key = palladin_crypto::account_private_key::open_account_private_key(
        sealed,
        wrapping_key.bytes(&WRAPPING_KINDS)?,
    )
    .map_err(|error_value| match error_value {
        CryptoError::InvalidLength => {
            error("RangeError", "Invalid account private key wrapper length")
        }
        _ => error("Error", "ciphertext cannot be decrypted using that key"),
    })?;
    SecretKeyHandle::wrap(KeyKind::AccountPrivateKey, key)
}

/// The Identity KDF outputs: the auth credential for the server and the Master Key handle,
/// taken once.
#[wasm_bindgen]
pub struct IdentityKeys {
    auth_credential: Vec<u8>,
    master_key: Option<SecretKeyHandle>,
}

#[wasm_bindgen]
impl IdentityKeys {
    #[wasm_bindgen(getter, js_name = authCredential)]
    #[must_use]
    pub fn auth_credential(&self) -> Vec<u8> {
        self.auth_credential.clone()
    }

    #[wasm_bindgen(js_name = takeMasterKey)]
    pub fn take_master_key(&mut self) -> Result<SecretKeyHandle, JsError> {
        self.master_key
            .take()
            .ok_or_else(|| crate::handle::handle_error(KeyHandleError::WrongKind))
    }
}

impl Drop for IdentityKeys {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.auth_credential);
    }
}

fn identity_keys(outputs: account_kdf::IdentityOutputs) -> Result<IdentityKeys, JsError> {
    Ok(IdentityKeys {
        auth_credential: outputs.auth_credential.to_vec(),
        master_key: Some(SecretKeyHandle::wrap(
            KeyKind::MasterKey,
            outputs.master_key,
        )?),
    })
}

/// Argon2id and the v1 output derivation in one call, so the account root never leaves Rust.
#[wasm_bindgen(js_name = deriveIdentityV1Keys)]
pub fn derive_identity_v1_keys(
    password: &str,
    account_id: &str,
    salt: &[u8],
) -> Result<IdentityKeys, JsError> {
    account_kdf::derive_v1(password, account_id, salt)
        .map_err(|_| error("TypeError", "Invalid Identity KDF input"))
        .and_then(identity_keys)
}

/// The password prehash, Argon2id and the v2 output derivation in one call.
#[wasm_bindgen(js_name = deriveIdentityV2Keys)]
pub fn derive_identity_v2_keys(
    password: &str,
    account_secret: &[u8],
    account_id: &str,
    salt: &[u8],
) -> Result<IdentityKeys, JsError> {
    account_kdf::derive_v2(password, account_secret, account_id, salt)
        .map_err(|_| error("TypeError", "Invalid Identity KDF input"))
        .and_then(identity_keys)
}

/// The Recovery Key from the recovery phrase (UTF-8, as entered) and its salt, as a handle.
#[wasm_bindgen(js_name = deriveRecoveryKey)]
pub fn derive_recovery_key(phrase: &str, salt: &[u8]) -> Result<SecretKeyHandle, JsError> {
    account_kdf::derive_recovery_key(phrase, salt)
        .map(SecretKeyHandle::from_key)
        .map_err(|_| error("RangeError", "Invalid recovery phrase or salt"))
}
