use palladin_crypto::account_kdf::{self, IdentityOutputs, SecretKeyError};
use wasm_bindgen::prelude::*;

use crate::error;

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
