//! Passkeys (WebAuthn registration, assertion and key import). Origin and rpId authorization is the
//! caller's duty; see `palladin_crypto::passkey`.

use palladin_crypto::encoding::to_base64_url;
use palladin_crypto::passkey::{self, PasskeyError};
use palladin_crypto::vault_plaintext::checked_member_secret;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::error;
use crate::plaintext::plaintext_error;
use crate::protocol::json;

pub(crate) fn passkey_error(code: PasskeyError) -> JsError {
    error("PasskeyError", code)
}

#[wasm_bindgen(js_name = passkeySelectAlgorithm)]
pub fn passkey_select_algorithm(algorithms_json: &str) -> Result<i32, JsError> {
    passkey::select_algorithm(&json(algorithms_json))
        .map(|algorithm| algorithm.cose() as i32)
        .map_err(passkey_error)
}

#[wasm_bindgen(js_name = passkeyCreate)]
pub fn passkey_create(input_json: &str) -> Result<String, JsError> {
    passkey::create_credential(&json(input_json))
        .map(|created| created.as_value().to_string())
        .map_err(passkey_error)
}

#[wasm_bindgen(js_name = passkeySign)]
pub fn passkey_sign(
    secret_json: &str,
    expected_rp_id: &str,
    client_data_hash: &[u8],
) -> Result<String, JsError> {
    let secret_text = Zeroizing::new(secret_json.to_owned());
    let secret = checked_member_secret(&json(&secret_text)).map_err(plaintext_error)?;
    passkey::sign_assertion(&secret, expected_rp_id, client_data_hash)
        .map(|assertion| assertion.to_string())
        .map_err(passkey_error)
}

/// `[algorithm, privateKey]`: the COSE identifier and the canonical PKCS#8 key as base64url.
#[wasm_bindgen(js_name = passkeyNormalizePrivateKey)]
pub fn passkey_normalize_private_key(pkcs8: &[u8]) -> Result<Vec<String>, JsError> {
    passkey::normalize_private_key(pkcs8)
        .map(|(algorithm, key)| vec![algorithm.cose().to_string(), to_base64_url(&key)])
        .map_err(passkey_error)
}
