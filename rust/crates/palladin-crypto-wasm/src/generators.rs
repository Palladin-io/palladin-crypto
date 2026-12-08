use palladin_crypto::generators::{self, PassphraseError};
use palladin_crypto::totp;
use wasm_bindgen::prelude::*;

use crate::error;

#[wasm_bindgen(js_name = base32Decode)]
pub fn base32_decode(input: &str) -> Result<Vec<u8>, JsError> {
    totp::base32_decode(input)
        .map(|bytes| bytes.to_vec())
        .map_err(|_| {
            error(
                "Error",
                if input.chars().any(|c| c != '=' && !c.is_whitespace()) {
                    "Invalid base32 secret"
                } else {
                    "Empty base32 secret"
                },
            )
        })
}

/// `{code, expiresIn, period}` as JSON.
#[wasm_bindgen(js_name = generateTotp)]
pub fn generate_totp(
    secret: &str,
    algorithm: &str,
    digits: f64,
    period: f64,
    now_ms: f64,
) -> Result<String, JsError> {
    let code = totp::generate_js(secret, algorithm, digits, period, now_ms)
        .map_err(|_| error("Error", "Invalid base32 secret"))?;
    let json = serde_json::json!({ "code": code.code.as_str(), "expiresIn": code.expires_in, "period": code.period });
    Ok(json.to_string())
}

#[wasm_bindgen(js_name = generatePassword)]
pub fn generate_password(length: f64, digits: bool, symbols: bool) -> Result<String, JsError> {
    generators::generate_password(length, digits, symbols)
        .map(|password| password.to_string())
        .map_err(|error_value| error("Error", error_value))
}

#[wasm_bindgen(js_name = generatePassphrase)]
pub fn generate_passphrase(
    words: f64,
    separator: &str,
    capitalize: bool,
    include_number: bool,
) -> Result<String, JsError> {
    generators::generate_passphrase(words, separator, capitalize, include_number)
        .map(|phrase| phrase.to_string())
        .map_err(|error_value| match error_value {
            PassphraseError::UnsupportedSeparator | PassphraseError::RandomRange => {
                error("RangeError", error_value)
            }
            PassphraseError::Crypto(_) => error("Error", error_value),
        })
}
