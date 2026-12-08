//! Vault protocol 2 envelopes and the canonical Entry envelope set.

use palladin_crypto::canonical_aad::JsError as CoreError;
use palladin_crypto::{vault_entry, vault_plaintext};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::error;
use crate::protocol::json;

fn core_error(error_value: CoreError) -> JsError {
    error(error_value.kind, error_value.message)
}

fn optional(extension_json: Option<String>) -> Option<serde_json::Value> {
    extension_json.map(|text| json(&text))
}

#[wasm_bindgen(js_name = deriveVaultSubkey)]
pub fn derive_vault_subkey(root: &[u8], context_json: &str) -> Result<Vec<u8>, JsError> {
    vault_entry::derive_vault_subkey(root, &json(context_json))
        .map(|key| key.to_vec())
        .map_err(core_error)
}

#[wasm_bindgen(js_name = sealVaultEnvelope)]
pub fn seal_vault_envelope(
    contract_json: &str,
    plaintext: &[u8],
    key: &[u8],
    extension_json: Option<String>,
) -> Result<String, JsError> {
    vault_entry::seal_vault_envelope(
        &json(contract_json),
        plaintext,
        key,
        optional(extension_json).as_ref(),
    )
    .map(|envelope| envelope.to_string())
    .map_err(core_error)
}

#[wasm_bindgen(js_name = openVaultEnvelope)]
pub fn open_vault_envelope(
    envelope_json: &str,
    key: &[u8],
    extension_json: Option<String>,
) -> Result<Vec<u8>, JsError> {
    vault_entry::open_vault_envelope(&json(envelope_json), key, optional(extension_json).as_ref())
        .map(|plaintext| plaintext.to_vec())
        .map_err(core_error)
}

#[wasm_bindgen(js_name = sealCurrentCanonicalEntry)]
pub fn seal_current_canonical_entry(
    coordinates_json: &str,
    secret_json: &str,
    vault_key: &[u8],
    vault_discovery_key: &[u8],
    operation_json: &str,
) -> Result<String, JsError> {
    let secret_text = Zeroizing::new(secret_json.to_owned());
    let secret =
        vault_plaintext::checked_member_secret(&json(&secret_text)).map_err(|error_value| {
            error(
                if matches!(error_value, vault_plaintext::PlaintextError::Schema) {
                    "PlaintextSchemaError"
                } else {
                    "Error"
                },
                error_value,
            )
        })?;
    vault_entry::seal_current_canonical_entry(
        &json(coordinates_json),
        &secret,
        vault_key,
        vault_discovery_key,
        &json(operation_json),
    )
    .map(|envelopes| envelopes.to_string())
    .map_err(core_error)
}

#[wasm_bindgen(js_name = openCurrentMemberSecret)]
pub fn open_current_member_secret(
    entry_key_json: &str,
    envelope_json: &str,
    vault_key: &[u8],
    expected_json: &str,
) -> Result<String, JsError> {
    vault_entry::open_current_member_secret(
        &json(entry_key_json),
        &json(envelope_json),
        vault_key,
        &json(expected_json),
    )
    .map(|secret| secret.as_value().to_string())
    .map_err(core_error)
}

#[wasm_bindgen(js_name = buildGrantEnvelope)]
pub fn build_grant_envelope(
    input_json: &str,
    secret_json: &str,
    version: u8,
    now_ms: f64,
) -> Result<String, JsError> {
    let secret_text = Zeroizing::new(secret_json.to_owned());
    let secret =
        vault_plaintext::checked_member_secret(&json(&secret_text)).map_err(|error_value| {
            error(
                if matches!(error_value, vault_plaintext::PlaintextError::Schema) {
                    "PlaintextSchemaError"
                } else {
                    "Error"
                },
                error_value,
            )
        })?;
    palladin_crypto::grant_producer::build_grant_envelope(
        &json(input_json),
        &secret,
        version,
        now_ms,
    )
    .map(|envelope| envelope.to_string())
    .map_err(core_error)
}
