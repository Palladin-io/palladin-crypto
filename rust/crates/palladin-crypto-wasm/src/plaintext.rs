//! The canonical Vault plaintext contract (`currentVaultPlaintext` in TypeScript).

use palladin_crypto::vault_plaintext::{self as plaintext, PlaintextError, VaultJson};
use serde_json::Value;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::error;
use crate::protocol::json;

pub(crate) fn plaintext_error(error_value: PlaintextError) -> JsError {
    error(error_value.js_kind(), error_value)
}

/// Rejects JSON transport text carrying a lone UTF-16 surrogate escape with the same error the
/// plaintext parser raises, so a producer fails before anything is sealed.
#[wasm_bindgen(js_name = checkTransportText)]
pub fn check_transport_text(json_text: &str) -> Result<(), JsError> {
    plaintext::reject_unpaired_surrogates(json_text).map_err(plaintext_error)
}

fn to_json(value: &VaultJson) -> String {
    value.as_value().to_string()
}

/// Canonical bytes of one plaintext kind after validating it for writing.
#[wasm_bindgen(js_name = plaintextEncode)]
pub fn plaintext_encode(kind: &str, value_json: &str) -> Result<Vec<u8>, JsError> {
    let value = Zeroizing::new(value_json.to_owned());
    let value = json(&value);
    let encoded = match kind {
        "memberVaultMetadata" => plaintext::encode_member_vault_metadata(&value),
        "memberIndex" => plaintext::encode_member_index(&value),
        "memberSecret" => plaintext::encode_member_secret(&value),
        "agentDiscovery" => plaintext::encode_agent_discovery(&value),
        "grantPayload" => plaintext::encode_grant_payload(&value),
        "grantPayloadV2" => plaintext::encode_grant_payload_v2(&value),
        "grantPayloadV3" => plaintext::encode_grant_payload_v3(&value),
        "grantPayloadV5" => plaintext::encode_grant_payload_v5(&value),
        "scriptReferencePayload" => plaintext::encode_script_reference_payload(&value),
        _ => return Err(error("TypeError", "Unknown Vault plaintext kind")),
    };
    encoded.map(|bytes| bytes.to_vec()).map_err(plaintext_error)
}

/// The validated, normalized value as JSON text.
#[wasm_bindgen(js_name = plaintextParse)]
pub fn plaintext_parse(kind: &str, bytes: &[u8]) -> Result<String, JsError> {
    let parsed = match kind {
        "memberVaultMetadata" => plaintext::parse_member_vault_metadata(bytes),
        "memberIndex" => plaintext::parse_member_index(bytes),
        "memberSecret" => plaintext::parse_member_secret(bytes),
        "agentDiscovery" => plaintext::parse_agent_discovery(bytes),
        "grantPayload" => plaintext::parse_grant_payload(bytes),
        "grantPayloadV2" => plaintext::parse_grant_payload_v2(bytes),
        "grantPayloadV3" => plaintext::parse_grant_payload_v3(bytes),
        "grantPayloadV5" => plaintext::parse_grant_payload_v5(bytes),
        "scriptReferencePayload" => plaintext::parse_script_reference_payload(bytes),
        _ => return Err(error("TypeError", "Unknown Vault plaintext kind")),
    };
    parsed.map(|value| to_json(&value)).map_err(plaintext_error)
}

/// Projections of a MemberSecret object. `null` means "no projection" (non-discoverable).
#[wasm_bindgen(js_name = plaintextProject)]
pub fn plaintext_project(
    kind: &str,
    secret_json: &str,
    field_ids_json: &str,
    now_ms: f64,
) -> Result<String, JsError> {
    let secret_text = Zeroizing::new(secret_json.to_owned());
    let secret = plaintext::checked_member_secret(&json(&secret_text)).map_err(plaintext_error)?;
    let field_ids: Vec<String> = serde_json::from_str(field_ids_json).unwrap_or_default();
    let projected =
        match kind {
            "memberIndex" => plaintext::project_member_index(&secret).map(|value| to_json(&value)),
            "agentDiscovery" => plaintext::project_agent_discovery(&secret)
                .map(|value| value.map_or_else(|| "null".to_owned(), |value| to_json(&value))),
            "grantPayload" => plaintext::project_grant_payload(&secret, &field_ids, now_ms)
                .map(|value| to_json(&value)),
            "grantPayloadV2" => plaintext::project_grant_payload_v2(&secret, &field_ids)
                .map(|value| to_json(&value)),
            "grantPayloadV3" => plaintext::project_grant_payload_v3(&secret, &field_ids)
                .map(|value| to_json(&value)),
            "grantPayloadV5" => plaintext::project_grant_payload_v5(&secret, &field_ids)
                .map(|value| to_json(&value)),
            "scriptReferencePayload" => {
                plaintext::project_script_reference_payload(&secret, &field_ids, now_ms)
                    .map(|value| to_json(&value))
            }
            "grantableFieldIds" => {
                Ok(Value::from(plaintext::list_grantable_field_ids(&secret)).to_string())
            }
            _ => return Err(error("TypeError", "Unknown Vault plaintext projection")),
        };
    projected.map_err(plaintext_error)
}

#[wasm_bindgen(js_name = plaintextHelper)]
pub fn plaintext_helper(name: &str, args_json: &str) -> Result<String, JsError> {
    let args = json(args_json);
    let result = match name {
        "grantPayloadPolicyFieldId" => Value::from(plaintext::grant_payload_policy_field_id(
            args[0].as_str().unwrap_or_default(),
            args[1].as_str().unwrap_or_default(),
        )),
        "memberIndexSearchValues" => Value::from(plaintext::member_index_search_values(&args[0])),
        "presentationIconReference" => {
            plaintext::presentation_icon_reference(&args[0]).map_or(Value::Null, Value::from)
        }
        "parsePublicAssetIconReference" => args[0]
            .as_str()
            .and_then(plaintext::parse_public_asset_icon_reference)
            .unwrap_or(Value::Null),
        _ => return Err(error("TypeError", "Unknown Vault plaintext helper")),
    };
    Ok(result.to_string())
}

/// WHATWG URL host of a credential URL or bare host, or `undefined`.
#[wasm_bindgen(js_name = credentialHost)]
#[must_use]
pub fn credential_host(url_or_host: &str) -> Option<String> {
    plaintext::credential_host(url_or_host)
}

#[wasm_bindgen(js_name = signInMethodValueIsValid)]
#[must_use]
pub fn sign_in_method_value_is_valid(value_json: &str) -> bool {
    plaintext::is_sign_in_method_value(&json(value_json))
}

#[wasm_bindgen(js_name = signInMethodIdIsValid)]
#[must_use]
pub fn sign_in_method_id_is_valid(id: &str) -> bool {
    plaintext::is_sign_in_method_id(id)
}

#[wasm_bindgen(js_name = signInAllowedAccess)]
#[must_use]
pub fn sign_in_allowed_access(entry_type: &str, field_json: &str) -> Vec<String> {
    plaintext::sign_in_allowed_access(entry_type, &json(field_json))
        .iter()
        .map(|mode| (*mode).to_owned())
        .collect()
}

/// `[fieldId, canonicalValue]`, or empty when nothing is discoverable.
#[wasm_bindgen(js_name = signInDiscoveryField)]
#[must_use]
pub fn sign_in_discovery_field(
    entry_type: &str,
    custom_fields_json: &str,
    access_json: &str,
) -> Vec<String> {
    let fields = json(custom_fields_json);
    let access = json(access_json);
    match (fields.as_array(), access.as_object()) {
        (Some(fields), Some(access)) => {
            plaintext::sign_in_discovery_field(entry_type, fields, access)
                .map(|(id, value)| vec![id.to_owned(), value])
                .unwrap_or_default()
        }
        _ => Vec::new(),
    }
}

#[wasm_bindgen(js_name = canonicalSignInDiscovery)]
#[must_use]
pub fn canonical_sign_in_discovery(value_json: &str) -> Option<String> {
    plaintext::canonical_sign_in_discovery(&json(value_json))
}

#[wasm_bindgen(js_name = parseScriptExecutionMetadata)]
#[must_use]
pub fn parse_script_execution_metadata(value_json: &str) -> Option<String> {
    plaintext::parse_script_execution_metadata(&json(value_json)).map(|value| value.to_string())
}
