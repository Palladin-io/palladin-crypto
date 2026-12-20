//! The canonical Vault plaintext contract: one validating parser, encoder and projector for
//! every client. Values cross as JSON text.

use flutter_rust_bridge::frb;
use palladin_crypto::vault_plaintext::{self as plaintext, PlaintextError, VaultJson};
use serde_json::Value;
use zeroize::Zeroizing;

use super::error::{CryptoResult, PalladinCryptoException};

pub(super) fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or(Value::Null)
}

pub(super) fn plaintext_error(error_value: PlaintextError) -> PalladinCryptoException {
    let kind = match &error_value {
        PlaintextError::Schema => "PlaintextSchemaError",
        PlaintextError::InvalidJson | PlaintextError::DuplicateProperty(_) => "SyntaxError",
        PlaintextError::InvalidUtf8
        | PlaintextError::NonCanonicalNumber
        | PlaintextError::UnsupportedCanonical => "TypeError",
        _ => "Error",
    };
    PalladinCryptoException::new(kind, error_value)
}

fn to_json(value: &VaultJson) -> String {
    value.as_value().to_string()
}

/// Canonical bytes of one plaintext kind after validating it for writing.
#[frb(sync)]
pub fn plaintext_encode(kind: String, value_json: String) -> CryptoResult<Vec<u8>> {
    let value_json = Zeroizing::new(value_json);
    let value = json(&value_json);
    let encoded = match kind.as_str() {
        "memberVaultMetadata" => plaintext::encode_member_vault_metadata(&value),
        "memberIndex" => plaintext::encode_member_index(&value),
        "memberSecret" => plaintext::encode_member_secret(&value),
        "agentDiscovery" => plaintext::encode_agent_discovery(&value),
        "grantPayload" => plaintext::encode_grant_payload(&value),
        "grantPayloadV2" => plaintext::encode_grant_payload_v2(&value),
        "grantPayloadV3" => plaintext::encode_grant_payload_v3(&value),
        "grantPayloadV5" => plaintext::encode_grant_payload_v5(&value),
        "scriptReferencePayload" => plaintext::encode_script_reference_payload(&value),
        _ => {
            return Err(PalladinCryptoException::new(
                "TypeError",
                "Unknown Vault plaintext kind",
            ));
        }
    };
    encoded.map(|bytes| bytes.to_vec()).map_err(plaintext_error)
}

/// The validated, normalized value of opened plaintext bytes, as JSON text.
#[frb(sync)]
pub fn plaintext_parse(kind: String, bytes: Vec<u8>) -> CryptoResult<String> {
    let bytes = Zeroizing::new(bytes);
    let parsed = match kind.as_str() {
        "memberVaultMetadata" => plaintext::parse_member_vault_metadata(&bytes),
        "memberIndex" => plaintext::parse_member_index(&bytes),
        "memberSecret" => plaintext::parse_member_secret(&bytes),
        "agentDiscovery" => plaintext::parse_agent_discovery(&bytes),
        "grantPayload" => plaintext::parse_grant_payload(&bytes),
        "grantPayloadV2" => plaintext::parse_grant_payload_v2(&bytes),
        "grantPayloadV3" => plaintext::parse_grant_payload_v3(&bytes),
        "grantPayloadV5" => plaintext::parse_grant_payload_v5(&bytes),
        _ => {
            return Err(PalladinCryptoException::new(
                "TypeError",
                "Unknown Vault plaintext kind",
            ));
        }
    };
    parsed.map(|value| to_json(&value)).map_err(plaintext_error)
}

/// Projections of a MemberSecret; `null` means no projection (non-discoverable).
#[frb(sync)]
pub fn plaintext_project(
    kind: String,
    secret_json: String,
    field_ids: Vec<String>,
    now_ms: f64,
) -> CryptoResult<String> {
    let secret_json = Zeroizing::new(secret_json);
    let secret = plaintext::checked_member_secret(&json(&secret_json)).map_err(plaintext_error)?;
    let projected =
        match kind.as_str() {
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
            _ => {
                return Err(PalladinCryptoException::new(
                    "TypeError",
                    "Unknown Vault plaintext projection",
                ));
            }
        };
    projected.map_err(plaintext_error)
}

/// The WHATWG host of a credential URL or bare host (`https://` assumed), for matching only.
#[frb(sync)]
pub fn credential_host(url_or_host: String) -> Option<String> {
    plaintext::credential_host(&url_or_host)
}

#[frb(sync)]
pub fn same_credential_host(left: String, right: String) -> bool {
    plaintext::same_credential_host(&left, &right)
}

/// One grant envelope (Vault protocol 2, purpose 10) for the Agent's published encryption key:
/// the core projects the approved fields of `secret_json` to GrantPayload `version`, seals it
/// under a fresh grant DEK and wraps that DEK; the DEK never crosses into Dart.
#[frb(sync)]
pub fn build_grant_envelope(
    input_json: String,
    secret_json: String,
    version: u8,
    now_ms: f64,
) -> CryptoResult<String> {
    let secret_json = Zeroizing::new(secret_json);
    let secret = plaintext::checked_member_secret(&json(&secret_json)).map_err(plaintext_error)?;
    palladin_crypto::grant_producer::build_grant_envelope(
        &json(&input_json),
        &secret,
        version,
        now_ms,
    )
    .map(|envelope| envelope.to_string())
    .map_err(|error_value| PalladinCryptoException::new(error_value.kind, error_value.message))
}
