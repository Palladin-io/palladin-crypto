//! script-execution v1 producer, opener and parameter helpers.

use palladin_crypto::canonical_aad::JsError as CoreError;
use palladin_crypto::script_execution_producer::{self as producer, ReferenceInput, SealInput};
use serde_json::Value;
#[cfg(feature = "test-vectors")]
use serde_json::json;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::entry::core_error;
use crate::error;
use crate::handle::SecretKeyHandle;
use crate::protocol::json;
use palladin_crypto::key_handle::KeyKind;

fn text(value: &Value) -> String {
    value.to_string()
}

#[wasm_bindgen(js_name = scriptNormalizeMetadata)]
pub fn script_normalize_metadata(
    value_json: &str,
    legacy_description: Option<String>,
) -> Result<String, JsError> {
    let metadata = producer::normalize_metadata(&json(value_json), legacy_description.as_deref())
        .map_err(core_error)?;
    serde_json::to_string(&metadata)
        .map_err(|_| error("TypeError", "Invalid Script execution metadata"))
}

#[wasm_bindgen(js_name = scriptBuildManifest)]
pub fn script_build_manifest(input_json: &str, canonical: bool) -> Result<String, JsError> {
    producer::build_manifest(&json(input_json), canonical)
        .map(|value| text(&value))
        .map_err(core_error)
}

#[wasm_bindgen(js_name = scriptNormalizeManifest)]
pub fn script_normalize_manifest(manifest_json: &str) -> Result<String, JsError> {
    let manifest = producer::normalize_manifest(&json(manifest_json)).map_err(core_error)?;
    serde_json::to_string(&manifest)
        .map_err(|_| error("TypeError", "Invalid Script execution manifest"))
}

#[wasm_bindgen(js_name = scriptEncodeManifest)]
pub fn script_encode_manifest(manifest_json: &str) -> Result<Vec<u8>, JsError> {
    producer::encode_manifest(&json(manifest_json))
        .map(|bytes| bytes.to_vec())
        .map_err(core_error)
}

#[wasm_bindgen(js_name = scriptParseManifest)]
pub fn script_parse_manifest(bytes: &[u8]) -> Result<String, JsError> {
    producer::parse_manifest(bytes)
        .map(|value| text(&value))
        .map_err(core_error)
}

#[wasm_bindgen(js_name = scriptManifestDigest)]
pub fn script_manifest_digest(manifest_json: &str) -> Result<String, JsError> {
    producer::manifest_digest(&json(manifest_json)).map_err(core_error)
}

#[wasm_bindgen(js_name = scriptDiscovery)]
pub fn script_discovery(manifest_json: &str) -> Result<String, JsError> {
    producer::discovery(&json(manifest_json))
        .map(|value| text(&value))
        .map_err(core_error)
}

#[wasm_bindgen(js_name = scriptValidateParameters)]
pub fn script_validate_parameters(
    definitions_json: &str,
    values_json: &str,
) -> Result<String, JsError> {
    producer::validate_parameters(&json(definitions_json), &json(values_json))
        .map(|value| text(&value))
        .map_err(core_error)
}

#[wasm_bindgen(js_name = scriptBuildBinding)]
pub fn script_build_binding(
    manifest_json: &str,
    authorization_json: &str,
) -> Result<String, JsError> {
    producer::build_binding(&json(manifest_json), &json(authorization_json))
        .map(|value| text(&value))
        .map_err(core_error)
}

#[wasm_bindgen(js_name = scriptAssertPackage)]
pub fn script_assert_package(
    binding_json: &str,
    manifest_json: &str,
    scopes_json: &str,
) -> Result<(), JsError> {
    producer::assert_package(
        &json(binding_json),
        &json(manifest_json),
        &json(scopes_json),
    )
    .map_err(core_error)
}

#[wasm_bindgen(js_name = scriptRefreshBinding)]
pub fn script_refresh_binding(previous_json: &str, manifest_json: &str) -> Result<String, JsError> {
    producer::refresh_binding(&json(previous_json), &json(manifest_json))
        .map(|value| text(&value))
        .map_err(core_error)
}

#[wasm_bindgen(js_name = isAllowedScriptReferenceEnvName)]
#[must_use]
pub fn is_allowed_script_reference_env_name(value: &str) -> bool {
    producer::is_allowed_reference_env_name(value)
}

/// `entries` carries `[{entryId, entryRevision, length}]`; the MemberSecrets are concatenated
/// in that order in `secrets`, so plaintext never passes through a JavaScript string.
fn reference_inputs(entries: &Value, secrets: &[u8]) -> Result<Vec<ReferenceInput>, CoreError> {
    let invalid = || CoreError {
        kind: "RangeError",
        message: "Encoded referenced MemberSecret is invalid".into(),
    };
    let mut offset = 0_usize;
    let mut inputs = Vec::new();
    for entry in entries.as_array().into_iter().flatten() {
        let length = entry["length"]
            .as_u64()
            .and_then(|length| usize::try_from(length).ok())
            .ok_or_else(invalid)?;
        let end = offset
            .checked_add(length)
            .filter(|end| *end <= secrets.len())
            .ok_or_else(invalid)?;
        inputs.push(ReferenceInput {
            entry_id: entry["entryId"].as_str().unwrap_or_default().to_owned(),
            entry_revision: entry["entryRevision"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            encoded_member_secret: Zeroizing::new(secrets[offset..end].to_vec()),
        });
        offset = end;
    }
    if offset != secrets.len() {
        return Err(invalid());
    }
    Ok(inputs)
}

fn seal_input<'a>(
    input: &'a Value,
    recipient_public_key: &'a [u8],
    vault_signing_private_key: &'a [u8],
    entries: Vec<ReferenceInput>,
) -> SealInput<'a> {
    let u32_of = |field: &str| {
        input[field]
            .as_u64()
            .and_then(|value| u32::try_from(value).ok())
            .unwrap_or_default()
    };
    SealInput {
        manifest: &input["manifest"],
        grant_id: input["grantId"].as_str().unwrap_or_default(),
        package_revision: input["packageRevision"].as_str().unwrap_or_default(),
        recipient_agent_key_version: u32_of("recipientAgentKeyVersion"),
        recipient_key_suite_id: input["recipientKeySuiteId"].as_str().unwrap_or_default(),
        recipient_public_key,
        vault_signing_key_version: u32_of("vaultSigningKeyVersion"),
        vault_signing_private_key,
        vault_signing_publication: input
            .get("vaultSigningPublication")
            .filter(|value| value.is_object()),
        entries,
        now_ms: input["nowMs"].as_f64().unwrap_or_default(),
        canonical_references: input["canonicalReferences"] == true,
    }
}

#[wasm_bindgen(js_name = scriptSealPackage)]
pub fn script_seal_package(
    input_json: &str,
    recipient_public_key: &[u8],
    vault_signing_private_key: &SecretKeyHandle,
    secrets: &[u8],
) -> Result<String, JsError> {
    let vault_signing_private_key =
        vault_signing_private_key.bytes(&[KeyKind::SigningPrivateKey])?;
    let input = json(input_json);
    let entries = reference_inputs(&input["entries"], secrets).map_err(core_error)?;
    producer::seal_package(seal_input(
        &input,
        recipient_public_key,
        vault_signing_private_key,
        entries,
    ))
    .map(|value| text(&value))
    .map_err(core_error)
}

#[wasm_bindgen(js_name = scriptRefreshPackage)]
pub fn script_refresh_package(
    previous_json: &str,
    input_json: &str,
    recipient_public_key: &[u8],
    vault_signing_private_key: &SecretKeyHandle,
    secrets: &[u8],
) -> Result<String, JsError> {
    let vault_signing_private_key =
        vault_signing_private_key.bytes(&[KeyKind::SigningPrivateKey])?;
    let input = json(input_json);
    let entries = reference_inputs(&input["entries"], secrets).map_err(core_error)?;
    producer::refresh_package(
        &json(previous_json),
        seal_input(
            &input,
            recipient_public_key,
            vault_signing_private_key,
            entries,
        ),
    )
    .map(|value| text(&value))
    .map_err(core_error)
}

/// `{binding, manifest, entries: [{entryId, entryRevision, length}]}` and the grant payloads
/// concatenated in `payloads` order are returned as `[json, payloads]` halves of one buffer:
/// a u32 big-endian JSON length, the JSON, then the payload bytes.
#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = scriptOpenPackage)]
pub fn script_open_package(
    package_json: &str,
    recipient_key_suite_id: &str,
    recipient_private_key: &[u8],
    expected_json: &str,
) -> Result<Vec<u8>, JsError> {
    let opened = producer::open_package(
        &json(package_json),
        recipient_key_suite_id,
        recipient_private_key,
        &json(expected_json),
    )
    .map_err(core_error)?;
    let header = json!({
        "binding": opened.binding,
        "manifest": opened.manifest,
        "entries": opened.entries.iter().map(|(entry_id, revision, payload)| json!({
            "entryId": entry_id, "entryRevision": revision, "length": payload.len(),
        })).collect::<Vec<_>>(),
    })
    .to_string();
    let header_length = u32::try_from(header.len())
        .map_err(|_| error("RangeError", "Script execution package is too large"))?;
    let mut output = header_length.to_be_bytes().to_vec();
    output.extend_from_slice(header.as_bytes());
    for (_, _, payload) in &opened.entries {
        output.extend_from_slice(payload);
    }
    Ok(output)
}
