//! script-execution v1 producer and parameter helpers. Values cross as JSON text; referenced
//! MemberSecret plaintext crosses only as bytes.

use flutter_rust_bridge::frb;
use palladin_crypto::script_execution_producer::{self as producer, ReferenceInput, SealInput};
use serde_json::Value;
use zeroize::Zeroizing;

use super::error::CryptoResult;
use super::protocol::json;
use super::transfer::core_error;

/// One referenced Entry: its exact opened MemberSecret bytes.
pub struct ScriptReferenceSecret {
    pub entry_id: String,
    pub entry_revision: String,
    pub encoded_member_secret: Vec<u8>,
}

/// The package authorization, recipient and signing context from authenticated state.
pub struct ScriptPackageContext {
    pub grant_id: String,
    pub package_revision: String,
    pub recipient_agent_key_version: u32,
    pub recipient_key_suite_id: String,
    pub vault_signing_key_version: u32,
    /// `null` for a legacy Ed25519 key without a publication.
    pub vault_signing_publication_json: Option<String>,
    pub now_ms: f64,
    pub canonical_references: bool,
}

fn references(secrets: Vec<ScriptReferenceSecret>) -> Vec<ReferenceInput> {
    secrets
        .into_iter()
        .map(|secret| ReferenceInput {
            entry_id: secret.entry_id,
            entry_revision: secret.entry_revision,
            encoded_member_secret: Zeroizing::new(secret.encoded_member_secret),
        })
        .collect()
}

fn text(value: &Value) -> String {
    value.to_string()
}

#[frb(sync)]
pub fn script_build_manifest(input_json: String, canonical: bool) -> CryptoResult<String> {
    let input = Zeroizing::new(input_json);
    producer::build_manifest(&json(&input), canonical)
        .map(|value| text(&value))
        .map_err(core_error)
}

#[frb(sync)]
pub fn script_manifest_digest(manifest_json: String) -> CryptoResult<String> {
    producer::manifest_digest(&json(&manifest_json)).map_err(core_error)
}

#[frb(sync)]
pub fn script_validate_parameters(
    definitions_json: String,
    values_json: String,
) -> CryptoResult<String> {
    producer::validate_parameters(&json(&definitions_json), &json(&values_json))
        .map(|value| text(&value))
        .map_err(core_error)
}

#[frb(sync)]
pub fn is_allowed_script_reference_env_name(value: String) -> bool {
    producer::is_allowed_reference_env_name(&value)
}

/// `sealScriptExecutionPackage`; `refresh_of_json` is the previous transport binding when the
/// grant's package is refreshed to the next revision.
#[frb(sync)]
pub fn script_seal_package(
    manifest_json: String,
    context: ScriptPackageContext,
    recipient_public_key: Vec<u8>,
    vault_signing_private_key: Vec<u8>,
    referenced: Vec<ScriptReferenceSecret>,
    refresh_of_json: Option<String>,
) -> CryptoResult<String> {
    let signing_key = Zeroizing::new(vault_signing_private_key);
    let manifest_text = Zeroizing::new(manifest_json);
    let manifest = json(&manifest_text);
    let publication = context
        .vault_signing_publication_json
        .as_deref()
        .map(json)
        .filter(Value::is_object);
    let input = SealInput {
        manifest: &manifest,
        grant_id: &context.grant_id,
        package_revision: &context.package_revision,
        recipient_agent_key_version: context.recipient_agent_key_version,
        recipient_key_suite_id: &context.recipient_key_suite_id,
        recipient_public_key: &recipient_public_key,
        vault_signing_key_version: context.vault_signing_key_version,
        vault_signing_private_key: &signing_key,
        vault_signing_publication: publication.as_ref(),
        entries: references(referenced),
        now_ms: context.now_ms,
        canonical_references: context.canonical_references,
    };
    match refresh_of_json {
        None => producer::seal_package(input),
        Some(previous) => producer::refresh_package(&json(&previous), input),
    }
    .map(|value| text(&value))
    .map_err(core_error)
}

/// Opened package: `{binding, manifest}` JSON plus each entry's grant payload bytes.
pub struct OpenedScriptPackage {
    pub binding_and_manifest_json: String,
    pub entries: Vec<ScriptReferenceSecret>,
}

/// `openScriptExecutionPackage` against the expected context from authenticated state.
#[frb(sync)]
pub fn script_open_package(
    package_json: String,
    recipient_key_suite_id: String,
    recipient_private_key: Vec<u8>,
    expected_json: String,
) -> CryptoResult<OpenedScriptPackage> {
    let private_key = Zeroizing::new(recipient_private_key);
    let opened = producer::open_package(
        &json(&package_json),
        &recipient_key_suite_id,
        &private_key,
        &json(&expected_json),
    )
    .map_err(core_error)?;
    Ok(OpenedScriptPackage {
        binding_and_manifest_json: serde_json::json!({
            "binding": opened.binding,
            "manifest": opened.manifest,
        })
        .to_string(),
        entries: opened
            .entries
            .into_iter()
            .map(
                |(entry_id, entry_revision, payload)| ScriptReferenceSecret {
                    entry_id,
                    entry_revision,
                    encoded_member_secret: payload.to_vec(),
                },
            )
            .collect(),
    })
}
