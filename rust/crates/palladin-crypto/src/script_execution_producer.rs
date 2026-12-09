//! Producer side of script-execution v1: manifest, package binding, sealed package and refresh.
//! JSON in, JSON out, with the TypeScript contract's error classes and messages, so the npm
//! facade, the Flutter plugin and the agent share one implementation.

use std::collections::BTreeMap;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use palladin_crypto_primitives::{ed25519, hash, rng};
use secrecy::SecretBox;
use serde_json::{Map, Value, json};
use zeroize::{Zeroize, Zeroizing};

use crate::canonical_aad::JsError;
use crate::key_wrapper_api::{self, RecipientPublication};
use crate::script_execution::{
    ScriptExecutionManifest, ScriptExecutionMetadata, ScriptExecutionParameter,
    ScriptExecutionParameterType, validate_manifest_for_producer,
};
use crate::vault_plaintext::{self, is_zod_uuid};
use crate::{XChaChaVaultSuite, signature_suite_api, vault_object, vault_v2};

pub const PACKAGE_SIGNATURE_DOMAIN: &str = "PLDNV2SIG:SCRIPT-EXECUTION-PACKAGE:";
const CONTRACT_VERSION: u64 = 1;
const MAX_REFERENCE_COUNT: usize = 64;
const MAX_PACKAGE_BYTES: usize = 2_097_152;
const MAX_ENCODED_SUITE_PAYLOAD_BYTES: usize = 1024 * 1024;
const AGENT_ENCRYPTION_KEY_KIND: u16 = 1;
const VAULT_SIGNING_KEY_KIND: u16 = 3;
const SCRIPT_EXECUTION_DEK_PURPOSE: u16 = 6;
const ED25519_SUITE: &str = "palladin-ed25519-v1";
const LEGACY_WRAPPER_SUITE: &str = "palladin-x25519-sealed-box-v1";

fn error(message: impl Into<String>) -> JsError {
    JsError {
        kind: "Error",
        message: message.into(),
    }
}

fn type_error(message: impl Into<String>) -> JsError {
    JsError {
        kind: "TypeError",
        message: message.into(),
    }
}

fn range_error(message: impl Into<String>) -> JsError {
    JsError {
        kind: "RangeError",
        message: message.into(),
    }
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// RFC 8785, as the TypeScript `canonicalJson` (any finite number).
fn canonical(value: &Value) -> Result<String, JsError> {
    serde_jcs::to_string(value).map_err(|_| type_error("Unsupported canonical Script JSON value"))
}

fn text<'a>(object: &'a Map<String, Value>, field: &str) -> Result<&'a str, JsError> {
    object
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| type_error(format!("Invalid Script execution {field}")))
}

/// `assertUInt64`: a positive canonical decimal that fits in 64 bits.
fn assert_uint64(value: &str, label: &str) -> Result<(), JsError> {
    let canonical = !value.is_empty()
        && value.as_bytes()[0] != b'0'
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && value.parse::<u64>().is_ok();
    if canonical {
        Ok(())
    } else {
        Err(range_error(format!(
            "{label} must be a positive UInt64 canonical decimal"
        )))
    }
}

fn uuid(value: &str) -> Result<(), JsError> {
    if is_zod_uuid(value) {
        Ok(())
    } else {
        Err(type_error("Invalid UUID"))
    }
}

/// UTF-8 order of the NFC form (`compareUtf8`).
fn utf8_order(left: &str, right: &str) -> std::cmp::Ordering {
    use unicode_normalization::UnicodeNormalization;
    let left: String = left.nfc().collect();
    let right: String = right.nfc().collect();
    left.as_bytes().cmp(right.as_bytes())
}

fn sorted_unique<T>(
    mut values: Vec<T>,
    key: impl Fn(&T) -> String,
    label: &str,
) -> Result<Vec<T>, JsError> {
    values.sort_by(|left, right| utf8_order(&key(left), &key(right)));
    if values.windows(2).any(|pair| key(&pair[0]) == key(&pair[1])) {
        return Err(error(format!("{label} must be unique")));
    }
    Ok(values)
}

/// The metadata of `content.execution`, or the legacy description as metadata without
/// parameters; parameters sorted by name and checked as a set.
pub fn normalize_metadata(
    value: &Value,
    legacy_description: Option<&str>,
) -> Result<ScriptExecutionMetadata, JsError> {
    let legacy = legacy_description
        .map(vault_plaintext::js::js_trim)
        .filter(|text| !text.is_empty());
    let candidate = match (value, legacy) {
        (Value::Null, Some(description)) => json!({
            "contractVersion": CONTRACT_VERSION, "description": description,
            "parameters": [], "returnResultToAgent": false,
        }),
        _ => value.clone(),
    };
    let parsed = vault_plaintext::parse_script_execution_metadata(&candidate)
        .ok_or_else(|| type_error("Invalid Script execution metadata"))?;
    let mut metadata: ScriptExecutionMetadata = serde_json::from_value(parsed)
        .map_err(|_| type_error("Invalid Script execution metadata"))?;
    metadata.parameters = sorted_unique(
        std::mem::take(&mut metadata.parameters),
        |parameter| parameter.name.clone(),
        "Script parameter names",
    )?;
    validate_parameter_definitions(&metadata.parameters)?;
    Ok(metadata)
}

/// `validateParameterDefinitions`, with the TypeScript messages, then the core's own checks.
fn validate_parameter_definitions(definitions: &[ScriptExecutionParameter]) -> Result<(), JsError> {
    for definition in definitions {
        let bound = |value: &Option<serde_json::Number>| {
            value.as_ref().and_then(serde_json::Number::as_f64)
        };
        if let (Some(minimum), Some(maximum)) =
            (bound(&definition.minimum), bound(&definition.maximum))
            && minimum > maximum
        {
            return Err(error("Script parameter minimum exceeds maximum"));
        }
        if let (Some(minimum), Some(maximum)) = (definition.min_length, definition.max_length)
            && minimum > maximum
        {
            return Err(error("Script parameter minLength exceeds maxLength"));
        }
        if let Some(values) = &definition.allowed_values {
            let mut seen = std::collections::BTreeSet::new();
            for value in values {
                if !seen.insert(canonical(value)?) {
                    return Err(error("Script parameter enum values must be unique"));
                }
            }
            for value in values {
                validate_parameter_value(definition, value, false)?;
            }
        }
    }
    crate::script_execution::validate_parameter_definitions_for_producer(definitions)
        .map_err(|_| type_error("Invalid Script parameter definition"))
}

/// `validateParameterValue`.
fn validate_parameter_value(
    definition: &ScriptExecutionParameter,
    value: &Value,
    check_enum: bool,
) -> Result<(), JsError> {
    let invalid = || error("Script parameter type is invalid");
    match definition.parameter_type {
        ScriptExecutionParameterType::String => {
            let text = value.as_str().ok_or_else(invalid)?;
            let length = text.chars().count() as u64;
            if definition
                .min_length
                .is_some_and(|minimum| length < minimum)
            {
                return Err(error("Script parameter is below minLength"));
            }
            if definition
                .max_length
                .is_some_and(|maximum| length > maximum)
            {
                return Err(error("Script parameter exceeds maxLength"));
            }
        }
        ScriptExecutionParameterType::Integer => {
            if crate::js_value::safe_integer(value).is_none() {
                return Err(invalid());
            }
        }
        ScriptExecutionParameterType::Number => {
            if !value.as_f64().is_some_and(f64::is_finite) {
                return Err(invalid());
            }
        }
        ScriptExecutionParameterType::Boolean => {
            if !value.is_boolean() {
                return Err(invalid());
            }
        }
    }
    let number = value.as_f64();
    let bound =
        |bound: &Option<serde_json::Number>| bound.as_ref().and_then(serde_json::Number::as_f64);
    if let (Some(number), Some(minimum)) = (number, bound(&definition.minimum))
        && number < minimum
    {
        return Err(error("Script parameter is below minimum"));
    }
    if let (Some(number), Some(maximum)) = (number, bound(&definition.maximum))
        && number > maximum
    {
        return Err(error("Script parameter exceeds maximum"));
    }
    if check_enum
        && let Some(values) = &definition.allowed_values
        && !values.iter().any(|allowed| allowed == value)
    {
        return Err(error("Script parameter is outside its enum"));
    }
    Ok(())
}

fn parameter(value: &Value) -> Result<ScriptExecutionParameter, JsError> {
    let metadata = json!({ "contractVersion": CONTRACT_VERSION, "description": "parameter", "parameters": [value] });
    let parsed = vault_plaintext::parse_script_execution_metadata(&metadata)
        .ok_or_else(|| type_error("Invalid Script parameter definition"))?;
    serde_json::from_value(parsed["parameters"][0].clone())
        .map_err(|_| type_error("Invalid Script parameter definition"))
}

/// `normalizeManifest`: strict shape, trimmed description, sorted parameters and references.
pub fn normalize_manifest(value: &Value) -> Result<ScriptExecutionManifest, JsError> {
    let object = value
        .as_object()
        .ok_or_else(|| type_error("Invalid Script execution manifest"))?;
    let mut candidate = object.clone();
    if let Some(Value::String(description)) = candidate.get_mut("description") {
        *description = vault_plaintext::js::js_trim(description).to_owned();
    }
    let parameters = candidate
        .get("parameters")
        .and_then(Value::as_array)
        .ok_or_else(|| type_error("Invalid Script execution manifest"))?
        .iter()
        .map(parameter)
        .collect::<Result<Vec<_>, _>>()?;
    candidate.insert("parameters".into(), json!([]));
    let mut manifest: ScriptExecutionManifest = serde_json::from_value(Value::Object(candidate))
        .map_err(|_| type_error("Invalid Script execution manifest"))?;
    for id in [
        &manifest.organization_id,
        &manifest.agent_id,
        &manifest.vault_id,
        &manifest.script_entry_id,
    ] {
        uuid(id)?;
    }
    assert_uint64(&manifest.script_revision, "Script revision")?;
    if manifest.references.len() > MAX_REFERENCE_COUNT {
        return Err(type_error("Invalid Script execution manifest"));
    }
    for reference in &manifest.references {
        uuid(&reference.vault_id)?;
        uuid(&reference.entry_id)?;
        assert_uint64(&reference.entry_revision, "Reference Entry revision")?;
        if reference.entry_id == manifest.script_entry_id {
            return Err(error("A Script cannot reference its own Entry"));
        }
    }
    manifest.parameters = sorted_unique(
        parameters,
        |parameter| parameter.name.clone(),
        "Script parameter names",
    )?;
    validate_parameter_definitions(&manifest.parameters)?;
    manifest.references = sorted_unique(
        std::mem::take(&mut manifest.references),
        |reference| {
            format!(
                "{}\0{}\0{}",
                reference.env, reference.entry_id, reference.field_id
            )
        },
        "Script references",
    )?;
    let mut names = std::collections::BTreeSet::new();
    for reference in &manifest.references {
        if !is_allowed_reference_env_name(&reference.env) {
            return Err(error(
                "Script reference environment name is reserved or invalid",
            ));
        }
        if !names.insert(reference.env.to_ascii_uppercase()) {
            return Err(error("Script reference environment names must be unique"));
        }
    }
    validate_manifest_for_producer(&manifest)
        .map_err(|_| type_error("Invalid Script execution manifest"))?;
    Ok(manifest)
}

/// `isAllowedScriptReferenceEnvName`.
#[must_use]
pub fn is_allowed_reference_env_name(value: &str) -> bool {
    crate::script_execution::is_allowed_env_name(value)
}

fn manifest_value(manifest: &ScriptExecutionManifest) -> Result<Value, JsError> {
    serde_json::to_value(manifest).map_err(|_| type_error("Invalid Script execution manifest"))
}

/// `buildScriptExecutionManifest` (`canonical = false`) or `buildCanonicalScriptExecutionManifest`.
pub fn build_manifest(input: &Value, canonical_metadata: bool) -> Result<Value, JsError> {
    let object = input
        .as_object()
        .ok_or_else(|| type_error("Invalid Script execution manifest input"))?;
    let secret = object.get("memberSecret").unwrap_or(&Value::Null);
    if secret["entryType"] != "script" {
        return Err(error("Entry is not a Script"));
    }
    let content = &secret["content"];
    let execution = content.get("execution").unwrap_or(&Value::Null);
    let metadata = if canonical_metadata {
        normalize_metadata(execution, secret["description"].as_str())?
    } else {
        if execution.is_null() {
            return Err(error("Script execution metadata is missing"));
        }
        normalize_metadata(execution, None)?
    };
    let vault_id = text(object, "vaultId")?;
    let revisions = object
        .get("referenceRevisions")
        .and_then(Value::as_object)
        .ok_or_else(|| type_error("Invalid Script reference revisions"))?;
    let mut references = Vec::new();
    for reference in content["refs"].as_array().into_iter().flatten() {
        if reference["vaultId"].as_str() != Some(vault_id) {
            return Err(error("Cross-Vault Script references are forbidden"));
        }
        let revision = reference["entryId"]
            .as_str()
            .and_then(|entry_id| revisions.get(entry_id))
            .ok_or_else(|| error("A Script reference revision is missing"))?;
        let mut reference = reference.clone();
        reference["entryRevision"] = revision.clone();
        references.push(reference);
    }
    let manifest = json!({
        "schema": "palladin.script-execution-manifest.v1",
        "contractVersion": CONTRACT_VERSION,
        "organizationId": object.get("organizationId"),
        "agentId": object.get("agentId"),
        "agentAccessEpoch": object.get("agentAccessEpoch"),
        "vaultId": vault_id,
        "scriptEntryId": object.get("scriptEntryId"),
        "scriptRevision": object.get("scriptRevision"),
        "description": metadata.description,
        "parameters": metadata.parameters,
        "returnResultToAgent": metadata.effective_return_result_to_agent(),
        "interpreter": content.get("interpreter"),
        "scriptSource": content.get("source"),
        "references": references,
    });
    manifest_value(&normalize_manifest(&manifest)?)
}

/// RFC 8785 bytes of the normalized manifest.
pub fn encode_manifest(value: &Value) -> Result<Zeroizing<Vec<u8>>, JsError> {
    let manifest = manifest_value(&normalize_manifest(value)?)?;
    Ok(Zeroizing::new(canonical(&manifest)?.into_bytes()))
}

/// `parseScriptExecutionManifest`: strict UTF-8 JSON without duplicate keys, then normalized.
pub fn parse_manifest(bytes: &[u8]) -> Result<Value, JsError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| type_error("The encoded data was not valid for encoding utf-8"))?;
    vault_plaintext::js::reject_duplicate_keys(text).map_err(|_| JsError {
        kind: "SyntaxError",
        message: "Duplicate JSON property".into(),
    })?;
    let value: Value = serde_json::from_str(text).map_err(|_| JsError {
        kind: "SyntaxError",
        message: "Invalid JSON".into(),
    })?;
    manifest_value(&normalize_manifest(&value)?)
}

/// `scriptExecutionManifestDigest`: base64url SHA-256 of `PLDNSCRIPT1 || manifest`.
pub fn manifest_digest(value: &Value) -> Result<String, JsError> {
    let encoded = encode_manifest(value)?;
    let mut input = Zeroizing::new(b"PLDNSCRIPT1".to_vec());
    input.extend_from_slice(&encoded);
    Ok(b64(&hash::sha256(&input)))
}

/// `scriptExecutionDiscovery`: the metadata an Agent sees for a manifest.
pub fn discovery(manifest: &Value) -> Result<Value, JsError> {
    let manifest = normalize_manifest(manifest)?;
    Ok(json!({
        "contractVersion": CONTRACT_VERSION,
        "description": manifest.description,
        "parameters": manifest.parameters,
        "returnResultToAgent": manifest.return_result_to_agent,
    }))
}

fn authorization(value: &Value) -> Result<Value, JsError> {
    let object = value
        .as_object()
        .filter(|object| object.len() == 2)
        .ok_or_else(|| type_error("Invalid Script execution authorization"))?;
    let source = object.get("source").and_then(Value::as_str);
    let grant_id = object.get("grantId").and_then(Value::as_str);
    match (source, grant_id) {
        (Some("scriptExecution" | "full"), Some(grant_id)) if is_zod_uuid(grant_id) => {
            Ok(value.clone())
        }
        _ => Err(type_error("Invalid Script execution authorization")),
    }
}

fn scope_value(vault_id: &str, entry_id: &str, field_id: &str, revision: &str) -> Value {
    json!({ "vaultId": vault_id, "entryId": entry_id, "fieldId": field_id, "entryRevision": revision })
}

/// `buildScriptExecutionPackageBinding`.
pub fn build_binding(manifest: &Value, authorization_value: &Value) -> Result<Value, JsError> {
    let parsed = normalize_manifest(manifest)?;
    let authorization = authorization(authorization_value)?;
    let mut scopes: BTreeMap<String, Value> = BTreeMap::new();
    let mut candidates = vec![scope_value(
        &parsed.vault_id,
        &parsed.script_entry_id,
        "script.source",
        &parsed.script_revision,
    )];
    candidates.extend(parsed.references.iter().map(|reference| {
        scope_value(
            &reference.vault_id,
            &reference.entry_id,
            &reference.field_id,
            &reference.entry_revision,
        )
    }));
    for scope in candidates {
        let key = format!(
            "{}\0{}\0{}",
            scope["vaultId"].as_str().unwrap_or_default(),
            scope["entryId"].as_str().unwrap_or_default(),
            scope["fieldId"].as_str().unwrap_or_default()
        );
        if let Some(existing) = scopes.get(&key)
            && existing != &scope
        {
            return Err(error("Script package scopes contain conflicting revisions"));
        }
        scopes.insert(key, scope);
    }
    let mut ordered: Vec<(String, Value)> = scopes.into_iter().collect();
    ordered.sort_by(|left, right| utf8_order(&left.0, &right.0));
    Ok(json!({
        "schema": "palladin.script-execution-package-binding.v1",
        "contractVersion": CONTRACT_VERSION,
        "organizationId": parsed.organization_id,
        "agentId": parsed.agent_id,
        "agentAccessEpoch": parsed.agent_access_epoch,
        "vaultId": parsed.vault_id,
        "scriptEntryId": parsed.script_entry_id,
        "scriptRevision": parsed.script_revision,
        "manifestDigest": manifest_digest(&manifest_value(&parsed)?)?,
        "authorization": authorization,
        "scopes": ordered.into_iter().map(|(_, scope)| scope).collect::<Vec<_>>(),
    }))
}

fn same_identity(binding: &Value, manifest: &ScriptExecutionManifest) -> bool {
    binding["organizationId"] == manifest.organization_id.as_str()
        && binding["agentId"] == manifest.agent_id.as_str()
        && binding["agentAccessEpoch"] == manifest.agent_access_epoch
        && binding["vaultId"] == manifest.vault_id.as_str()
        && binding["scriptEntryId"] == manifest.script_entry_id.as_str()
}

/// `assertScriptExecutionPackage`: the binding is exactly the one its manifest produces and the
/// opened scopes are exactly the bound ones.
pub fn assert_package(
    binding: &Value,
    manifest: &Value,
    opened_scopes: &Value,
) -> Result<(), JsError> {
    let parsed = normalize_manifest(manifest)?;
    let rebuilt = build_binding(&manifest_value(&parsed)?, &binding["authorization"])?;
    if !same_identity(binding, &parsed)
        || binding["scriptRevision"] != parsed.script_revision.as_str()
        || binding["manifestDigest"] != rebuilt["manifestDigest"]
    {
        return Err(error(
            "Script execution package binding does not match its manifest",
        ));
    }
    if canonical(binding)? != canonical(&rebuilt)? {
        return Err(error(
            "Script execution package binding does not match its manifest scopes",
        ));
    }
    let opened = opened_scopes
        .as_array()
        .filter(|scopes| scopes.len() <= MAX_REFERENCE_COUNT + 1)
        .ok_or_else(|| type_error("Invalid opened Script package scopes"))?;
    let key = |scope: &Value| {
        format!(
            "{}\0{}\0{}",
            scope["vaultId"].as_str().unwrap_or_default(),
            scope["entryId"].as_str().unwrap_or_default(),
            scope["fieldId"].as_str().unwrap_or_default()
        )
    };
    let actual = sorted_unique(opened.clone(), key, "Opened Script package scopes")?;
    if canonical(&Value::Array(actual))? != canonical(&rebuilt["scopes"])? {
        return Err(error(
            "Script execution package scopes are incomplete or substituted",
        ));
    }
    Ok(())
}

/// `refreshScriptExecutionPackageBinding`.
pub fn refresh_binding(previous: &Value, next_manifest: &Value) -> Result<Value, JsError> {
    let next = normalize_manifest(next_manifest)?;
    if previous["schema"] != "palladin.script-execution-package-binding.v1" {
        return Err(type_error("Invalid Script execution package binding"));
    }
    let authorization = authorization(&previous["authorization"])?;
    if authorization["source"] != "scriptExecution" {
        return Err(error(
            "FULL grants do not carry per-Script package material",
        ));
    }
    if !same_identity(previous, &next) {
        return Err(error("Script package refresh cannot change grant identity"));
    }
    build_binding(&manifest_value(&next)?, &authorization)
}

/// One referenced Entry handed to the producer: its exact MemberSecret plaintext.
pub struct ReferenceInput {
    pub entry_id: String,
    pub entry_revision: String,
    pub encoded_member_secret: Zeroizing<Vec<u8>>,
}

/// Everything `sealScriptExecutionPackage` needs, from authenticated state.
pub struct SealInput<'a> {
    pub manifest: &'a Value,
    pub grant_id: &'a str,
    pub package_revision: &'a str,
    pub recipient_agent_key_version: u32,
    pub recipient_key_suite_id: &'a str,
    pub recipient_public_key: &'a [u8],
    pub vault_signing_key_version: u32,
    pub vault_signing_private_key: &'a [u8],
    pub vault_signing_publication: Option<&'a Value>,
    pub entries: Vec<ReferenceInput>,
    /// Operation time for derived TOTP outputs in projected grant payloads.
    pub now_ms: f64,
    /// Exact reference payloads (`sealCanonicalScriptExecutionPackage`) or public grant payloads.
    pub canonical_references: bool,
}

/// `sealScriptExecutionPackage` / `sealCanonicalScriptExecutionPackage`.
pub fn seal_package(input: SealInput<'_>) -> Result<Value, JsError> {
    let manifest = normalize_manifest(input.manifest)?;
    let manifest_json = manifest_value(&manifest)?;
    let binding = build_binding(
        &manifest_json,
        &json!({ "source": "scriptExecution", "grantId": input.grant_id }),
    )?;
    let entries = normalize_reference_inputs(input.entries)?;
    assert_reference_entries_match_manifest(&manifest, &entries)?;
    let wrapper_suite_id =
        key_wrapper_api::sealing_suite_for_recipient_key(&json!(input.recipient_key_suite_id))
            .map_err(wrapper_error)?;
    let recipient_fingerprint = key_wrapper_api::compute_recipient_fingerprint(
        wrapper_suite_id,
        f64::from(AGENT_ENCRYPTION_KEY_KIND),
        input.recipient_public_key,
    )
    .map_err(wrapper_error)?;
    let hybrid = hybrid_publication(
        input.vault_signing_publication,
        input.vault_signing_key_version,
    )?;
    let (signing_fingerprint, ed25519_key) = match hybrid {
        Some(publication) => (
            signature_suite_api::signing_key_fingerprint(publication)
                .map_err(|code| error(code.code()))?,
            None,
        ),
        None => {
            let (public_key, private_key) =
                normalize_vault_signing_key(input.vault_signing_private_key)?;
            if let Some(publication) = input.vault_signing_publication
                && publication["publicKey"] != b64(&public_key)
            {
                return Err(error("Vault signing key does not match its publication"));
            }
            let fingerprint = vault_v2::key_fingerprint(VAULT_SIGNING_KEY_KIND, &public_key)
                .map_err(|_| range_error("Public key must be 32 bytes"))?;
            (fingerprint, Some(private_key))
        }
    };
    let projected = project_reference_entries(
        &manifest,
        &entries,
        input.now_ms,
        input.canonical_references,
    )?;
    let mut transport = Map::new();
    transport.insert("contractVersion".into(), json!(CONTRACT_VERSION));
    transport.insert("organizationId".into(), json!(manifest.organization_id));
    transport.insert("vaultId".into(), json!(manifest.vault_id));
    transport.insert("grantId".into(), json!(input.grant_id));
    transport.insert("agentId".into(), json!(manifest.agent_id));
    transport.insert(
        "agentAccessEpoch".into(),
        json!(manifest.agent_access_epoch),
    );
    transport.insert("scriptEntryId".into(), json!(manifest.script_entry_id));
    transport.insert("scriptRevision".into(), json!(manifest.script_revision));
    transport.insert("packageRevision".into(), json!(input.package_revision));
    transport.insert(
        "recipientAgentKeyVersion".into(),
        json!(input.recipient_agent_key_version),
    );
    transport.insert(
        "recipientAgentKeyFingerprint".into(),
        json!(b64(&recipient_fingerprint)),
    );
    transport.insert("wrapperSuiteId".into(), json!(wrapper_suite_id));
    transport.insert(
        "vaultSigningKeyVersion".into(),
        json!(input.vault_signing_key_version),
    );
    transport.insert(
        "vaultSigningKeyFingerprint".into(),
        json!(b64(&signing_fingerprint)),
    );
    if let Some(publication) = hybrid {
        transport.insert(
            "signatureSuiteId".into(),
            publication["signatureSuiteId"].clone(),
        );
    }
    transport.insert("manifestDigest".into(), binding["manifestDigest"].clone());
    transport.insert(
        "scopes".into(),
        structural_scopes(&binding["scopes"], &manifest.script_entry_id)?,
    );
    let transport = Value::Object(transport);
    normalize_transport_binding(&transport)?;

    let plaintext = Zeroizing::new(
        canonical(&json!({
            "schema": "palladin.script-execution-package-payload.v1",
            "binding": binding,
            "manifest": manifest_json,
            "entries": projected.iter().map(|(entry_id, revision, payload)| json!({
                "entryId": entry_id, "entryRevision": revision,
                "encodedGrantPayload": b64(payload),
            })).collect::<Vec<_>>(),
        }))?
        .into_bytes(),
    );
    if plaintext.len() > MAX_ENCODED_SUITE_PAYLOAD_BYTES - 40 {
        return Err(range_error(
            "Script execution package plaintext exceeds the encrypted payload limit",
        ));
    }
    let dek = rng::array::<32>().map_err(|_| error("cryptographic random generation failed"))?;
    let aad = Zeroizing::new(canonical(&transport)?.into_bytes());
    let mut parent_input = Zeroizing::new(b"PLDNSCRIPTAAD1".to_vec());
    parent_input.extend_from_slice(&aad);
    let parent_descriptor_hash = hash::sha256(&parent_input);
    let suite_payload = XChaChaVaultSuite::seal(&SecretBox::new(Box::new(*dek)), &plaintext, &aad)
        .map_err(|_| range_error("Encoded suite payload must be between 40 and 1048576 bytes"))?;
    let descriptor = wrapper_descriptor(&transport, &parent_descriptor_hash);
    let recipient = RecipientPublication {
        key_suite_id: json!(input.recipient_key_suite_id),
        key_kind: json!(AGENT_ENCRYPTION_KEY_KIND),
        key_version: json!(input.recipient_agent_key_version),
        public_key: Some(input.recipient_public_key.to_vec()),
        private_key: None,
    };
    let sealed_dek = key_wrapper_api::seal_key(&descriptor, dek.as_slice(), Some(&recipient))
        .map_err(wrapper_error)?;
    let container = Zeroizing::new(
        canonical(&json!({
            "schema": "palladin.script-execution-package-ciphertext.v1",
            "contractVersion": CONTRACT_VERSION,
            "packageRevision": input.package_revision,
            "encodedSealedPackageDek": sealed_dek,
            "encodedSuitePayload": b64(suite_payload.as_bytes()),
        }))?
        .into_bytes(),
    );
    if container.len() > MAX_PACKAGE_BYTES {
        return Err(range_error(
            "Encoded Script execution package exceeds its transport limit",
        ));
    }
    let mut unsigned = transport;
    unsigned["encodedPackageCiphertext"] = json!(b64(&container));
    let signature = sign_package(
        &unsigned,
        hybrid,
        input.vault_signing_private_key,
        ed25519_key.as_ref().map(|key| key.as_slice()),
    )?;
    unsigned["producerSignature"] = json!(signature);
    Ok(unsigned)
}

fn wrapper_error(code: key_wrapper_api::KeyWrapperCode) -> JsError {
    JsError {
        kind: "KeyWrapperError",
        message: code.to_string(),
    }
}

/// `refreshScriptExecutionPackage`: the same grant identity, the next package revision.
pub fn refresh_package(previous: &Value, input: SealInput<'_>) -> Result<Value, JsError> {
    let current = normalize_transport_binding(previous)?;
    let next = normalize_manifest(input.manifest)?;
    if current["organizationId"] != next.organization_id.as_str()
        || current["agentId"] != next.agent_id.as_str()
        || current["agentAccessEpoch"] != next.agent_access_epoch
        || current["vaultId"] != next.vault_id.as_str()
        || current["scriptEntryId"] != next.script_entry_id.as_str()
    {
        return Err(error("Script package refresh cannot change grant identity"));
    }
    let revision: u64 = current["packageRevision"]
        .as_str()
        .and_then(|text| text.parse().ok())
        .ok_or_else(|| {
            range_error("Package revision must be a positive UInt64 canonical decimal")
        })?;
    if revision == u64::MAX {
        return Err(range_error("Script package revision is exhausted"));
    }
    let next_revision = (revision + 1).to_string();
    let grant_id = current["grantId"].as_str().unwrap_or_default().to_owned();
    let key_version = current["recipientAgentKeyVersion"]
        .as_u64()
        .and_then(|version| u32::try_from(version).ok())
        .unwrap_or_default();
    seal_package(SealInput {
        grant_id: &grant_id,
        package_revision: &next_revision,
        recipient_agent_key_version: key_version,
        ..input
    })
}

fn normalize_reference_inputs(
    mut values: Vec<ReferenceInput>,
) -> Result<Vec<ReferenceInput>, JsError> {
    if values.len() > MAX_REFERENCE_COUNT {
        return Err(range_error(
            "Script execution package has too many referenced Entries",
        ));
    }
    for entry in &values {
        uuid(&entry.entry_id)?;
        assert_uint64(&entry.entry_revision, "Reference Entry revision")?;
        if entry.encoded_member_secret.is_empty()
            || entry.encoded_member_secret.len() > MAX_ENCODED_SUITE_PAYLOAD_BYTES
        {
            return Err(range_error("Encoded referenced MemberSecret is invalid"));
        }
    }
    values.sort_by(|left, right| utf8_order(&left.entry_id, &right.entry_id));
    if values
        .windows(2)
        .any(|pair| pair[0].entry_id == pair[1].entry_id)
    {
        return Err(error("Script package referenced Entries must be unique"));
    }
    Ok(values)
}

fn assert_reference_entries_match_manifest(
    manifest: &ScriptExecutionManifest,
    entries: &[ReferenceInput],
) -> Result<(), JsError> {
    let mut expected = BTreeMap::<&str, &str>::new();
    for reference in &manifest.references {
        if let Some(current) = expected.insert(&reference.entry_id, &reference.entry_revision)
            && current != reference.entry_revision
        {
            return Err(error(
                "A referenced Entry cannot have conflicting revisions",
            ));
        }
    }
    if entries.len() != expected.len()
        || entries.iter().any(|entry| {
            expected.get(entry.entry_id.as_str()) != Some(&entry.entry_revision.as_str())
        })
    {
        return Err(error(
            "Script package referenced Entries are incomplete, stale or substituted",
        ));
    }
    Ok(())
}

type ProjectedEntry = (String, String, Zeroizing<Vec<u8>>);

fn project_reference_entries(
    manifest: &ScriptExecutionManifest,
    entries: &[ReferenceInput],
    now_ms: f64,
    canonical_references: bool,
) -> Result<Vec<ProjectedEntry>, JsError> {
    let plaintext_error = |error_value: vault_plaintext::PlaintextError| JsError {
        kind: error_value.js_kind(),
        message: error_value.to_string(),
    };
    let mut projected = Vec::with_capacity(entries.len());
    for entry in entries {
        let mut field_ids: Vec<String> = manifest
            .references
            .iter()
            .filter(|reference| reference.entry_id == entry.entry_id)
            .map(|reference| reference.field_id.clone())
            .collect();
        if field_ids.is_empty() {
            return Err(error("Script package referenced Entries are incomplete"));
        }
        field_ids.sort_by(|left, right| utf8_order(left, right));
        field_ids.dedup();
        let secret = vault_plaintext::parse_member_secret(&entry.encoded_member_secret)
            .map_err(plaintext_error)?;
        let payload = if canonical_references {
            let value =
                vault_plaintext::project_script_reference_payload(&secret, &field_ids, now_ms)
                    .map_err(plaintext_error)?;
            vault_plaintext::encode_script_reference_payload(value.as_value())
        } else {
            let value = vault_plaintext::project_grant_payload(&secret, &field_ids, now_ms)
                .map_err(plaintext_error)?;
            vault_plaintext::encode_grant_payload(value.as_value())
        }
        .map_err(plaintext_error)?;
        projected.push((
            entry.entry_id.clone(),
            entry.entry_revision.clone(),
            payload,
        ));
    }
    Ok(projected)
}

fn structural_scopes(scopes: &Value, script_entry_id: &str) -> Result<Value, JsError> {
    let mut entries = BTreeMap::<String, (String, bool)>::new();
    for scope in scopes.as_array().into_iter().flatten() {
        let entry_id = scope["entryId"].as_str().unwrap_or_default().to_owned();
        let revision = scope["entryRevision"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let is_script = entry_id == script_entry_id;
        if let Some((current_revision, current_is_script)) = entries.get(&entry_id)
            && (current_revision != &revision || *current_is_script != is_script)
        {
            return Err(error(
                "Script package scopes contain conflicting structural coordinates",
            ));
        }
        entries.insert(entry_id, (revision, is_script));
    }
    let mut ordered: Vec<_> = entries.into_iter().collect();
    ordered.sort_by(|left, right| utf8_order(&left.0, &right.0));
    Ok(Value::Array(
        ordered
            .into_iter()
            .map(|(entry_id, (revision, is_script))| {
                json!({ "entryId": entry_id, "entryRevision": revision, "isScript": is_script })
            })
            .collect(),
    ))
}

/// `normalizeTransportBinding`: the transport fields of a package, validated.
pub fn normalize_transport_binding(value: &Value) -> Result<Value, JsError> {
    let invalid = || type_error("Invalid Script execution package transport binding");
    let mut object = value.as_object().ok_or_else(invalid)?.clone();
    object.remove("encodedPackageCiphertext");
    object.remove("producerSignature");
    const FIELDS: [&str; 17] = [
        "contractVersion",
        "organizationId",
        "vaultId",
        "grantId",
        "agentId",
        "agentAccessEpoch",
        "scriptEntryId",
        "scriptRevision",
        "packageRevision",
        "recipientAgentKeyVersion",
        "recipientAgentKeyFingerprint",
        "wrapperSuiteId",
        "vaultSigningKeyVersion",
        "vaultSigningKeyFingerprint",
        "signatureSuiteId",
        "manifestDigest",
        "scopes",
    ];
    if object.keys().any(|key| !FIELDS.contains(&key.as_str())) {
        return Err(invalid());
    }
    let positive = |field: &str| {
        object
            .get(field)
            .and_then(Value::as_u64)
            .filter(|value| (1..=u64::from(u32::MAX)).contains(value))
            .is_some()
    };
    let digest = |field: &str| {
        object
            .get(field)
            .and_then(Value::as_str)
            .is_some_and(|text| {
                text.len() == 43
                    && text
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
            })
    };
    let ids_valid = [
        "organizationId",
        "vaultId",
        "grantId",
        "agentId",
        "scriptEntryId",
    ]
    .iter()
    .all(|field| {
        object
            .get(*field)
            .and_then(Value::as_str)
            .is_some_and(is_zod_uuid)
    });
    let suites_valid = object.get("wrapperSuiteId").is_none_or(|suite| {
        matches!(
            suite.as_str(),
            Some("palladin-xwing-v1" | "palladin-x25519-sealed-box-v1")
        )
    }) && object
        .get("signatureSuiteId")
        .is_none_or(|suite| suite.as_str() == Some("palladin-ed25519-mldsa65-v1"));
    if object.get("contractVersion").and_then(Value::as_u64) != Some(CONTRACT_VERSION)
        || !ids_valid
        || !positive("agentAccessEpoch")
        || !positive("recipientAgentKeyVersion")
        || !positive("vaultSigningKeyVersion")
        || !digest("recipientAgentKeyFingerprint")
        || !digest("vaultSigningKeyFingerprint")
        || !digest("manifestDigest")
        || !suites_valid
    {
        return Err(invalid());
    }
    assert_uint64(text(&object, "scriptRevision")?, "Script revision")?;
    assert_uint64(text(&object, "packageRevision")?, "Package revision")?;
    let scopes = object
        .get("scopes")
        .and_then(Value::as_array)
        .filter(|scopes| !scopes.is_empty() && scopes.len() <= MAX_REFERENCE_COUNT + 1)
        .ok_or_else(invalid)?
        .clone();
    for scope in &scopes {
        let scope = scope
            .as_object()
            .filter(|scope| scope.len() == 3)
            .ok_or_else(invalid)?;
        if !scope
            .get("entryId")
            .and_then(Value::as_str)
            .is_some_and(is_zod_uuid)
            || !scope.get("isScript").is_some_and(Value::is_boolean)
        {
            return Err(invalid());
        }
        assert_uint64(text(scope, "entryRevision")?, "Entry revision")?;
    }
    let scopes = sorted_unique(
        scopes,
        |scope| scope["entryId"].as_str().unwrap_or_default().to_owned(),
        "Script transport scopes",
    )?;
    let script_scopes: Vec<&Value> = scopes
        .iter()
        .filter(|scope| scope["isScript"] == true)
        .collect();
    if script_scopes.len() != 1
        || object.get("scriptEntryId") != Some(&script_scopes[0]["entryId"])
        || object.get("scriptRevision") != Some(&script_scopes[0]["entryRevision"])
    {
        return Err(error(
            "Script transport scopes must identify exactly the current parent Script",
        ));
    }
    object.insert("scopes".into(), Value::Array(scopes));
    Ok(Value::Object(object))
}

fn wrapper_descriptor(transport: &Value, parent_descriptor_hash: &[u8; 32]) -> Value {
    json!({
        "protocolVersion": 2,
        "wrapperSuiteId": transport.get("wrapperSuiteId").cloned().unwrap_or_else(|| json!(LEGACY_WRAPPER_SUITE)),
        "purpose": SCRIPT_EXECUTION_DEK_PURPOSE,
        "scope": {
            "organizationId": transport["organizationId"],
            "vaultId": transport["vaultId"],
            "entryId": transport["scriptEntryId"],
            "grantOrRequestId": transport["grantId"],
            "agentId": transport["agentId"],
        },
        "resourceRevision": transport["packageRevision"],
        "wrappedKeyVersion": 1,
        "recipientKeyKind": AGENT_ENCRYPTION_KEY_KIND,
        "recipientKeyVersion": transport["recipientAgentKeyVersion"],
        "recipientFingerprint": transport["recipientAgentKeyFingerprint"],
        "parentDescriptorHash": b64(parent_descriptor_hash),
    })
}

/// A hybrid publication selects the successor format; an Ed25519 publication keeps the frozen one.
fn hybrid_publication(
    publication: Option<&Value>,
    key_version: u32,
) -> Result<Option<&Value>, JsError> {
    let Some(publication) = publication else {
        return Ok(None);
    };
    if publication["keyKind"] != VAULT_SIGNING_KEY_KIND || publication["keyVersion"] != key_version
    {
        return Err(error(
            "Vault signing publication does not match the signing key version",
        ));
    }
    if publication["signatureSuiteId"] == ED25519_SUITE {
        return Ok(None);
    }
    signature_suite_api::signing_key_fingerprint(publication).map_err(|code| error(code.code()))?;
    Ok(Some(publication))
}

/// `[publicKey, seed || publicKey]` of a 32-byte seed or a canonical 64-byte Ed25519 key.
fn normalize_vault_signing_key(value: &[u8]) -> Result<([u8; 32], Zeroizing<Vec<u8>>), JsError> {
    if value.len() != 32 && value.len() != 64 {
        return Err(range_error(
            "Vault signing private key must be a 32-byte seed or 64-byte Ed25519 key",
        ));
    }
    let public_key = ed25519::public_key(&value[..32]).map_err(|_| {
        range_error("Vault signing private key must be a 32-byte seed or 64-byte Ed25519 key")
    })?;
    let mut private_key = Zeroizing::new(value[..32].to_vec());
    private_key.extend_from_slice(&public_key);
    if value.len() == 64 && !palladin_crypto_primitives::constant_time_equal(&private_key, value) {
        return Err(error("Vault signing private key is not canonical"));
    }
    Ok((public_key, private_key))
}

fn sign_package(
    unsigned: &Value,
    hybrid: Option<&Value>,
    private_key: &[u8],
    ed25519_key: Option<&[u8]>,
) -> Result<String, JsError> {
    let domain = json!(PACKAGE_SIGNATURE_DOMAIN);
    let input = Zeroizing::new(vault_object::signature_input(&domain, unsigned)?);
    match (hybrid, ed25519_key) {
        (Some(publication), _) => {
            let suite = &publication["signatureSuiteId"];
            let mut derived = signature_suite_api::derive_signing_public_key(suite, private_key)
                .map_err(|code| error(code.code()))?;
            let matches = publication["publicKey"] == b64(&derived);
            derived.zeroize();
            if !matches {
                return Err(error("Signing key does not match its publication"));
            }
            signature_suite_api::sign_with_suite(suite, private_key, &domain, &input)
                .map_err(|code| error(code.code()))
        }
        (None, Some(key)) => ed25519::sign(key, &input)
            .map(|signature| b64(&signature))
            .map_err(|_| error("Ed25519 private key must be 64 bytes")),
        (None, None) => Err(error("Vault signing key is missing")),
    }
}

/// An opened package: binding, manifest and the exact referenced grant payloads.
pub struct OpenedPackage {
    pub binding: Value,
    pub manifest: Value,
    pub entries: Vec<(String, String, Zeroizing<Vec<u8>>)>,
}

/// `openScriptExecutionPackage`: the expected context, the producer signature and every binding
/// are checked against `expected` (authenticated state), never against the package itself.
pub fn open_package(
    package: &Value,
    recipient_key_suite_id: &str,
    recipient_private_key: &[u8],
    expected: &Value,
) -> Result<OpenedPackage, JsError> {
    let transport = normalize_transport_binding(package)?;
    let expected_object = expected
        .as_object()
        .ok_or_else(|| type_error("Invalid expected Script execution context"))?;
    assert_uint64(
        text(expected_object, "scriptRevision")?,
        "Expected Script revision",
    )?;
    assert_uint64(
        text(expected_object, "packageRevision")?,
        "Expected package revision",
    )?;
    let coordinates = [
        "organizationId",
        "vaultId",
        "grantId",
        "agentId",
        "agentAccessEpoch",
        "scriptEntryId",
        "scriptRevision",
        "packageRevision",
        "recipientAgentKeyVersion",
        "vaultSigningKeyVersion",
        "vaultSigningKeyFingerprint",
    ];
    if coordinates
        .iter()
        .any(|field| expected_object.get(*field) != transport.get(*field))
    {
        return Err(error(
            "Script execution package does not match the requested execution context",
        ));
    }
    let ciphertext = package["encodedPackageCiphertext"]
        .as_str()
        .unwrap_or_default();
    let maximum = (MAX_PACKAGE_BYTES * 4).div_ceil(3);
    if ciphertext.is_empty()
        || ciphertext.len() > maximum
        || ciphertext.len() % 4 == 1
        || !ciphertext
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        || !package["producerSignature"].is_string()
    {
        return Err(error(
            "Script execution package producer authentication is invalid",
        ));
    }
    let publication = expected_publication(expected_object)?;
    match (
        publication.signature_suite_id.as_str(),
        package.get("signatureSuiteId"),
    ) {
        (ED25519_SUITE, Some(_)) => {
            return Err(error(
                "Script execution package producer suite does not match the Vault key",
            ));
        }
        (suite, None) if suite != ED25519_SUITE => return Err(error("legacy-format-rejected")),
        _ => {}
    }
    let typed: crate::script_execution::ScriptExecutionEncryptedPackage =
        serde_json::from_value(package.clone())
            .map_err(|_| type_error("Invalid Script execution package"))?;
    if publication.signature_suite_id == ED25519_SUITE
        && !(typed.producer_signature.len() == 86
            && typed
                .producer_signature
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'))
    {
        return Err(error(
            "Script execution package producer authentication is invalid",
        ));
    }
    let unsigned = typed
        .producer_canonical()
        .map_err(|_| type_error("Invalid Script execution package"))?;
    crate::verify_vault_producer_signature(
        &publication,
        crate::SignatureProfile::ScriptExecutionPackage,
        typed.signature_suite_id.as_deref(),
        typed.vault_signing_key_version,
        &typed.vault_signing_key_fingerprint,
        &typed.producer_signature,
        &unsigned,
    )
    .map_err(|_| error("Script execution package producer signature is invalid"))?;
    let recipient_public_key =
        key_wrapper_api::derive_recipient_public_key(recipient_key_suite_id, recipient_private_key)
            .map_err(wrapper_error)?;
    let package_suite = transport
        .get("wrapperSuiteId")
        .and_then(Value::as_str)
        .unwrap_or(LEGACY_WRAPPER_SUITE);
    let recipient_matches = package_suite == recipient_key_suite_id
        && key_wrapper_api::compute_recipient_fingerprint(
            package_suite,
            f64::from(AGENT_ENCRYPTION_KEY_KIND),
            &recipient_public_key,
        )
        .is_ok_and(|fingerprint| transport["recipientAgentKeyFingerprint"] == b64(&fingerprint));
    if !recipient_matches {
        return Err(error(
            "Script execution package recipient does not match the Agent key",
        ));
    }

    let suite = crate::WrapperSuite::from_id(recipient_key_suite_id).map_err(|_| JsError {
        kind: "KeyWrapperError",
        message: "unsupported-suite".into(),
    })?;
    let identity =
        crate::EncryptionIdentity::from_suite_private_key(suite, recipient_private_key.to_vec())
            .map_err(|_| JsError {
                kind: "KeyWrapperError",
                message: "recipient-mismatch".into(),
            })?;
    let keys = crate::AgentEncryptionKeys::new(identity, None)
        .map_err(|_| error("Script execution package recipient does not match the Agent key"))?;
    let context = crate::script_execution::ExpectedScriptExecutionPackageContext {
        organization_id: text(expected_object, "organizationId")?.to_owned(),
        vault_id: text(expected_object, "vaultId")?.to_owned(),
        grant_id: text(expected_object, "grantId")?.to_owned(),
        agent_id: text(expected_object, "agentId")?.to_owned(),
        agent_access_epoch: u32_field(expected_object, "agentAccessEpoch")?,
        script_entry_id: text(expected_object, "scriptEntryId")?.to_owned(),
        script_revision: text(expected_object, "scriptRevision")?.to_owned(),
        package_revision: text(expected_object, "packageRevision")?.to_owned(),
        recipient_agent_key_version: u32_field(expected_object, "recipientAgentKeyVersion")?,
        vault_signing_key_version: u32_field(expected_object, "vaultSigningKeyVersion")?,
        vault_signing_key_fingerprint: text(expected_object, "vaultSigningKeyFingerprint")?
            .to_owned(),
        vault_signing_key: publication,
    };
    let opened = crate::script_execution::open_script_execution_package(typed, &keys, &context)
        .map_err(|error_value| match error_value {
            crate::CryptoError::AuthenticationFailed => {
                error("Script execution package producer signature is invalid")
            }
            _ => error("Script execution package is invalid"),
        })?;
    let manifest = manifest_value(&opened.manifest)?;
    let binding = serde_json::to_value(&opened.binding)
        .map_err(|_| type_error("Invalid Script execution package binding"))?;
    assert_package(&binding, &manifest, &binding["scopes"])?;
    let entries = opened
        .entries
        .into_iter()
        .map(|entry| {
            (
                entry.entry_id,
                entry.entry_revision,
                Zeroizing::new(
                    entry
                        .encoded_grant_payload
                        .expose_for_crypto_operation()
                        .to_vec(),
                ),
            )
        })
        .collect();
    Ok(OpenedPackage {
        binding,
        manifest,
        entries,
    })
}

fn u32_field(object: &Map<String, Value>, field: &str) -> Result<u32, JsError> {
    object
        .get(field)
        .and_then(Value::as_u64)
        .and_then(|value| u32::try_from(value).ok())
        .ok_or_else(|| type_error(format!("Invalid Script execution {field}")))
}

/// The pinned Vault signing key: its publication, or a raw Ed25519 key of a Vault whose pinned
/// key is `palladin-ed25519-v1` (`vaultSigningPublicKey`, base64url in JSON).
fn expected_publication(
    expected: &Map<String, Value>,
) -> Result<crate::SigningKeyPublication, JsError> {
    let version = u32_field(expected, "vaultSigningKeyVersion")?;
    if let Some(publication) = expected
        .get("vaultSigningPublication")
        .filter(|value| !value.is_null())
    {
        return serde_json::from_value(publication.clone())
            .map_err(|_| error("Script execution package producer signature is invalid"));
    }
    let public_key = expected
        .get("vaultSigningPublicKey")
        .and_then(Value::as_str)
        .filter(|key| key.len() == 43)
        .ok_or_else(|| error("Script execution package producer authentication is invalid"))?;
    Ok(crate::SigningKeyPublication {
        signature_suite_id: ED25519_SUITE.to_owned(),
        key_kind: VAULT_SIGNING_KEY_KIND,
        key_version: version,
        public_key: public_key.to_owned(),
    })
}

/// `validateScriptExecutionParameters`: the declared values, checked and in canonical form.
pub fn validate_parameters(definitions: &Value, values: &Value) -> Result<Value, JsError> {
    let definitions = definitions
        .as_array()
        .filter(|definitions| definitions.len() <= 32)
        .ok_or_else(|| type_error("Invalid Script parameter definitions"))?
        .iter()
        .map(parameter)
        .collect::<Result<Vec<_>, _>>()?;
    let definitions = sorted_unique(
        definitions,
        |definition| definition.name.clone(),
        "Script parameter names",
    )?;
    validate_parameter_definitions(&definitions)?;
    let values = values
        .as_object()
        .ok_or_else(|| error("Script parameters must be an object"))?;
    if values.keys().any(|name| {
        !definitions
            .iter()
            .any(|definition| &definition.name == name)
    }) {
        return Err(error("Script parameters contain an undeclared name"));
    }
    let mut validated = Map::new();
    for definition in &definitions {
        let Some(value) = values.get(&definition.name) else {
            if definition.required {
                return Err(error("A required Script parameter is missing"));
            }
            continue;
        };
        validate_parameter_value(definition, value, true)?;
        let scalar = match value {
            Value::String(text) => text.encode_utf16().count() <= 8_192,
            Value::Number(_) => value.as_f64().is_some_and(f64::is_finite),
            Value::Bool(_) => true,
            _ => false,
        };
        if !scalar {
            return Err(type_error("Invalid Script parameter value"));
        }
        validated.insert(definition.name.clone(), value.clone());
    }
    let validated = Value::Object(validated);
    if canonical(&validated)?.len() > 32_768 {
        return Err(error("Script parameters exceed the request limit"));
    }
    Ok(validated)
}

#[cfg(test)]
mod tests {
    use secrecy::ExposeSecret;

    use super::*;

    const VAULT: &str = "11112222-3333-4444-8555-666677778888";
    const SCRIPT: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    const KEY_ENTRY: &str = "0f0e0d0c-0b0a-4908-8706-050403020100";
    const GRANT: &str = "22223333-4444-4555-8666-777788889999";

    fn key_secret() -> Vec<u8> {
        vault_plaintext::encode_member_secret(&json!({
            "schema": "palladin.member-secret.v1", "memberLabel": "Key", "agentLabel": "Key",
            "discoverable": true, "description": null, "icon": null, "color": null, "entryType": "key",
            "agentFieldAccess": { "memberLabel": "never", "agentLabel": "discovery", "description": "never",
                "icon": "never", "color": "never", "entryType": "discovery", "key.value": "onGrantValue",
                "notes": "never" },
            "content": { "value": "synthetic-key", "notes": null, "customFields": [] },
        }))
        .unwrap()
        .to_vec()
    }

    fn manifest() -> Value {
        build_manifest(
            &json!({
                "organizationId": "00112233-4455-6677-8899-aabbccddeeff",
                "agentId": "fedcba98-7654-4321-8765-abcdefabcdef", "agentAccessEpoch": 3,
                "vaultId": VAULT, "scriptEntryId": SCRIPT, "scriptRevision": "7",
                "memberSecret": { "entryType": "script", "description": "  Rotate  ", "content": {
                    "source": "echo $API_KEY", "interpreter": "sh",
                    "refs": [{ "env": "API_KEY", "vaultId": VAULT, "entryId": KEY_ENTRY, "fieldId": "key.value" }],
                } },
                "referenceRevisions": { KEY_ENTRY: "3" },
            }),
            true,
        )
        .unwrap()
    }

    #[test]
    fn a_sealed_package_opens_and_refreshes_with_the_next_revision() {
        let manifest = manifest();
        assert_eq!(manifest["description"], "Rotate");
        let recipient = crate::EncryptionIdentity::generate().unwrap();
        let public_key = recipient.public_key().to_vec();
        let stored = recipient.secure_storage_bytes();
        let seed_bytes = &stored.expose_secret()[stored.expose_secret().len() - 32..];
        let seed = [9_u8; 32];
        let signing_public = ed25519::public_key(&seed).unwrap();
        let mut next = manifest.clone();
        next["scriptRevision"] = json!("8");
        let input = |manifest: &'static Value| SealInput {
            manifest,
            grant_id: GRANT,
            package_revision: "1",
            recipient_agent_key_version: 2,
            recipient_key_suite_id: "palladin-xwing-v1",
            recipient_public_key: &[],
            vault_signing_key_version: 5,
            vault_signing_private_key: &[],
            vault_signing_publication: None,
            entries: vec![ReferenceInput {
                entry_id: KEY_ENTRY.into(),
                entry_revision: "3".into(),
                encoded_member_secret: Zeroizing::new(key_secret()),
            }],
            now_ms: 0.0,
            canonical_references: true,
        };
        let manifest: &'static Value = Box::leak(Box::new(manifest));
        let next: &'static Value = Box::leak(Box::new(next));
        let sealed = seal_package(SealInput {
            recipient_public_key: &public_key,
            vault_signing_private_key: &seed,
            ..input(manifest)
        })
        .unwrap();
        let expected = json!({
            "organizationId": "00112233-4455-6677-8899-aabbccddeeff", "vaultId": VAULT, "grantId": GRANT,
            "agentId": "fedcba98-7654-4321-8765-abcdefabcdef", "agentAccessEpoch": 3, "scriptEntryId": SCRIPT,
            "scriptRevision": "7", "packageRevision": "1", "recipientAgentKeyVersion": 2,
            "vaultSigningKeyVersion": 5, "vaultSigningKeyFingerprint": sealed["vaultSigningKeyFingerprint"],
            "vaultSigningPublicKey": b64(&signing_public),
        });
        let opened = open_package(&sealed, "palladin-xwing-v1", seed_bytes, &expected).unwrap();
        assert_eq!(&opened.manifest, manifest);
        assert_eq!(opened.entries.len(), 1);
        let mut tampered = sealed.clone();
        tampered["scriptRevision"] = json!("8");
        assert!(open_package(&tampered, "palladin-xwing-v1", seed_bytes, &expected).is_err());
        let refreshed = refresh_package(
            &sealed,
            SealInput {
                recipient_public_key: &public_key,
                vault_signing_private_key: &seed,
                ..input(next)
            },
        )
        .unwrap();
        assert_eq!(refreshed["packageRevision"], "2");
        assert_eq!(refreshed["grantId"], GRANT);
    }

    #[test]
    fn manifests_reject_reserved_environment_names_and_self_references() {
        let mut manifest = manifest();
        manifest["references"][0]["env"] = json!("LD_PRELOAD");
        assert_eq!(
            normalize_manifest(&manifest).unwrap_err().message,
            "Script reference environment name is reserved or invalid"
        );
        manifest["references"][0]["env"] = json!("API_KEY");
        manifest["references"][0]["entryId"] = json!(SCRIPT);
        assert_eq!(
            normalize_manifest(&manifest).unwrap_err().message,
            "A Script cannot reference its own Entry"
        );
    }
}
