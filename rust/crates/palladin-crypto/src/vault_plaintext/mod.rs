//! The canonical Vault plaintext contract: MemberSecret, MemberVaultMetadata, MemberIndex,
//! AgentDiscovery and GrantPayload v1/v2, with their projections.
//!
//! This is the single MemberSecret parser for every Palladin client. It reproduces the
//! TypeScript `current-vault-plaintext` contract exactly (zod schemas, JavaScript string and
//! number semantics), normalizes authenticated legacy mobile custom fields on read, and fails
//! closed. Error messages never contain field values.

pub(crate) mod js;

pub use js::reject_unpaired_surrogates;
pub(crate) use schema::bank_account_content as validate_bank_account_content;
pub(crate) use schema::is_zod_uuid;
pub(crate) use schema::passkey_content as validate_passkey_content;
pub(crate) mod schema;
mod sign_in;

use serde_json::{Map, Value, json};
use zeroize::{Zeroize, Zeroizing};

use js::{canonical, js_compare, js_sort, parse_json, zeroize_json};
use schema::drop_invalid_icon;
pub use schema::{AGENT_FIELD_ACCESS, UNSUPPORTED_ENTRY_TYPE};
use schema::{
    validate_agent_discovery, validate_grant_payload_shape, validate_grant_payload_v2_fields,
    validate_member_index, validate_member_secret, validate_member_vault_metadata,
    validate_public_asset_icon, validate_read_agent_discovery, validate_read_member_index,
};
pub use sign_in::{
    SIGN_IN_FIELD_TYPE, SIGN_IN_FIELD_TYPE_V2, canonical_sign_in_discovery, is_sign_in_method_id,
    is_sign_in_method_value, sign_in_allowed_access, sign_in_discovery_field,
};

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum PlaintextError {
    #[error("Invalid JSON")]
    InvalidJson,
    #[error("The encoded data was not valid for encoding utf-8")]
    InvalidUtf8,
    #[error("Duplicate JSON property")]
    DuplicateProperty(String),
    #[error("Canonical Vault JSON permits bounded integers only")]
    NonCanonicalNumber,
    #[error("Unsupported canonical JSON value")]
    UnsupportedCanonical,
    #[error("Vault plaintext does not match its schema")]
    Schema,
    #[error("{0}")]
    Rule(&'static str),
    #[error("Unsafe AgentFieldAccess for {0}")]
    UnsafeAccess(String),
    #[error("Field {0} is not registered in GrantPayload v1")]
    UnregisteredField(String),
    #[error("Field {0} is not grantable")]
    NotGrantable(String),
    #[error("Unknown field kind for {0}")]
    UnknownKind(String),
    #[error("Invalid GrantPayload v2")]
    InvalidGrantPayloadV2,
    #[error("Invalid GrantPayload v3")]
    InvalidGrantPayloadV3,
    #[error("Invalid GrantPayload v5")]
    InvalidGrantPayloadV5,
    #[error("Text contains an unpaired UTF-16 surrogate")]
    UnpairedSurrogate,
}

impl PlaintextError {
    /// The TypeScript error class the facades rethrow for this error.
    #[must_use]
    pub const fn js_kind(&self) -> &'static str {
        match self {
            Self::Schema => "PlaintextSchemaError",
            Self::InvalidJson | Self::DuplicateProperty(_) => "SyntaxError",
            Self::InvalidUtf8
            | Self::NonCanonicalNumber
            | Self::UnsupportedCanonical
            | Self::UnpairedSurrogate => "TypeError",
            _ => "Error",
        }
    }
}

/// A validated JSON document holding Vault plaintext; every string is wiped on drop.
#[derive(Debug, PartialEq)]
pub struct VaultJson(Value);

impl VaultJson {
    #[must_use]
    pub fn as_value(&self) -> &Value {
        &self.0
    }

    /// The canonical encoding (sorted keys, no whitespace).
    pub fn to_canonical_bytes(&self) -> Result<Zeroizing<Vec<u8>>, PlaintextError> {
        canonical(&self.0).map(|text| Zeroizing::new(text.into_bytes()))
    }

    fn field(&self, name: &str) -> &Value {
        &self.0[name]
    }
}

impl Clone for VaultJson {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl Drop for VaultJson {
    fn drop(&mut self) {
        zeroize_json(&mut self.0);
    }
}

/// A MemberSecret that passed the schema and the AgentFieldAccess policy.
pub type MemberSecret = VaultJson;

pub fn parse_member_secret(bytes: &[u8]) -> Result<MemberSecret, PlaintextError> {
    let mut value = Sensitive(parse_json(bytes)?);
    normalize_legacy_custom_fields(&mut value.0);
    drop_invalid_icon(&mut value.0);
    validate_member_secret(&mut value.0)?;
    Ok(VaultJson(value.take()))
}

/// Validates a MemberSecret for writing. Legacy shapes are never accepted on write. Structural
/// text is normalized to NFC first; values are kept byte for byte.
pub fn encode_member_secret(value: &Value) -> Result<Zeroizing<Vec<u8>>, PlaintextError> {
    let mut value = Sensitive(value.clone());
    normalize_member_secret_text(&mut value.0);
    validate_member_secret(&mut value.0)?;
    canonical(&value.0).map(|text| Zeroizing::new(text.into_bytes()))
}

pub fn validated_member_secret(value: &Value) -> Result<MemberSecret, PlaintextError> {
    let mut value = Sensitive(value.clone());
    normalize_member_secret_text(&mut value.0);
    validate_member_secret(&mut value.0)?;
    Ok(VaultJson(value.take()))
}

/// The caller's object, once a copy passed the schema and the policy. Projections read it as
/// given (no defaults or trimming), as the TypeScript API does, except that structural text is
/// NFC exactly as it will be sealed.
pub fn checked_member_secret(value: &Value) -> Result<MemberSecret, PlaintextError> {
    validated_member_secret(value)?;
    let mut value = Sensitive(value.clone());
    normalize_member_secret_text(&mut value.0);
    Ok(VaultJson(value.take()))
}

pub fn parse_member_vault_metadata(bytes: &[u8]) -> Result<VaultJson, PlaintextError> {
    let mut value = Sensitive(parse_json(bytes)?);
    drop_invalid_icon(&mut value.0);
    validate_member_vault_metadata(&mut value.0)?;
    Ok(VaultJson(value.take()))
}

pub fn encode_member_vault_metadata(value: &Value) -> Result<Zeroizing<Vec<u8>>, PlaintextError> {
    let mut value = Sensitive(value.clone());
    for field in ["name", "description"] {
        normalize_text(value.0.get_mut(field));
    }
    normalize_glyph(value.0.get_mut("icon"));
    validate_member_vault_metadata(&mut value.0)?;
    canonical(&value.0).map(|text| Zeroizing::new(text.into_bytes()))
}

/// An Entry type this core does not know reads as `entryType: "unsupported"`; every other rule
/// still applies. Its MemberSecret and grants do not open.
pub fn parse_member_index(bytes: &[u8]) -> Result<VaultJson, PlaintextError> {
    let mut value = Sensitive(parse_json(bytes)?);
    drop_invalid_icon(&mut value.0);
    validate_read_member_index(&mut value.0)?;
    Ok(VaultJson(value.take()))
}

pub fn encode_member_index(value: &Value) -> Result<Zeroizing<Vec<u8>>, PlaintextError> {
    let mut value = Sensitive(value.clone());
    validate_member_index(&mut value.0)?;
    canonical(&value.0).map(|text| Zeroizing::new(text.into_bytes()))
}

/// Reports an unknown Entry type like [`parse_member_index`].
pub fn parse_agent_discovery(bytes: &[u8]) -> Result<VaultJson, PlaintextError> {
    let mut value = Sensitive(parse_json(bytes)?);
    validate_read_agent_discovery(&mut value.0)?;
    Ok(VaultJson(value.take()))
}

pub fn encode_agent_discovery(value: &Value) -> Result<Zeroizing<Vec<u8>>, PlaintextError> {
    let mut value = Sensitive(value.clone());
    validate_agent_discovery(&mut value.0)?;
    canonical(&value.0).map(|text| Zeroizing::new(text.into_bytes()))
}

pub fn parse_grant_payload(bytes: &[u8]) -> Result<VaultJson, PlaintextError> {
    let mut value = Sensitive(parse_json(bytes)?);
    validate_current_grant_payload(&mut value.0)?;
    Ok(VaultJson(value.take()))
}

pub fn encode_grant_payload(value: &Value) -> Result<Zeroizing<Vec<u8>>, PlaintextError> {
    let mut value = Sensitive(value.clone());
    validate_current_grant_payload(&mut value.0)?;
    canonical(&value.0).map(|text| Zeroizing::new(text.into_bytes()))
}

/// Script packages carry exact reference IDs (including Discovery fields), not public grant
/// field IDs: the GrantPayload v1 shape plus the script-execution v1 mode binding (a TOTP is a
/// derived code, any other field a value or a runtime value).
pub fn encode_script_reference_payload(
    value: &Value,
) -> Result<Zeroizing<Vec<u8>>, PlaintextError> {
    let value = Sensitive(value.clone());
    validate_script_reference_payload(&value.0)?;
    canonical(&value.0).map(|text| Zeroizing::new(text.into_bytes()))
}

/// The `encodedGrantPayload` of a script execution package entry; `parse_grant_payload` is the
/// stricter Grant contract and refuses the Discovery fields a Script reference may carry.
pub fn parse_script_reference_payload(bytes: &[u8]) -> Result<VaultJson, PlaintextError> {
    let mut value = Sensitive(parse_json(bytes)?);
    validate_script_reference_payload(&value.0)?;
    Ok(VaultJson(value.take()))
}

fn validate_script_reference_payload(value: &Value) -> Result<(), PlaintextError> {
    validate_grant_payload_shape(value, "palladin.grant-payload.v1")?;
    let fields = value["fields"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    for field in fields {
        let derived = field["kind"] == "totp";
        let mode_matches = if derived {
            field["mode"] == "derived"
        } else {
            field["mode"] == "value" || field["mode"] == "runtime"
        };
        if !mode_matches {
            return Err(PlaintextError::Rule(
                "Script reference field mode does not match its kind",
            ));
        }
        if derived && !field["value"].is_null() {
            schema::validate_derived_totp_output(&field["value"])?;
        }
    }
    Ok(())
}

/// GrantPayload v2 must arrive in canonical form; any deviation is the same opaque error.
pub fn parse_grant_payload_v2(bytes: &[u8]) -> Result<VaultJson, PlaintextError> {
    let result = (|| {
        let mut value = Sensitive(parse_json(bytes)?);
        let canonical_text = Zeroizing::new(canonical(&value.0)?);
        if canonical_text.as_bytes() != bytes {
            return Err(PlaintextError::InvalidGrantPayloadV2);
        }
        validate_grant_payload_v2(&mut value.0)?;
        Ok(VaultJson(value.take()))
    })();
    result.map_err(|_| PlaintextError::InvalidGrantPayloadV2)
}

pub fn encode_grant_payload_v2(value: &Value) -> Result<Zeroizing<Vec<u8>>, PlaintextError> {
    let mut value = Sensitive(value.clone());
    validate_grant_payload_v2(&mut value.0)?;
    canonical(&value.0).map(|text| Zeroizing::new(text.into_bytes()))
}

/// GrantPayload v3 must arrive in canonical form; any deviation is the same opaque error.
pub fn parse_grant_payload_v3(bytes: &[u8]) -> Result<VaultJson, PlaintextError> {
    parse_labelled_grant_payload(bytes, LabelledSchema::V3)
}

pub fn encode_grant_payload_v3(value: &Value) -> Result<Zeroizing<Vec<u8>>, PlaintextError> {
    encode_labelled_grant_payload(value, LabelledSchema::V3)
}

/// GrantPayload v5 must arrive in canonical form; any deviation is the same opaque error.
pub fn parse_grant_payload_v5(bytes: &[u8]) -> Result<VaultJson, PlaintextError> {
    parse_labelled_grant_payload(bytes, LabelledSchema::V5)
}

pub fn encode_grant_payload_v5(value: &Value) -> Result<Zeroizing<Vec<u8>>, PlaintextError> {
    encode_labelled_grant_payload(value, LabelledSchema::V5)
}

/// v5 has the v3 plaintext and registers the Hermes and Playwright methods; it also carries a
/// passkey in the v4 shape.
#[derive(Clone, Copy, Debug, PartialEq)]
enum LabelledSchema {
    V3,
    V5,
}

impl LabelledSchema {
    const fn schema(self) -> &'static str {
        match self {
            Self::V3 => "palladin.grant-payload.v3",
            Self::V5 => GRANT_PAYLOAD_V5_SCHEMA,
        }
    }

    const fn error(self) -> PlaintextError {
        match self {
            Self::V3 => PlaintextError::InvalidGrantPayloadV3,
            Self::V5 => PlaintextError::InvalidGrantPayloadV5,
        }
    }
}

fn parse_labelled_grant_payload(
    bytes: &[u8],
    version: LabelledSchema,
) -> Result<VaultJson, PlaintextError> {
    let result = (|| {
        let mut value = Sensitive(parse_json(bytes)?);
        let canonical_text = Zeroizing::new(canonical(&value.0)?);
        if canonical_text.as_bytes() != bytes {
            return Err(version.error());
        }
        validate_labelled_grant_payload(&mut value.0, version)?;
        Ok(VaultJson(value.take()))
    })();
    result.map_err(|_| version.error())
}

fn encode_labelled_grant_payload(
    value: &Value,
    version: LabelledSchema,
) -> Result<Zeroizing<Vec<u8>>, PlaintextError> {
    let mut value = Sensitive(value.clone());
    validate_labelled_grant_payload(&mut value.0, version)?;
    canonical(&value.0).map(|text| Zeroizing::new(text.into_bytes()))
}

/// v2 plus the Member's label on every granted custom field and on no other field. A label only
/// selects among granted fields; it is never an identifier or an authorization.
fn validate_labelled_grant_payload(
    value: &mut Value,
    version: LabelledSchema,
) -> Result<(), PlaintextError> {
    let schema = version.schema();
    if version == LabelledSchema::V5 && value.get("entryType") == Some(&json!("passkey")) {
        return if is_passkey_grant_payload(value, schema) {
            Ok(())
        } else {
            Err(version.error())
        };
    }
    validate_grant_payload_shape(value, schema).map_err(|_| version.error())?;
    validate_grant_payload_v2_fields(value).map_err(|_| version.error())?;
    let fields = value["fields"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    for field in fields {
        let label = match field.get("label") {
            None => None,
            Some(label) => Some(label.as_str().ok_or(version.error())?),
        };
        if !crate::envelope::is_valid_grant_field_label(
            schema,
            field["id"].as_str().unwrap_or_default(),
            label,
        ) {
            return Err(version.error());
        }
    }
    Ok(())
}

fn validate_current_grant_payload(value: &mut Value) -> Result<(), PlaintextError> {
    validate_grant_payload_shape(value, "palladin.grant-payload.v1")?;
    schema::validate_grant_fields(value, schema::validate_derived_totp_output)
}

fn validate_grant_payload_v2(value: &mut Value) -> Result<(), PlaintextError> {
    validate_grant_payload_shape(value, "palladin.grant-payload.v2")
        .map_err(|_| PlaintextError::InvalidGrantPayloadV2)?;
    validate_grant_payload_v2_fields(value).map_err(|_| PlaintextError::InvalidGrantPayloadV2)
}

/// Mobile releases before CVT-684 wrote `{id: <uuid>, label, kind, value, includeInMemberIndex}`.
/// Immutable Entry history still holds those authenticated versions, so reads normalize them to
/// the canonical shape; every write path accepts only the canonical schema.
fn normalize_legacy_custom_fields(value: &mut Value) {
    let Some(fields) = value
        .get_mut("content")
        .and_then(Value::as_object_mut)
        .and_then(|content| content.get_mut("customFields"))
        .and_then(Value::as_array_mut)
    else {
        return;
    };
    for field in fields.iter_mut() {
        if let Some(canonical_field) = schema::legacy_mobile_custom_field(field) {
            let mut previous = std::mem::replace(field, canonical_field);
            zeroize_json(&mut previous);
        }
    }
}

fn entry_type(secret: &MemberSecret) -> &str {
    secret.field("entryType").as_str().unwrap_or_default()
}

static EMPTY: std::sync::LazyLock<Map<String, Value>> = std::sync::LazyLock::new(Map::new);

fn content(secret: &MemberSecret) -> &Map<String, Value> {
    secret.0["content"].as_object().unwrap_or(&EMPTY)
}

fn custom_fields(secret: &MemberSecret) -> &[Value] {
    content(secret)["customFields"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
}

fn access(secret: &MemberSecret) -> &Map<String, Value> {
    secret.0["agentFieldAccess"].as_object().unwrap_or(&EMPTY)
}

fn custom_field<'a>(secret: &'a MemberSecret, id: &str) -> Option<&'a Value> {
    custom_fields(secret)
        .iter()
        .find(|field| field["id"].as_str() == Some(id))
}

fn field_value<'a>(secret: &'a MemberSecret, id: &str) -> Option<&'a Value> {
    crate::js_value::defined(raw_field_value(secret, id))
}

fn raw_field_value<'a>(secret: &'a MemberSecret, id: &str) -> Option<&'a Value> {
    match id {
        "memberLabel" | "agentLabel" | "description" | "icon" | "color" | "entryType" => {
            secret.0.get(id)
        }
        "notes" => content(secret).get("notes"),
        "mcp.authKind" => content(secret).get("auth")?.get("kind"),
        "mcp.catalogKey" => content(secret).get("catalogKey")?.get("value"),
        "mcp.host" => content(secret).get("server")?.get("host"),
        custom if custom.starts_with("custom:") => {
            custom_field(secret, custom).map(|field| &field["value"])
        }
        _ => {
            let entry_type = entry_type(secret);
            let name = id.strip_prefix(entry_type)?.strip_prefix('.')?;
            let allowed: &[&str] = match entry_type {
                "key" => &["value", "url"],
                "credential" => &["username", "password", "url", "urlDomain", "totp"],
                "script" => &["source", "interpreter", "refs"],
                "creditCard" => &[
                    "cardholderName",
                    "cardNumber",
                    "cvv",
                    "expiryMonth",
                    "expiryYear",
                    "billingAddress",
                ],
                // Only what Agent Discovery may show; no projection reads the other fields.
                "passkey" => &["rpId", "username"],
                _ => &[],
            };
            allowed
                .contains(&name)
                .then(|| content(secret).get(name))
                .flatten()
        }
    }
}

/// `PL61 •••• 2874`: what a list shows and searches without opening the MemberSecret. An IBAN that
/// passed the schema is ASCII with at least 15 characters.
fn masked_iban(iban: &Value) -> String {
    let iban = iban.as_str().unwrap_or_default();
    format!(
        "{} •••• {}",
        iban.get(..4).unwrap_or_default(),
        iban.get(iban.len().saturating_sub(4)..).unwrap_or_default()
    )
}

const MAX_MEMBER_INDEX_CUSTOM_FIELDS: usize = 20;

pub fn project_member_index(secret: &MemberSecret) -> Result<VaultJson, PlaintextError> {
    let custom_index: Vec<Value> = custom_fields(secret)
        .iter()
        .filter(|field| {
            matches!(field["type"].as_str(), Some("text" | "multiline"))
                && field["value"].is_string()
        })
        // The index is a search aid: more eligible fields than it holds must never block saving
        // the Entry, so the first MAX_MEMBER_INDEX_CUSTOM_FIELDS in field order are indexed.
        .take(MAX_MEMBER_INDEX_CUSTOM_FIELDS)
        .map(|field| json!({ "id": field["id"], "label": field["label"], "value": field["value"] }))
        .collect();
    let mut custom_index = Sensitive(Value::Array(custom_index));
    let content = content(secret);
    let (username, url_domain) = match entry_type(secret) {
        "credential" => (content["username"].clone(), content["urlDomain"].clone()),
        "passkey" => (content["username"].clone(), content["rpId"].clone()),
        "mcp" => (Value::Null, content["server"]["host"].clone()),
        "bankAccount" => (json!(masked_iban(&content["iban"])), Value::Null),
        _ => (Value::Null, Value::Null),
    };
    let mut index = Sensitive(json!({
        "schema": "palladin.member-index.v1",
        "entryType": secret.field("entryType"),
        "memberLabel": secret.field("memberLabel"),
        "description": secret.field("description"),
        "icon": secret.field("icon"),
        "color": secret.field("color"),
        "username": username,
        "urlDomain": url_domain,
        "customIndex": custom_index.take(),
    }));
    validate_member_index(&mut index.0)?;
    Ok(VaultJson(index.take()))
}

pub fn project_agent_discovery(secret: &MemberSecret) -> Result<Option<VaultJson>, PlaintextError> {
    if secret.field("discoverable") != &Value::Bool(true) {
        return Ok(None);
    }
    let mut ids: Vec<String> = access(secret)
        .iter()
        .filter(|(id, mode)| {
            mode.as_str() == Some("discovery")
                && id.as_str() != "agentLabel"
                && id.as_str() != "entryType"
        })
        .map(|(id, _)| id.clone())
        .collect();
    js_sort(&mut ids);
    let mut fields: Vec<Value> = ids
        .iter()
        .filter_map(|id| {
            field_value(secret, id)
                .and_then(Value::as_str)
                // Discovery of an MCP Entry never carries an empty description.
                .filter(|value| entry_type(secret) != "mcp" || !value.is_empty())
                .map(|value| json!({ "id": id, "value": value }))
        })
        .collect();
    if let Some((id, value)) = sign_in::project_sign_in_discovery_field(
        entry_type(secret),
        custom_fields(secret),
        access(secret),
    )? {
        fields.push(json!({ "id": id, "value": value }));
    }
    fields.sort_by(|left, right| {
        js_compare(
            left["id"].as_str().unwrap_or_default(),
            right["id"].as_str().unwrap_or_default(),
        )
    });
    let capabilities = match entry_type(secret) {
        "script" => json!(["exec"]),
        "creditCard" | "passkey" => json!(["inject"]),
        "mcp" => json!([]),
        _ => json!(["get", "exec", "inject"]),
    };
    let mut discovery = Map::new();
    discovery.insert("schema".into(), json!("palladin.agent-discovery.v1"));
    discovery.insert("entryType".into(), secret.field("entryType").clone());
    discovery.insert("agentLabel".into(), secret.field("agentLabel").clone());
    discovery.insert("capabilities".into(), capabilities);
    discovery.insert("fields".into(), Value::Array(fields));
    if entry_type(secret) == "script"
        && let Some(execution) = content(secret).get("execution")
    {
        discovery.insert("execution".into(), execution.clone());
    }
    let mut discovery = Sensitive(Value::Object(discovery));
    validate_agent_discovery(&mut discovery.0)?;
    Ok(Some(VaultJson(discovery.take())))
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum PayloadVersion {
    V1 { now_ms: f64 },
    V2,
    V3,
    V5,
}

/// GrantPayload v1 with each TOTP field projected to its code at `now_ms`.
pub fn project_grant_payload(
    secret: &MemberSecret,
    field_ids: &[String],
    now_ms: f64,
) -> Result<VaultJson, PlaintextError> {
    project_payload(secret, field_ids, false, PayloadVersion::V1 { now_ms })
}

/// Opt-in v2 producer; requires a consumer supporting operation-time TOTP sources.
pub fn project_grant_payload_v2(
    secret: &MemberSecret,
    field_ids: &[String],
) -> Result<VaultJson, PlaintextError> {
    project_payload(secret, field_ids, false, PayloadVersion::V2)
}

/// Opt-in v3 producer: v2 plus the Member's label on every granted custom field; requires a
/// v3-capable Agent runtime.
pub fn project_grant_payload_v3(
    secret: &MemberSecret,
    field_ids: &[String],
) -> Result<VaultJson, PlaintextError> {
    project_payload(secret, field_ids, false, PayloadVersion::V3)
}

/// Every Entry type this core reads and writes, in `EntryType` code order. An Agent runtime checks
/// that it handles each of them.
pub const ENTRY_TYPES: [&str; 7] = [
    "key",
    "credential",
    "script",
    "creditCard",
    "passkey",
    "mcp",
    "bankAccount",
];

/// The only field set of a passkey Grant: what signing needs, nothing an Agent could read.
pub const PASSKEY_GRANT_FIELD_IDS: [&str; 5] = [
    "passkey.algorithm",
    "passkey.credentialId",
    "passkey.privateKey",
    "passkey.rpId",
    "passkey.userHandle",
];
pub const PASSKEY_GRANT_PAYLOAD_SCHEMA: &str = "palladin.grant-payload.v4";

/// Whether the agent-access policy of a passkey lets the runtime use it: every signing field is
/// runtime-only, and the rpId may also be the discovery field it is by default.
#[must_use]
pub fn passkey_grant_allowed(secret: &MemberSecret) -> bool {
    entry_type(secret) == "passkey"
        && PASSKEY_GRANT_FIELD_IDS.iter().all(|id| {
            match access(secret).get(*id).and_then(Value::as_str) {
                Some("onGrantRuntime") => true,
                Some("discovery") => *id == "passkey.rpId",
                _ => false,
            }
        })
}

/// GrantPayload v4: the signing material of one passkey for an inject-only Agent Grant. The
/// Agent runtime signs with it in its own process; the key never reaches the model or the page.
pub fn project_passkey_grant_payload(
    secret: &MemberSecret,
    field_ids: &[String],
) -> Result<VaultJson, PlaintextError> {
    passkey_grant_payload(secret, field_ids, PASSKEY_GRANT_PAYLOAD_SCHEMA)
}

fn passkey_grant_payload(
    secret: &MemberSecret,
    field_ids: &[String],
    schema: &str,
) -> Result<VaultJson, PlaintextError> {
    if !passkey_grant_allowed(secret) {
        return Err(PlaintextError::Rule(
            "The passkey's agent-access policy does not allow runtime signing",
        ));
    }
    if field_ids.len() != PASSKEY_GRANT_FIELD_IDS.len()
        || field_ids
            .iter()
            .zip(PASSKEY_GRANT_FIELD_IDS)
            .any(|(id, expected)| id != expected)
    {
        return Err(PlaintextError::Rule(
            "A passkey Grant carries exactly the passkey signing fields",
        ));
    }
    let content = &secret.as_value()["content"];
    let mut passkey = Map::new();
    for key in PASSKEY_PAYLOAD_KEYS {
        passkey.insert(key.into(), content[key].clone());
    }
    Ok(VaultJson(json!({
        "schema": schema,
        "entryType": "passkey",
        "passkey": Value::Object(passkey),
    })))
}

const PASSKEY_PAYLOAD_KEYS: [&str; 5] = [
    "credentialId",
    "rpId",
    "userHandle",
    "algorithm",
    "privateKey",
];

/// A passkey GrantPayload under `schema`: exactly the root keys and the five signing keys, with
/// signing material the runtime accepts.
pub(crate) fn is_passkey_grant_payload(value: &Value, schema: &str) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    let passkey = object.get("passkey").and_then(Value::as_object);
    object.len() == 3
        && object.get("schema").and_then(Value::as_str) == Some(schema)
        && object.get("entryType").and_then(Value::as_str) == Some("passkey")
        && passkey.is_some_and(|passkey| {
            passkey.len() == PASSKEY_PAYLOAD_KEYS.len()
                && PASSKEY_PAYLOAD_KEYS
                    .iter()
                    .all(|key| passkey.contains_key(*key))
        })
        && crate::passkey::AgentPasskey::from_authenticated_content(&object["passkey"]).is_ok()
}

/// Opt-in v5 producer: the v3 plaintext under the schema that registers Hermes and Playwright, or
/// a passkey in the v4 shape; requires a v5-capable Agent runtime.
pub fn project_grant_payload_v5(
    secret: &MemberSecret,
    field_ids: &[String],
) -> Result<VaultJson, PlaintextError> {
    if entry_type(secret) == "passkey" {
        return passkey_grant_payload(secret, field_ids, GRANT_PAYLOAD_V5_SCHEMA);
    }
    project_payload(secret, field_ids, false, PayloadVersion::V5)
}

pub const GRANT_PAYLOAD_V5_SCHEMA: &str = "palladin.grant-payload.v5";

/// Exact Script refs may project discovery fields, only as runtime values (TOTP as a derived
/// code), per the script-execution v1 contract.
pub fn project_script_reference_payload(
    secret: &MemberSecret,
    field_ids: &[String],
    now_ms: f64,
) -> Result<VaultJson, PlaintextError> {
    project_payload(secret, field_ids, true, PayloadVersion::V1 { now_ms })
}

fn project_payload(
    secret: &MemberSecret,
    field_ids: &[String],
    allow_discovery_runtime: bool,
    version: PayloadVersion,
) -> Result<VaultJson, PlaintextError> {
    let entry_type = entry_type(secret);
    if !allow_discovery_runtime && entry_type == "creditCard" {
        return Err(PlaintextError::Rule(
            "Entry type creditCard is not registered in GrantPayload v1",
        ));
    }
    if entry_type == "passkey" {
        return Err(PlaintextError::Rule(
            "Entry type passkey is not registered in any GrantPayload",
        ));
    }
    if entry_type == "bankAccount" {
        return Err(PlaintextError::Rule(
            "Entry type bankAccount is not registered in any GrantPayload",
        ));
    }
    let mut distinct = field_ids.to_vec();
    distinct.sort();
    distinct.dedup();
    if distinct.len() != field_ids.len() {
        return Err(PlaintextError::Rule("Grant field IDs must be distinct"));
    }
    let mut fields = Sensitive(Value::Array(Vec::with_capacity(field_ids.len())));
    for id in field_ids {
        if !allow_discovery_runtime && !is_registered_grant_policy_field(entry_type, id) {
            return Err(PlaintextError::UnregisteredField(id.clone()));
        }
        let access_mode = access(secret).get(id).and_then(Value::as_str);
        let value = field_value(secret, id);
        let custom = custom_field(secret, id);
        let kind = match custom {
            Some(field) => field["type"].as_str().unwrap_or_default(),
            None => match id.as_str() {
                "key.value" | "credential.password" | "creditCard.cardNumber" => "concealed",
                "key.url" | "credential.url" => "url",
                "credential.totp" => "totp",
                "notes" => "multiline",
                "script.source" => "script",
                "script.interpreter" => "interpreter",
                "script.refs" => "refs",
                _ => "text",
            },
        };
        let mode = match access_mode {
            Some("onGrantValue") => Some("value"),
            Some("onGrantDerived") => Some("derived"),
            Some("onGrantRuntime") => Some("runtime"),
            // palladin-protocol script-execution/v1 modeBinding: discovery is runtime-only for
            // an explicit exact Script reference; a TOTP stays a derived code.
            Some("discovery") if allow_discovery_runtime => {
                Some(if kind == "totp" { "derived" } else { "runtime" })
            }
            _ => None,
        };
        let (Some(mode), Some(value)) = (mode, value) else {
            return Err(PlaintextError::NotGrantable(id.clone()));
        };
        if !matches!(
            kind,
            "text" | "multiline" | "concealed" | "url" | "totp" | "script" | "interpreter" | "refs"
        ) {
            return Err(PlaintextError::UnknownKind(id.clone()));
        }
        let payload_id = if !allow_discovery_runtime && id == "notes" {
            format!("{entry_type}.notes")
        } else {
            id.clone()
        };
        let projected = if kind == "totp" && !value.is_null() {
            match version {
                PayloadVersion::V2 | PayloadVersion::V3 | PayloadVersion::V5 => {
                    runtime_totp_source(value)?
                }
                PayloadVersion::V1 { now_ms } => derived_totp(value, now_ms)?,
            }
        } else {
            value.clone()
        };
        if let Value::Array(items) = &mut fields.0 {
            let mut item =
                json!({ "id": payload_id, "kind": kind, "mode": mode, "value": projected });
            if let (PayloadVersion::V3 | PayloadVersion::V5, Some(field), Value::Object(object)) =
                (version, custom, &mut item)
            {
                object.insert("label".into(), field["label"].clone());
            }
            items.push(item);
        }
    }
    if let Value::Array(items) = &mut fields.0 {
        items.sort_by(|left, right| {
            js_compare(
                left["id"].as_str().unwrap_or_default(),
                right["id"].as_str().unwrap_or_default(),
            )
        });
    }
    let schema = match version {
        PayloadVersion::V2 => "palladin.grant-payload.v2",
        PayloadVersion::V3 => "palladin.grant-payload.v3",
        PayloadVersion::V5 => GRANT_PAYLOAD_V5_SCHEMA,
        PayloadVersion::V1 { .. } => "palladin.grant-payload.v1",
    };
    let mut payload =
        Sensitive(json!({ "schema": schema, "entryType": entry_type, "fields": fields.take() }));
    match version {
        PayloadVersion::V2 => validate_grant_payload_v2(&mut payload.0)?,
        PayloadVersion::V3 => validate_labelled_grant_payload(&mut payload.0, LabelledSchema::V3)?,
        PayloadVersion::V5 => validate_labelled_grant_payload(&mut payload.0, LabelledSchema::V5)?,
        PayloadVersion::V1 { .. } if allow_discovery_runtime => {
            validate_script_reference_payload(&payload.0)?;
        }
        PayloadVersion::V1 { .. } => validate_current_grant_payload(&mut payload.0)?,
    }
    Ok(VaultJson(payload.take()))
}

fn runtime_totp_source(value: &Value) -> Result<Value, PlaintextError> {
    let object = value
        .as_object()
        .ok_or(PlaintextError::Rule("Invalid Member TOTP source"))?;
    let mut source = Map::new();
    source.insert("source".into(), json!("totp"));
    for key in ["secret", "algorithm", "digits", "period"] {
        if let Some(item) = object.get(key) {
            source.insert(key.into(), item.clone());
        }
    }
    let mut source = Sensitive(Value::Object(source));
    schema::validate_runtime_totp_source(&source.0)
        .map_err(|_| PlaintextError::Rule("Invalid GrantPayload v2 TOTP source"))?;
    Ok(source.take())
}

fn derived_totp(value: &Value, now_ms: f64) -> Result<Value, PlaintextError> {
    let secret = value["secret"].as_str().ok_or(PlaintextError::Schema)?;
    let algorithm = value["algorithm"].as_str().ok_or(PlaintextError::Schema)?;
    let digits = js::safe_integer(&value["digits"]).ok_or(PlaintextError::Schema)?;
    let period = js::safe_integer(&value["period"]).ok_or(PlaintextError::Schema)?;
    let code = crate::totp::generate(secret, algorithm, digits, period, now_ms)
        .map_err(|_| PlaintextError::Rule("Invalid Member TOTP source"))?;
    Ok(json!({ "code": code.code.as_str(), "expiresIn": code.expires_in }))
}

fn is_registered_grant_policy_field(entry_type: &str, id: &str) -> bool {
    if id.starts_with("custom:") {
        return matches!(entry_type, "key" | "credential" | "script")
            && schema::is_canonical_custom_field_id(id);
    }
    match entry_type {
        "key" => matches!(id, "key.value" | "key.url" | "notes"),
        "credential" => matches!(
            id,
            "credential.username"
                | "credential.password"
                | "credential.url"
                | "credential.totp"
                | "notes"
        ),
        "script" => matches!(id, "script.source" | "script.refs" | "notes"),
        _ => false,
    }
}

#[must_use]
pub fn grant_payload_policy_field_id(entry_type: &str, payload_field_id: &str) -> String {
    if payload_field_id == format!("{entry_type}.notes") {
        "notes".to_owned()
    } else {
        payload_field_id.to_owned()
    }
}

#[must_use]
pub fn list_grantable_field_ids(secret: &MemberSecret) -> Vec<String> {
    let entry_type = entry_type(secret);
    if entry_type == "passkey" {
        return if passkey_grant_allowed(secret) {
            PASSKEY_GRANT_FIELD_IDS.map(str::to_owned).to_vec()
        } else {
            Vec::new()
        };
    }
    let mut ids: Vec<String> = access(secret)
        .iter()
        .filter(|(id, mode)| {
            is_registered_grant_policy_field(entry_type, id)
                && matches!(
                    mode.as_str(),
                    Some("onGrantValue" | "onGrantDerived" | "onGrantRuntime")
                )
        })
        .map(|(id, _)| id.clone())
        .collect();
    js_sort(&mut ids);
    ids
}

#[must_use]
pub fn member_index_search_values(index: &Value) -> Vec<String> {
    let mut values = Vec::new();
    for key in ["memberLabel", "description", "username", "urlDomain"] {
        if let Some(text) = index[key].as_str().filter(|text| !text.is_empty()) {
            values.push(text.to_owned());
        }
    }
    for field in index["customIndex"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
    {
        for key in ["label", "value"] {
            if let Some(text) = field[key].as_str().filter(|text| !text.is_empty()) {
                values.push(text.to_owned());
            }
        }
    }
    values
}

/// The WHATWG URL host of a credential URL or bare host (`https://` is assumed when there is no
/// scheme): lower case, IDNA (punycode), percent-decoded and with canonical IPv4/IPv6. Autofill,
/// discovery and `urlDomain` compare this host, never the stored text, which stays byte for byte.
#[must_use]
pub fn credential_host(url_or_host: &str) -> Option<String> {
    let text = js::js_trim(url_or_host);
    let parsed = if text.contains("://") {
        url::Url::parse(text).ok()?
    } else if names_another_scheme(text) {
        return None;
    } else {
        url::Url::parse(&format!("https://{text}")).ok()?
    };
    if !matches!(parsed.scheme(), "https" | "http") {
        return None;
    }
    parsed
        .host_str()
        .filter(|host| !host.is_empty())
        .map(str::to_owned)
}

/// `mailto:user@example.com` or `javascript:…@host` must not become a host through the userinfo
/// of an assumed `https://`; `host:port` stays a bare host.
fn names_another_scheme(text: &str) -> bool {
    let Some((scheme, rest)) = text.split_once(':') else {
        return false;
    };
    let is_scheme = scheme.starts_with(|first: char| first.is_ascii_alphabetic())
        && scheme
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "+.-".contains(character));
    let port_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let is_port = port_end > 0 && rest[..port_end].bytes().all(|byte| byte.is_ascii_digit());
    is_scheme && !is_port
}

/// Whether two credential URLs or hosts name the same WHATWG host.
#[must_use]
pub fn same_credential_host(left: &str, right: &str) -> bool {
    matches!((credential_host(left), credential_host(right)), (Some(left), Some(right)) if left == right)
}

/// Script execution metadata (`content.execution`) after validation, with the description
/// trimmed as the writer stores it, or `None` when it is not well formed.
#[must_use]
pub fn parse_script_execution_metadata(value: &Value) -> Option<Value> {
    let mut value = value.clone();
    schema::script_execution_metadata(&mut value).ok()?;
    drop_undefined(&mut value);
    Some(value)
}

/// Removes properties that are present but `undefined`, which the schemas treat as absent.
fn drop_undefined(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.retain(|_, item| !crate::js_value::is_undefined(Some(item)));
            map.values_mut().for_each(drop_undefined);
        }
        Value::Array(items) => items.iter_mut().for_each(drop_undefined),
        _ => {}
    }
}

/// `public-asset:{assetId}|{revision}|{encodeURIComponent(url)}`.
pub fn public_asset_icon_reference(asset_id: &str, revision: i64, url: &str) -> String {
    format!(
        "public-asset:{asset_id}|{revision}|{}",
        encode_uri_component(url)
    )
}

/// Parses a `public-asset:` reference with the TypeScript contract's leniency (`Number(text)`
/// revision, trimmed URL). An invalid reference is `None`, which callers show as no icon.
#[must_use]
pub fn parse_public_asset_icon_reference(reference: &str) -> Option<Value> {
    let rest = reference.strip_prefix("public-asset:")?;
    let parts: Vec<&str> = rest.split('|').collect();
    let [asset_id, revision_text, encoded_url] = parts.as_slice() else {
        return None;
    };
    if asset_id.is_empty() || revision_text.is_empty() || encoded_url.is_empty() {
        return None;
    }
    let revision = js_number(revision_text)?;
    let url = decode_uri_component(encoded_url)?;
    let mut icon =
        json!({ "kind": "publicAsset", "assetId": asset_id, "revision": revision, "url": url });
    validate_public_asset_icon(&mut icon).ok()?;
    Some(icon)
}

#[must_use]
pub fn presentation_icon_reference(icon: &Value) -> Option<String> {
    match icon["kind"].as_str()? {
        "glyph" => Some(format!("builtin:{}", icon["value"].as_str()?)),
        "encryptedAsset" => Some(format!("vault-asset:{}", icon["assetId"].as_str()?)),
        "publicAsset" => Some(public_asset_icon_reference(
            icon["assetId"].as_str()?,
            js::safe_integer(&icon["revision"])?,
            icon["url"].as_str()?,
        )),
        _ => None,
    }
}

/// `Number(text)` restricted to what a valid revision can be: a decimal safe integer.
/// `Number(text)` when it is a safe integer (the zod `int()` check that follows).
pub(crate) fn js_number(text: &str) -> Option<Value> {
    let trimmed = js::js_trim(text);
    let radix = [
        ("0x", 16),
        ("0X", 16),
        ("0o", 8),
        ("0O", 8),
        ("0b", 2),
        ("0B", 2),
    ]
    .into_iter()
    .find_map(|(prefix, radix)| trimmed.strip_prefix(prefix).map(|digits| (digits, radix)));
    let number = if let Some((digits, radix)) = radix {
        if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
            return None;
        }
        u64::from_str_radix(digits, radix)
            .ok()
            .and_then(|value| i64::try_from(value).ok())
            .map(|value| value as f64)?
    } else {
        let unsigned = trimmed.strip_prefix(['+', '-']).unwrap_or(trimmed);
        let (mantissa, exponent) = unsigned.split_once(['e', 'E']).unwrap_or((unsigned, ""));
        let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
        let digits = |part: &str| part.bytes().all(|byte| byte.is_ascii_digit());
        let exponent_digits = exponent.strip_prefix(['+', '-']).unwrap_or(exponent);
        let literal = !(whole.is_empty() && fraction.is_empty())
            && digits(whole)
            && digits(fraction)
            && (unsigned.len() == mantissa.len()
                || (!exponent_digits.is_empty() && digits(exponent_digits)));
        if !literal {
            return None;
        }
        trimmed.parse::<f64>().ok()?
    };
    let value = Value::from(number);
    js::safe_integer(&value).map(Value::from)
}

/// `encodeURIComponent`: everything except `A-Z a-z 0-9 - _ . ! ~ * ' ( )` is UTF-8 percent-encoded.
pub(crate) fn encode_uri_component(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&byte) {
            output.push(char::from(byte));
        } else {
            output.push_str(&format!("%{byte:02X}"));
        }
    }
    output
}

/// `decodeURIComponent`; `None` where JavaScript throws `URIError`.
pub(crate) fn decode_uri_component(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            // `from_str_radix` would accept a sign ("%+4"); JavaScript requires two hex digits.
            let hex = value
                .get(index + 1..index + 3)
                .filter(|hex| hex.bytes().all(|byte| byte.is_ascii_hexdigit()))?;
            output.push(u8::from_str_radix(hex, 16).ok()?);
            index += 3;
        } else {
            output.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(output).ok()
}

/// Owns a JSON value holding secrets until it is handed over; wipes it otherwise.
struct Sensitive(Value);

impl Sensitive {
    fn take(&mut self) -> Value {
        std::mem::take(&mut self.0)
    }
}

impl Drop for Sensitive {
    fn drop(&mut self) {
        zeroize_json(&mut self.0);
    }
}

impl Zeroize for VaultJson {
    fn zeroize(&mut self) {
        zeroize_json(&mut self.0);
    }
}

/// Writers normalize structural text (labels, names, descriptions, TOTP issuer/account) to NFC;
/// readers still require it. Secret and other values are never normalized, as NFC would change
/// the bytes a website, script or person receives. A passkey's private key is the exception: it
/// is stored in its one canonical PKCS#8 encoding.
fn normalize_member_secret_text(secret: &mut Value) {
    for field in ["memberLabel", "agentLabel", "description"] {
        normalize_text(secret.get_mut(field));
    }
    normalize_glyph(secret.get_mut("icon"));
    let passkey = secret["entryType"] == "passkey";
    let Some(content) = secret.get_mut("content") else {
        return;
    };
    if passkey {
        crate::passkey::canonicalize_private_key(content);
    }
    normalize_totp_labels(content.get_mut("totp"));
    if let Some(Value::Array(fields)) = content.get_mut("customFields") {
        for field in fields {
            normalize_text(field.get_mut("label"));
            normalize_text(field.get_mut("type"));
            if field["type"] == "totp" {
                normalize_totp_labels(field.get_mut("value"));
            }
        }
    }
    if let Some(execution) = content.get_mut("execution") {
        normalize_text(execution.get_mut("description"));
        if let Some(Value::Array(parameters)) = execution.get_mut("parameters") {
            for parameter in parameters {
                normalize_text(parameter.get_mut("name"));
                normalize_text(parameter.get_mut("description"));
            }
        }
    }
}

fn normalize_totp_labels(totp: Option<&mut Value>) {
    if let Some(totp) = totp {
        normalize_text(totp.get_mut("issuer"));
        normalize_text(totp.get_mut("account"));
    }
}

fn normalize_glyph(icon: Option<&mut Value>) {
    if let Some(icon) = icon.filter(|icon| icon["kind"] == "glyph") {
        normalize_text(icon.get_mut("value"));
    }
}

fn normalize_text(value: Option<&mut Value>) {
    if let Some(Value::String(text)) = value
        && !js::is_nfc(text)
    {
        let mut normalized = js::to_nfc(text).into_owned();
        std::mem::swap(text, &mut normalized);
        normalized.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn credential() -> Value {
        json!({
            "schema": "palladin.member-secret.v1",
            "memberLabel": "Synthetic", "agentLabel": null, "discoverable": false,
            "description": null, "icon": null, "color": null, "entryType": "credential",
            "agentFieldAccess": {
                "memberLabel": "never", "agentLabel": "never", "description": "never", "icon": "never",
                "color": "never", "entryType": "never", "credential.username": "onGrantValue",
                "credential.password": "onGrantValue", "credential.url": "never",
                "credential.urlDomain": "never", "credential.totp": "never", "notes": "never"
            },
            "content": {
                "username": "user", "password": "synthetic-password", "url": null, "urlDomain": null,
                "totp": null, "notes": null, "customFields": []
            }
        })
    }

    #[test]
    fn script_reference_modes_follow_the_script_execution_contract() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../../../vectors/protocol/script-execution/v1/fixtures.json"
        ))
        .unwrap();
        for case in fixture["referenceModeCases"].as_array().unwrap() {
            let secret = validated_member_secret(&case["memberSecret"]).unwrap();
            let ids: Vec<String> = serde_json::from_value(case["fieldIds"].clone()).unwrap();
            let projected = project_script_reference_payload(&secret, &ids, 0.0);
            if case["rejected"] == true {
                assert!(projected.is_err(), "{}", case["name"]);
            } else {
                let projected = projected.unwrap();
                assert_eq!(
                    projected.as_value()["fields"],
                    case["fields"],
                    "{}",
                    case["name"]
                );
                let encoded = encode_script_reference_payload(projected.as_value()).unwrap();
                let parsed = parse_script_reference_payload(&encoded).unwrap();
                assert_eq!(parsed.as_value(), projected.as_value(), "{}", case["name"]);
            }
        }
    }

    #[test]
    fn script_reference_payloads_refuse_a_mode_their_kind_does_not_allow() {
        for (kind, mode) in [
            ("text", "derived"),
            ("totp", "runtime"),
            ("concealed", "other"),
        ] {
            let payload = json!({
                "schema": "palladin.grant-payload.v1", "entryType": "credential",
                "fields": [{ "id": "credential.username", "kind": kind, "mode": mode, "value": "x" }],
            });
            let bytes = serde_json::to_vec(&payload).unwrap();
            assert!(
                parse_script_reference_payload(&bytes).is_err(),
                "{kind} {mode}"
            );
            assert!(
                encode_script_reference_payload(&payload).is_err(),
                "{kind} {mode}"
            );
        }
    }

    #[test]
    fn grant_payload_v3_vectors_round_trip_and_invalid_payloads_fail() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../../../vectors/protocol/grant-payload/v3/vectors.json"
        ))
        .unwrap();
        for vector in fixture["vectors"].as_array().unwrap() {
            let canonical_text = vector["plaintextCanonical"].as_str().unwrap();
            let parsed = parse_grant_payload_v3(canonical_text.as_bytes()).unwrap();
            assert_eq!(parsed.as_value(), &vector["plaintext"], "{}", vector["id"]);
            assert_eq!(
                &*encode_grant_payload_v3(&vector["plaintext"]).unwrap(),
                canonical_text.as_bytes()
            );
        }
        for invalid in fixture["invalidPayloads"].as_array().unwrap() {
            let payload = invalid
                .get("plaintext")
                .or_else(|| invalid.get("payload"))
                .unwrap();
            assert!(
                encode_grant_payload_v3(payload).is_err(),
                "{}",
                invalid["id"]
            );
        }
    }

    #[test]
    fn grant_payload_v5_vectors_round_trip_and_keep_their_schema_apart_from_v3() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../../../vectors/protocol/grant-payload/v5/vectors.json"
        ))
        .unwrap();
        for vector in fixture["vectors"].as_array().unwrap() {
            let canonical_text = vector["plaintextCanonical"].as_str().unwrap();
            let parsed = parse_grant_payload_v5(canonical_text.as_bytes()).unwrap();
            assert_eq!(parsed.as_value(), &vector["plaintext"], "{}", vector["id"]);
            assert_eq!(
                &*encode_grant_payload_v5(&vector["plaintext"]).unwrap(),
                canonical_text.as_bytes()
            );
            assert!(parse_grant_payload_v3(canonical_text.as_bytes()).is_err());
            let mut as_v3 = vector["plaintext"].clone();
            as_v3["schema"] = json!("palladin.grant-payload.v3");
            assert!(encode_grant_payload_v5(&as_v3).is_err());
            assert!(encode_grant_payload_v3(&as_v3).is_ok());
        }
    }

    #[test]
    fn grant_payload_v3_labels_exactly_the_granted_custom_fields() {
        let secret = checked_member_secret(&json!({
            "schema": "palladin.member-secret.v1", "memberLabel": "Synthetic", "agentLabel": null,
            "discoverable": false, "description": null, "icon": null, "color": null, "entryType": "key",
            "agentFieldAccess": {
                "memberLabel": "never", "agentLabel": "never", "description": "never", "icon": "never",
                "color": "never", "entryType": "never", "key.value": "onGrantValue", "notes": "never",
                "custom:0b5c7a8e-3f1d-4c2a-9e6b-1d2c3b4a5f60": "onGrantValue"
            },
            "content": { "value": "synthetic-key", "notes": null, "customFields": [
                { "id": "custom:0b5c7a8e-3f1d-4c2a-9e6b-1d2c3b4a5f60", "label": "auth_token", "type": "concealed", "value": "synthetic-token" }
            ] }
        }))
        .unwrap();
        let ids = vec![
            "custom:0b5c7a8e-3f1d-4c2a-9e6b-1d2c3b4a5f60".to_owned(),
            "key.value".to_owned(),
        ];
        let payload = project_grant_payload_v3(&secret, &ids).unwrap();
        let fields = payload.as_value()["fields"].as_array().unwrap();
        assert_eq!(payload.as_value()["schema"], "palladin.grant-payload.v3");
        assert_eq!(fields[0]["label"], "auth_token");
        assert!(fields[1].get("label").is_none());
        let bytes = payload.to_canonical_bytes().unwrap();
        assert_eq!(parse_grant_payload_v3(&bytes).unwrap(), payload);
        let payload = project_grant_payload_v5(&secret, &ids).unwrap();
        assert_eq!(payload.as_value()["schema"], "palladin.grant-payload.v5");
        assert_eq!(payload.as_value()["fields"][0]["label"], "auth_token");
        let bytes = payload.to_canonical_bytes().unwrap();
        assert_eq!(parse_grant_payload_v5(&bytes).unwrap(), payload);
    }

    #[test]
    fn round_trips_canonically() {
        let bytes = encode_member_secret(&credential()).unwrap();
        let parsed = parse_member_secret(&bytes).unwrap();
        assert_eq!(*parsed.to_canonical_bytes().unwrap(), *bytes);
    }

    #[test]
    fn percent_escapes_need_two_hex_digits_as_in_javascript() {
        for malformed in ["%+4", "%-1", "% 1", "%4", "%zz", "%"] {
            assert_eq!(decode_uri_component(malformed), None, "{malformed}");
        }
        assert_eq!(decode_uri_component("a%20b%C3%A9").as_deref(), Some("a bé"));
        assert_eq!(decode_uri_component("%C3"), None);
    }

    #[test]
    fn credential_hosts_come_only_from_web_urls_or_bare_hosts() {
        for text in [
            "mailto:user@example.com",
            "javascript:alert(1)//@example.com",
            "data:text/html,@example.com",
            "foo://Example.COM/x",
            "ftp://example.com/",
        ] {
            assert_eq!(credential_host(text), None, "{text}");
        }
        assert_eq!(
            credential_host("example.com:8443/login").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            credential_host("http://example.com").as_deref(),
            Some("example.com")
        );
    }

    #[test]
    fn credential_hosts_compare_as_whatwg_hosts() {
        for spelling in [
            "example.com",
            "EXAMPLE.com",
            "https://Example.COM:443/login?next=1",
            "http://user:pass@example.com/",
            "%65xample.com",
            " example.com ",
        ] {
            assert_eq!(
                credential_host(spelling).as_deref(),
                Some("example.com"),
                "{spelling}"
            );
            assert!(
                same_credential_host(spelling, "https://example.com"),
                "{spelling}"
            );
        }
        assert_eq!(
            credential_host("https://Bücher.example/").as_deref(),
            Some("xn--bcher-kva.example")
        );
        assert!(same_credential_host(
            "bücher.example",
            "https://xn--bcher-kva.example"
        ));
        assert!(same_credential_host(
            "BU\u{308}CHER.example",
            "bücher.example"
        ));
        assert_eq!(
            credential_host("http://0x7f.1/").as_deref(),
            Some("127.0.0.1")
        );
        assert_eq!(
            credential_host("https://[0:0::1]/").as_deref(),
            Some("[::1]")
        );
        // A trailing dot is a different WHATWG host; nothing is guessed.
        assert!(!same_credential_host("example.com.", "example.com"));
        assert!(!same_credential_host("example.com", "example.org"));
        assert!(!same_credential_host("", ""));
        assert_eq!(credential_host("https://exa mple.com"), None);
        assert_eq!(
            credential_host("example.com:8443").as_deref(),
            Some("example.com")
        );
        assert_eq!(credential_host("mailto:someone"), None);
    }

    #[test]
    fn secret_values_keep_their_bytes_and_structural_text_is_nfc() {
        // "e" + combining acute (not NFC) and U+0000 inside secret values must survive unchanged.
        let raw = "pa\u{0}sse\u{301}";
        let mut secret = credential();
        secret["memberLabel"] = json!("Cafe\u{301}");
        secret["content"]["password"] = json!(raw);
        secret["content"]["username"] = json!("jose\u{301}");
        secret["content"]["notes"] = json!("note\u{301}");
        let custom = "custom:a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11";
        secret["content"]["customFields"] =
            json!([{ "id": custom, "label": "PIN\u{301}", "type": "concealed", "value": raw }]);
        secret["agentFieldAccess"][custom] = json!("onGrantValue");
        let bytes = encode_member_secret(&secret).unwrap();
        let parsed = parse_member_secret(&bytes).unwrap();
        let value = parsed.as_value();
        assert_eq!(value["memberLabel"], json!("Café"));
        assert_eq!(
            value["content"]["customFields"][0]["label"],
            json!("PI\u{143}")
        );
        assert_eq!(value["content"]["password"], json!(raw));
        assert_eq!(value["content"]["username"], json!("jose\u{301}"));
        assert_eq!(value["content"]["notes"], json!("note\u{301}"));
        assert_eq!(value["content"]["customFields"][0]["value"], json!(raw));
        // A reader still requires NFC for structural text.
        let mut forged = credential();
        forged["memberLabel"] = json!("Cafe\u{301}");
        assert_eq!(
            parse_member_secret(&serde_json::to_vec(&forged).unwrap()).unwrap_err(),
            PlaintextError::Schema
        );
    }

    #[test]
    fn an_invalid_icon_is_dropped_on_read_and_rejected_on_write() {
        let mut secret = credential();
        secret["icon"] = json!({ "kind": "publicAsset", "assetId": "not-a-uuid", "revision": 1,
            "url": "https://assets.example/icon.png" });
        assert_eq!(
            encode_member_secret(&secret).unwrap_err(),
            PlaintextError::Schema
        );
        let parsed = parse_member_secret(&serde_json::to_vec(&secret).unwrap()).unwrap();
        assert_eq!(parsed.as_value()["icon"], Value::Null);
        assert_eq!(
            parsed.as_value()["content"]["password"],
            json!("synthetic-password")
        );
        let mut metadata = json!({ "schema": "palladin.member-vault-metadata.v1", "name": "Vault",
            "description": null, "icon": { "kind": "glyph", "value": "" }, "color": null,
            "grantMode": "full" });
        assert!(encode_member_vault_metadata(&metadata).is_err());
        let opened = parse_member_vault_metadata(&serde_json::to_vec(&metadata).unwrap()).unwrap();
        assert_eq!(opened.as_value()["icon"], Value::Null);
        metadata["icon"] = json!({ "kind": "unknown" });
        assert!(parse_member_vault_metadata(&serde_json::to_vec(&metadata).unwrap()).is_ok());
    }

    #[test]
    fn member_index_keeps_the_first_twenty_custom_fields() {
        let mut secret = credential();
        let fields: Vec<Value> = (0..25)
            .map(|index| {
                json!({ "id": format!("custom:a0eebc99-9c0b-4ef8-bb6d-6bb9bd3800{index:02}"),
                    "label": format!("L{index}"), "type": "text", "value": format!("v{index}") })
            })
            .collect();
        for field in &fields {
            secret["agentFieldAccess"][field["id"].as_str().unwrap()] = json!("never");
        }
        secret["content"]["customFields"] = Value::Array(fields);
        let index = project_member_index(&checked_member_secret(&secret).unwrap()).unwrap();
        let items = index.as_value()["customIndex"].as_array().unwrap();
        assert_eq!(items.len(), 20);
        assert_eq!(items[0]["label"], json!("L0"));
        assert_eq!(items[19]["label"], json!("L19"));
        assert!(encode_member_secret(&secret).is_ok());
    }

    #[test]
    fn a_concealed_custom_value_never_reaches_agent_discovery() {
        let id = "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11";
        let policy = format!("custom:{id}");
        for (entry_type, allowed) in [("credential", "onGrantValue"), ("key", "onGrantValue")] {
            let mut secret = credential();
            if entry_type == "key" {
                secret["entryType"] = json!("key");
                secret["agentFieldAccess"] = json!({
                    "memberLabel": "never", "agentLabel": "discovery", "description": "never",
                    "icon": "never", "color": "never", "entryType": "discovery",
                    "key.value": "onGrantValue", "key.url": "never", "notes": "never"
                });
                secret["content"] = json!({ "value": "synthetic-key", "url": null, "notes": null });
            }
            secret["agentLabel"] = json!("Synthetic");
            secret["discoverable"] = json!(true);
            secret["agentFieldAccess"]["agentLabel"] = json!("discovery");
            secret["agentFieldAccess"]["entryType"] = json!("discovery");
            secret["content"]["customFields"] =
                json!([{ "id": policy, "label": "PIN", "type": "concealed", "value": "1234" }]);
            secret["agentFieldAccess"][&policy] = json!("discovery");
            assert_eq!(
                encode_member_secret(&secret).unwrap_err(),
                PlaintextError::UnsafeAccess(policy.clone()),
                "{entry_type}"
            );
            let forged = serde_json::to_vec(&secret).unwrap();
            assert!(parse_member_secret(&forged).is_err(), "{entry_type}");
            secret["agentFieldAccess"][&policy] = json!(allowed);
            let accepted = validated_member_secret(&secret).unwrap();
            let discovery = project_agent_discovery(&accepted).unwrap().unwrap();
            assert!(
                !discovery.as_value().to_string().contains("1234"),
                "{entry_type}"
            );
        }
    }

    #[test]
    fn legacy_mobile_custom_fields_are_normalized_on_read_only() {
        let id = "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11";
        let mut secret = credential();
        secret["content"]["customFields"] = json!([
            {"id": id, "label": "Synthetic", "kind": "text", "value": "v", "includeInMemberIndex": true}
        ]);
        secret["agentFieldAccess"][format!("custom:{id}")] = json!("never");
        assert!(encode_member_secret(&secret).is_err());
        let parsed = parse_member_secret(secret.to_string().as_bytes()).unwrap();
        assert_eq!(
            parsed.as_value()["content"]["customFields"][0],
            json!({"id": format!("custom:{id}"), "label": "Synthetic", "type": "text", "value": "v"})
        );
    }

    #[test]
    fn rejects_duplicates_policy_violations_and_unknown_keys() {
        assert_eq!(
            parse_member_secret(br#"{"schema":"x","schema":"y"}"#).err(),
            Some(PlaintextError::DuplicateProperty("schema".into()))
        );
        let mut unsafe_policy = credential();
        unsafe_policy["agentFieldAccess"]["credential.password"] = json!("discovery");
        assert_eq!(
            encode_member_secret(&unsafe_policy).err(),
            Some(PlaintextError::UnsafeAccess("credential.password".into()))
        );
        let mut extra = credential();
        extra["unexpected"] = json!(true);
        assert_eq!(
            encode_member_secret(&extra).err(),
            Some(PlaintextError::Schema)
        );
    }

    #[test]
    fn key_url_defaults_to_null_and_needs_no_policy_entry() {
        let mut key = credential();
        key["entryType"] = json!("key");
        key["content"] = json!({"value": "synthetic-key", "notes": null, "customFields": []});
        let access = key["agentFieldAccess"].as_object_mut().unwrap();
        access.retain(|field, _| !field.starts_with("credential."));
        access.insert("key.value".into(), json!("onGrantValue"));
        let parsed = validated_member_secret(&key).unwrap();
        assert_eq!(parsed.as_value()["content"]["url"], Value::Null);
        let payload = project_grant_payload(&parsed, &["key.value".into()], 0.0).unwrap();
        assert_eq!(payload.as_value()["fields"][0]["value"], "synthetic-key");
    }

    #[test]
    fn public_asset_references_round_trip_exactly() {
        let reference = public_asset_icon_reference(
            "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11",
            3,
            "https://assets.example/icon.png?x=1|2",
        );
        let icon = parse_public_asset_icon_reference(&reference).unwrap();
        assert_eq!(icon["url"], "https://assets.example/icon.png?x=1|2");
        // `Number(revisionText)` of the TypeScript contract: a non-canonical decimal is the same revision.
        assert_eq!(
            parse_public_asset_icon_reference(&reference.replace("|3|", "|03|")).unwrap()["revision"],
            3
        );
    }
}
