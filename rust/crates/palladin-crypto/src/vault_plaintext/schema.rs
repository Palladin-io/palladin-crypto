//! Schemas of the canonical Vault plaintext contract (zod-equivalent, strict objects).

use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::js_value::defined;

use super::js::{canonical, is_nfc, js_length, js_sort, js_trim, safe_integer};
use super::{ENTRY_TYPES, PlaintextError, sign_in};

pub(crate) mod mcp;

pub const AGENT_FIELD_ACCESS: [&str; 5] = [
    "never",
    "discovery",
    "onGrantValue",
    "onGrantDerived",
    "onGrantRuntime",
];
/// A passkey is used by its holder, never read, an MCP server is granted only by an McpAccess
/// package, and a bank account is never granted: no GrantPayload version carries any of them.
const GRANT_ENTRY_TYPES: [&str; 4] = ["key", "credential", "script", "creditCard"];
/// What a read reports for an Entry type added after this core was released.
pub const UNSUPPORTED_ENTRY_TYPE: &str = "unsupported";
const TOTP_ALGORITHMS: [&str; 3] = ["SHA1", "SHA256", "SHA512"];

type Checked = Result<(), PlaintextError>;

fn fail<T>() -> Result<T, PlaintextError> {
    Err(PlaintextError::Schema)
}

fn ensure(condition: bool) -> Checked {
    if condition { Ok(()) } else { fail() }
}

/// A zod `.strict()` object: required keys present, nothing outside `required ∪ optional`.
fn strict<'a>(
    value: &'a Value,
    required: &[&str],
    optional: &[&str],
) -> Result<&'a Map<String, Value>, PlaintextError> {
    let object = value.as_object().ok_or(PlaintextError::Schema)?;
    ensure(
        required.iter().all(|key| object.contains_key(*key))
            && object
                .keys()
                .all(|key| required.contains(&key.as_str()) || optional.contains(&key.as_str())),
    )?;
    Ok(object)
}

fn strict_mut<'a>(
    value: &'a mut Value,
    required: &[&str],
    optional: &[&str],
) -> Result<&'a mut Map<String, Value>, PlaintextError> {
    strict(value, required, optional)?;
    value.as_object_mut().ok_or(PlaintextError::Schema)
}

fn string(value: &Value) -> Result<&str, PlaintextError> {
    value.as_str().ok_or(PlaintextError::Schema)
}

/// `normalizedString.min(min).max(max)` with JavaScript (UTF-16) lengths.
fn nfc(value: &Value, min: usize, max: usize) -> Checked {
    let text = string(value)?;
    let length = js_length(text);
    ensure(is_nfc(text) && length >= min && length <= max)
}

fn nfc_any(value: &Value) -> Checked {
    nfc(value, 0, usize::MAX)
}

/// A value field (secret, credential, note, script, form input) kept byte for byte: NFC would
/// change what a website, script or person receives, so only structural text is NFC.
fn value_text(value: &Value, min: usize, max: usize) -> Checked {
    let length = js_length(string(value)?);
    ensure(length >= min && length <= max)
}

fn value_any(value: &Value) -> Checked {
    value_text(value, 0, usize::MAX)
}

fn nullable(value: &Value, check: impl FnOnce(&Value) -> Checked) -> Checked {
    if value.is_null() {
        Ok(())
    } else {
        check(value)
    }
}

fn literal(value: &Value, expected: &str) -> Checked {
    ensure(value.as_str() == Some(expected))
}

fn one_of(value: &Value, allowed: &[&str]) -> Checked {
    ensure(value.as_str().is_some_and(|text| allowed.contains(&text)))
}

fn boolean(value: &Value) -> Checked {
    ensure(value.is_boolean())
}

fn integer_between(value: &Value, min: i64, max: i64) -> Checked {
    ensure(safe_integer(value).is_some_and(|number| (min..=max).contains(&number)))
}

fn array(value: &Value) -> Result<&Vec<Value>, PlaintextError> {
    value.as_array().ok_or(PlaintextError::Schema)
}

/// zod's recursive `jsonValue`: string, safe integer, boolean, null, array, record.
pub(super) fn json_value(value: &Value) -> Checked {
    match value {
        Value::Null | Value::Bool(_) | Value::String(_) => Ok(()),
        Value::Number(_) => ensure(safe_integer(value).is_some()),
        Value::Array(items) => items.iter().try_for_each(json_value),
        // Tagged JavaScript values (bigint, typed arrays, non-finite numbers) are not JSON.
        Value::Object(map) if map.keys().any(|key| key.starts_with("__palladin")) => fail(),
        Value::Object(map) => map.values().try_for_each(json_value),
    }
}

fn hex(byte: u8, upper: bool) -> bool {
    byte.is_ascii_digit()
        || (b'a'..=b'f').contains(&byte)
        || (upper && (b'A'..=b'F').contains(&byte))
}

/// `xxxxxxxx-xxxx-Vxxx-Nxxx-xxxxxxxxxxxx` with version 1–8 and RFC variant.
fn uuid_shape(text: &str, upper: bool) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, &byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            14 => (b'1'..=b'8').contains(&byte),
            19 => {
                matches!(byte, b'8' | b'9' | b'a' | b'b') || (upper && matches!(byte, b'A' | b'B'))
            }
            _ => hex(byte, upper),
        })
}

/// zod `z.string().uuid()`.
pub(crate) fn is_zod_uuid(text: &str) -> bool {
    uuid_shape(text, true)
        || text == "00000000-0000-0000-0000-000000000000"
        || text == "ffffffff-ffff-ffff-ffff-ffffffffffff"
}

/// Lower-case canonical UUID, version 1–8, RFC variant.
pub(crate) fn is_canonical_uuid(text: &str) -> bool {
    uuid_shape(text, false)
}

/// `/^custom:<uuid>$/` without and with the `i` flag.
pub(super) fn is_canonical_custom_field_id(id: &str) -> bool {
    id.strip_prefix("custom:").is_some_and(is_canonical_uuid)
}

fn is_custom_field_id_case_insensitive(id: &str) -> bool {
    id.len() > 7
        && id.is_char_boundary(7)
        && id[..7].eq_ignore_ascii_case("custom:")
        && uuid_shape(&id[7..], true)
}

fn ascii_matches(text: &str, first: impl Fn(u8) -> bool, rest: impl Fn(u8) -> bool) -> bool {
    let bytes = text.as_bytes();
    !bytes.is_empty() && first(bytes[0]) && bytes[1..].iter().all(|&byte| rest(byte))
}

fn is_identifier(text: &str) -> bool {
    ascii_matches(
        text,
        |byte| byte.is_ascii_alphabetic() || byte == b'_',
        |byte| byte.is_ascii_alphanumeric() || byte == b'_',
    )
}

fn digits(text: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_digit())
}

fn color(value: &Value) -> Checked {
    nullable(value, |value| {
        let text = string(value)?;
        ensure(
            text.len() == 7
                && text.starts_with('#')
                && text[1..]
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'A'..=b'F').contains(&byte)),
        )
    })
}

pub(super) fn validate_public_asset_icon(value: &mut Value) -> Checked {
    let object = strict_mut(value, &["kind", "assetId", "revision", "url"], &[])?;
    literal(&object["kind"], "publicAsset")?;
    ensure(object["assetId"].as_str().is_some_and(is_zod_uuid))?;
    ensure(safe_integer(&object["revision"]).is_some_and(|revision| revision > 0))?;
    let url = zod_url(&object["url"])?;
    ensure(js_length(&url) <= 2048)?;
    object.insert("url".into(), Value::String(url));
    Ok(())
}

/// zod `z.string().url()`: the trimmed value must parse as a WHATWG URL; the output is the
/// trimmed value without ASCII tab and newline characters.
fn zod_url(value: &Value) -> Result<String, PlaintextError> {
    let trimmed = js_trim(string(value)?);
    url::Url::parse(trimmed).map_err(|_| PlaintextError::Schema)?;
    Ok(trimmed
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .collect())
}

/// Readers show an icon that fails validation as no icon instead of refusing the whole object;
/// writers still reject it.
pub(super) fn drop_invalid_icon(object: &mut Value) {
    if let Some(value) = object.get_mut("icon")
        && icon(value).is_err()
    {
        *value = Value::Null;
    }
}

fn icon(value: &mut Value) -> Checked {
    if value.is_null() {
        return Ok(());
    }
    match value.get("kind").and_then(Value::as_str) {
        Some("glyph") => {
            let object = strict(value, &["kind", "value"], &[])?;
            nfc(&object["value"], 1, 64)
        }
        Some("encryptedAsset") => {
            let object = strict(value, &["kind", "assetId"], &[])?;
            ensure(object["assetId"].as_str().is_some_and(is_zod_uuid))
        }
        Some("publicAsset") => validate_public_asset_icon(value),
        _ => fail(),
    }
}

fn custom_field(value: &Value) -> Checked {
    let object = strict(value, &["id", "label", "type", "value"], &[])?;
    ensure(
        object["id"]
            .as_str()
            .is_some_and(is_custom_field_id_case_insensitive),
    )?;
    nfc(&object["label"], 1, 128)?;
    nfc(&object["type"], 1, 64)?;
    json_value(&object["value"])
}

fn custom_fields(value: &Value) -> Checked {
    array(value)?.iter().try_for_each(custom_field)
}

/// The pre-CVT-684 mobile custom field, mapped to the canonical shape when it matches exactly.
pub(super) fn legacy_mobile_custom_field(value: &Value) -> Option<Value> {
    let object = strict(
        value,
        &["id", "label", "kind", "value"],
        &["includeInMemberIndex"],
    )
    .ok()?;
    let id = object["id"].as_str().filter(|id| uuid_shape(id, true))?;
    nfc(&object["label"], 1, 128).ok()?;
    nfc(&object["kind"], 1, 64).ok()?;
    json_value(&object["value"]).ok()?;
    if let Some(flag) = defined(object.get("includeInMemberIndex")) {
        boolean(flag).ok()?;
    }
    Some(json!({
        "id": format!("custom:{id}"),
        "label": object["label"],
        "type": object["kind"],
        "value": object["value"],
    }))
}

fn totp_value(value: &Value) -> Checked {
    let object = strict(
        value,
        &[
            "secret",
            "algorithm",
            "digits",
            "period",
            "issuer",
            "account",
        ],
        &[],
    )?;
    ensure(object["secret"].as_str().is_some_and(|secret| {
        !secret.is_empty()
            && secret
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || (b'2'..=b'7').contains(&byte))
    }))?;
    one_of(&object["algorithm"], &TOTP_ALGORITHMS)?;
    ensure(matches!(safe_integer(&object["digits"]), Some(6 | 8)))?;
    integer_between(&object["period"], 15, 120)?;
    nullable(&object["issuer"], nfc_any)?;
    nullable(&object["account"], nfc_any)
}

fn is_script_field_id(id: &str) -> bool {
    if let Some(custom) = id.strip_prefix("custom:") {
        return custom.len() == 36 && custom.bytes().all(|byte| hex(byte, false) || byte == b'-');
    }
    matches!(
        id,
        "memberLabel"
            | "agentLabel"
            | "description"
            | "icon"
            | "color"
            | "entryType"
            | "key.value"
            | "key.url"
            | "credential.username"
            | "credential.password"
            | "credential.url"
            | "credential.urlDomain"
            | "credential.totp"
            | "creditCard.cardholderName"
            | "creditCard.cardNumber"
            | "creditCard.expiryMonth"
            | "creditCard.expiryYear"
            | "creditCard.billingAddress"
            | "notes"
            | "script.source"
            | "script.interpreter"
            | "script.refs"
    )
}

fn script_ref(value: &Value) -> Checked {
    let object = strict(value, &["env", "vaultId", "entryId", "fieldId"], &[])?;
    ensure(object["env"].as_str().is_some_and(is_identifier))?;
    ensure(object["vaultId"].as_str().is_some_and(is_zod_uuid))?;
    ensure(object["entryId"].as_str().is_some_and(is_zod_uuid))?;
    nfc_any(&object["fieldId"])?;
    ensure(object["fieldId"].as_str().is_some_and(is_script_field_id))
}

fn script_parameter(value: &Value) -> Checked {
    let kind = value
        .get("type")
        .and_then(Value::as_str)
        .ok_or(PlaintextError::Schema)?;
    let common = ["name", "description", "type", "required"];
    let object = match kind {
        "string" => strict(value, &common, &["minLength", "maxLength", "enum"])?,
        "integer" | "number" => strict(value, &common, &["minimum", "maximum", "enum"])?,
        "boolean" => strict(value, &common, &["enum"])?,
        _ => return fail(),
    };
    nfc(&object["name"], 0, 64)?;
    ensure(object["name"].as_str().is_some_and(is_identifier))?;
    nfc(&object["description"], 1, 1024)?;
    boolean(&object["required"])?;
    let number = |value: &Value| ensure(value.is_number());
    let safe = |value: &Value| ensure(safe_integer(value).is_some());
    let enumeration = |check: &dyn Fn(&Value) -> Checked, max: usize| -> Checked {
        match defined(object.get("enum")) {
            None => Ok(()),
            Some(items) => {
                let items = array(items)?;
                ensure((1..=max).contains(&items.len()))?;
                items.iter().try_for_each(check)
            }
        }
    };
    let optional = |key: &str, check: &dyn Fn(&Value) -> Checked| {
        defined(object.get(key)).map_or(Ok(()), check)
    };
    match kind {
        "string" => {
            optional("minLength", &|value| integer_between(value, 0, 8192))?;
            optional("maxLength", &|value| integer_between(value, 0, 8192))?;
            enumeration(&|value| value_text(value, 0, 8192), 128)
        }
        "integer" => {
            optional("minimum", &safe)?;
            optional("maximum", &safe)?;
            enumeration(&safe, 128)
        }
        "number" => {
            optional("minimum", &number)?;
            optional("maximum", &number)?;
            enumeration(&number, 128)
        }
        _ => enumeration(&boolean, 2),
    }
}

/// `scriptExecutionMetadataSchema`; the description is trimmed like zod `.trim()`.
pub(super) fn script_execution_metadata(value: &mut Value) -> Checked {
    let object = strict_mut(
        value,
        &["contractVersion", "description", "parameters"],
        &["returnResultToAgent"],
    )?;
    ensure(safe_integer(&object["contractVersion"]) == Some(1))?;
    nfc_any(&object["description"])?;
    let trimmed = js_trim(string(&object["description"])?).to_owned();
    ensure((1..=4096).contains(&js_length(&trimmed)))?;
    object.insert("description".into(), Value::String(trimmed));
    let parameters = array(&object["parameters"])?;
    ensure(parameters.len() <= 32)?;
    parameters.iter().try_for_each(script_parameter)?;
    defined(object.get("returnResultToAgent")).map_or(Ok(()), boolean)
}

fn content(entry_type: &str, value: &mut Value) -> Checked {
    match entry_type {
        "key" => {
            let object = strict_mut(value, &["value", "notes", "customFields"], &["url"])?;
            value_any(&object["value"])?;
            // zod `.optional().default(null)`: absent or undefined becomes null.
            if defined(object.get("url")).is_none() {
                object.insert("url".into(), Value::Null);
            }
            let url = &object["url"];
            nullable(url, value_any)?;
            nullable(&object["notes"], value_any)?;
            custom_fields(&object["customFields"])
        }
        "credential" => {
            let object = strict(
                value,
                &[
                    "username",
                    "password",
                    "url",
                    "urlDomain",
                    "totp",
                    "notes",
                    "customFields",
                ],
                &[],
            )?;
            value_any(&object["username"])?;
            value_any(&object["password"])?;
            nullable(&object["url"], value_any)?;
            nullable(&object["urlDomain"], value_any)?;
            nullable(&object["totp"], totp_value)?;
            nullable(&object["notes"], value_any)?;
            custom_fields(&object["customFields"])
        }
        "script" => {
            let object = strict_mut(
                value,
                &["source", "interpreter", "refs", "notes", "customFields"],
                &["execution"],
            )?;
            value_any(&object["source"])?;
            one_of(&object["interpreter"], &["bash", "sh", "node", "python"])?;
            array(&object["refs"])?.iter().try_for_each(script_ref)?;
            if let Some(execution) = object
                .get_mut("execution")
                .filter(|value| defined(Some(&**value)).is_some())
            {
                script_execution_metadata(execution)?;
            }
            nullable(&object["notes"], value_any)?;
            custom_fields(&object["customFields"])
        }
        "creditCard" => {
            let object = strict(
                value,
                &[
                    "cardholderName",
                    "cardNumber",
                    "expiryMonth",
                    "expiryYear",
                    "billingAddress",
                    "notes",
                    "customFields",
                ],
                &["cvv"],
            )?;
            value_text(&object["cardholderName"], 1, 256)?;
            ensure(
                object["cardNumber"]
                    .as_str()
                    .is_some_and(|text| digits(text, 12, 19)),
            )?;
            if let Some(cvv) = defined(object.get("cvv")) {
                ensure(cvv.as_str().is_some_and(|text| digits(text, 3, 4)))?;
            }
            ensure(object["expiryMonth"].as_str().is_some_and(|text| {
                matches!(text.as_bytes(), [b'0', b'1'..=b'9'] | [b'1', b'0'..=b'2'])
            }))?;
            ensure(
                object["expiryYear"]
                    .as_str()
                    .is_some_and(|text| digits(text, 4, 4)),
            )?;
            nullable(&object["billingAddress"], value_any)?;
            nullable(&object["notes"], value_any)?;
            custom_fields(&object["customFields"])
        }
        "passkey" => passkey_content(value),
        "mcp" => mcp::content(value),
        "bankAccount" => bank_account_content(value),
        _ => fail(),
    }
}

/// ISO 13616 in electronic format: upper case without spaces, 15 to 34 characters, checksum 1
/// (ISO 7064 MOD 97-10). Country-specific lengths are not checked, so a new country never makes a
/// stored Entry unreadable.
fn is_iban(text: &str) -> bool {
    let bytes = text.as_bytes();
    (15..=34).contains(&bytes.len())
        && bytes[..2].iter().all(u8::is_ascii_uppercase)
        && bytes[2..4].iter().all(u8::is_ascii_digit)
        && bytes[4..]
            .iter()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
        && bytes[4..]
            .iter()
            .chain(&bytes[..4])
            .fold(0_u32, |rest, byte| {
                if byte.is_ascii_digit() {
                    (rest * 10 + u32::from(byte - b'0')) % 97
                } else {
                    (rest * 100 + u32::from(byte - b'A') + 10) % 97
                }
            })
            == 1
}

/// ISO 9362: 8 or 11 upper-case characters.
fn is_bic(text: &str) -> bool {
    let bytes = text.as_bytes();
    matches!(bytes.len(), 8 | 11)
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
        && bytes[4..6].iter().all(u8::is_ascii_uppercase)
}

pub(crate) fn bank_account_content(value: &Value) -> Checked {
    let object = strict(
        value,
        &[
            "iban",
            "accountHolder",
            "bankName",
            "bic",
            "notes",
            "customFields",
        ],
        &[],
    )?;
    ensure(object["iban"].as_str().is_some_and(is_iban))?;
    nullable(&object["accountHolder"], |holder| {
        value_text(holder, 1, 256)
    })?;
    nullable(&object["bankName"], |name| value_text(name, 1, 256))?;
    nullable(&object["bic"], |bic| {
        ensure(bic.as_str().is_some_and(is_bic))
    })?;
    nullable(&object["notes"], value_any)?;
    custom_fields(&object["customFields"])
}

const MAX_FIDO2_EXTENSIONS_BYTES: usize = 16 * 1024;

fn base64_url(value: &Value, min: usize, max: usize) -> Checked {
    let length = crate::encoding::from_base64_url(string(value)?, Some(max))
        .map_err(|_| PlaintextError::Schema)?
        .len();
    ensure(length >= min)
}

pub(crate) fn passkey_content(value: &Value) -> Checked {
    let object = strict(
        value,
        &[
            "credentialId",
            "rpId",
            "rpName",
            "userHandle",
            "username",
            "userDisplayName",
            "algorithm",
            "privateKey",
            "createdAt",
            "notes",
            "customFields",
        ],
        &["fido2Extensions"],
    )?;
    base64_url(&object["credentialId"], 16, 1023)?;
    ensure(
        object["rpId"]
            .as_str()
            .is_some_and(crate::passkey::is_rp_id),
    )?;
    nullable(&object["rpName"], |name| value_text(name, 0, 256))?;
    nullable(&object["userHandle"], |handle| base64_url(handle, 1, 64))?;
    value_any(&object["username"])?;
    nullable(&object["userDisplayName"], value_any)?;
    ensure(crate::passkey::has_valid_private_key(value))?;
    if let Some(extensions) = defined(object.get("fido2Extensions")) {
        ensure(extensions.is_object())?;
        json_value(extensions)?;
        let encoded = Zeroizing::new(canonical(extensions)?);
        ensure(encoded.len() <= MAX_FIDO2_EXTENSIONS_BYTES)?;
    }
    nullable(&object["createdAt"], |instant| {
        ensure(instant.as_str().is_some_and(crate::submission::is_instant))
    })?;
    nullable(&object["notes"], value_any)?;
    custom_fields(&object["customFields"])
}

pub(super) fn validate_member_secret(value: &mut Value) -> Checked {
    let entry_type = value
        .get("entryType")
        .and_then(Value::as_str)
        .filter(|entry_type| ENTRY_TYPES.contains(entry_type))
        .ok_or(PlaintextError::Schema)?
        .to_owned();
    let object = strict_mut(
        value,
        &[
            "schema",
            "memberLabel",
            "agentLabel",
            "discoverable",
            "description",
            "icon",
            "color",
            "agentFieldAccess",
            "entryType",
            "content",
        ],
        &[],
    )?;
    literal(&object["schema"], "palladin.member-secret.v1")?;
    nfc(&object["memberLabel"], 1, 256)?;
    nullable(&object["agentLabel"], nfc_any)?;
    boolean(&object["discoverable"])?;
    nullable(&object["description"], nfc_any)?;
    icon(object.get_mut("icon").ok_or(PlaintextError::Schema)?)?;
    color(&object["color"])?;
    let access = object["agentFieldAccess"]
        .as_object()
        .ok_or(PlaintextError::Schema)?;
    access
        .values()
        .try_for_each(|mode| one_of(mode, &AGENT_FIELD_ACCESS))?;
    content(
        &entry_type,
        object.get_mut("content").ok_or(PlaintextError::Schema)?,
    )?;
    assert_policy(value)
}

fn builtin_fields(entry_type: &str) -> &'static [&'static str] {
    match entry_type {
        "key" => &[
            "memberLabel",
            "agentLabel",
            "description",
            "icon",
            "color",
            "entryType",
            "key.value",
            "notes",
        ],
        "credential" => &[
            "memberLabel",
            "agentLabel",
            "description",
            "icon",
            "color",
            "entryType",
            "credential.username",
            "credential.password",
            "credential.url",
            "credential.urlDomain",
            "credential.totp",
            "notes",
        ],
        "script" => &[
            "memberLabel",
            "agentLabel",
            "description",
            "icon",
            "color",
            "entryType",
            "script.source",
            "script.interpreter",
            "script.refs",
            "notes",
        ],
        "mcp" => &[
            "memberLabel",
            "agentLabel",
            "description",
            "icon",
            "color",
            "entryType",
            "mcp.authKind",
            "mcp.catalogKey",
            "mcp.connection",
            "mcp.host",
            "notes",
        ],
        "creditCard" => &[
            "memberLabel",
            "agentLabel",
            "description",
            "icon",
            "color",
            "entryType",
            "creditCard.cardholderName",
            "creditCard.cardNumber",
            "creditCard.expiryMonth",
            "creditCard.expiryYear",
            "creditCard.billingAddress",
            "notes",
        ],
        "passkey" => &[
            "memberLabel",
            "agentLabel",
            "description",
            "icon",
            "color",
            "entryType",
            "passkey.credentialId",
            "passkey.rpId",
            "passkey.rpName",
            "passkey.userHandle",
            "passkey.username",
            "passkey.userDisplayName",
            "passkey.algorithm",
            "passkey.privateKey",
            "passkey.createdAt",
            "notes",
        ],
        "bankAccount" => &[
            "memberLabel",
            "agentLabel",
            "description",
            "icon",
            "color",
            "entryType",
            "bankAccount.iban",
            "bankAccount.accountHolder",
            "bankAccount.bankName",
            "bankAccount.bic",
            "notes",
        ],
        _ => &[],
    }
}

fn allowed_builtin_access(entry_type: &str, field: &str) -> Option<&'static [&'static str]> {
    // A bank account is for its members only: no Agent sees that it exists or gets a value.
    if entry_type == "bankAccount" {
        return Some(&["never"]);
    }
    Some(match field {
        "memberLabel" | "icon" | "color" | "creditCard.cvv" | "passkey.fido2Extensions" => {
            &["never"]
        }
        "agentLabel" | "entryType" | "description" => &["never", "discovery"],
        "key.value" | "key.url" | "credential.password" | "credential.url" => {
            &["never", "onGrantValue"]
        }
        "notes" if entry_type == "passkey" => &["never", "onGrantRuntime"],
        "notes" => &["never", "onGrantValue", "onGrantRuntime"],
        "credential.username" | "credential.urlDomain" => &["never", "discovery", "onGrantValue"],
        "credential.totp" => &["never", "onGrantDerived"],
        "script.source" | "script.refs" => &["never", "onGrantRuntime"],
        "script.interpreter" => &["never", "discovery", "onGrantRuntime"],
        "mcp.authKind" | "mcp.catalogKey" | "mcp.host" => &["never", "discovery"],
        "mcp.connection" => &["never", "onGrantRuntime"],
        "creditCard.cardholderName"
        | "creditCard.cardNumber"
        | "creditCard.expiryMonth"
        | "creditCard.expiryYear"
        | "creditCard.billingAddress"
        | "passkey.credentialId"
        | "passkey.rpName"
        | "passkey.userHandle"
        | "passkey.userDisplayName"
        | "passkey.algorithm"
        | "passkey.privateKey"
        | "passkey.createdAt" => &["never", "onGrantRuntime"],
        "passkey.rpId" | "passkey.username" => &["never", "discovery", "onGrantRuntime"],
        _ => return None,
    })
}

/// `assertPolicy`: AgentFieldAccess keys exactly match the Entry schema and every mode is safe.
fn assert_policy(secret: &Value) -> Checked {
    let entry_type = secret["entryType"].as_str().unwrap_or_default();
    let content = &secret["content"];
    let customs = content["customFields"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let access = secret["agentFieldAccess"]
        .as_object()
        .ok_or(PlaintextError::Schema)?;
    let mut required: Vec<String> = builtin_fields(entry_type)
        .iter()
        .map(|field| (*field).to_owned())
        .collect();
    if entry_type == "creditCard" && defined(content.get("cvv")).is_some() {
        required.push("creditCard.cvv".into());
    }
    if entry_type == "passkey" && defined(content.get("fido2Extensions")).is_some() {
        required.push("passkey.fido2Extensions".into());
    }
    if entry_type == "key" && content["url"].is_string() {
        required.push("key.url".into());
    }
    required.extend(
        customs
            .iter()
            .filter_map(|field| field["id"].as_str().map(str::to_owned)),
    );
    js_sort(&mut required);
    let mut actual: Vec<String> = access.keys().cloned().collect();
    js_sort(&mut actual);
    let accepts_nullable_key_url = entry_type == "key" && content["url"].is_null() && {
        let mut with_url = required.clone();
        with_url.push("key.url".into());
        js_sort(&mut with_url);
        with_url == actual
    };
    if required != actual && !accepts_nullable_key_url {
        return Err(PlaintextError::Rule(
            "AgentFieldAccess keys do not exactly match the Entry schema",
        ));
    }
    let discoverable = secret["discoverable"] == Value::Bool(true);
    let label_access = access.get("agentLabel").and_then(Value::as_str);
    let type_access = access.get("entryType").and_then(Value::as_str);
    if !discoverable
        && (!secret["agentLabel"].is_null()
            || label_access != Some("never")
            || type_access != Some("never"))
    {
        return Err(PlaintextError::Rule(
            "A non-discoverable Entry cannot expose an Agent label or type",
        ));
    }
    if discoverable
        && (secret["agentLabel"].as_str().is_none_or(str::is_empty)
            || label_access != Some("discovery")
            || type_access != Some("discovery"))
    {
        return Err(PlaintextError::Rule(
            "A discoverable Entry requires a Discovery label and type",
        ));
    }
    for (field, mode) in access {
        let custom = field
            .starts_with("custom:")
            .then(|| {
                customs
                    .iter()
                    .find(|candidate| candidate["id"].as_str() == Some(field))
            })
            .flatten();
        let allowed: Option<&[&str]> = match custom {
            Some(_) if entry_type == "bankAccount" => Some(&["never"]),
            Some(custom) => Some(match custom["type"].as_str().unwrap_or_default() {
                sign_in::SIGN_IN_FIELD_TYPE_V2 => sign_in::v2_allowed_access(entry_type, custom),
                sign_in::SIGN_IN_FIELD_TYPE => sign_in::allowed_access(entry_type, custom),
                "totp" => &["never", "onGrantDerived"],
                "text" | "multiline" | "concealed"
                    if matches!(entry_type, "script" | "creditCard" | "passkey") =>
                {
                    &["never", "onGrantRuntime"]
                }
                // Agent Discovery is readable by every Agent in the organization, so a concealed
                // value never reaches it (agent-visibility-policy v1: never|on-grant-value).
                "concealed" => &["never", "onGrantValue"],
                "text" | "multiline" => &["never", "discovery", "onGrantValue"],
                _ => &["never"],
            }),
            None => allowed_builtin_access(entry_type, field),
        };
        if !allowed.is_some_and(|allowed| mode.as_str().is_some_and(|mode| allowed.contains(&mode)))
        {
            return Err(PlaintextError::UnsafeAccess(field.clone()));
        }
    }
    if entry_type == "mcp" {
        return mcp::field_access(secret);
    }
    Ok(())
}

pub(super) fn validate_member_vault_metadata(value: &mut Value) -> Checked {
    let object = strict_mut(
        value,
        &[
            "schema",
            "name",
            "description",
            "icon",
            "color",
            "grantMode",
        ],
        &[],
    )?;
    literal(&object["schema"], "palladin.member-vault-metadata.v1")?;
    nfc(&object["name"], 1, 256)?;
    nullable(&object["description"], nfc_any)?;
    icon(object.get_mut("icon").ok_or(PlaintextError::Schema)?)?;
    color(&object["color"])?;
    one_of(&object["grantMode"], &["full", "granular"])
}

fn known_entry_type(value: &Value) -> Checked {
    one_of(&value["entryType"], &ENTRY_TYPES)
}

/// Replaces the name of an unknown Entry type with [`UNSUPPORTED_ENTRY_TYPE`], which no encoder
/// accepts, so a client can list the Entry but never write it back.
fn mark_unsupported_entry_type(value: &mut Value) -> Checked {
    if known_entry_type(value).is_ok() {
        return Ok(());
    }
    let name = string(&value["entryType"])?;
    ensure(
        name.len() <= 64
            && name.starts_with(|first: char| first.is_ascii_lowercase())
            && name.bytes().all(|byte| byte.is_ascii_alphanumeric())
            && name != UNSUPPORTED_ENTRY_TYPE,
    )?;
    value["entryType"] = json!(UNSUPPORTED_ENTRY_TYPE);
    Ok(())
}

pub(super) fn validate_member_index(value: &mut Value) -> Checked {
    member_index_shape(value)?;
    known_entry_type(value)
}

pub(super) fn validate_read_member_index(value: &mut Value) -> Checked {
    member_index_shape(value)?;
    mark_unsupported_entry_type(value)
}

fn member_index_shape(value: &mut Value) -> Checked {
    let object = strict_mut(
        value,
        &[
            "schema",
            "entryType",
            "memberLabel",
            "description",
            "icon",
            "color",
            "username",
            "urlDomain",
            "customIndex",
        ],
        &[],
    )?;
    literal(&object["schema"], "palladin.member-index.v1")?;
    nfc_any(&object["memberLabel"])?;
    nullable(&object["description"], nfc_any)?;
    icon(object.get_mut("icon").ok_or(PlaintextError::Schema)?)?;
    color(&object["color"])?;
    nullable(&object["username"], value_any)?;
    nullable(&object["urlDomain"], value_any)?;
    mcp::member_index(object)?;
    let items = array(&object["customIndex"])?;
    ensure(items.len() <= 20)?;
    items.iter().try_for_each(|item| {
        let item = strict(item, &["id", "label", "value"], &[])?;
        ensure(item["id"].as_str().is_some_and(|id| {
            id.strip_prefix("custom:").is_some_and(|rest| {
                rest.len() == 36 && rest.bytes().all(|byte| hex(byte, false) || byte == b'-')
            })
        }))?;
        nfc_any(&item["label"])?;
        value_any(&item["value"])
    })
}

pub(super) fn validate_agent_discovery(value: &mut Value) -> Checked {
    agent_discovery_shape(value)?;
    known_entry_type(value)
}

pub(super) fn validate_read_agent_discovery(value: &mut Value) -> Checked {
    agent_discovery_shape(value)?;
    mark_unsupported_entry_type(value)
}

fn agent_discovery_shape(value: &mut Value) -> Checked {
    let object = strict_mut(
        value,
        &[
            "schema",
            "entryType",
            "agentLabel",
            "capabilities",
            "fields",
        ],
        &["execution"],
    )?;
    literal(&object["schema"], "palladin.agent-discovery.v1")?;
    // No Agent may learn that a bank account exists, so such a document has no valid producer.
    ensure(object["entryType"] != "bankAccount")?;
    nfc(&object["agentLabel"], 1, usize::MAX)?;
    array(&object["capabilities"])?
        .iter()
        .try_for_each(|capability| one_of(capability, &["get", "exec", "inject"]))?;
    array(&object["fields"])?.iter().try_for_each(|field| {
        let field = strict(field, &["id", "value"], &[])?;
        nfc_any(&field["id"])?;
        value_any(&field["value"])
    })?;
    mcp::agent_discovery(object)?;
    match object
        .get_mut("execution")
        .filter(|value| defined(Some(&**value)).is_some())
    {
        Some(execution) => script_execution_metadata(execution),
        None => Ok(()),
    }
}

/// `grantPayloadSchema` (or its v2, v3 and v5 extensions) without the registered-field rules;
/// only v3 and v5 fields may carry a `label`. Refuses a passkey.
pub(super) fn validate_grant_payload_shape(value: &Value, schema: &str) -> Checked {
    let object = strict(value, &["schema", "entryType", "fields"], &[])?;
    literal(&object["schema"], schema)?;
    one_of(&object["entryType"], &GRANT_ENTRY_TYPES)?;
    let optional: &[&str] = if matches!(
        schema,
        "palladin.grant-payload.v3" | "palladin.grant-payload.v5"
    ) {
        &["label"]
    } else {
        &[]
    };
    array(&object["fields"])?.iter().try_for_each(|field| {
        let field = strict(field, &["id", "kind", "mode", "value"], optional)?;
        nfc_any(&field["id"])?;
        one_of(
            &field["kind"],
            &[
                "text",
                "multiline",
                "concealed",
                "url",
                "totp",
                "script",
                "interpreter",
                "refs",
            ],
        )?;
        one_of(&field["mode"], &["value", "derived", "runtime"])?;
        json_value(&field["value"])
    })
}

struct RegisteredGrantField {
    kind: &'static str,
    mode: &'static str,
    nullable: bool,
}

fn registered_grant_field(id: &str) -> Option<RegisteredGrantField> {
    let (kind, mode, nullable) = match id {
        "key.value" => ("concealed", "value", false),
        "key.url" => ("url", "value", true),
        "key.notes" => ("multiline", "value", true),
        "credential.username" => ("text", "value", false),
        "credential.password" => ("concealed", "value", false),
        "credential.url" => ("url", "value", true),
        "credential.notes" => ("multiline", "value", true),
        "credential.totp" => ("totp", "derived", true),
        "script.source" => ("script", "runtime", false),
        "script.refs" => ("refs", "runtime", false),
        "script.notes" => ("multiline", "runtime", true),
        _ => return None,
    };
    Some(RegisteredGrantField {
        kind,
        mode,
        nullable,
    })
}

/// `validateGrantFields`; `validate_totp` checks a non-null TOTP value.
pub(super) fn validate_grant_fields(
    value: &Value,
    validate_totp: fn(&Value) -> Checked,
) -> Checked {
    let entry_type = value["entryType"].as_str().unwrap_or_default();
    let fields = array(&value["fields"])?;
    if entry_type == "creditCard" || fields.is_empty() {
        return Err(PlaintextError::Rule(
            "Entry type is not registered in GrantPayload v1",
        ));
    }
    let ids: Vec<String> = fields
        .iter()
        .map(|field| field["id"].as_str().unwrap_or_default().to_owned())
        .collect();
    let mut sorted = ids.clone();
    js_sort(&mut sorted);
    let mut unique = sorted.clone();
    unique.dedup();
    if unique.len() != ids.len() || ids != sorted {
        return Err(PlaintextError::Rule(
            "GrantPayload field IDs must be unique and sorted",
        ));
    }
    for field in fields {
        let id = field["id"].as_str().unwrap_or_default();
        let kind = field["kind"].as_str().unwrap_or_default();
        let mode = field["mode"].as_str().unwrap_or_default();
        let builtin = registered_grant_field(id);
        if builtin.is_some() && !id.starts_with(&format!("{entry_type}.")) {
            return Err(PlaintextError::Rule(
                "GrantPayload field does not belong to the Entry type",
            ));
        }
        let custom = is_canonical_custom_field_id(id);
        let expected_mode = if kind == "totp" {
            "derived"
        } else if entry_type == "script" {
            "runtime"
        } else {
            "value"
        };
        let unregistered = match &builtin {
            Some(builtin) => kind != builtin.kind || mode != builtin.mode,
            None => {
                !custom
                    || !matches!(kind, "text" | "multiline" | "concealed" | "totp")
                    || mode != expected_mode
            }
        };
        if unregistered {
            return Err(PlaintextError::Rule("Unregistered GrantPayload field"));
        }
        let field_value = &field["value"];
        if field_value.is_null() {
            if !builtin.is_some_and(|builtin| builtin.nullable) {
                return Err(PlaintextError::Rule("GrantPayload field is not nullable"));
            }
        } else if kind == "totp" {
            validate_totp(field_value)?;
        } else if kind == "refs" {
            array(field_value)?
                .iter()
                .try_for_each(grant_script_reference)?;
        } else if !field_value.is_string() {
            return Err(PlaintextError::Rule(
                "GrantPayload field value has an invalid shape",
            ));
        }
    }
    Ok(())
}

fn grant_script_reference(value: &Value) -> Checked {
    let object = strict(value, &["env", "vaultId", "entryId", "fieldId"], &[])?;
    ensure(object["env"].as_str().is_some_and(|env| {
        ascii_matches(
            env,
            |byte| byte.is_ascii_uppercase() || byte == b'_',
            |byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_',
        )
    }))?;
    ensure(object["vaultId"].as_str().is_some_and(is_canonical_uuid))?;
    ensure(object["entryId"].as_str().is_some_and(is_canonical_uuid))?;
    nfc_any(&object["fieldId"])
}

pub(super) fn validate_derived_totp_output(value: &Value) -> Checked {
    let object = strict(value, &["code", "expiresIn"], &[])?;
    ensure(
        object["code"]
            .as_str()
            .is_some_and(|code| digits(code, 1, 16)),
    )?;
    integer_between(&object["expiresIn"], 1, 120)
}

pub(super) fn validate_grant_payload_v2_fields(value: &Value) -> Checked {
    validate_grant_fields(value, validate_runtime_totp_source)
}

/// The runtime TOTP source crossing the Member → native-runtime boundary (canonical Base32).
pub(super) fn validate_runtime_totp_source(value: &Value) -> Checked {
    let object = strict(
        value,
        &["source", "secret", "algorithm", "digits", "period"],
        &[],
    )?;
    literal(&object["source"], "totp")?;
    let secret = string(&object["secret"])?;
    // Owner decision (CVT-690): 80-bit seeds are below RFC 4226 R6 but the Agent only receives codes.
    ensure((16..=1024).contains(&secret.len()))?;
    let mut last = 0_u8;
    for byte in secret.bytes() {
        last = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'2'..=b'7' => byte - b'2' + 26,
            _ => return fail(),
        };
    }
    ensure(matches!(secret.len() % 8, 0 | 2 | 4 | 5 | 7))?;
    let unused_bits = (secret.len() * 5) % 8;
    ensure(last & ((1_u8 << unused_bits) - 1) == 0)?;
    one_of(&object["algorithm"], &TOTP_ALGORITHMS)?;
    ensure(matches!(safe_integer(&object["digits"]), Some(6 | 8)))?;
    integer_between(&object["period"], 15, 120)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_flavours() {
        assert!(is_zod_uuid("A0EEBC99-9C0B-4EF8-BB6D-6BB9BD380A11"));
        assert!(is_zod_uuid("00000000-0000-0000-0000-000000000000"));
        assert!(!is_canonical_uuid("A0EEBC99-9C0B-4EF8-BB6D-6BB9BD380A11"));
        assert!(is_canonical_uuid("a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11"));
        assert!(!is_canonical_uuid("a0eebc99-9c0b-9ef8-bb6d-6bb9bd380a11"));
        assert!(is_custom_field_id_case_insensitive(
            "CUSTOM:A0EEBC99-9C0B-4EF8-BB6D-6BB9BD380A11"
        ));
        assert!(!is_canonical_custom_field_id(
            "custom:A0EEBC99-9C0B-4EF8-BB6D-6BB9BD380A11"
        ));
    }

    #[test]
    fn runtime_totp_source_requires_canonical_base32() {
        let source = |secret: &str| json!({"source": "totp", "secret": secret, "algorithm": "SHA1", "digits": 6, "period": 30});
        assert!(validate_runtime_totp_source(&source("JBSWY3DPEHPK3PXPJBSWY3DPEE")).is_ok());
        assert!(validate_runtime_totp_source(&source("JBSWY3DPEHPK3PXPJBSWY3DPEF")).is_err());
        assert!(validate_runtime_totp_source(&source("JBSWY3DP")).is_err());
        assert!(validate_runtime_totp_source(&source("JBSWY3DPEHPK3PXP")).is_ok());
        assert!(validate_runtime_totp_source(&source("JBSWY3DPEHPK3PX")).is_err());
        let mut digits = source("JBSWY3DPEHPK3PXPJBSWY3DPEE");
        digits["digits"] = json!(6.0);
        assert!(validate_runtime_totp_source(&digits).is_ok());
    }

    #[test]
    fn script_metadata_description_is_trimmed() {
        let mut metadata =
            json!({"contractVersion": 1, "description": "  Run  ", "parameters": []});
        script_execution_metadata(&mut metadata).unwrap();
        assert_eq!(metadata["description"], "Run");
        let mut blank =
            json!({"contractVersion": 1, "description": " \u{3000} ", "parameters": []});
        assert!(script_execution_metadata(&mut blank).is_err());
    }

    #[test]
    fn color_and_card_patterns() {
        assert!(color(&json!("#A1B2C3")).is_ok());
        assert!(color(&json!("#a1b2c3")).is_err());
    }
}
