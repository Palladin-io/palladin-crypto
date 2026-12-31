//! Entry sharing v1: a strict snapshot of an Entry, encrypted with XChaCha20-Poly1305 under a
//! random link key and bound to the share, organization, Vault, Entry, source revision and
//! expiry the server holds for the share.

use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::canonical_aad::JsError;
use crate::encoding::{from_base64, to_base64};
use crate::js_value::{defined, number, strict_equal, to_js_string};
use crate::vault_plaintext::js::{js_length, write_string};
use palladin_crypto_primitives::{aead, rng};

pub const MAXIMUM_CIPHERTEXT_BYTES: usize = 262_144;
const KEY_BYTES: usize = 32;
const NONCE_BYTES: usize = 24;
const TAG_BYTES: usize = 16;
const DOMAIN: &[u8] = b"PLDN-ENTRY-SHARE-v1";
const INVALID: &str = "Invalid Entry sharing snapshot";

const NATIVE_FIELD_TYPES: [(&str, &str); 30] = [
    ("credential.username", "text"),
    ("credential.password", "concealed"),
    ("credential.url", "text"),
    ("credential.totp", "totp"),
    ("key.value", "concealed"),
    ("key.url", "text"),
    ("script.source", "multiline"),
    ("script.interpreter", "text"),
    ("creditCard.cardholderName", "text"),
    ("creditCard.cardNumber", "concealed"),
    ("creditCard.cvv", "concealed"),
    ("creditCard.expiryMonth", "text"),
    ("creditCard.expiryYear", "text"),
    ("creditCard.billingAddress", "multiline"),
    ("passkey.credentialId", "text"),
    ("passkey.rpId", "text"),
    ("passkey.rpName", "text"),
    ("passkey.userHandle", "text"),
    ("passkey.username", "text"),
    ("passkey.userDisplayName", "text"),
    ("passkey.algorithm", "text"),
    ("passkey.privateKey", "concealed"),
    ("passkey.createdAt", "text"),
    ("passkey.fido2Extensions", "multiline"),
    ("bankAccount.iban", "text"),
    ("bankAccount.accountHolder", "text"),
    ("bankAccount.bankName", "text"),
    ("bankAccount.bic", "text"),
    ("notes", "multiline"),
    ("description", "multiline"),
];

fn invalid() -> JsError {
    JsError {
        kind: "Error",
        message: INVALID.into(),
    }
}

fn plain_error(message: &str) -> JsError {
    JsError {
        kind: "Error",
        message: message.into(),
    }
}

fn exact_keys<'a>(value: &'a Value, keys: &[&str]) -> Option<&'a serde_json::Map<String, Value>> {
    let object = value.as_object()?;
    (object.len() == keys.len() && object.keys().all(|key| keys.contains(&key.as_str())))
        .then_some(object)
}

fn text_between(value: Option<&Value>, min: usize, max: usize) -> Option<&str> {
    value
        .and_then(Value::as_str)
        .filter(|text| (min..=max).contains(&js_length(text)))
}

/// `parseEntryShareSnapshot` serialized as `JSON.stringify` of the parsed snapshot.
pub fn snapshot_json(value: &Value) -> Result<Zeroizing<String>, JsError> {
    let snapshot =
        exact_keys(value, &["schema", "title", "entryType", "fields"]).ok_or_else(invalid)?;
    if snapshot.get("schema").and_then(Value::as_str) != Some("palladin.entry-share.v1") {
        return Err(invalid());
    }
    let title = text_between(snapshot.get("title"), 1, 512).ok_or_else(invalid)?;
    let entry_type = snapshot
        .get("entryType")
        .and_then(Value::as_str)
        .filter(|kind| {
            matches!(
                *kind,
                "key" | "credential" | "script" | "creditCard" | "passkey" | "bankAccount"
            )
        })
        .ok_or_else(invalid)?;
    let fields = snapshot
        .get("fields")
        .and_then(Value::as_array)
        .filter(|fields| (1..=256).contains(&fields.len()))
        .ok_or_else(invalid)?;
    let mut parsed = Vec::with_capacity(fields.len());
    for field in fields {
        let field = exact_keys(field, &["id", "label", "type", "value"]).ok_or_else(invalid)?;
        let id = text_between(field.get("id"), 1, 160).ok_or_else(invalid)?;
        let label = text_between(field.get("label"), 0, 256).ok_or_else(invalid)?;
        let kind = field
            .get("type")
            .and_then(Value::as_str)
            .filter(|kind| matches!(*kind, "text" | "multiline" | "concealed" | "totp"))
            .ok_or_else(invalid)?;
        let value =
            text_between(field.get("value"), 0, MAXIMUM_CIPHERTEXT_BYTES).ok_or_else(invalid)?;
        parsed.push((id, label, kind, value));
    }
    let unique: std::collections::HashSet<&str> = parsed.iter().map(|field| field.0).collect();
    if unique.len() != parsed.len() {
        return Err(invalid());
    }
    let allowed = parsed.iter().all(|(id, _, kind, _)| {
        let custom = id.starts_with("custom:") && js_length(id) > 7;
        let native = NATIVE_FIELD_TYPES
            .iter()
            .any(|(name, native)| name == id && native == kind)
            && (*id == "notes"
                || *id == "description"
                || id
                    .strip_prefix(entry_type)
                    .is_some_and(|rest| rest.starts_with('.')));
        custom || native
    });
    let complete = match entry_type {
        "passkey" => is_complete_passkey(&parsed),
        "bankAccount" => is_valid_bank_account(&parsed),
        _ => true,
    };
    if !allowed || !complete {
        return Err(invalid());
    }
    let mut output = Zeroizing::new(String::from(
        "{\"schema\":\"palladin.entry-share.v1\",\"title\":",
    ));
    write_string(title, &mut output);
    output.push_str(",\"entryType\":");
    write_string(entry_type, &mut output);
    output.push_str(",\"fields\":[");
    for (index, (id, label, kind, value)) in parsed.iter().enumerate() {
        if index > 0 {
            output.push(',');
        }
        output.push_str("{\"id\":");
        write_string(id, &mut output);
        output.push_str(",\"label\":");
        write_string(label, &mut output);
        output.push_str(",\"type\":");
        write_string(kind, &mut output);
        output.push_str(",\"value\":");
        write_string(value, &mut output);
        output.push('}');
    }
    output.push_str("]}");
    Ok(output)
}

/// A passkey is shared whole: a recipient can save only a passkey that can still sign.
fn is_complete_passkey(fields: &[(&str, &str, &str, &str)]) -> bool {
    let value = |id: &str| {
        fields
            .iter()
            .find(|field| field.0 == id)
            .map(|field| field.3)
    };
    ["passkey.credentialId", "passkey.rpId", "passkey.privateKey"]
        .iter()
        .all(|id| value(id).is_some_and(|text| !text.is_empty()))
        && value("passkey.username").is_some()
        && matches!(value("passkey.algorithm"), Some("-7" | "-49"))
}

/// A recipient can save only an account the MemberSecret schema can store.
fn is_valid_bank_account(fields: &[(&str, &str, &str, &str)]) -> bool {
    let value = |name: &str| {
        fields
            .iter()
            .find(|field| field.0.strip_prefix("bankAccount.") == Some(name))
            .map_or(Value::Null, |field| json!(field.3))
    };
    let mut content = json!({ "iban": value("iban"), "accountHolder": value("accountHolder"),
        "bankName": value("bankName"), "bic": value("bic"), "notes": null, "customFields": [] });
    let valid = crate::vault_plaintext::validate_bank_account_content(&content).is_ok();
    crate::vault_plaintext::js::zeroize_json(&mut content);
    valid
}

/// The passkey content of a `passkey` snapshot (`passkeyFromEntryShare`), without notes and
/// custom fields, for a recipient's copy; the MemberSecret encoder checks the key.
pub fn passkey_from_share(snapshot: &Value) -> Result<Value, JsError> {
    let text = snapshot_json(snapshot)?;
    let mut parsed: Value = serde_json::from_str(&text).map_err(|_| invalid())?;
    if parsed["entryType"] != "passkey" {
        crate::vault_plaintext::js::zeroize_json(&mut parsed);
        return Err(invalid());
    }
    let mut values = serde_json::Map::new();
    for field in parsed["fields"].as_array().into_iter().flatten() {
        if let (Some(id), Some(value)) = (field["id"].as_str(), field["value"].as_str())
            && let Some(name) = id.strip_prefix("passkey.")
        {
            values.insert(name.to_owned(), json!(value));
        }
    }
    crate::vault_plaintext::js::zeroize_json(&mut parsed);
    let optional = |name: &str| values.get(name).cloned().unwrap_or(Value::Null);
    let algorithm: i64 = values["algorithm"]
        .as_str()
        .and_then(|text| text.parse().ok())
        .ok_or_else(invalid)?;
    let mut content = json!({
        "credentialId": values["credentialId"], "rpId": values["rpId"], "rpName": optional("rpName"),
        "userHandle": optional("userHandle"), "username": values["username"],
        "userDisplayName": optional("userDisplayName"), "algorithm": algorithm,
        "privateKey": values["privateKey"], "createdAt": optional("createdAt"),
    });
    if let Some(extensions) = values.get("fido2Extensions").and_then(Value::as_str) {
        let extensions: Value = serde_json::from_str(extensions).map_err(|_| invalid())?;
        if !extensions.is_object() {
            return Err(invalid());
        }
        content["fido2Extensions"] = extensions;
    }
    crate::vault_plaintext::js::zeroize_json(&mut Value::Object(values));
    Ok(content)
}

/// `decodeUuid`: canonical lowercase RFC 4122 text after `String(value)`.
fn uuid(value: Option<&Value>) -> Result<[u8; 16], JsError> {
    let text = to_js_string(value);
    let canonical = text.len() == 36
        && text.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            14 => (b'1'..=b'8').contains(&byte),
            19 => matches!(byte, b'8' | b'9' | b'a' | b'b'),
            _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte),
        });
    if !canonical {
        return Err(plain_error(
            "UUID must be canonical lowercase RFC 4122 text",
        ));
    }
    if !value.is_some_and(Value::is_string) {
        return Err(JsError {
            kind: "TypeError",
            message: "value.replaceAll is not a function".into(),
        });
    }
    let mut output = [0_u8; 16];
    hex::decode_to_slice(text.replace('-', ""), &mut output)
        .map_err(|_| plain_error("invalid lowercase hex"))?;
    Ok(output)
}

/// `BigInt(value)`; `Ok(None)` is a value beyond i128 (always out of the u64 range).
fn js_bigint(value: Option<&Value>) -> Result<Option<i128>, JsError> {
    let Some(value) = defined(value) else {
        return Err(JsError {
            kind: "TypeError",
            message: "Cannot convert undefined to a BigInt".into(),
        });
    };
    if let Some(tagged) = value.get("__palladinBigInt").and_then(Value::as_str) {
        return Ok(tagged.parse().ok());
    }
    if let Some(number) = number(value) {
        if !number.is_finite() || number.fract() != 0.0 {
            return Err(JsError {
                kind: "RangeError",
                message: "The number cannot be converted to a BigInt because it is not an integer"
                    .into(),
            });
        }
        #[allow(clippy::cast_possible_truncation)]
        return Ok((number.abs() < 1.7e38).then_some(number as i128));
    }
    let text = match value {
        Value::Null => {
            return Err(JsError {
                kind: "TypeError",
                message: "Cannot convert null to a BigInt".into(),
            });
        }
        Value::Bool(flag) => return Ok(Some(i128::from(*flag))),
        Value::String(text) => text.clone(),
        Value::Array(_) => to_js_string(Some(value)),
        _ => String::from("[object Object]"),
    };
    if let Some(parsed) = crate::canonical_aad::js_bigint_from_string(&text) {
        return Ok(Some(parsed));
    }
    let trimmed = crate::vault_plaintext::js::js_trim(&text);
    let digits = trimmed.strip_prefix(['+', '-']).unwrap_or(trimmed);
    if !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Ok(None);
    }
    Err(JsError {
        kind: "SyntaxError",
        message: "Cannot convert value to a BigInt".into(),
    })
}

/// `encodeU64(value)` of `vault-v2-bytes`.
fn u64_field(value: Option<&Value>) -> Result<[u8; 8], JsError> {
    let parsed = js_bigint(value)?;
    let Some(parsed) = parsed.and_then(|parsed| u64::try_from(parsed).ok()) else {
        return Err(plain_error("u64 out of range"));
    };
    if let Some(Value::String(text)) = value
        && *text != parsed.to_string()
    {
        return Err(plain_error("u64 must be canonical decimal"));
    }
    Ok(parsed.to_be_bytes())
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let day_of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// `encodeExpiry`: whole seconds (u64) and nanoseconds (u32) of a canonical UTC instant.
fn expiry(value: Option<&Value>) -> Result<[u8; 12], JsError> {
    let text = to_js_string(value);
    let bytes = text.as_bytes();
    let shaped = bytes.len() >= 20
        && bytes.last() == Some(&b'Z')
        && bytes[..19]
            .iter()
            .enumerate()
            .all(|(index, byte)| match index {
                4 | 7 => *byte == b'-',
                10 => *byte == b'T',
                13 | 16 => *byte == b':',
                _ => byte.is_ascii_digit(),
            });
    if !shaped {
        return Err(invalid());
    }
    let fraction = &text[19..text.len() - 1];
    let nanos = match fraction.strip_prefix('.') {
        None if fraction.is_empty() => 0,
        Some(digits)
            if (1..=9).contains(&digits.len())
                && digits.bytes().all(|byte| byte.is_ascii_digit()) =>
        {
            format!("{digits:0<9}")
                .parse::<u32>()
                .map_err(|_| invalid())?
        }
        _ => return Err(invalid()),
    };
    let part = |range: std::ops::Range<usize>| text[range].parse::<i64>().unwrap_or(-1);
    let (year, month, day, hour, minute, second) = (
        part(0..4),
        part(5..7),
        part(8..10),
        part(11..13),
        part(14..16),
        part(17..19),
    );
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => 0,
    };
    if !(1..=days_in_month).contains(&day) || hour > 23 || minute > 59 || second > 59 {
        return Err(invalid());
    }
    let seconds = days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second;
    let seconds = u64::try_from(seconds).map_err(|_| invalid())?;
    let mut output = [0_u8; 12];
    output[..8].copy_from_slice(&seconds.to_be_bytes());
    output[8..].copy_from_slice(&nanos.to_be_bytes());
    Ok(output)
}

/// `entryShareAad(scope)`.
pub fn aad(scope: &Value) -> Result<Vec<u8>, JsError> {
    if defined(Some(scope)).is_none_or(Value::is_null) {
        return Err(JsError {
            kind: "TypeError",
            message: "Cannot read properties of the Entry sharing scope".into(),
        });
    }
    let field = |name: &str| scope.as_object().and_then(|object| object.get(name));
    let mut output = DOMAIN.to_vec();
    for name in ["shareId", "organizationId", "vaultId", "entryId"] {
        output.extend_from_slice(&uuid(field(name))?);
    }
    output.extend_from_slice(&u64_field(field("sourceRevision"))?);
    output.extend_from_slice(&expiry(field("expiresAt"))?);
    Ok(output)
}

/// A prepared share: the random link key, access token and nonce, and the ciphertext.
pub struct PreparedShare {
    pub key: Zeroizing<[u8; KEY_BYTES]>,
    pub access_token: Zeroizing<[u8; KEY_BYTES]>,
    pub nonce: [u8; NONCE_BYTES],
    pub ciphertext: Vec<u8>,
}

/// `prepareEntryShare`: validation errors of the scope surface as they are; everything else
/// is the generic snapshot error.
pub fn prepare(scope: &Value, snapshot: &Value) -> Result<PreparedShare, JsError> {
    let aad = aad(scope)?;
    let plaintext = snapshot_json(snapshot)?;
    if plaintext.len() + TAG_BYTES > MAXIMUM_CIPHERTEXT_BYTES {
        return Err(invalid());
    }
    let key = rng::array::<KEY_BYTES>().map_err(|_| invalid())?;
    let access_token = rng::array::<KEY_BYTES>().map_err(|_| invalid())?;
    let nonce = *rng::array::<NONCE_BYTES>().map_err(|_| invalid())?;
    let ciphertext =
        aead::xchacha20poly1305_seal(key.as_slice(), &nonce, plaintext.as_bytes(), &aad)
            .map_err(|_| invalid())?;
    Ok(PreparedShare {
        key,
        access_token,
        nonce,
        ciphertext,
    })
}

/// `decodeCiphertext`: canonical padded base64 of at most `maximum` bytes.
fn ciphertext_bytes(value: Option<&Value>, maximum: usize) -> Option<Vec<u8>> {
    let text = value?.as_str()?;
    if js_length(text) > maximum.div_ceil(3) * 4 {
        return None;
    }
    let bytes = from_base64(text).ok()?;
    (bytes.len() <= maximum && to_base64(&bytes) == text).then_some(bytes)
}

/// `openEntryShare`: the snapshot, or the generic snapshot error for any failure.
pub fn open(
    packet: &Value,
    authority: &Value,
    requested_share_id: &Value,
    key: &[u8],
) -> Result<Zeroizing<String>, JsError> {
    let share_id = authority
        .as_object()
        .and_then(|object| object.get("shareId"));
    if !strict_equal(share_id, Some(requested_share_id)) || key.len() != KEY_BYTES {
        return Err(invalid());
    }
    let aad = aad(authority).map_err(|_| invalid())?;
    let field = |name: &str| packet.as_object().and_then(|object| object.get(name));
    let nonce = ciphertext_bytes(field("nonce"), NONCE_BYTES)
        .filter(|nonce| nonce.len() == NONCE_BYTES)
        .ok_or_else(invalid)?;
    let ciphertext = ciphertext_bytes(field("ciphertext"), MAXIMUM_CIPHERTEXT_BYTES)
        .filter(|ciphertext| ciphertext.len() >= TAG_BYTES)
        .ok_or_else(invalid)?;
    let plaintext = Zeroizing::new(
        aead::xchacha20poly1305_open(key, &nonce, &ciphertext, &aad).map_err(|_| invalid())?,
    );
    let text = std::str::from_utf8(&plaintext).map_err(|_| invalid())?;
    let mut parsed: Value = serde_json::from_str(text).map_err(|_| invalid())?;
    let result = snapshot_json(&parsed);
    crate::vault_plaintext::js::zeroize_json(&mut parsed);
    result
}

/// `entryShareFields`: the shareable fields of a MemberSecret and the custom fields that cannot
/// be shared (non-text types or a malformed TOTP value).
#[must_use]
pub fn share_fields(source: &Value) -> Value {
    let mut fields = Vec::new();
    let mut unsupported = Vec::new();
    let mut add = |id: &str, value: &Value, kind: &str, label: &str| {
        if let Some(text) = value.as_str() {
            fields.push(json!({ "id": id, "label": label, "value": text, "type": kind }));
        }
    };
    let content = &source["content"];
    match source["entryType"].as_str() {
        // An MCP server's OAuth session belongs to one account: no part of one is shareable.
        Some("mcp") => return json!({ "fields": [], "unsupported": [] }),
        // The whole passkey: the recipient gets a copy of the same key.
        Some("passkey") => {
            for name in [
                "credentialId",
                "rpId",
                "rpName",
                "userHandle",
                "username",
                "userDisplayName",
            ] {
                add(&format!("passkey.{name}"), &content[name], "text", "");
            }
            if let Some(algorithm) = content["algorithm"].as_i64() {
                add(
                    "passkey.algorithm",
                    &json!(algorithm.to_string()),
                    "text",
                    "",
                );
            }
            add(
                "passkey.privateKey",
                &content["privateKey"],
                "concealed",
                "",
            );
            add("passkey.createdAt", &content["createdAt"], "text", "");
            if content["fido2Extensions"].is_object() {
                add(
                    "passkey.fido2Extensions",
                    &json!(content["fido2Extensions"].to_string()),
                    "multiline",
                    "",
                );
            }
        }
        Some("credential") => {
            add("credential.username", &content["username"], "text", "");
            add("credential.password", &content["password"], "concealed", "");
            add("credential.url", &content["url"], "text", "");
            if content["totp"].is_object()
                && let Ok(uri) = crate::totp_uri::format_otpauth_uri(&content["totp"])
            {
                add("credential.totp", &json!(uri), "totp", "");
            }
        }
        Some("key") => {
            add("key.value", &content["value"], "concealed", "");
            add("key.url", &content["url"], "text", "");
        }
        Some("bankAccount") => {
            for name in ["iban", "accountHolder", "bankName", "bic"] {
                add(&format!("bankAccount.{name}"), &content[name], "text", "");
            }
        }
        Some("creditCard") => {
            add(
                "creditCard.cardholderName",
                &content["cardholderName"],
                "text",
                "",
            );
            add(
                "creditCard.cardNumber",
                &content["cardNumber"],
                "concealed",
                "",
            );
            add("creditCard.cvv", &content["cvv"], "concealed", "");
            add(
                "creditCard.expiryMonth",
                &content["expiryMonth"],
                "text",
                "",
            );
            add("creditCard.expiryYear", &content["expiryYear"], "text", "");
            add(
                "creditCard.billingAddress",
                &content["billingAddress"],
                "multiline",
                "",
            );
        }
        _ => {
            add("script.source", &content["source"], "multiline", "");
            add("script.interpreter", &content["interpreter"], "text", "");
        }
    }
    add("description", &source["description"], "multiline", "");
    add("notes", &content["notes"], "multiline", "");
    for field in content["customFields"].as_array().into_iter().flatten() {
        let id = field["id"].as_str().unwrap_or_default();
        let label = field["label"].as_str().unwrap_or_default();
        let kind = field["type"].as_str().unwrap_or_default();
        match kind {
            "text" | "multiline" | "concealed" if field["value"].is_string() => {
                add(id, &field["value"], kind, label);
            }
            "totp" if is_shareable_totp(&field["value"]) => {
                match crate::totp_uri::format_otpauth_uri(&field["value"]) {
                    Ok(uri) => add(id, &json!(uri), "totp", label),
                    Err(_) => unsupported.push(json!({ "id": id, "label": label })),
                }
            }
            _ => unsupported.push(json!({ "id": id, "label": label })),
        }
    }
    json!({ "fields": fields, "unsupported": unsupported })
}

/// The custom TOTP value an Entry share can carry: a canonical base32 secret and supported
/// algorithm, digits and period.
fn is_shareable_totp(value: &Value) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    let allowed = [
        "secret",
        "algorithm",
        "digits",
        "period",
        "issuer",
        "account",
    ];
    let text_or_absent = |name: &str| {
        object.get(name).is_none_or(|value| {
            value.is_null() || value.is_string() || crate::js_value::is_undefined(Some(value))
        })
    };
    object.keys().all(|key| allowed.contains(&key.as_str()))
        && object
            .get("secret")
            .and_then(Value::as_str)
            .is_some_and(|secret| {
                !secret.is_empty()
                    && secret
                        .bytes()
                        .all(|byte| byte.is_ascii_uppercase() || (b'2'..=b'7').contains(&byte))
            })
        && matches!(
            object.get("algorithm").and_then(Value::as_str),
            Some("SHA1" | "SHA256" | "SHA512")
        )
        && matches!(
            object.get("digits").and_then(crate::js_value::safe_integer),
            Some(6 | 8)
        )
        && object
            .get("period")
            .and_then(crate::js_value::safe_integer)
            .is_some_and(|period| (15..=120).contains(&period))
        && text_or_absent("issuer")
        && text_or_absent("account")
}

/// `createEntryShareSnapshot`: every field of the Entry, or an error when any cannot be shared.
pub fn create_snapshot(source: &Value) -> Result<Value, JsError> {
    let shared = share_fields(source);
    let fields = shared["fields"].as_array().cloned().unwrap_or_default();
    let ids: std::collections::BTreeSet<&str> = fields
        .iter()
        .filter_map(|field| field["id"].as_str())
        .collect();
    if fields.is_empty()
        || shared["unsupported"]
            .as_array()
            .is_some_and(|items| !items.is_empty())
        || ids.len() != fields.len()
    {
        return Err(JsError {
            kind: "Error",
            message: "Entry cannot be shared in full".into(),
        });
    }
    Ok(json!({
        "schema": "palladin.entry-share.v1",
        "title": source["memberLabel"],
        "entryType": source["entryType"],
        "fields": fields,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn scope() -> Value {
        json!({
            "shareId": "11111111-1111-4111-8111-111111111111", "organizationId": "22222222-2222-4222-8222-222222222222",
            "vaultId": "33333333-3333-4333-8333-333333333333", "entryId": "44444444-4444-4444-8444-444444444444",
            "sourceRevision": "7", "expiresAt": "2030-01-02T03:04:05.5Z",
        })
    }

    fn snapshot() -> Value {
        json!({ "schema": "palladin.entry-share.v1", "title": "T", "entryType": "key",
            "fields": [{ "id": "key.value", "label": "", "type": "concealed", "value": "v" }] })
    }

    #[test]
    fn expiry_encodes_seconds_and_nanoseconds() {
        let encoded = expiry(Some(&json!("1970-01-01T00:01:00.000000001Z"))).unwrap();
        assert_eq!(encoded, [0, 0, 0, 0, 0, 0, 0, 60, 0, 0, 0, 1]);
        assert!(expiry(Some(&json!("2023-02-29T00:00:00Z"))).is_err());
        assert!(expiry(Some(&json!("1969-12-31T23:59:59Z"))).is_err());
    }

    #[test]
    fn round_trips_only_under_the_same_scope() {
        let prepared = prepare(&scope(), &snapshot()).unwrap();
        let packet = json!({ "nonce": to_base64(&prepared.nonce), "ciphertext": to_base64(&prepared.ciphertext) });
        let id = json!("11111111-1111-4111-8111-111111111111");
        let opened = open(&packet, &scope(), &id, prepared.key.as_slice()).unwrap();
        assert_eq!(
            opened.as_str(),
            snapshot_json(&snapshot()).unwrap().as_str()
        );
        let mut moved = scope();
        moved["sourceRevision"] = json!("8");
        assert!(open(&packet, &moved, &id, prepared.key.as_slice()).is_err());
    }

    #[test]
    fn rejects_foreign_native_fields() {
        let mut foreign = snapshot();
        foreign["fields"][0]["id"] = json!("credential.password");
        assert!(snapshot_json(&foreign).is_err());
    }

    fn passkey_secret() -> Value {
        json!({ "entryType": "passkey", "memberLabel": "Example", "description": null,
            "content": { "credentialId": "Y3JlZA", "rpId": "login.example.com", "rpName": null, "userHandle": "dXNlcg",
                "username": "alice", "userDisplayName": "Alice", "algorithm": -49, "privateKey": "a2V5",
                "createdAt": "2026-03-14T09:00:00.000Z", "fido2Extensions": { "credProps": { "rk": true } },
                "notes": "desk", "customFields": [] } })
    }

    #[test]
    fn shares_the_whole_passkey_and_restores_it() {
        let snapshot = create_snapshot(&passkey_secret()).unwrap();
        assert_eq!(snapshot["entryType"], "passkey");
        let restored = passkey_from_share(&snapshot).unwrap();
        let mut expected = passkey_secret()["content"].clone();
        let object = expected.as_object_mut().unwrap();
        object.remove("notes");
        object.remove("customFields");
        assert_eq!(restored, expected);
        let mcp = share_fields(&json!({ "entryType": "mcp", "content": { "notes": "x" } }));
        assert_eq!(mcp, json!({ "fields": [], "unsupported": [] }));
    }

    #[test]
    fn refuses_a_passkey_snapshot_that_could_not_sign() {
        let snapshot = create_snapshot(&passkey_secret()).unwrap();
        for id in [
            "passkey.credentialId",
            "passkey.rpId",
            "passkey.privateKey",
            "passkey.algorithm",
            "passkey.username",
        ] {
            let mut partial = snapshot.clone();
            partial["fields"]
                .as_array_mut()
                .unwrap()
                .retain(|field| field["id"] != id);
            assert!(snapshot_json(&partial).is_err(), "{id}");
        }
        let mut algorithm = snapshot.clone();
        for field in algorithm["fields"].as_array_mut().unwrap() {
            if field["id"] == "passkey.algorithm" {
                field["value"] = json!("-257");
            }
        }
        assert!(snapshot_json(&algorithm).is_err());
        let mut credential = snapshot;
        credential["entryType"] = json!("credential");
        assert!(snapshot_json(&credential).is_err());
    }
}
