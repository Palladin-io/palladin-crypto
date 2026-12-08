//! Federated sign-in methods stored as Credential custom fields, and their Discovery projection.
//! Discovery never exposes the provider account, only the provider and an optional reference to
//! the provider Credential.

use serde_json::{Map, Value};

use super::PlaintextError;
use super::js::{is_nfc, js_compare, js_length, js_trim, write_string};
use super::schema::is_canonical_uuid;

pub const SIGN_IN_FIELD_TYPE: &str = "palladin.signin.v1";
pub const SIGN_IN_FIELD_TYPE_V2: &str = "palladin.signin.v2";
const SIGN_IN_DISCOVERY_FIELD_ID: &str = "signIn";
const SIGN_IN_METHODS_DISCOVERY_FIELD_ID: &str = "signInMethods";
const PROVIDERS: [&str; 5] = ["google", "apple", "microsoft", "github", "facebook"];

struct SignInMethod<'a> {
    provider: &'a str,
    entry: Option<(&'a str, &'a str)>,
}

fn only_keys(object: &Map<String, Value>, keys: &[&str]) -> bool {
    object.len() == keys.len() && keys.iter().all(|key| object.contains_key(*key))
}

/// `signInMethodValueSchema.safeParse(value)`.
fn method(value: &Value) -> Option<SignInMethod<'_>> {
    let object = value
        .as_object()
        .filter(|object| only_keys(object, &["provider", "account", "entry"]))?;
    let provider = object["provider"]
        .as_str()
        .filter(|provider| PROVIDERS.contains(provider))?;
    match &object["account"] {
        Value::Null => {}
        Value::String(account) => {
            let length = js_length(account);
            if !(1..=256).contains(&length) || !is_nfc(account) || js_trim(account) != account {
                return None;
            }
        }
        _ => return None,
    }
    let entry = match &object["entry"] {
        Value::Null => None,
        Value::Object(entry) if only_keys(entry, &["vaultId", "entryId"]) => {
            let vault_id = entry["vaultId"]
                .as_str()
                .filter(|id| is_canonical_uuid(id))?;
            let entry_id = entry["entryId"]
                .as_str()
                .filter(|id| is_canonical_uuid(id))?;
            Some((vault_id, entry_id))
        }
        _ => return None,
    };
    Some(SignInMethod { provider, entry })
}

/// `signInMethodIdSchema`: lower-case `custom:` prefix, case-insensitive UUID.
fn is_method_id(id: &str) -> bool {
    id.strip_prefix("custom:").is_some_and(|uuid| {
        let bytes = uuid.as_bytes();
        bytes.len() == 36
            && bytes.iter().enumerate().all(|(index, &byte)| match index {
                8 | 13 | 18 | 23 => byte == b'-',
                14 => (b'1'..=b'8').contains(&byte),
                19 => matches!(byte, b'8' | b'9' | b'a' | b'b' | b'A' | b'B'),
                _ => byte.is_ascii_hexdigit(),
            })
    })
}

/// Discovery may be enabled only on a Credential and only for a well-formed value.
pub(super) fn allowed_access(entry_type: &str, field: &Value) -> &'static [&'static str] {
    if entry_type == "credential" && method(&field["value"]).is_some() {
        &["never", "discovery"]
    } else {
        &["never"]
    }
}

pub(super) fn v2_allowed_access(entry_type: &str, field: &Value) -> &'static [&'static str] {
    if field["type"].as_str() == Some(SIGN_IN_FIELD_TYPE_V2)
        && field["id"].as_str().is_some_and(is_method_id)
    {
        allowed_access(entry_type, field)
    } else {
        &["never"]
    }
}

fn write_entry(entry: Option<(&str, &str)>, output: &mut String) {
    match entry {
        None => output.push_str("null"),
        Some((vault_id, entry_id)) => {
            output.push_str("{\"entryId\":");
            write_string(entry_id, output);
            output.push_str(",\"vaultId\":");
            write_string(vault_id, output);
            output.push('}');
        }
    }
}

/// Selects the wire contract without emitting a competing legacy singleton. The value is the
/// canonical (sorted-key) JSON string carried in the string-valued Discovery field.
pub(super) fn project_sign_in_discovery_field(
    entry_type: &str,
    custom_fields: &[Value],
    access: &Map<String, Value>,
) -> Result<Option<(&'static str, String)>, PlaintextError> {
    let has_v2 = custom_fields
        .iter()
        .any(|field| field["type"].as_str() == Some(SIGN_IN_FIELD_TYPE_V2));
    if entry_type != "credential" {
        return Ok(None);
    }
    let discoverable = |field: &&Value, types: &[&str]| {
        field["type"]
            .as_str()
            .is_some_and(|kind| types.contains(&kind))
            && field["id"]
                .as_str()
                .and_then(|id| access.get(id))
                .and_then(Value::as_str)
                == Some("discovery")
    };
    if has_v2 {
        let mut methods = Vec::new();
        for field in custom_fields
            .iter()
            .filter(|field| discoverable(field, &[SIGN_IN_FIELD_TYPE, SIGN_IN_FIELD_TYPE_V2]))
        {
            let id = field["id"].as_str().unwrap_or_default();
            let (Some(parsed), true) = (method(&field["value"]), is_method_id(id)) else {
                return Ok(None);
            };
            methods.push((id, parsed));
        }
        methods.sort_by(|left, right| js_compare(left.0, right.0));
        let strictly_increasing = methods
            .windows(2)
            .all(|pair| js_compare(pair[0].0, pair[1].0).is_lt());
        if methods.is_empty() || !strictly_increasing {
            return Ok(None);
        }
        let mut value = String::from("{\"methods\":[");
        for (index, (id, method)) in methods.iter().enumerate() {
            if index > 0 {
                value.push(',');
            }
            value.push_str("{\"entry\":");
            write_entry(method.entry, &mut value);
            value.push_str(",\"id\":");
            write_string(id, &mut value);
            value.push_str(",\"provider\":");
            write_string(method.provider, &mut value);
            value.push('}');
        }
        value.push_str("],\"schema\":\"palladin.signin.v2\"}");
        return Ok(Some((SIGN_IN_METHODS_DISCOVERY_FIELD_ID, value)));
    }
    let candidates: Vec<&Value> = custom_fields
        .iter()
        .filter(|field| discoverable(field, &[SIGN_IN_FIELD_TYPE]))
        .collect();
    let [single] = candidates.as_slice() else {
        return Ok(None);
    };
    let Some(parsed) = method(&single["value"]) else {
        return Ok(None);
    };
    let mut value = String::from("{\"entry\":");
    write_entry(parsed.entry, &mut value);
    value.push_str(",\"provider\":");
    write_string(parsed.provider, &mut value);
    value.push_str(",\"schema\":\"palladin.signin.v1\"}");
    Ok(Some((SIGN_IN_DISCOVERY_FIELD_ID, value)))
}
