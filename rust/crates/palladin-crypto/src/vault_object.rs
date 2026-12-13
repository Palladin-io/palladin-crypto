//! Vault protocol 2 signed objects: the canonical Vault JSON, the signature input
//! `prefix || u16be(2) || canonical JSON`, the Vault signing-key continuity transcript and the
//! approver hybrid signing-key derivation, with the JavaScript contract's input rules.

use serde_json::Value;
use zeroize::Zeroizing;

use crate::canonical_aad::JsError;
use crate::js_value::{defined, number, safe_integer};
use crate::signature_suite_api;
use crate::vault_plaintext::js::{is_nfc, js_sort, write_string};

const VAULT_PROTOCOL_VERSION: u16 = 2;
pub const CONTINUITY_CONTEXT: &str = "PLDNV2SIG:VAULT-SIGNING-KEY-CONTINUITY:";
const APPROVER_SIGNING_KEY_INFO: &str = "PLDNSUB1KDF:APPROVER-HYBRID-SIGNING-KEY:";

fn error(message: &str) -> JsError {
    JsError {
        kind: "Error",
        message: message.into(),
    }
}

/// `encodeUtf8`: NFC without NUL (Rust strings never hold an unpaired surrogate).
fn utf8(value: &Value) -> Result<&str, JsError> {
    let text = value.as_str().ok_or_else(|| JsError {
        kind: "TypeError",
        message: "value.normalize is not a function".into(),
    })?;
    if !is_nfc(text) || text.contains('\0') {
        return Err(error("string must be NFC without NUL"));
    }
    Ok(text)
}

fn write(value: &Value, output: &mut String) -> Result<(), JsError> {
    if let Some(bytes) = crate::js_value::bytes(value) {
        let mut keys: Vec<String> = (0..bytes.len()).map(|index| index.to_string()).collect();
        js_sort(&mut keys);
        output.push('{');
        for (position, key) in keys.iter().enumerate() {
            if position > 0 {
                output.push(',');
            }
            write_string(key, output);
            output.push(':');
            output.push_str(&bytes[key.parse::<usize>().unwrap_or_default()].to_string());
        }
        output.push('}');
        return Ok(());
    }
    if value.get("__palladinBigInt").is_some() {
        output.push_str("{}");
        return Ok(());
    }
    // `toCoreJson(value, { exact: true })` in the TypeScript facade: JSON cannot carry -0 itself.
    if value.get("__palladinNumber").and_then(Value::as_str) == Some("-0") {
        return Err(error(
            "Vault canonical JSON permits non-negative safe integers only",
        ));
    }
    if defined(Some(value)).is_none() {
        return Err(JsError {
            kind: "TypeError",
            message: "Cannot convert undefined or null to object".into(),
        });
    }
    if let Some(number) = number(value) {
        let valid = safe_integer(value).is_some_and(|integer| integer >= 0)
            && !(number == 0.0 && number.is_sign_negative());
        if !valid {
            return Err(error(
                "Vault canonical JSON permits non-negative safe integers only",
            ));
        }
        output.push_str(&crate::js_value::js_number_to_string(number));
        return Ok(());
    }
    match value {
        Value::Null => output.push_str("null"),
        Value::Bool(flag) => output.push_str(if *flag { "true" } else { "false" }),
        Value::String(_) => write_string(utf8(value)?, output),
        Value::Array(items) => {
            output.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                write(item, output)?;
            }
            output.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<String> = map.keys().cloned().collect();
            js_sort(&mut keys);
            output.push('{');
            for (index, key) in keys.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                write_string(utf8(&Value::String(key.clone()))?, output);
                output.push(':');
                write(&map[key], output)?;
            }
            output.push('}');
        }
        Value::Number(_) => unreachable!("numbers are handled above"),
    }
    Ok(())
}

/// `canonicalizeVaultJson`.
pub fn canonical_json(value: &Value) -> Result<String, JsError> {
    let mut output = String::new();
    write(value, &mut output)?;
    Ok(output)
}

/// `vaultSignatureInput(domainPrefix, unsignedObject)`.
pub fn signature_input(domain_prefix: &Value, unsigned_object: &Value) -> Result<Vec<u8>, JsError> {
    let mut output = utf8(domain_prefix)?.as_bytes().to_vec();
    output.extend_from_slice(&VAULT_PROTOCOL_VERSION.to_be_bytes());
    output.extend_from_slice(canonical_json(unsigned_object)?.as_bytes());
    Ok(output)
}

/// `decodeUuid`: canonical lowercase RFC 4122 text.
fn uuid(value: Option<&Value>) -> Result<[u8; 16], JsError> {
    let text = crate::js_value::to_js_string(value);
    let canonical = text.len() == 36
        && text.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            14 => (b'1'..=b'8').contains(&byte),
            19 => matches!(byte, b'8' | b'9' | b'a' | b'b'),
            _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte),
        });
    if !canonical {
        return Err(error("UUID must be canonical lowercase RFC 4122 text"));
    }
    if !value.is_some_and(Value::is_string) {
        return Err(JsError {
            kind: "TypeError",
            message: "value.replaceAll is not a function".into(),
        });
    }
    let mut output = [0_u8; 16];
    hex::decode_to_slice(text.replace('-', ""), &mut output)
        .map_err(|_| error("invalid lowercase hex"))?;
    Ok(output)
}

/// `encodeU16` / `encodeU32`: an integer number within the width.
fn unsigned(value: Option<&Value>, maximum: f64, message: &str) -> Result<u64, JsError> {
    let number = value
        .and_then(number)
        .filter(|number| number.fract() == 0.0 && (0.0..=maximum).contains(number));
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    number
        .map(|number| number as u64)
        .ok_or_else(|| error(message))
}

fn sized_ascii(value: Option<&Value>) -> Result<Vec<u8>, JsError> {
    let bytes = utf8(value.unwrap_or(&Value::Null))?.as_bytes();
    let length = u16::try_from(bytes.len()).map_err(|_| error("u16 out of range"))?;
    Ok([&length.to_be_bytes(), bytes].concat())
}

/// `vaultSigningKeyContinuityTranscript(scope, previous, next)`.
pub fn continuity_transcript(
    scope: &Value,
    previous: &Value,
    next: &Value,
) -> Result<Vec<u8>, JsError> {
    let mut output = CONTINUITY_CONTEXT.as_bytes().to_vec();
    output.extend_from_slice(&VAULT_PROTOCOL_VERSION.to_be_bytes());
    output.extend_from_slice(&uuid(scope.get("organizationId"))?);
    output.extend_from_slice(&uuid(scope.get("vaultId"))?);
    for publication in [previous, next] {
        output.extend_from_slice(&sized_ascii(publication.get("signatureSuiteId"))?);
        let version = unsigned(
            publication.get("keyVersion"),
            f64::from(u32::MAX),
            "u32 out of range",
        )?;
        output.extend_from_slice(&u32::try_from(version).unwrap_or_default().to_be_bytes());
        let fingerprint =
            signature_suite_api::signing_key_fingerprint(publication).map_err(|code| JsError {
                kind: "SignatureSuiteError",
                message: code.code().into(),
            })?;
        output.extend_from_slice(&fingerprint);
    }
    Ok(output)
}

/// `deriveApproverHybridSigningKey(root, organizationId, keyVersion)`: the 64-byte hybrid seed.
pub fn derive_approver_hybrid_signing_key(
    root: &[u8],
    organization_id: &Value,
    key_version: &Value,
) -> Result<Zeroizing<Vec<u8>>, JsError> {
    if root.len() != 32 {
        return Err(JsError {
            kind: "RangeError",
            message: "Approver signing root must be 32 bytes".into(),
        });
    }
    let mut info = APPROVER_SIGNING_KEY_INFO.as_bytes().to_vec();
    info.extend_from_slice(&uuid(Some(organization_id))?);
    let version = unsigned(Some(key_version), f64::from(u32::MAX), "u32 out of range")?;
    info.extend_from_slice(&u32::try_from(version).unwrap_or_default().to_be_bytes());
    palladin_crypto_primitives::kdf::hkdf_sha256(root, &[], &info, 64)
        .map_err(|_| error("HKDF failed"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_json_sorts_keys_in_utf16_order_and_rejects_unsafe_numbers() {
        let value =
            json!({ "b": [1, true, null], "a": "x", "\u{e9}": 0, "\u{1f600}": 2, "\u{ffff}": 3 });
        assert_eq!(
            canonical_json(&value).unwrap(),
            "{\"a\":\"x\",\"b\":[1,true,null],\"\u{e9}\":0,\"\u{1f600}\":2,\"\u{ffff}\":3}"
        );
        assert!(canonical_json(&json!(-1)).is_err());
        assert!(canonical_json(&json!(1.5)).is_err());
        assert!(canonical_json(&json!("e\u{301}")).is_err());
    }

    #[test]
    fn signature_input_prefixes_the_protocol_version() {
        assert_eq!(
            signature_input(&json!("P:"), &json!({})).unwrap(),
            b"P:\x00\x02{}"
        );
    }
}
