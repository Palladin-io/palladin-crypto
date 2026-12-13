//! Frozen Vault protocol 2 encodings: canonical envelope AAD (`PLDNENV2`), KDF context
//! (`PLDNKDF2`) and the grant field-set commitment (`PLDNV2FS`), with the input rules of the
//! TypeScript contract (JavaScript values arrive through [`crate::js_value`]).

use serde_json::Value;

use crate::js_value::{
    bigint, bytes, defined, is_undefined, number, safe_integer, to_js_string, truthy,
};

const ENVELOPE_MAGIC: &[u8] = b"PLDNENV2";
const KDF_MAGIC: &[u8] = b"PLDNKDF2";
const FIELD_SET_MAGIC: &[u8] = b"PLDNV2FS";
const WRAPPER_SUITES: [&str; 2] = ["palladin-xwing-v1", "palladin-x25519-sealed-box-v1"];

/// A TypeScript error class and message (never containing secret material).
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[error("{kind}|{message}")]
pub struct JsError {
    pub kind: &'static str,
    pub message: String,
}

pub(crate) fn type_error(message: impl Into<String>) -> JsError {
    JsError {
        kind: "TypeError",
        message: message.into(),
    }
}

pub(crate) fn range_error(message: impl Into<String>) -> JsError {
    JsError {
        kind: "RangeError",
        message: message.into(),
    }
}

#[derive(Default)]
pub(crate) struct Writer(Vec<u8>);

impl Writer {
    pub(crate) fn bytes(&mut self, value: &[u8]) {
        self.0.extend_from_slice(value);
    }

    fn integer(&mut self, value: Option<&Value>, width: u32, label: &str) -> Result<(), JsError> {
        let maximum = (1_i64 << (width * 8)) - 1;
        let number = defined(value)
            .and_then(safe_integer)
            .filter(|number| (0..=maximum).contains(number))
            .ok_or_else(|| range_error(format!("{label} out of range")))?;
        let encoded = number.to_be_bytes();
        self.0.extend_from_slice(&encoded[8 - width as usize..]);
        Ok(())
    }

    pub(crate) fn u8(&mut self, value: u8) {
        self.0.push(value);
    }

    pub(crate) fn u16(&mut self, value: Option<&Value>) -> Result<(), JsError> {
        self.integer(value, 2, "u16")
    }

    pub(crate) fn u32(&mut self, value: Option<&Value>) -> Result<(), JsError> {
        self.integer(value, 4, "u32")
    }

    pub(crate) fn u64(&mut self, value: Option<&Value>) -> Result<(), JsError> {
        let number = to_bigint(value, "u64")?;
        let number = u64::try_from(number).map_err(|_| range_error("u64 out of range"))?;
        self.0.extend_from_slice(&number.to_be_bytes());
        Ok(())
    }

    pub(crate) fn i64(&mut self, value: Option<&Value>) -> Result<(), JsError> {
        let number = to_bigint(value, "i64")?;
        let number = i64::try_from(number).map_err(|_| range_error("i64 out of range"))?;
        self.0.extend_from_slice(&number.to_be_bytes());
        Ok(())
    }

    pub(crate) fn ascii(&mut self, value: &str, name: &str) -> Result<(), JsError> {
        if !is_printable_ascii(value) {
            return Err(type_error(format!("{name} must be printable ASCII")));
        }
        self.u16(Some(&Value::from(value.len())))?;
        self.bytes(value.as_bytes());
        Ok(())
    }

    pub(crate) fn finish(self) -> Vec<u8> {
        self.0
    }
}

fn is_printable_ascii(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

/// `typeof value === 'number' ? safe integer : BigInt(value)` as the writer applies it.
fn to_bigint(value: Option<&Value>, label: &str) -> Result<i128, JsError> {
    let Some(value) = defined(value) else {
        return Err(type_error("Cannot convert undefined to a BigInt"));
    };
    if number(value).is_some() {
        return safe_integer(value)
            .map(i128::from)
            .ok_or_else(|| range_error(format!("{label} number must be a safe integer")));
    }
    if let Some(parsed) = bigint(value) {
        return Ok(parsed);
    }
    match value {
        Value::Bool(flag) => Ok(i128::from(*flag)),
        Value::String(text) => js_bigint_from_string(text).ok_or_else(|| JsError {
            kind: "SyntaxError",
            message: "Cannot convert string to a BigInt".into(),
        }),
        _ => Err(type_error("Cannot convert value to a BigInt")),
    }
}

/// `BigInt(string)`: trimmed; empty is zero; decimal with an optional sign, or 0x/0o/0b.
pub(crate) fn js_bigint_from_string(text: &str) -> Option<i128> {
    let trimmed = crate::vault_plaintext::js::js_trim(text);
    if trimmed.is_empty() {
        return Some(0);
    }
    for (prefix, radix) in [
        ("0x", 16),
        ("0X", 16),
        ("0o", 8),
        ("0O", 8),
        ("0b", 2),
        ("0B", 2),
    ] {
        if let Some(digits) = trimmed.strip_prefix(prefix) {
            return (!digits.is_empty() && !digits.starts_with(['+', '-']))
                .then(|| i128::from_str_radix(digits, radix).ok())
                .flatten();
        }
    }
    let digits = trimmed.strip_prefix(['+', '-']).unwrap_or(trimmed);
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    trimmed.parse().ok()
}

/// RFC 4122-shaped UUID text (case-insensitive) after `String(value)` coercion.
pub(crate) fn uuid_bytes(value: Option<&Value>) -> Result<[u8; 16], JsError> {
    let text = to_js_string(value);
    let shaped = text.len() == 36
        && text.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            14 => (b'1'..=b'8').contains(&byte),
            19 => matches!(byte.to_ascii_lowercase(), b'8' | b'9' | b'a' | b'b'),
            _ => byte.is_ascii_hexdigit(),
        });
    if !shaped {
        return Err(type_error("Scope identifier must be an RFC 4122 UUID"));
    }
    let mut output = [0_u8; 16];
    let compact: String = text.chars().filter(|c| *c != '-').collect();
    hex::decode_to_slice(compact, &mut output)
        .map_err(|_| type_error("Scope identifier must be an RFC 4122 UUID"))?;
    Ok(output)
}

/// `exactBytes(value, length, name)`: a byte string of exactly `length` bytes.
pub(crate) fn exact_bytes(
    value: Option<&Value>,
    length: usize,
    name: &str,
) -> Result<Vec<u8>, JsError> {
    let value = defined(value)
        .ok_or_else(|| type_error("Cannot read properties of undefined (reading 'length')"))?;
    let decoded = bytes(value)
        .or_else(|| {
            value.as_array().map(|items| {
                items
                    .iter()
                    .map(|item| {
                        let number = number(item).unwrap_or(f64::NAN);
                        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                        if number.is_finite() {
                            (number.trunc() as i64).rem_euclid(256) as u8
                        } else {
                            0
                        }
                    })
                    .collect()
            })
        })
        .ok_or_else(|| range_error(format!("{name} must be {length} bytes")))?;
    if decoded.len() != length {
        return Err(range_error(format!("{name} must be {length} bytes")));
    }
    Ok(decoded)
}

fn write_scope(writer: &mut Writer, scope: &Value) -> Result<(), JsError> {
    let mut bitmap = 1 | 2;
    for (field, bit) in [
        ("entryId", 4),
        ("grantOrRequestId", 8),
        ("agentId", 16),
        ("memberId", 32),
    ] {
        if truthy(scope.get(field)) {
            bitmap |= bit;
        }
    }
    writer.u16(Some(&Value::from(bitmap)))?;
    writer.bytes(&uuid_bytes(scope.get("organizationId"))?);
    writer.bytes(&uuid_bytes(scope.get("vaultId"))?);
    for field in ["entryId", "grantOrRequestId", "agentId", "memberId"] {
        if truthy(scope.get(field)) {
            writer.bytes(&uuid_bytes(scope.get(field))?);
        }
    }
    Ok(())
}

fn write_member_key_generation(writer: &mut Writer, value: Option<&Value>) -> Result<(), JsError> {
    if is_undefined(value) {
        writer.u8(0);
        Ok(())
    } else {
        writer.u8(1);
        writer.u32(value)
    }
}

fn write_base(writer: &mut Writer, descriptor: &Value) -> Result<(), JsError> {
    let suite = to_js_string(descriptor.get("cryptoSuiteId"));
    if !is_printable_ascii(&suite) {
        return Err(type_error("Crypto suite id must be printable ASCII"));
    }
    writer.bytes(ENVELOPE_MAGIC);
    writer.u16(descriptor.get("protocolVersion"))?;
    writer.ascii(&suite, "Crypto suite id")?;
    writer.u16(descriptor.get("purpose"))?;
    write_scope(writer, descriptor)?;
    writer.u64(descriptor.get("resourceRevision"))?;
    writer.u32(descriptor.get("keyVersion"))?;
    write_member_key_generation(writer, descriptor.get("memberKeyGeneration"))
}

/// `!value || !(key in value)` → the contract's "extension is required" error.
fn require_extension<'a>(
    extension: Option<&'a Value>,
    key: &str,
    message: &str,
) -> Result<&'a Value, JsError> {
    match defined(extension) {
        Some(value) if truthy(Some(value)) => match value {
            Value::Object(object) if object.contains_key(key) => Ok(value),
            Value::Object(_) => Err(type_error(message)),
            _ => Err(type_error(format!(
                "Cannot use 'in' operator to search for '{key}'"
            ))),
        },
        _ => Err(type_error(message)),
    }
}

fn write_wrapper_suite(writer: &mut Writer, value: &Value) -> Result<(), JsError> {
    let suite = value
        .get("wrapperSuiteId")
        .and_then(Value::as_str)
        .filter(|suite| WRAPPER_SUITES.contains(suite));
    let suite = suite.ok_or_else(|| type_error("Unsupported recipient wrapper suite"))?;
    writer.ascii(suite, "Wrapper suite id")
}

fn write_extension(
    writer: &mut Writer,
    descriptor: &Value,
    extension: Option<&Value>,
    delivery_policy: Option<&Value>,
) -> Result<(), JsError> {
    let purpose = defined(descriptor.get("purpose")).and_then(number);
    #[allow(clippy::float_cmp)]
    let is = |code: f64| purpose == Some(code);
    if is(6.0) {
        let value =
            require_extension(extension, "operation", "MemberSecret operation is required")?;
        return writer.u16(value.get("operation"));
    }
    if is(2.0) || is(3.0) || is(4.0) || is(8.0) {
        let value = require_extension(
            extension,
            "wrappingVkVersion",
            "Wrapping VK version is required",
        )?;
        return writer.u32(value.get("wrappingVkVersion"));
    }
    if is(9.0) {
        let value = require_extension(
            extension,
            "recipientKeyFingerprint",
            "Reason extension is required",
        )?;
        write_wrapper_suite(writer, value)?;
        writer.u32(value.get("recipientKeyVersion"))?;
        writer.bytes(&exact_bytes(
            value.get("recipientKeyFingerprint"),
            32,
            "Recipient key fingerprint",
        )?);
        return writer.u16(value.get("methods"));
    }
    if is(10.0) {
        let value = require_extension(
            extension,
            "fieldSetCommitment",
            "Grant extension is required",
        )?;
        writer.u64(value.get("entryRevision"))?;
        write_wrapper_suite(writer, value)?;
        writer.u32(value.get("recipientKeyVersion"))?;
        writer.bytes(&exact_bytes(
            value.get("recipientKeyFingerprint"),
            32,
            "Recipient key fingerprint",
        )?);
        writer.u16(value.get("methods"))?;
        if let Some(policy) = delivery_policy {
            writer.u16(Some(policy))?;
        }
        writer.bytes(&exact_bytes(
            value.get("fieldSetCommitment"),
            32,
            "Field-set commitment",
        )?);
        let expires_at = value.get("expiresAt");
        writer.u8(u8::from(!is_undefined(expires_at)));
        if truthy(expires_at) {
            let expires_at = defined(expires_at).unwrap_or(&Value::Null);
            writer.i64(expires_at.get("seconds"))?;
            let nanoseconds = defined(expires_at.get("nanoseconds")).and_then(safe_integer);
            if !nanoseconds.is_some_and(|nanos| (0..=999_999_999).contains(&nanos)) {
                return Err(range_error("Expiry nanoseconds out of range"));
            }
            writer.u32(expires_at.get("nanoseconds"))?;
        }
        let remaining = value.get("remainingUses");
        writer.u8(u8::from(!is_undefined(remaining)));
        if !is_undefined(remaining) {
            writer.u32(remaining)?;
        }
        return Ok(());
    }
    if !is_undefined(extension) {
        return Err(type_error("This envelope purpose has no AAD extension"));
    }
    Ok(())
}

pub fn encode_envelope_aad(
    descriptor: &Value,
    extension: Option<&Value>,
) -> Result<Vec<u8>, JsError> {
    let mut writer = Writer::default();
    write_base(&mut writer, descriptor)?;
    write_extension(&mut writer, descriptor, extension, None)?;
    Ok(writer.finish())
}

/// The deployed canonical API binds DeliveryPolicy; the generic v2 encoder stays byte-stable.
pub fn encode_delivery_bound_grant_aad(
    descriptor: &Value,
    extension: &Value,
) -> Result<Vec<u8>, JsError> {
    #[allow(clippy::float_cmp)]
    if defined(descriptor.get("purpose")).and_then(number) != Some(10.0) {
        return Err(type_error("Expected Grant descriptor"));
    }
    let policy = extension.get("deliveryPolicy");
    if !defined(policy)
        .and_then(number)
        .is_some_and(|policy| [0.0, 1.0, 2.0].contains(&policy))
    {
        return Err(type_error("Unsupported Grant delivery policy"));
    }
    let mut writer = Writer::default();
    write_base(&mut writer, descriptor)?;
    write_extension(&mut writer, descriptor, Some(extension), policy)?;
    Ok(writer.finish())
}

pub fn encode_kdf_context(context: &Value) -> Result<Vec<u8>, JsError> {
    let mut writer = Writer::default();
    writer.bytes(KDF_MAGIC);
    writer.u16(context.get("protocolVersion"))?;
    writer.ascii(
        &to_js_string(context.get("cryptoSuiteId")),
        "Crypto suite id",
    )?;
    writer.u16(context.get("purpose"))?;
    write_scope(&mut writer, context)?;
    writer.u32(context.get("keyVersion"))?;
    write_member_key_generation(&mut writer, context.get("memberKeyGeneration"))?;
    Ok(writer.finish())
}

fn is_field_id(text: &str) -> bool {
    (1..=128).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
}

/// `SHA-256("PLDNV2FS" || u32 n || (u16 len || id)*)` over the byte-sorted distinct field ids.
pub fn compute_field_set_commitment(field_ids: &[Value]) -> Result<[u8; 32], JsError> {
    if field_ids.is_empty() {
        return Err(type_error("Field ids cannot be empty"));
    }
    let mut encoded = Vec::with_capacity(field_ids.len());
    for field_id in field_ids {
        let text = to_js_string(Some(field_id));
        if !is_field_id(&text) {
            return Err(type_error(format!("Invalid field id: {text}")));
        }
        // `TextEncoder.encode(undefined)` encodes the empty string.
        encoded.push(if is_undefined(Some(field_id)) {
            Vec::new()
        } else {
            text.into_bytes()
        });
    }
    encoded.sort();
    if encoded.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(type_error("Field ids must be distinct"));
    }
    let mut writer = Writer::default();
    writer.bytes(FIELD_SET_MAGIC);
    writer.u32(Some(&Value::from(encoded.len())))?;
    for field_id in &encoded {
        writer.u16(Some(&Value::from(field_id.len())))?;
        writer.bytes(field_id);
    }
    Ok(palladin_crypto_primitives::hash::sha256(&writer.finish()))
}
