//! Browser extension durable session envelope v1: an extension session encrypted under a key
//! derived from the MK and the complete session context (API URL, account, client, security
//! versions, KDF profile and salt, wrapped private key, validity window).

use serde_json::Value;
use zeroize::Zeroizing;

use crate::canonical_aad::JsError;
use crate::encoding::from_base64_url;
use crate::js_value::safe_integer;
use crate::vault_plaintext::js::js_length;
use palladin_crypto_primitives::{aead, kdf, rng};

pub const PROTOCOL_VERSION: u16 = 1;
pub const PURPOSE: &str = "palladin/browser-extension/durable-session-v1";
const SUITE: &str = "palladin-vault-xchacha-v1";
const AAD_MAGIC: &[u8] = b"PLDNBSE1";
const KDF_MAGIC: &[u8] = b"PLDNBSDK1";
const MAX_API_URL_BYTES: usize = 2_048;
const MAX_ENCRYPTED_PRIVATE_KEY_BYTES: usize = 4_096;
pub const MAX_SESSION_PLAINTEXT_BYTES: usize = 64 * 1_024;
const MAX_ENCODED_SUITE_PAYLOAD_BYTES: usize = 1_048_576;
const CONTEXT_FIELDS: [&str; 10] = [
    "apiUrl",
    "accountId",
    "clientId",
    "identitySecurityVersion",
    "minimumIdentitySecurityVersion",
    "kdfProfileId",
    "kdfSalt",
    "encryptedPrivateKey",
    "issuedAt",
    "expiresAt",
];
const ENVELOPE_FIELDS: [&str; 5] = [
    "protocolVersion",
    "purpose",
    "cryptoSuiteId",
    "context",
    "encodedSuitePayload",
];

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

fn record<'a>(
    value: &'a Value,
    label: &str,
    keys: &[&str],
) -> Result<&'a serde_json::Map<String, Value>, JsError> {
    let object = value
        .as_object()
        .ok_or_else(|| type_error(format!("{label} must be an object")))?;
    if object.len() != keys.len() || object.keys().any(|key| !keys.contains(&key.as_str())) {
        return Err(type_error(format!("{label} has unexpected fields")));
    }
    Ok(object)
}

fn string<'a>(value: Option<&'a Value>, label: &str) -> Result<&'a str, JsError> {
    value
        .and_then(Value::as_str)
        .ok_or_else(|| type_error(format!("{label} must be a string")))
}

fn integer(value: Option<&Value>, label: &str) -> Result<i64, JsError> {
    value
        .filter(|value| value.is_number())
        .and_then(safe_integer)
        .filter(|value| *value >= 0)
        .ok_or_else(|| type_error(format!("{label} must be a non-negative safe integer")))
}

fn matches_alphabet(value: &str, extra: &[u8]) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || extra.contains(&byte))
}

fn is_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            14 => (b'1'..=b'8').contains(&byte),
            19 => matches!(byte, b'8' | b'9' | b'a' | b'b'),
            _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte),
        })
}

fn canonical_api_url(value: &str, allow_http_api_urls: &[String]) -> Result<(), JsError> {
    if js_length(value) > MAX_API_URL_BYTES || value.len() > MAX_API_URL_BYTES {
        return Err(range_error("Browser session API URL is too long"));
    }
    let parsed =
        url::Url::parse(value).map_err(|_| type_error("Browser session API URL is invalid"))?;
    let non_empty = |part: Option<&str>| part.is_some_and(|part| !part.is_empty());
    if !parsed.username().is_empty()
        || non_empty(parsed.password())
        || non_empty(parsed.query())
        || non_empty(parsed.fragment())
    {
        return Err(type_error(
            "Browser session API URL contains forbidden components",
        ));
    }
    let loopback = matches!(parsed.host_str(), Some("localhost" | "127.0.0.1"));
    let allowed = parsed.scheme() == "https"
        || (parsed.scheme() == "http"
            && (loopback || allow_http_api_urls.iter().any(|url| url == value)));
    if !allowed {
        return Err(type_error(
            "Browser session API URL requires HTTPS or independently approved HTTP",
        ));
    }
    let path = if parsed.path() == "/" {
        ""
    } else {
        parsed.path().trim_end_matches('/')
    };
    if format!("{}{path}", parsed.origin().ascii_serialization()) != value {
        return Err(type_error("Browser session API URL is not canonical"));
    }
    Ok(())
}

fn encoding(error: crate::encoding::EncodingError) -> JsError {
    error.js_error()
}

/// `parseContext`: validates a session context in the TypeScript order.
pub fn validate_context(value: &Value, allow_http_api_urls: &[String]) -> Result<(), JsError> {
    let input = record(value, "Browser session context", &CONTEXT_FIELDS)?;
    canonical_api_url(string(input.get("apiUrl"), "API URL")?, allow_http_api_urls)?;
    let account_id = string(input.get("accountId"), "Account ID")?;
    let client_id = string(input.get("clientId"), "Client ID")?;
    let identity_version = integer(
        input.get("identitySecurityVersion"),
        "Identity security version",
    )?;
    let minimum_version = integer(
        input.get("minimumIdentitySecurityVersion"),
        "Minimum Identity security version",
    )?;
    let profile_id = string(input.get("kdfProfileId"), "KDF profile ID")?;
    let salt = string(input.get("kdfSalt"), "KDF salt")?;
    let wrapped = string(input.get("encryptedPrivateKey"), "Encrypted private key")?;
    let issued_at = integer(input.get("issuedAt"), "Issued-at timestamp")?;
    let expires_at = integer(input.get("expiresAt"), "Expiry timestamp")?;
    if !is_uuid(account_id) {
        return Err(type_error("Browser session account ID is invalid"));
    }
    if !matches_alphabet(client_id, b"._@-") {
        return Err(type_error("Browser session client ID is invalid"));
    }
    if !matches_alphabet(profile_id, b"._/-") {
        return Err(type_error("Browser session KDF profile ID is invalid"));
    }
    if identity_version > i64::from(u32::MAX) || minimum_version > i64::from(u32::MAX) {
        return Err(range_error(
            "Browser session security version is out of range",
        ));
    }
    if minimum_version > identity_version {
        return Err(type_error(
            "Browser session minimum security version is unsupported",
        ));
    }
    if expires_at <= issued_at {
        return Err(type_error("Browser session expiry must follow issue time"));
    }
    let salt = Zeroizing::new(from_base64_url(salt, Some(16)).map_err(encoding)?);
    let wrapped = Zeroizing::new(
        from_base64_url(wrapped, Some(MAX_ENCRYPTED_PRIVATE_KEY_BYTES)).map_err(encoding)?,
    );
    if salt.len() != 16 {
        return Err(type_error("Browser session KDF salt is invalid"));
    }
    if wrapped.is_empty() {
        return Err(type_error("Browser session encrypted private key is empty"));
    }
    Ok(())
}

fn write_text(
    output: &mut Vec<u8>,
    value: &str,
    maximum: usize,
    label: &str,
) -> Result<(), JsError> {
    if value.is_empty() || value.len() > maximum {
        return Err(range_error(format!(
            "{label} has an invalid encoded length"
        )));
    }
    output.extend_from_slice(&u16::try_from(value.len()).unwrap_or(u16::MAX).to_be_bytes());
    output.extend_from_slice(value.as_bytes());
    Ok(())
}

/// `encodeContext` of a validated context under `magic`.
fn encode_context(context: &Value, magic: &[u8]) -> Result<Zeroizing<Vec<u8>>, JsError> {
    let text = |name: &str| context[name].as_str().unwrap_or_default();
    let number = |name: &str| {
        safe_integer(&context[name])
            .and_then(|value| u64::try_from(value).ok())
            .unwrap_or_default()
    };
    let mut output = Zeroizing::new(magic.to_vec());
    output.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
    write_text(&mut output, PURPOSE, 128, "Browser session purpose")?;
    write_text(&mut output, SUITE, 128, "Browser session suite")?;
    write_text(
        &mut output,
        text("apiUrl"),
        MAX_API_URL_BYTES,
        "Browser session API URL",
    )?;
    write_text(
        &mut output,
        text("accountId"),
        36,
        "Browser session account ID",
    )?;
    write_text(
        &mut output,
        text("clientId"),
        128,
        "Browser session client ID",
    )?;
    output.extend_from_slice(
        &u32::try_from(number("identitySecurityVersion"))
            .unwrap_or_default()
            .to_be_bytes(),
    );
    output.extend_from_slice(
        &u32::try_from(number("minimumIdentitySecurityVersion"))
            .unwrap_or_default()
            .to_be_bytes(),
    );
    write_text(
        &mut output,
        text("kdfProfileId"),
        128,
        "Browser session KDF profile",
    )?;
    write_text(&mut output, text("kdfSalt"), 24, "Browser session KDF salt")?;
    write_text(
        &mut output,
        text("encryptedPrivateKey"),
        MAX_ENCRYPTED_PRIVATE_KEY_BYTES.div_ceil(3) * 4,
        "Browser session encrypted private key",
    )?;
    output.extend_from_slice(&number("issuedAt").to_be_bytes());
    output.extend_from_slice(&number("expiresAt").to_be_bytes());
    Ok(output)
}

fn session_key(master_key: &[u8], context: &Value) -> Result<Zeroizing<Vec<u8>>, JsError> {
    if master_key.len() != 32 {
        return Err(range_error("Browser session master key must be 32 bytes"));
    }
    let info = encode_context(context, KDF_MAGIC)?;
    kdf::hkdf_sha256(master_key, &[0; 32], &info, 32).map_err(|_| range_error("HKDF failed"))
}

/// `parseBrowserSessionEnvelope`: validates the envelope and returns its payload bytes.
pub fn validate_envelope(
    value: &Value,
    allow_http_api_urls: &[String],
) -> Result<Vec<u8>, JsError> {
    let input = record(value, "Browser session envelope", &ENVELOPE_FIELDS)?;
    if input.get("protocolVersion").and_then(safe_integer) != Some(i64::from(PROTOCOL_VERSION)) {
        return Err(type_error("Unsupported browser session protocol"));
    }
    if input.get("purpose").and_then(Value::as_str) != Some(PURPOSE) {
        return Err(type_error("Unsupported browser session purpose"));
    }
    if input.get("cryptoSuiteId").and_then(Value::as_str) != Some(SUITE) {
        return Err(type_error("Unsupported browser session crypto suite"));
    }
    validate_context(&input["context"], allow_http_api_urls)?;
    let encoded = string(input.get("encodedSuitePayload"), "Encoded session payload")?;
    let payload =
        from_base64_url(encoded, Some(MAX_SESSION_PLAINTEXT_BYTES + 64)).map_err(encoding)?;
    if payload.len() < 40 || payload.len() > MAX_ENCODED_SUITE_PAYLOAD_BYTES {
        return Err(range_error(format!(
            "Encoded suite payload must be between 40 and {MAX_ENCODED_SUITE_PAYLOAD_BYTES} bytes"
        )));
    }
    Ok(payload)
}

/// `sealBrowserSessionEnvelope`: the encoded suite payload `nonce || ciphertext || tag`.
pub fn seal(
    plaintext: &[u8],
    master_key: &[u8],
    context: &Value,
    allow_http_api_urls: &[String],
) -> Result<Vec<u8>, JsError> {
    if plaintext.is_empty() || plaintext.len() > MAX_SESSION_PLAINTEXT_BYTES {
        return Err(range_error(
            "Browser session plaintext has an invalid length",
        ));
    }
    validate_context(context, allow_http_api_urls)?;
    let aad = encode_context(context, AAD_MAGIC)?;
    let key = session_key(master_key, context)?;
    let nonce = rng::array::<24>().map_err(|_| range_error("Random generation failed"))?;
    let mut payload = nonce.to_vec();
    payload.extend(
        aead::xchacha20poly1305_seal(&key, nonce.as_slice(), plaintext, &aad)
            .map_err(|_| range_error("Seal failed"))?,
    );
    Ok(payload)
}

/// `openBrowserSessionEnvelope` after the caller's clock returned `now`.
pub fn open(
    value: &Value,
    master_key: &[u8],
    allow_http_api_urls: &[String],
    now: &Value,
) -> Result<Zeroizing<Vec<u8>>, JsError> {
    let payload = validate_envelope(value, allow_http_api_urls)?;
    let now = safe_integer(now).filter(|now| *now >= 0).ok_or_else(|| {
        type_error("Browser session clock must return a non-negative safe integer")
    })?;
    let context = &value["context"];
    let issued_at = safe_integer(&context["issuedAt"]).unwrap_or_default();
    let expires_at = safe_integer(&context["expiresAt"]).unwrap_or_default();
    if now < issued_at || now >= expires_at {
        return Err(type_error("Browser session is outside its validity window"));
    }
    let aad = encode_context(context, AAD_MAGIC)?;
    let key = session_key(master_key, context)?;
    let (nonce, ciphertext) = payload.split_at(24);
    aead::xchacha20poly1305_open(&key, nonce, ciphertext, &aad)
        .map(Zeroizing::new)
        .map_err(|_| JsError {
            kind: "Error",
            message: "ciphertext cannot be decrypted using that key".into(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn context() -> Value {
        json!({
            "apiUrl": "https://api.example.test/v1", "accountId": "11111111-1111-4111-8111-111111111111",
            "clientId": "abcdefghijklmnop", "identitySecurityVersion": 3, "minimumIdentitySecurityVersion": 2,
            "kdfProfileId": "argon2id/v2", "kdfSalt": "AAAAAAAAAAAAAAAAAAAAAA", "encryptedPrivateKey": "AQID",
            "issuedAt": 1000, "expiresAt": 2000,
        })
    }

    #[test]
    fn opens_only_inside_the_validity_window() {
        let payload = seal(b"session", &[4; 32], &context(), &[]).unwrap();
        let envelope = json!({ "protocolVersion": 1, "purpose": PURPOSE, "cryptoSuiteId": SUITE, "context": context(),
            "encodedSuitePayload": crate::encoding::to_base64_url(&payload) });
        assert_eq!(
            open(&envelope, &[4; 32], &[], &json!(1500))
                .unwrap()
                .as_slice(),
            b"session"
        );
        assert_eq!(
            open(&envelope, &[4; 32], &[], &json!(2000))
                .unwrap_err()
                .kind,
            "TypeError"
        );
        assert_eq!(
            open(&envelope, &[5; 32], &[], &json!(1500))
                .unwrap_err()
                .kind,
            "Error"
        );
    }

    #[test]
    fn rejects_non_canonical_api_urls() {
        for url in [
            "https://api.example.test/v1/",
            "https://API.example.test/v1",
            "http://api.example.test",
            "https://u@api.example.test",
        ] {
            let mut value = context();
            value["apiUrl"] = json!(url);
            assert_eq!(
                validate_context(&value, &[]).unwrap_err().kind,
                "TypeError",
                "{url}"
            );
        }
    }
}
