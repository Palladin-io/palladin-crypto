//! Extension connect v1 (palladin-protocol `contracts/extension-connect/v1`): a freshly installed
//! browser extension receives its own session grant from Identity and the MasterKey and Account
//! Secret from the unlocked web panel, both sealed to its one-time X-Wing key. Identity seals the
//! `grant` half; the panel seals the `material` half here; the extension opens both here.
//!
//! Every expected value comes from the caller's own configuration, browser sender, request and
//! session, never from the envelope being checked.

use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::encoding::{from_base64_url, to_base64_url};
use crate::js_value::{safe_integer, strict_equal, to_js_string};
use palladin_crypto_primitives::{aead, hash, kdf, xwing};

pub const PROTOCOL: &str = "palladin.extension-connect.v1";
pub const SUITE: &str = "XWING-HKDF-SHA256-XCHACHA20POLY1305";
pub const LIFETIME_MS: i64 = 60_000;
const KEY_CONTEXT_PROTOCOL: &str = "palladin.shared-unlock.key-context.v1";
const GRANT: &str = "grant";
const MATERIAL: &str = "material";
const SECRET_BYTES: usize = 32;
const GRANT_CIPHERTEXT_BYTES: usize = SECRET_BYTES + aead::TAG_BYTES;
const MATERIAL_CIPHERTEXT_BYTES: usize = 2 * SECRET_BYTES + aead::TAG_BYTES;
// Each half uses a fresh KEM shared secret, so its derived key encrypts exactly once.
const ZERO_NONCE: [u8; aead::NONCE_BYTES] = [0; aead::NONCE_BYTES];

/// Context fields in transcript order.
pub const CONTEXT_FIELDS: [&str; 10] = [
    "grantId",
    "accountId",
    "organizationId",
    "apiOrigin",
    "webOrigin",
    "extensionId",
    "connectNonce",
    "keyContextDigest",
    "issuedAtMs",
    "expiresAtMs",
];
const ENVELOPE_FIELDS: [&str; 7] = [
    "protocol",
    "suite",
    "context",
    "grantKemCiphertext",
    "grantCiphertext",
    "materialKemCiphertext",
    "materialCiphertext",
];
const KEY_CONTEXT_FIELDS: [&str; 10] = [
    "accountId",
    "securityVersion",
    "minimumSecurityVersion",
    "kdfProfileId",
    "kdfSalt",
    "credentialRevision",
    "privateKeyWrapRevision",
    "memberKeyVersion",
    "publicKey",
    "encryptedPrivateKey",
];
const EXPECTED_FIELDS: [&str; 5] = [
    "apiOrigin",
    "webOrigin",
    "senderOrigin",
    "extensionId",
    "declinedAccountId",
];
const AUTHORITY_FIELDS: [&str; 5] = [
    "apiOrigin",
    "webOrigin",
    "extensionId",
    "accountId",
    "organizationId",
];

/// `ExtensionConnectErrorCode` of the contract's `errors`.
pub type Code = &'static str;

fn exact_object<'a>(value: &'a Value, keys: &[&str]) -> Result<&'a Map<String, Value>, Code> {
    let object = value.as_object().ok_or("shape")?;
    if object.len() != keys.len() || object.keys().any(|key| !keys.contains(&key.as_str())) {
        return Err("shape");
    }
    Ok(object)
}

fn fixed_bytes(value: Option<&Value>, length: usize, code: Code) -> Result<Vec<u8>, Code> {
    let text = value.and_then(Value::as_str).ok_or(code)?;
    let decoded = from_base64_url(text, Some(length)).map_err(|_| code)?;
    if decoded.len() != length {
        return Err(code);
    }
    Ok(decoded)
}

fn is_uuid(value: Option<&Value>) -> bool {
    value.and_then(Value::as_str).is_some_and(|text| {
        text.len() == 36
            && text.bytes().enumerate().all(|(index, byte)| match index {
                8 | 13 | 18 | 23 => byte == b'-',
                _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte),
            })
    })
}

fn is_origin(value: Option<&Value>) -> bool {
    let Some(text) = value.and_then(Value::as_str) else {
        return false;
    };
    if text.encode_utf16().count() > 256 {
        return false;
    }
    let Ok(url) = url::Url::parse(text) else {
        return false;
    };
    url.origin().ascii_serialization() == text
        && match url.scheme() {
            "https" => true,
            "http" => matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")),
            _ => false,
        }
}

fn is_extension_id(value: Option<&Value>) -> bool {
    value.and_then(Value::as_str).is_some_and(|text| {
        text.len() == 32 && text.bytes().all(|byte| (b'a'..=b'p').contains(&byte))
    })
}

fn millis(value: Option<&Value>) -> Result<i64, Code> {
    value
        .and_then(safe_integer)
        .filter(|number| *number > 0)
        .ok_or("shape")
}

/// Exact context fields and formats; the lifetime is checked separately (`lifetime`).
pub fn validate_context(value: &Value) -> Result<(), Code> {
    let context = exact_object(value, &CONTEXT_FIELDS)?;
    let valid = ["grantId", "accountId", "organizationId"]
        .iter()
        .all(|field| is_uuid(context.get(*field)))
        && is_origin(context.get("apiOrigin"))
        && is_origin(context.get("webOrigin"))
        && is_extension_id(context.get("extensionId"));
    if !valid {
        return Err("shape");
    }
    fixed_bytes(context.get("connectNonce"), SECRET_BYTES, "encoding")?;
    fixed_bytes(context.get("keyContextDigest"), SECRET_BYTES, "encoding")?;
    millis(context.get("issuedAtMs"))?;
    millis(context.get("expiresAtMs"))?;
    Ok(())
}

fn check_lifetime(context: &Value) -> Result<(), Code> {
    let lifetime = millis(context.get("expiresAtMs"))? - millis(context.get("issuedAtMs"))?;
    if (1..=LIFETIME_MS).contains(&lifetime) {
        Ok(())
    } else {
        Err("lifetime")
    }
}

fn length_prefixed(parts: impl IntoIterator<Item = String>) -> Vec<u8> {
    let mut output = Vec::new();
    for part in parts {
        output.extend_from_slice(&u32::try_from(part.len()).unwrap_or(u32::MAX).to_be_bytes());
        output.extend_from_slice(part.as_bytes());
    }
    output
}

/// `lp(protocol) || lp(suite) || lp(label) || lp(context fields) || lp(recipientPublicKey) ||
/// lp(each tail value)` over a validated context.
fn transcript(label: &str, context: &Value, recipient_public_key: &str, tail: &[&str]) -> Vec<u8> {
    let head = [PROTOCOL, SUITE, label].map(str::to_owned);
    let fields = CONTEXT_FIELDS
        .iter()
        .map(|field| to_js_string(context.get(*field)));
    let rest = std::iter::once(recipient_public_key)
        .chain(tail.iter().copied())
        .map(str::to_owned);
    length_prefixed(head.into_iter().chain(fields).chain(rest))
}

fn half_key(
    shared: &[u8],
    transcript_hash: &[u8; 32],
    label: &str,
) -> Result<Zeroizing<Vec<u8>>, Code> {
    let info = format!("{PROTOCOL}/{label}");
    kdf::hkdf_sha256(shared, transcript_hash, info.as_bytes(), 32).map_err(|_| "authentication")
}

fn seal_half(
    shared: &[u8],
    transcript: &[u8],
    label: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, Code> {
    let transcript_hash = hash::sha256(transcript);
    let key = half_key(shared, &transcript_hash, label)?;
    aead::xchacha20poly1305_seal(&key, &ZERO_NONCE, plaintext, &transcript_hash)
        .map_err(|_| "authentication")
}

fn open_half(
    pair: &xwing::XWingKeyPair,
    kem_ciphertext: &[u8],
    transcript: &[u8],
    label: &str,
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Code> {
    let shared = pair
        .decapsulate(kem_ciphertext)
        .map_err(|_| "authentication")?;
    let transcript_hash = hash::sha256(transcript);
    let key = half_key(shared.as_slice(), &transcript_hash, label)?;
    aead::xchacha20poly1305_open(&key, &ZERO_NONCE, ciphertext, &transcript_hash)
        .map(Zeroizing::new)
        .map_err(|_| "authentication")
}

type Encapsulation = ([u8; xwing::CIPHERTEXT_BYTES], Zeroizing<[u8; 32]>);

/// Seals one half to `recipient_public_key` with the given encapsulation: `(kem, ciphertext)`.
fn seal_with(
    encapsulate: impl FnOnce(&[u8]) -> Result<Encapsulation, palladin_crypto_primitives::PrimitiveError>,
    recipient_public_key: &str,
    label: &str,
    transcript_of: impl FnOnce(&str) -> Vec<u8>,
    plaintext: &[u8],
) -> Result<(String, String), Code> {
    let key = fixed_bytes(
        Some(&Value::from(recipient_public_key)),
        xwing::PUBLIC_KEY_BYTES,
        "public-key",
    )?;
    let (kem, shared) = encapsulate(&key).map_err(|_| "public-key")?;
    let kem = to_base64_url(&kem);
    let ciphertext = seal_half(shared.as_slice(), &transcript_of(&kem), label, plaintext)?;
    Ok((kem, to_base64_url(&ciphertext)))
}

fn grant_transcript(context: &Value, recipient_public_key: &str, grant_kem: &str) -> Vec<u8> {
    transcript(GRANT, context, recipient_public_key, &[grant_kem])
}

fn material_transcript(
    context: &Value,
    recipient_public_key: &str,
    grant_kem: &str,
    grant_ciphertext: &str,
    material_kem: &str,
) -> Vec<u8> {
    transcript(
        MATERIAL,
        context,
        recipient_public_key,
        &[grant_kem, grant_ciphertext, material_kem],
    )
}

/// Identity's half with explicit randomness, only to build fixtures; Identity seals with its own
/// implementation.
#[cfg(feature = "test-vectors")]
pub fn seal_grant_with_randomness(
    context: &Value,
    recipient_public_key: &str,
    grant_secret: &[u8],
    randomness: &[u8; xwing::ENCAPSULATION_RANDOMNESS_BYTES],
) -> Result<(String, String), Code> {
    validate_context(context)?;
    if grant_secret.len() != SECRET_BYTES {
        return Err("shape");
    }
    seal_with(
        |key| xwing::encapsulate_deterministic(key, randomness),
        recipient_public_key,
        GRANT,
        |kem| grant_transcript(context, recipient_public_key, kem),
        grant_secret,
    )
}

fn message_type<'a>(
    message: &'a Value,
    kind: &str,
    fields: &[&str],
) -> Result<&'a Map<String, Value>, Code> {
    let object = exact_object(message, fields)?;
    if object.get("type").and_then(Value::as_str) != Some(kind) {
        return Err("shape");
    }
    Ok(object)
}

/// The panel's check of the extension's `request`: exact fields, a 32-byte nonce and a 1216-byte
/// X-Wing key passing the FIPS 203 encapsulation-key check.
fn parse_request(message: &Value) -> Result<(), Code> {
    let object = message_type(
        message,
        "request",
        &["type", "connectNonce", "recipientPublicKey"],
    )?;
    fixed_bytes(object.get("connectNonce"), SECRET_BYTES, "encoding")?;
    let key = fixed_bytes(
        object.get("recipientPublicKey"),
        xwing::PUBLIC_KEY_BYTES,
        "public-key",
    )?;
    xwing::encapsulate(&key).map(drop).map_err(|_| "public-key")
}

/// Validates a Port message of `kind` (`hello`, `request`, `unavailable` or `ack`); `offer` is
/// checked by [`open_offer`].
pub fn parse_message(kind: &str, message: &Value) -> Result<(), Code> {
    match kind {
        "hello" => {
            let object = message_type(
                message,
                "hello",
                &["type", "protocol", "apiOrigin", "accountId"],
            )?;
            if object.get("protocol").and_then(Value::as_str) != Some(PROTOCOL) {
                return Err("protocol");
            }
            if !is_origin(object.get("apiOrigin")) || !is_uuid(object.get("accountId")) {
                return Err("shape");
            }
            Ok(())
        }
        "request" => parse_request(message),
        "unavailable" => message_type(message, "unavailable", &["type"]).map(drop),
        "ack" => {
            let object = message_type(message, "ack", &["type", "connectNonce"])?;
            fixed_bytes(object.get("connectNonce"), SECRET_BYTES, "encoding").map(drop)
        }
        _ => Err("shape"),
    }
}

/// The panel's check of Identity's issue response against its own configuration and session
/// (`authority`) and the extension's request it forwarded.
fn check_issued(authority: &Value, request: &Value, issued: &Value) -> Result<(), Code> {
    exact_object(authority, &AUTHORITY_FIELDS)?;
    let issued = exact_object(
        issued,
        &["context", "grantKemCiphertext", "grantCiphertext"],
    )?;
    let context = &issued["context"];
    validate_context(context)?;
    let same = |field: &str, source: &Value| strict_equal(context.get(field), source.get(field));
    if !same("apiOrigin", authority) {
        return Err("environment-mismatch");
    }
    if !same("webOrigin", authority) {
        return Err("origin-mismatch");
    }
    if !same("extensionId", authority) {
        return Err("extension-id-mismatch");
    }
    if !same("connectNonce", request) {
        return Err("nonce-mismatch");
    }
    if !same("accountId", authority) || !same("organizationId", authority) {
        return Err("binding");
    }
    check_lifetime(context)?;
    fixed_bytes(
        issued.get("grantKemCiphertext"),
        xwing::CIPHERTEXT_BYTES,
        "encoding",
    )?;
    fixed_bytes(
        issued.get("grantCiphertext"),
        GRANT_CIPHERTEXT_BYTES,
        "encoding",
    )?;
    Ok(())
}

fn seal_material_with(
    encapsulate: impl FnOnce(&[u8]) -> Result<Encapsulation, palladin_crypto_primitives::PrimitiveError>,
    authority: &Value,
    request: &Value,
    issued: &Value,
    master_key: &[u8],
    account_secret: &[u8],
) -> Result<Value, Code> {
    parse_request(request)?;
    check_issued(authority, request, issued)?;
    if master_key.len() != SECRET_BYTES || account_secret.len() != SECRET_BYTES {
        return Err("shape");
    }
    let recipient_public_key = request["recipientPublicKey"].as_str().ok_or("public-key")?;
    let context = &issued["context"];
    let grant_kem = issued["grantKemCiphertext"].as_str().ok_or("encoding")?;
    let grant_ciphertext = issued["grantCiphertext"].as_str().ok_or("encoding")?;
    let mut plaintext = Zeroizing::new(Vec::with_capacity(2 * SECRET_BYTES));
    plaintext.extend_from_slice(master_key);
    plaintext.extend_from_slice(account_secret);
    let (material_kem, material_ciphertext) = seal_with(
        encapsulate,
        recipient_public_key,
        MATERIAL,
        |kem| {
            material_transcript(
                context,
                recipient_public_key,
                grant_kem,
                grant_ciphertext,
                kem,
            )
        },
        &plaintext,
    )?;
    Ok(json!({
        "protocol": PROTOCOL,
        "suite": SUITE,
        "context": context,
        "grantKemCiphertext": grant_kem,
        "grantCiphertext": grant_ciphertext,
        "materialKemCiphertext": material_kem,
        "materialCiphertext": material_ciphertext,
    }))
}

/// The panel's `offer.envelope`: checks the request and Identity's issue response against
/// `authority` (`{ apiOrigin, webOrigin, extensionId, accountId, organizationId }` of its own
/// configuration and session), then seals `masterKey || accountSecret` with fresh randomness.
pub fn seal_material(
    authority: &Value,
    request: &Value,
    issued: &Value,
    master_key: &[u8],
    account_secret: &[u8],
) -> Result<Value, Code> {
    seal_material_with(
        xwing::encapsulate,
        authority,
        request,
        issued,
        master_key,
        account_secret,
    )
}

/// `seal_material` with explicit encapsulation randomness, only to reproduce shared vectors.
#[cfg(feature = "test-vectors")]
pub fn seal_material_with_randomness(
    authority: &Value,
    request: &Value,
    issued: &Value,
    master_key: &[u8],
    account_secret: &[u8],
    randomness: &[u8; xwing::ENCAPSULATION_RANDOMNESS_BYTES],
) -> Result<Value, Code> {
    seal_material_with(
        |key| xwing::encapsulate_deterministic(key, randomness),
        authority,
        request,
        issued,
        master_key,
        account_secret,
    )
}

/// The opened offer. The context is the checked envelope context, to bind Identity's redeem
/// response with [`verify_redeem`].
pub struct Opened {
    pub context: Value,
    pub grant_secret: Zeroizing<Vec<u8>>,
    pub master_key: Zeroizing<Vec<u8>>,
    pub account_secret: Zeroizing<Vec<u8>>,
}

/// The extension opens an `offer` message with its one-time seed and its own `connect_nonce`.
/// `expected` is `{ apiOrigin, webOrigin, senderOrigin, extensionId, declinedAccountId }` from its
/// active configuration, the browser-authored `port.sender.origin`, `chrome.runtime.id` and the
/// declined-account marker (or `null`). Checks run in the contract oracle's order.
pub fn open_offer(
    seed: &[u8],
    connect_nonce: &str,
    offer: &Value,
    expected: &Value,
) -> Result<Opened, Code> {
    exact_object(expected, &EXPECTED_FIELDS)?;
    message_type(offer, "offer", &["type", "envelope"])?;
    let envelope = &offer["envelope"];
    exact_object(envelope, &ENVELOPE_FIELDS)?;
    if envelope["protocol"].as_str() != Some(PROTOCOL) || envelope["suite"].as_str() != Some(SUITE)
    {
        return Err("protocol");
    }
    let context = &envelope["context"];
    validate_context(context)?;
    let same = |field: &str, expected_field: &str| {
        strict_equal(context.get(field), expected.get(expected_field))
    };
    if !same("apiOrigin", "apiOrigin") {
        return Err("environment-mismatch");
    }
    if !same("webOrigin", "webOrigin") || !same("webOrigin", "senderOrigin") {
        return Err("origin-mismatch");
    }
    if !same("extensionId", "extensionId") {
        return Err("extension-id-mismatch");
    }
    if context["connectNonce"].as_str() != Some(connect_nonce) {
        return Err("nonce-mismatch");
    }
    check_lifetime(context)?;
    if same("accountId", "declinedAccountId") {
        return Err("declined-account");
    }
    let grant_kem = fixed_bytes(
        envelope.get("grantKemCiphertext"),
        xwing::CIPHERTEXT_BYTES,
        "encoding",
    )?;
    let grant_ciphertext = fixed_bytes(
        envelope.get("grantCiphertext"),
        GRANT_CIPHERTEXT_BYTES,
        "encoding",
    )?;
    let material_kem = fixed_bytes(
        envelope.get("materialKemCiphertext"),
        xwing::CIPHERTEXT_BYTES,
        "encoding",
    )?;
    let material_ciphertext = fixed_bytes(
        envelope.get("materialCiphertext"),
        MATERIAL_CIPHERTEXT_BYTES,
        "encoding",
    )?;
    let pair = xwing::XWingKeyPair::from_seed(seed).map_err(|_| "authentication")?;
    let recipient_public_key = to_base64_url(pair.public_key());
    let text = |field: &str| envelope[field].as_str().unwrap_or_default();
    let grant_secret = open_half(
        &pair,
        &grant_kem,
        &grant_transcript(context, &recipient_public_key, text("grantKemCiphertext")),
        GRANT,
        &grant_ciphertext,
    )?;
    let material = open_half(
        &pair,
        &material_kem,
        &material_transcript(
            context,
            &recipient_public_key,
            text("grantKemCiphertext"),
            text("grantCiphertext"),
            text("materialKemCiphertext"),
        ),
        MATERIAL,
        &material_ciphertext,
    )?;
    Ok(Opened {
        context: context.clone(),
        grant_secret,
        master_key: Zeroizing::new(material[..SECRET_BYTES].to_vec()),
        account_secret: Zeroizing::new(material[SECRET_BYTES..].to_vec()),
    })
}

/// `SHA-256` of the shared-unlock key-context v1 descriptor, canonical base64url.
fn key_context_digest(descriptor: &Value) -> String {
    let fields = KEY_CONTEXT_FIELDS
        .iter()
        .map(|field| to_js_string(descriptor.get(*field)));
    let encoded = length_prefixed(std::iter::once(KEY_CONTEXT_PROTOCOL.to_owned()).chain(fields));
    to_base64_url(&hash::sha256(&encoded))
}

/// After redeem: Identity's response over the extension's own TLS request must repeat the opened
/// envelope context, name the same account in the session and key context, and carry the key
/// context whose digest the envelope bound (`binding`). The MasterKey must then unwrap the
/// member private key whose X-Wing public key is `keyContext.publicKey` (`member-key-mismatch`).
/// Returns the member private key (X-Wing seed). Only the cryptographic bindings are checked; this
/// is not validation of the response shape.
pub fn verify_redeem(
    context: &Value,
    response: &Value,
    master_key: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Code> {
    validate_context(context)?;
    let response_context = response.get("context").unwrap_or(&Value::Null);
    let key_context = response.get("keyContext").unwrap_or(&Value::Null);
    let account = context.get("accountId");
    let bound = CONTEXT_FIELDS
        .iter()
        .all(|field| strict_equal(response_context.get(*field), context.get(*field)))
        && strict_equal(
            response
                .get("session")
                .and_then(|session| session.get("userId")),
            account,
        )
        && strict_equal(key_context.get("accountId"), account)
        && context["keyContextDigest"].as_str() == Some(key_context_digest(key_context).as_str());
    if !bound {
        return Err("binding");
    }
    let wrapped = fixed_bytes(
        key_context.get("encryptedPrivateKey"),
        crate::account_private_key::SEALED_BYTES,
        "member-key-mismatch",
    )?;
    let public_key = fixed_bytes(
        key_context.get("publicKey"),
        xwing::PUBLIC_KEY_BYTES,
        "member-key-mismatch",
    )?;
    let seed = crate::account_private_key::open_account_private_key(&wrapped, master_key)
        .map_err(|_| "member-key-mismatch")?;
    let pair = xwing::XWingKeyPair::from_seed(&seed).map_err(|_| "member-key-mismatch")?;
    if bool::from(subtle::ConstantTimeEq::ct_eq(
        pair.public_key().as_slice(),
        public_key.as_slice(),
    )) {
        Ok(seed)
    } else {
        Err("member-key-mismatch")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vectors() -> Value {
        serde_json::from_str(include_str!(
            "../../../../vectors/protocol/extension-connect/v1/vectors.json"
        ))
        .unwrap()
    }

    fn hex_bytes(value: &Value) -> Vec<u8> {
        hex::decode(value.as_str().unwrap()).unwrap()
    }

    fn b64(value: &Value) -> Vec<u8> {
        from_base64_url(value.as_str().unwrap(), None).unwrap()
    }

    fn expected_of(case: &Value) -> Value {
        let e = &case["expected"];
        json!({
            "apiOrigin": e["apiOrigin"], "webOrigin": e["webOrigin"], "senderOrigin": e["senderOrigin"],
            "extensionId": e["extensionId"], "declinedAccountId": e["declinedAccountId"],
        })
    }

    fn open_case(case: &Value, offer: &Value) -> Result<Opened, Code> {
        let e = &case["expected"];
        open_offer(
            &hex_bytes(&e["recipientSeedHex"]),
            e["connectNonce"].as_str().unwrap(),
            offer,
            &expected_of(case),
        )
    }

    #[test]
    fn positive_vector_transcripts_and_open() {
        let vectors = vectors();
        let positive = &vectors["positive"];
        let envelope = &positive["messages"]["offer"]["envelope"];
        let context = &envelope["context"];
        let key = positive["recipientPublicKey"].as_str().unwrap();
        let text = |field: &str| envelope[field].as_str().unwrap();
        let grant = grant_transcript(context, key, text("grantKemCiphertext"));
        assert_eq!(
            hex::encode(&grant),
            positive["grantTranscriptHex"].as_str().unwrap()
        );
        let material = material_transcript(
            context,
            key,
            text("grantKemCiphertext"),
            text("grantCiphertext"),
            text("materialKemCiphertext"),
        );
        assert_eq!(
            hex::encode(&material),
            positive["materialTranscriptHex"].as_str().unwrap()
        );
        assert_eq!(
            to_base64_url(&hash::sha256(&material)),
            positive["materialTranscriptHashBase64url"]
                .as_str()
                .unwrap()
        );
        let opened = open_case(positive, &positive["messages"]["offer"]).unwrap();
        let synthetic = &positive["synthetic"];
        assert_eq!(
            *opened.grant_secret,
            b64(&synthetic["grantSecretBase64url"])
        );
        assert_eq!(*opened.master_key, b64(&synthetic["masterKeyBase64url"]));
        assert_eq!(
            *opened.account_secret,
            b64(&synthetic["accountSecretBase64url"])
        );
        assert_eq!(&opened.context, context);
    }

    #[test]
    fn open_negative_vectors_fail_with_their_codes() {
        let vectors = vectors();
        for case in vectors["openNegative"].as_array().unwrap() {
            let code = open_case(case, &case["offer"]).err();
            assert_eq!(code, case["error"].as_str(), "{}", case["name"]);
        }
    }

    #[test]
    fn message_vectors() {
        let vectors = vectors();
        for (kind, message) in vectors["positive"]["messages"].as_object().unwrap() {
            if kind != "offer" {
                assert_eq!(parse_message(kind, message), Ok(()), "{kind}");
            }
        }
        for case in vectors["messageNegative"].as_array().unwrap() {
            let code = parse_message(case["type"].as_str().unwrap(), &case["message"]).err();
            assert_eq!(code, case["error"].as_str(), "{}", case["name"]);
        }
    }

    #[test]
    fn binding_vectors() {
        let vectors = vectors();
        let positive = &vectors["positive"];
        let context = &positive["messages"]["offer"]["envelope"]["context"];
        // The synthetic key context cannot be unwrapped, so a bound response reaches the member key.
        assert_eq!(
            verify_redeem(context, &positive["redeem"]["response"], &[0x65; 32]).err(),
            Some("member-key-mismatch")
        );
        for case in vectors["bindingNegative"].as_array().unwrap() {
            let code = verify_redeem(context, &case["response"], &[0x65; 32]).err();
            assert_eq!(code, case["error"].as_str(), "{}", case["name"]);
        }
    }

    fn authority(context: &Value) -> Value {
        json!({
            "apiOrigin": context["apiOrigin"], "webOrigin": context["webOrigin"], "extensionId": context["extensionId"],
            "accountId": context["accountId"], "organizationId": context["organizationId"],
        })
    }

    #[test]
    fn panel_seal_opens_and_checks_the_issue_response() {
        let vectors = vectors();
        let positive = &vectors["positive"];
        let request = &positive["messages"]["request"];
        let issued = &positive["issue"]["response"];
        let context = &issued["context"];
        let synthetic = &positive["synthetic"];
        let (mk, secret) = (
            b64(&synthetic["masterKeyBase64url"]),
            b64(&synthetic["accountSecretBase64url"]),
        );
        let envelope = seal_material(&authority(context), request, issued, &mk, &secret).unwrap();
        let opened =
            open_case(positive, &json!({ "type": "offer", "envelope": envelope })).unwrap();
        assert_eq!(
            (&*opened.master_key, &*opened.account_secret),
            (&mk, &secret)
        );

        let cases: [(&str, Value, Code); 5] = [
            (
                "apiOrigin",
                json!("https://api.other.example.test"),
                "environment-mismatch",
            ),
            (
                "webOrigin",
                json!("https://other.example.test"),
                "origin-mismatch",
            ),
            (
                "extensionId",
                json!("ponmlkjihgfedcbaponmlkjihgfedcba"),
                "extension-id-mismatch",
            ),
            (
                "accountId",
                json!("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"),
                "binding",
            ),
            (
                "organizationId",
                json!("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"),
                "binding",
            ),
        ];
        for (field, value, code) in cases {
            let mut other = authority(context);
            other[field] = value;
            assert_eq!(
                seal_material(&other, request, issued, &mk, &secret).err(),
                Some(code),
                "{field}"
            );
        }
        let mut other_nonce = request.clone();
        other_nonce["connectNonce"] = json!(to_base64_url(&[0x42; 32]));
        assert_eq!(
            seal_material(&authority(context), &other_nonce, issued, &mk, &secret).err(),
            Some("nonce-mismatch")
        );
        let mut long = issued.clone();
        long["context"]["expiresAtMs"] =
            json!(context["issuedAtMs"].as_i64().unwrap() + LIFETIME_MS + 1);
        assert_eq!(
            seal_material(&authority(context), request, &long, &mk, &secret).err(),
            Some("lifetime")
        );
        assert_eq!(
            seal_material(&authority(context), request, issued, &mk, &secret[1..]).err(),
            Some("shape")
        );
    }

    #[cfg(feature = "test-vectors")]
    #[test]
    fn reseals_both_halves_byte_for_byte() {
        let vectors = vectors();
        let positive = &vectors["positive"];
        let synthetic = &positive["synthetic"];
        let issued = &positive["issue"]["response"];
        let context = &issued["context"];
        let randomness =
            |name: &str| -> [u8; 64] { hex_bytes(&synthetic[name]).try_into().unwrap() };
        let (kem, ciphertext) = seal_grant_with_randomness(
            context,
            positive["recipientPublicKey"].as_str().unwrap(),
            &b64(&synthetic["grantSecretBase64url"]),
            &randomness("grantEncapsulationRandomnessHex"),
        )
        .unwrap();
        assert_eq!(
            (kem.as_str(), ciphertext.as_str()),
            (
                issued["grantKemCiphertext"].as_str().unwrap(),
                issued["grantCiphertext"].as_str().unwrap(),
            )
        );
        let envelope = seal_material_with_randomness(
            &authority(context),
            &positive["messages"]["request"],
            issued,
            &b64(&synthetic["masterKeyBase64url"]),
            &b64(&synthetic["accountSecretBase64url"]),
            &randomness("materialEncapsulationRandomnessHex"),
        )
        .unwrap();
        assert_eq!(envelope, positive["messages"]["offer"]["envelope"]);
    }

    #[test]
    fn verify_redeem_returns_the_member_key_matching_the_bound_key_context() {
        let vectors = vectors();
        let positive = &vectors["positive"];
        let master_key = [0x65; 32];
        let member_seed = [0x77; 32];
        let public_key = xwing::XWingKeyPair::from_seed(&member_seed)
            .unwrap()
            .public_key()
            .to_vec();
        let wrapped =
            crate::account_private_key::seal_account_private_key(&member_seed, &master_key)
                .unwrap();
        let mut key_context = positive["keyContext"].clone();
        key_context["publicKey"] = json!(to_base64_url(&public_key));
        key_context["encryptedPrivateKey"] = json!(to_base64_url(&wrapped));
        let mut context = positive["messages"]["offer"]["envelope"]["context"].clone();
        context["keyContextDigest"] = json!(key_context_digest(&key_context));
        let mut response = positive["redeem"]["response"].clone();
        response["context"] = context.clone();
        response["keyContext"] = key_context.clone();
        assert_eq!(
            *verify_redeem(&context, &response, &master_key).unwrap(),
            member_seed
        );
        assert_eq!(
            verify_redeem(&context, &response, &[0x66; 32]).err(),
            Some("member-key-mismatch")
        );
        let mut other_key = key_context;
        other_key["publicKey"] = json!(to_base64_url(
            xwing::XWingKeyPair::from_seed(&[0x78; 32])
                .unwrap()
                .public_key()
        ));
        context["keyContextDigest"] = json!(key_context_digest(&other_key));
        response["context"] = context.clone();
        response["keyContext"] = other_key;
        assert_eq!(
            verify_redeem(&context, &response, &master_key).err(),
            Some("member-key-mismatch")
        );
    }

    #[test]
    fn key_context_digest_matches_the_shared_unlock_fixture() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../../vectors/protocol/shared-unlock/v2/key-context-fixtures.json"
        ))
        .unwrap();
        let positive = &fixture["positive"][0];
        assert_eq!(
            key_context_digest(&positive["context"]),
            positive["digest"].as_str().unwrap()
        );
    }
}
