//! The approver side of Agent Entry Submission (web `agent-submission.ts`): the closed transport
//! shape, opening a submission with the organization approver key, the approver manifest and its
//! chain, opening the caller's own approver key wraps, and the approver set digest. Every check
//! runs in the order of the web implementation; failures carry only a contract code.

use serde_json::{Map, Value, json};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::canonical_aad::JsError;
use crate::encoding::to_base64_url;
use crate::key_handle::{KeyKind, SecretKey};
use crate::key_wrapper_api::{self, KeyWrapperCode, RecipientPublication};
use crate::submission::payload_shape_v3;
use crate::vault_object;
use crate::vault_plaintext::js::zeroize_json;

const CONTRACT_VERSION: f64 = 1.0;
const PROTOCOL_VERSION: f64 = 2.0;
pub const SUBMISSION_SCHEMA: &str = "palladin.agent-entry-submission.v1";
pub const SUBMISSION_SCHEMA_V2: &str = "palladin.agent-entry-submission.v2";
pub const SUBMISSION_SCHEMA_V3: &str = "palladin.agent-entry-submission.v3";
const PAYLOAD_SCHEMA: &str = "palladin.agent-submission-payload.v1";
const PAYLOAD_SCHEMA_V2: &str = "palladin.agent-submission-payload.v2";
const PAYLOAD_SCHEMA_V4: &str = "palladin.agent-submission-payload.v4";
pub const MANIFEST_SCHEMA: &str = "palladin.organization-approver-manifest.v1";
pub const MANIFEST_SCHEMA_V2: &str = "palladin.organization-approver-manifest.v2";
pub const MANIFEST_SCHEMA_V3: &str = "palladin.organization-approver-manifest.v3";
pub const MANIFEST_SIGNATURE_DOMAIN: &str = "PLDNSUB1SIG:APPROVER-MANIFEST:";
pub const CONTINUITY_SIGNATURE_DOMAIN: &str = "PLDNSUB1SIG:APPROVER-CONTINUITY:";
const SUBMISSION_SIGNATURE_DOMAIN: &str = "PLDNSUB1SIG:AGENT-SUBMISSION:";
const SIGNATURE_FIELDS: [&str; 3] = ["signature", "continuitySignature", "agentSignature"];
const APPROVER_WRAP_SCOPE_BITMAP: f64 = 33.0;
const PACKAGE_MAGIC: &[u8; 8] = b"PLDNX2K1";
const LEGACY_SUITE: &str = "palladin-x25519-sealed-box-v1";
const ACTIVE_SUITE: &str = "palladin-xwing-v1";
const ED25519: &str = "palladin-ed25519-v1";
const HYBRID: &str = "palladin-ed25519-mldsa65-v1";
const PURPOSE_SUBMISSION_DEK: u64 = 7;
const PURPOSE_APPROVER_MESSAGE_PRIVATE: u64 = 8;
const PURPOSE_APPROVER_SIGNING_PRIVATE: u64 = 9;
const PURPOSE_APPROVER_HYBRID_SEED_ROOT: u64 = 10;
const RECIPIENT_MEMBER: u64 = 5;
const RECIPIENT_APPROVER_MESSAGE: u64 = 6;
const APPROVER_SIGNING_KEY_KIND: u64 = 7;
const AEAD_NONCE_BYTES: usize = 24;
const AEAD_TAG_BYTES: usize = 16;
const PAYLOAD_PLAINTEXT_BYTES: usize = 32_768;
const MCP_PAYLOAD_PLAINTEXT_BYTES: usize = 262_144;
const TRANSPORT_FIELDS: [&str; 20] = [
    "schema",
    "contractVersion",
    "protocolVersion",
    "organizationId",
    "submissionId",
    "agentId",
    "submissionKind",
    "entryType",
    "target",
    "submissionRevision",
    "agentAccessEpoch",
    "agentKeyVersion",
    "agentKeyFingerprint",
    "approverKeyVersion",
    "approverMessageKeyFingerprint",
    "approverManifestRevision",
    "encodedPayload",
    "encodedAgentWrappedDek",
    "encodedApproverWrappedDek",
    "agentSignature",
];
const IDENTITY_FIELDS: [&str; 8] = [
    "contractVersion",
    "protocolVersion",
    "organizationId",
    "submissionId",
    "agentId",
    "submissionKind",
    "entryType",
    "target",
];
const MANIFEST_FIELDS: [&str; 14] = [
    "schema",
    "contractVersion",
    "protocolVersion",
    "organizationId",
    "keyVersion",
    "manifestRevision",
    "approverSetRevision",
    "approverSetDigest",
    "messagePublicKey",
    "messageKeyFingerprint",
    "signingPublicKey",
    "signingKeyFingerprint",
    "issuedAt",
    "signature",
];

fn fail(code: &str) -> JsError {
    JsError {
        kind: "AgentSubmissionCryptoError",
        message: code.into(),
    }
}

fn sealed_package_bytes(suite: &str) -> Option<usize> {
    match suite {
        LEGACY_SUITE => Some(120),
        ACTIVE_SUITE => Some(1168),
        _ => None,
    }
}

fn message_public_key_bytes(suite: &str) -> Option<usize> {
    match suite {
        LEGACY_SUITE => Some(32),
        ACTIVE_SUITE => Some(1216),
        _ => None,
    }
}

fn signing_public_key_bytes(suite: &str) -> usize {
    if suite == ED25519 { 32 } else { 1984 }
}

fn signature_bytes(suite: &str) -> usize {
    if suite == ED25519 { 64 } else { 3373 }
}

fn number(value: Option<&Value>) -> Option<f64> {
    crate::js_value::defined(value).and_then(|value| value.as_f64())
}

fn is(value: Option<&Value>, expected: f64) -> bool {
    #[allow(clippy::float_cmp)]
    let equal = number(value) == Some(expected);
    equal
}

fn text(value: Option<&Value>) -> Option<&str> {
    crate::js_value::defined(value).and_then(Value::as_str)
}

/// `decodeBase64Url` of the web client (canonical unpadded base64url), then an optional exact
/// length; any failure is `code`.
fn decode(value: Option<&Value>, code: &str, bytes: Option<usize>) -> Result<Vec<u8>, JsError> {
    let text = text(value).ok_or_else(|| fail(code))?;
    let decoded = crate::encoding::from_base64_url(text, None).map_err(|_| fail(code))?;
    if bytes.is_some_and(|bytes| decoded.len() != bytes) {
        return Err(fail(code));
    }
    Ok(decoded)
}

fn object(value: &Value) -> Result<&Map<String, Value>, JsError> {
    match value {
        Value::Object(map)
            if crate::js_value::bigint(value).is_none()
                && crate::js_value::number(value).is_none()
                && !crate::js_value::is_undefined(Some(value)) =>
        {
            Ok(map)
        }
        _ => Err(fail("invalid-field")),
    }
}

fn assert_header(object: &Map<String, Value>, schema: &str) -> Result<(), JsError> {
    if text(object.get("schema")) != Some(schema)
        || !is(object.get("contractVersion"), CONTRACT_VERSION)
        || !is(object.get("protocolVersion"), PROTOCOL_VERSION)
    {
        return Err(fail("unsupported-version"));
    }
    Ok(())
}

fn is_lowercase_uuid(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => *byte == b'-',
            _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(byte),
        })
}

fn assert_uuid(value: Option<&Value>) -> Result<(), JsError> {
    if text(value).is_some_and(is_lowercase_uuid) {
        Ok(())
    } else {
        Err(fail("invalid-field"))
    }
}

fn canonical_u64(value: &str) -> bool {
    let bytes = value.as_bytes();
    (value == "0"
        || (!bytes.is_empty()
            && bytes.len() <= 20
            && bytes[0] != b'0'
            && bytes.iter().all(u8::is_ascii_digit)))
        && value
            .parse::<u128>()
            .is_ok_and(|number| number <= u128::from(u64::MAX))
}

fn assert_u64(value: Option<&Value>, positive: bool) -> Result<(), JsError> {
    match text(value) {
        Some(text) if canonical_u64(text) && !(positive && text == "0") => Ok(()),
        _ => Err(fail("invalid-field")),
    }
}

fn assert_positive_u32(value: Option<&Value>) -> Result<(), JsError> {
    match number(value) {
        Some(number) if number.fract() == 0.0 && (1.0..=4_294_967_295.0).contains(&number) => {
            Ok(())
        }
        _ => Err(fail("invalid-field")),
    }
}

fn non_negative_integer(value: Option<&Value>) -> Option<f64> {
    number(value).filter(|number| {
        number.fract() == 0.0 && *number >= 0.0 && *number <= 9_007_199_254_740_991.0
    })
}

fn kind_name(kind: Option<f64>) -> Option<&'static str> {
    match kind {
        Some(1.0) => Some("new"),
        Some(2.0) => Some("update"),
        _ => None,
    }
}

fn entry_type_name(entry_type: Option<f64>) -> Option<&'static str> {
    match entry_type {
        Some(0.0) => Some("key"),
        Some(1.0) => Some("credential"),
        Some(5.0) => Some("mcp"),
        _ => None,
    }
}

/// `assertSubmissionTransportShape`: the closed transport shape, before any key or signature use.
pub fn assert_submission_transport_shape(submission: &Value) -> Result<(), JsError> {
    let object = object(submission)?;
    let schema = text(object.get("schema"));
    let hybrid = schema == Some(SUBMISSION_SCHEMA_V3);
    let successor = hybrid || schema == Some(SUBMISSION_SCHEMA_V2);
    let mut allowed: Vec<&str> = TRANSPORT_FIELDS.to_vec();
    if successor {
        allowed.extend(["agentWrappedDekSuiteId", "approverWrappedDekSuiteId"]);
    }
    if hybrid {
        allowed.extend(["signatureSuiteId", "agentSigningKeyVersion"]);
    }
    if object.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err(fail("unknown-field"));
    }
    if allowed.iter().any(|key| !object.contains_key(*key)) {
        return Err(fail("missing-field"));
    }
    assert_header(
        object,
        if hybrid {
            SUBMISSION_SCHEMA_V3
        } else if successor {
            SUBMISSION_SCHEMA_V2
        } else {
            SUBMISSION_SCHEMA
        },
    )?;
    if hybrid {
        if text(object.get("signatureSuiteId")) != Some(HYBRID) {
            return Err(fail("unsupported-version"));
        }
        assert_positive_u32(object.get("agentSigningKeyVersion"))?;
    }
    let agent_suite = if successor {
        text(object.get("agentWrappedDekSuiteId"))
    } else {
        Some(LEGACY_SUITE)
    };
    let approver_suite = if successor {
        text(object.get("approverWrappedDekSuiteId"))
    } else {
        Some(LEGACY_SUITE)
    };
    let (Some(agent_bytes), Some(approver_bytes)) = (
        agent_suite.and_then(sealed_package_bytes),
        approver_suite.and_then(sealed_package_bytes),
    ) else {
        return Err(fail("unsupported-version"));
    };
    for key in ["organizationId", "submissionId", "agentId"] {
        assert_uuid(object.get(key))?;
    }
    for key in [
        "submissionRevision",
        "agentAccessEpoch",
        "approverManifestRevision",
    ] {
        assert_u64(object.get(key), true)?;
    }
    assert_positive_u32(object.get("agentKeyVersion"))?;
    assert_positive_u32(object.get("approverKeyVersion"))?;
    decode(object.get("agentKeyFingerprint"), "invalid-field", Some(32))?;
    decode(
        object.get("approverMessageKeyFingerprint"),
        "invalid-field",
        Some(32),
    )?;
    decode(
        object.get("encodedAgentWrappedDek"),
        "invalid-field",
        Some(agent_bytes),
    )?;
    decode(
        object.get("encodedApproverWrappedDek"),
        "invalid-field",
        Some(approver_bytes),
    )?;
    decode(
        object.get("agentSignature"),
        "invalid-field",
        Some(if hybrid { 3373 } else { 64 }),
    )?;
    if decode(object.get("encodedPayload"), "invalid-field", None)?.len()
        < AEAD_NONCE_BYTES + AEAD_TAG_BYTES
    {
        return Err(fail("invalid-field"));
    }
    let kind = kind_name(non_negative_integer(object.get("submissionKind")));
    let target = object.get("target").ok_or_else(|| fail("invalid-field"))?;
    let target = crate::approver_submission::object(target)?;
    let Some(kind) = kind.filter(|kind| text(target.get("kind")) == Some(*kind)) else {
        return Err(fail("invalid-target"));
    };
    match entry_type_name(non_negative_integer(object.get("entryType"))) {
        Some("mcp") if !hybrid => return Err(fail("unsupported-entry-type")),
        Some("mcp") if kind != "new" => return Err(fail("invalid-target")),
        Some(_) => {}
        None => return Err(fail("unsupported-entry-type")),
    }
    let (required, optional): (&[&str], &[&str]) = if kind == "new" {
        (&["kind"], &["suggestedVaultId"])
    } else {
        (
            &["kind", "vaultId", "entryId", "expectedEntryRevision"],
            &[],
        )
    };
    if target
        .keys()
        .any(|key| !required.contains(&key.as_str()) && !optional.contains(&key.as_str()))
    {
        return Err(fail("unknown-field"));
    }
    if required.iter().any(|key| !target.contains_key(*key)) {
        return Err(fail("missing-field"));
    }
    for key in ["vaultId", "entryId", "suggestedVaultId"] {
        if target.contains_key(key) {
            assert_uuid(target.get(key))?;
        }
    }
    if target.contains_key("expectedEntryRevision") {
        assert_u64(target.get("expectedEntryRevision"), true)?;
    }
    Ok(())
}

fn without_signatures(value: &Value) -> Value {
    let mut unsigned = value.clone();
    if let Some(map) = unsigned.as_object_mut() {
        for field in SIGNATURE_FIELDS {
            map.remove(field);
        }
    }
    unsigned
}

fn submission_identity(submission: &Value) -> Value {
    Value::Object(
        IDENTITY_FIELDS
            .iter()
            .map(|key| {
                (
                    (*key).to_owned(),
                    submission.get(*key).cloned().unwrap_or(Value::Null),
                )
            })
            .collect(),
    )
}

fn identity_descriptor_hash(identity: &Value) -> Result<[u8; 32], JsError> {
    let mut input = b"PLDNSUB1ID".to_vec();
    input.extend_from_slice(vault_object::canonical_json(identity)?.as_bytes());
    Ok(palladin_crypto_primitives::hash::sha256(&input))
}

fn ed25519_verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let (Ok(public_key), Ok(signature)) = (
        <[u8; 32]>::try_from(public_key),
        <[u8; 64]>::try_from(signature),
    ) else {
        return false;
    };
    crate::ed25519_verify_strict(&public_key, message, &signature).is_ok()
}

/// `verifyVaultSignature`: frozen Ed25519 over `domain || u16be(2) || RFC 8785`.
fn verify_frozen(
    domain: &str,
    unsigned: &Value,
    signature: Option<&Value>,
    public_key: &[u8],
) -> bool {
    let Ok(signature) = decode(signature, "invalid-field", Some(64)) else {
        return false;
    };
    let Ok(message) = vault_object::signature_input(&json!(domain), unsigned) else {
        return false;
    };
    public_key.len() == 32 && ed25519_verify(public_key, &message, &signature)
}

fn verify_suite(
    domain: &str,
    unsigned: &Value,
    signature: Option<&Value>,
    publication: &Value,
) -> bool {
    let Ok(fingerprint) = crate::signature_suite_api::signing_key_fingerprint(publication) else {
        return false;
    };
    let pinned = json!({
        "signatureSuiteId": publication["signatureSuiteId"], "keyKind": publication["keyKind"],
        "keyVersion": publication["keyVersion"], "fingerprint": to_base64_url(&fingerprint),
    });
    let Ok(message) = vault_object::signature_input(&json!(domain), unsigned) else {
        return false;
    };
    let envelope = json!({ "signatureSuiteId": publication["signatureSuiteId"], "signature": signature.cloned().unwrap_or_else(|| json!("")) });
    crate::signature_suite_api::verify_with_suite(
        &pinned,
        publication,
        &envelope,
        &json!(domain),
        &message,
    )
    .is_ok()
}

fn verify_agent_signature(submission: &Value, current: &Value) -> bool {
    let unsigned = without_signatures(submission);
    let signature = submission.get("agentSignature");
    match crate::js_value::defined(submission.get("signatureSuiteId")) {
        None => {
            if current["signatureSuiteId"].as_str() != Some(ED25519) {
                return false;
            }
            let Ok(public_key) =
                crate::vault_v2_protocol::decode_base64_url_js(current.get("publicKey"), Some(32))
            else {
                return false;
            };
            verify_frozen(
                SUBMISSION_SIGNATURE_DOMAIN,
                &unsigned,
                signature,
                &public_key,
            )
        }
        Some(suite) => {
            if Some(suite) != current.get("signatureSuiteId")
                || !crate::js_value::strict_equal(
                    submission.get("agentSigningKeyVersion"),
                    current.get("keyVersion"),
                )
            {
                return false;
            }
            let envelope = json!({ "signatureSuiteId": suite, "signature": signature });
            let Ok(fingerprint) = crate::signature_suite_api::signing_key_fingerprint(current)
            else {
                return false;
            };
            let pinned = json!({
                "signatureSuiteId": current["signatureSuiteId"], "keyKind": current["keyKind"],
                "keyVersion": current["keyVersion"], "fingerprint": to_base64_url(&fingerprint),
            });
            let Ok(message) =
                vault_object::signature_input(&json!(SUBMISSION_SIGNATURE_DOMAIN), &unsigned)
            else {
                return false;
            };
            crate::signature_suite_api::verify_with_suite(
                &pinned,
                current,
                &envelope,
                &json!(SUBMISSION_SIGNATURE_DOMAIN),
                &message,
            )
            .is_ok()
        }
    }
}

/// The approver key material the caller opened: version, published public key, fingerprint and
/// suite, with the message private key bytes for this operation only.
pub struct ApproverKeys<'a> {
    pub key_version: &'a Value,
    pub message_public_key: &'a [u8],
    pub message_private_key: &'a [u8],
    pub message_key_fingerprint: &'a Value,
    pub message_key_suite_id: Option<&'a str>,
}

/// `openSubmissionAsApprover`: verifies and opens a submission in the contract's validation
/// order. `authority` holds `organizationId`, `submissionId`, `agentId` and `agentSigningKey`
/// from authenticated state. The payload holds plaintext secrets.
pub fn open_submission_as_approver(
    submission: &Value,
    authority: &Value,
    keys: &ApproverKeys<'_>,
) -> Result<Value, JsError> {
    assert_submission_transport_shape(submission)?;
    if !verify_agent_signature(submission, &authority["agentSigningKey"]) {
        return Err(fail("invalid-agent-signature"));
    }
    let same =
        |field: &str| crate::js_value::strict_equal(submission.get(field), authority.get(field));
    if !same("organizationId") || !same("submissionId") || !same("agentId") {
        return Err(fail("context-mismatch"));
    }
    if !crate::js_value::strict_equal(submission.get("approverKeyVersion"), Some(keys.key_version))
        || !crate::js_value::strict_equal(
            submission.get("approverMessageKeyFingerprint"),
            Some(keys.message_key_fingerprint),
        )
    {
        return Err(fail("recipient-key-mismatch"));
    }
    let approver_suite = keys.message_key_suite_id.unwrap_or(LEGACY_SUITE);
    if text(submission.get("schema")) != Some(SUBMISSION_SCHEMA) {
        if text(submission.get("approverWrappedDekSuiteId")) != Some(approver_suite) {
            return Err(fail("recipient-key-mismatch"));
        }
        let dek = open_successor_dek(submission, approver_suite, keys)?;
        return decrypt_payload(submission, &dek);
    }
    if approver_suite != LEGACY_SUITE {
        return Err(fail("recipient-key-mismatch"));
    }
    let sealed = decode(
        submission.get("encodedApproverWrappedDek"),
        "wrapper-open-failed",
        None,
    )?;
    let opened = Zeroizing::new(
        palladin_crypto_primitives::sealed_box::open(
            &sealed,
            keys.message_public_key,
            keys.message_private_key,
        )
        .map_err(|_| fail("wrapper-open-failed"))?,
    );
    let expected = approver_submission_context_hash(submission)?;
    if opened.len() != PACKAGE_MAGIC.len() + 64 || &opened[..8] != PACKAGE_MAGIC {
        return Err(fail("wrapper-open-failed"));
    }
    if !bool::from(opened[40..].ct_eq(&expected)) {
        return Err(fail("wrapper-context-mismatch"));
    }
    decrypt_payload(submission, &opened[8..40])
}

fn submission_wrap_descriptor(submission: &Value, suite: &str) -> Result<Value, JsError> {
    Ok(json!({
        "protocolVersion": 2,
        "wrapperSuiteId": suite,
        "purpose": PURPOSE_SUBMISSION_DEK,
        "scope": {
            "organizationId": submission["organizationId"],
            "grantOrRequestId": submission["submissionId"],
            "agentId": submission["agentId"],
        },
        "resourceRevision": submission["submissionRevision"],
        "wrappedKeyVersion": 1,
        "recipientKeyKind": RECIPIENT_APPROVER_MESSAGE,
        "recipientKeyVersion": submission["approverKeyVersion"],
        "recipientFingerprint": submission["approverMessageKeyFingerprint"],
        "parentDescriptorHash": to_base64_url(&identity_descriptor_hash(&submission_identity(submission))?),
    }))
}

fn approver_submission_context_hash(submission: &Value) -> Result<[u8; 32], JsError> {
    let descriptor = submission_wrap_descriptor(submission, LEGACY_SUITE)?;
    let encoded = key_wrapper_api::encode_context(&descriptor)
        .map_err(|_| fail("wrapper-context-mismatch"))?;
    let mut input = b"PLDNX2CTX".to_vec();
    input.extend_from_slice(&encoded);
    Ok(palladin_crypto_primitives::hash::sha256(&input))
}

fn open_successor_dek(
    submission: &Value,
    suite: &str,
    keys: &ApproverKeys<'_>,
) -> Result<Zeroizing<Vec<u8>>, JsError> {
    let descriptor = submission_wrap_descriptor(submission, suite)?;
    let recipient = RecipientPublication {
        key_suite_id: json!(suite),
        key_kind: json!(RECIPIENT_APPROVER_MESSAGE),
        key_version: keys.key_version.clone(),
        public_key: Some(keys.message_public_key.to_vec()),
        private_key: Some(Zeroizing::new(keys.message_private_key.to_vec())),
    };
    key_wrapper_api::open_key(
        &descriptor,
        &submission["encodedApproverWrappedDek"],
        Some(&recipient),
    )
    .map(|key| Zeroizing::new(key.to_vec()))
    .map_err(|code| {
        fail(if code == KeyWrapperCode::RecipientMismatch {
            "recipient-key-mismatch"
        } else {
            "wrapper-open-failed"
        })
    })
}

fn decrypt_payload(submission: &Value, dek: &[u8]) -> Result<Value, JsError> {
    let sealed = decode(
        submission.get("encodedPayload"),
        "payload-auth-failed",
        None,
    )?;
    let mcp = entry_type_name(number(submission.get("entryType"))) == Some("mcp");
    let maximum = if mcp {
        MCP_PAYLOAD_PLAINTEXT_BYTES
    } else {
        PAYLOAD_PLAINTEXT_BYTES
    };
    if sealed.len() > AEAD_NONCE_BYTES + AEAD_TAG_BYTES + maximum {
        return Err(fail("field-too-large"));
    }
    let identity = submission_identity(submission);
    let mut aad = b"PLDNSUB1AAD".to_vec();
    aad.extend_from_slice(vault_object::canonical_json(&identity)?.as_bytes());
    let plaintext = Zeroizing::new(
        palladin_crypto_primitives::aead::xchacha20poly1305_open(
            dek,
            &sealed[..AEAD_NONCE_BYTES],
            &sealed[AEAD_NONCE_BYTES..],
            &aad,
        )
        .map_err(|_| fail("payload-auth-failed"))?,
    );
    if mcp {
        crate::mcp_objects::json_text::check(&plaintext).map_err(|_| fail("invalid-field"))?;
    }
    let mut payload: Value =
        serde_json::from_slice(&plaintext).map_err(|_| fail("invalid-field"))?;
    let valid = if mcp {
        assert_payload_v3(&payload, &plaintext)
    } else {
        assert_payload_shape(&payload)
    };
    valid
        .and_then(|()| assert_payload_identity(&payload, &identity))
        .inspect_err(|_| zeroize_json(&mut payload))?;
    Ok(payload)
}

fn assert_payload_identity(payload: &Value, identity: &Value) -> Result<(), JsError> {
    let same = match (
        vault_object::canonical_json(&payload["identity"]),
        vault_object::canonical_json(identity),
    ) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    };
    if same {
        Ok(())
    } else {
        Err(fail("identity-mismatch"))
    }
}

fn payload_text(value: &Value, maximum: usize, allow_empty: bool) -> bool {
    value.as_str().is_some_and(|text| {
        (allow_empty || !text.is_empty()) && crate::unicode::is_nfc(text) && text.len() <= maximum
    })
}

fn https_url(value: &str) -> bool {
    url::Url::parse(value).is_ok_and(|url| {
        url.scheme() == "https" && url.host_str().is_some_and(|host| !host.is_empty())
    })
}

fn assert_payload_string(value: &Value, maximum: usize) -> Result<(), JsError> {
    let Some(text) = value
        .as_str()
        .filter(|text| !text.is_empty() && crate::unicode::is_nfc(text))
    else {
        return Err(fail("invalid-field"));
    };
    if text.len() > maximum {
        return Err(fail("field-too-large"));
    }
    Ok(())
}

fn content_limit(field: &str) -> usize {
    match field {
        "username" => 1024,
        "password" => 4096,
        "value" => 16_384,
        "url" => 2048,
        _ => 8192,
    }
}

fn assert_payload_v3(payload: &Value, plaintext: &[u8]) -> Result<(), JsError> {
    payload_shape_v3(payload).map_err(|code| fail(code.code()))?;
    let canonical = crate::mcp_objects::canonical(payload).map_err(|_| fail("invalid-field"))?;
    if canonical.as_slice() == plaintext {
        Ok(())
    } else {
        Err(fail("invalid-field"))
    }
}

/// Payload v1 and v2, which exist only for Key and Credential.
fn assert_payload_shape(payload: &Value) -> Result<(), JsError> {
    let object = object(payload)?;
    if matches!(
        text(object.get("schema")),
        Some(PAYLOAD_SCHEMA_V2 | PAYLOAD_SCHEMA_V4)
    ) {
        return if payload_v2_is_valid(object) {
            Ok(())
        } else {
            Err(fail("invalid-field"))
        };
    }
    if object
        .keys()
        .any(|key| !["schema", "identity", "content", "label"].contains(&key.as_str()))
    {
        return Err(fail("unknown-field"));
    }
    if ["schema", "identity", "content"]
        .iter()
        .any(|key| !object.contains_key(*key))
    {
        return Err(fail("missing-field"));
    }
    if text(object.get("schema")) != Some(PAYLOAD_SCHEMA) {
        return Err(fail("invalid-field"));
    }
    let identity = crate::approver_submission::object(&object["identity"])?;
    let content = crate::approver_submission::object(&object["content"])?;
    let kind = kind_name(number(identity.get("submissionKind")));
    if kind == Some("new") && !object.contains_key("label") {
        return Err(fail("missing-field"));
    }
    if let Some(label) = object.get("label") {
        assert_payload_string(label, 256)?;
    }
    let entry_type = entry_type_name(number(identity.get("entryType")));
    let (Some(kind), Some(entry_type @ ("key" | "credential"))) = (kind, entry_type) else {
        return Err(fail("unsupported-entry-type"));
    };
    let (required, optional): (&[&str], &[&str]) = match (kind, entry_type) {
        (_, "key") => (&["value"], &["url", "notes"]),
        ("new", _) => (&["username", "password"], &["url", "notes"]),
        _ => (&["password"], &["username", "url", "notes"]),
    };
    if content
        .keys()
        .any(|key| !required.contains(&key.as_str()) && !optional.contains(&key.as_str()))
    {
        return Err(fail("unknown-field"));
    }
    if required.iter().any(|key| !content.contains_key(*key)) {
        return Err(fail("missing-field"));
    }
    for (key, value) in content {
        assert_payload_string(value, content_limit(key))?;
    }
    if entry_type == "credential"
        && let Some(url) = content.get("url")
        && !https_url(url.as_str().unwrap_or_default())
    {
        return Err(fail("invalid-field"));
    }
    Ok(())
}

fn canonical_base32(value: &str) -> bool {
    let mask = match value.len() % 8 {
        0 => 0,
        2 => 3,
        4 => 15,
        5 => 1,
        7 => 7,
        _ => return false,
    };
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    value
        .chars()
        .last()
        .and_then(|last| alphabet.find(last))
        .is_some_and(|index| index & mask == 0)
}

fn strict_keys(object: &Map<String, Value>, allowed: &[&str]) -> bool {
    object.keys().all(|key| allowed.contains(&key.as_str()))
}

fn optional_text(
    object: &Map<String, Value>,
    key: &str,
    maximum: usize,
    allow_empty: bool,
    nullable: bool,
) -> bool {
    match object.get(key) {
        None => true,
        Some(Value::Null) => nullable,
        Some(value) => payload_text(value, maximum, allow_empty),
    }
}

fn totp_is_valid(value: &Value) -> bool {
    let Some(totp) = value.as_object() else {
        return false;
    };
    let secret_ok = totp.get("secret").is_some_and(|secret| {
        payload_text(secret, 1024, false)
            && secret.as_str().is_some_and(|text| {
                text.bytes()
                    .all(|byte| byte.is_ascii_uppercase() || (b'2'..=b'7').contains(&byte))
                    && canonical_base32(text)
            })
    });
    let period_ok = totp
        .get("period")
        .and_then(Value::as_f64)
        .is_some_and(|period| period.fract() == 0.0 && (15.0..=120.0).contains(&period));
    strict_keys(
        totp,
        &[
            "secret",
            "algorithm",
            "digits",
            "period",
            "issuer",
            "account",
        ],
    ) && secret_ok
        && totp
            .get("algorithm")
            .and_then(Value::as_str)
            .is_some_and(|algorithm| ["SHA1", "SHA256", "SHA512"].contains(&algorithm))
        && totp
            .get("digits")
            .and_then(Value::as_f64)
            .is_some_and(|digits| digits == 6.0 || digits == 8.0)
        && period_ok
        && optional_text(totp, "issuer", 1024, true, true)
        && optional_text(totp, "account", 1024, true, true)
}

fn custom_field_is_valid(value: &Value) -> bool {
    let Some(field) = value.as_object() else {
        return false;
    };
    let id_ok = field.get("id").and_then(Value::as_str).is_some_and(|id| {
        id.strip_prefix("custom:").is_some_and(|uuid| {
            let bytes = uuid.as_bytes();
            is_lowercase_uuid(uuid)
                && (b'1'..=b'8').contains(&bytes[14])
                && matches!(bytes[19], b'8' | b'9' | b'a' | b'b')
        })
    });
    let typed = match field.get("type").and_then(Value::as_str) {
        Some("text" | "multiline" | "concealed") => field
            .get("value")
            .is_some_and(|value| payload_text(value, 16_384, true)),
        Some("totp") => field.get("value").is_some_and(totp_is_valid),
        _ => false,
    };
    strict_keys(field, &["id", "label", "type", "value"])
        && id_ok
        && optional_text(field, "label", 128, false, false)
        && typed
}

/// The `palladin.agent-submission-payload.v2` and `.v4` schemas and their cross-field rules.
fn payload_v2_is_valid(payload: &Map<String, Value>) -> bool {
    let Some(identity) = payload.get("identity").and_then(Value::as_object) else {
        return false;
    };
    let Some(content) = payload.get("content").and_then(Value::as_object) else {
        return false;
    };
    let entry_type = identity.get("entryType").and_then(Value::as_f64);
    let kind = identity.get("submissionKind").and_then(Value::as_f64);
    let custom_fields = content.get("customFields");
    let fields_ok = match custom_fields {
        None => true,
        Some(Value::Array(fields)) => {
            let mut ids: Vec<&str> = fields
                .iter()
                .filter_map(|field| field.get("id").and_then(Value::as_str))
                .collect();
            ids.sort_unstable();
            let unique = ids.windows(2).all(|pair| pair[0] != pair[1]) && ids.len() == fields.len();
            fields.len() <= 64 && fields.iter().all(custom_field_is_valid) && unique
        }
        Some(_) => false,
    };
    let shape = strict_keys(
        payload,
        &["schema", "identity", "label", "description", "content"],
    ) && matches!(entry_type, Some(0.0 | 1.0))
        && matches!(kind, Some(1.0 | 2.0))
        && optional_text(payload, "label", 256, false, false)
        && optional_text(payload, "description", 4096, true, false)
        && strict_keys(
            content,
            &[
                "username",
                "password",
                "value",
                "url",
                "notes",
                "customFields",
            ],
        )
        && optional_text(content, "username", 1024, true, false)
        && optional_text(content, "password", 4096, true, false)
        && optional_text(content, "value", 16_384, true, false)
        && optional_text(content, "url", 2048, true, false)
        && optional_text(content, "notes", 8192, true, false)
        && fields_ok;
    if !shape {
        return false;
    }
    let credential = entry_type == Some(1.0);
    let create = kind == Some(1.0);
    let present = |key: &str| content.get(key).and_then(Value::as_str);
    if credential {
        if content.contains_key("value") {
            return false;
        }
    } else if content.contains_key("username") || content.contains_key("password") {
        return false;
    }
    if credential
        && payload.get("schema").and_then(Value::as_str) == Some(PAYLOAD_SCHEMA_V2)
        && let Some(url) = present("url")
        && !https_url(url)
    {
        return false;
    }
    let truthy = |value: Option<&str>| value.is_some_and(|text| !text.is_empty());
    if create {
        let label = payload.get("label").and_then(Value::as_str);
        let complete = if credential {
            truthy(present("username")) && truthy(present("password"))
        } else {
            truthy(present("value"))
        };
        if !truthy(label) || !complete {
            return false;
        }
        if let Some(Value::Array(fields)) = custom_fields
            && fields
                .iter()
                .any(|field| !truthy(field.get("label").and_then(Value::as_str)))
        {
            return false;
        }
        true
    } else {
        let has_fields = matches!(custom_fields, Some(Value::Array(fields)) if !fields.is_empty());
        payload.contains_key("label")
            || payload.contains_key("description")
            || content.keys().any(|key| key != "customFields")
            || has_fields
    }
}

fn frozen_manifest(manifest: &Map<String, Value>) -> bool {
    text(manifest.get("schema")) != Some(MANIFEST_SCHEMA_V3)
}

fn manifest_message_suite(manifest: &Map<String, Value>) -> &str {
    text(manifest.get("messageKeySuiteId")).unwrap_or(LEGACY_SUITE)
}

fn approver_signing_suite(manifest: &Map<String, Value>) -> String {
    if frozen_manifest(manifest) {
        ED25519.to_owned()
    } else {
        crate::js_value::to_js_string(manifest.get("signingKeySuiteId"))
    }
}

fn approver_publication(suite: &str, key_version: &Value, public_key: &Value) -> Value {
    json!({ "signatureSuiteId": suite, "keyKind": APPROVER_SIGNING_KEY_KIND, "keyVersion": key_version, "publicKey": public_key })
}

fn manifest_publication(manifest: &Map<String, Value>) -> Value {
    approver_publication(
        &approver_signing_suite(manifest),
        manifest.get("keyVersion").unwrap_or(&Value::Null),
        manifest.get("signingPublicKey").unwrap_or(&Value::Null),
    )
}

fn publication_fingerprint(publication: &Value) -> Result<String, JsError> {
    crate::signature_suite_api::signing_key_fingerprint(publication)
        .map(|fingerprint| to_base64_url(&fingerprint))
        .map_err(|code| JsError {
            kind: "SignatureSuiteError",
            message: code.code().into(),
        })
}

fn assert_manifest_shape(manifest: &Value) -> Result<&Map<String, Value>, JsError> {
    let object = object(manifest)?;
    let schema = text(object.get("schema"));
    let v3 = schema == Some(MANIFEST_SCHEMA_V3);
    let successor = v3 || schema == Some(MANIFEST_SCHEMA_V2);
    let mut required: Vec<&str> = MANIFEST_FIELDS.to_vec();
    if v3 {
        required.extend(["messageKeySuiteId", "signingKeySuiteId", "signatureSuiteId"]);
    } else if successor {
        required.push("messageKeySuiteId");
    }
    let mut conditional = vec!["continuitySignature", "previousSigningKeyFingerprint"];
    if v3 {
        conditional.push("previousSigningKeySuiteId");
    }
    if object
        .keys()
        .any(|key| !required.contains(&key.as_str()) && !conditional.contains(&key.as_str()))
    {
        return Err(fail("unknown-field"));
    }
    if required.iter().any(|key| !object.contains_key(*key)) {
        return Err(fail("missing-field"));
    }
    let continuity = conditional
        .iter()
        .filter(|key| object.contains_key(**key))
        .count();
    if continuity != 0 && continuity != conditional.len() {
        return Err(fail("manifest-continuity-invalid"));
    }
    assert_header(
        object,
        if v3 {
            MANIFEST_SCHEMA_V3
        } else if successor {
            MANIFEST_SCHEMA_V2
        } else {
            MANIFEST_SCHEMA
        },
    )?;
    let suite = if successor {
        text(object.get("messageKeySuiteId"))
    } else {
        Some(LEGACY_SUITE)
    };
    let Some(message_bytes) = suite.and_then(message_public_key_bytes) else {
        return Err(fail("unsupported-version"));
    };
    if v3
        && (text(object.get("signingKeySuiteId")) != Some(HYBRID)
            || !crate::js_value::strict_equal(
                object.get("signatureSuiteId"),
                object.get("signingKeySuiteId"),
            ))
    {
        return Err(fail("unsupported-version"));
    }
    let signing_suite = if v3 { HYBRID } else { ED25519 };
    decode(
        object.get("messagePublicKey"),
        "invalid-field",
        Some(message_bytes),
    )?;
    assert_uuid(object.get("organizationId"))?;
    assert_positive_u32(object.get("keyVersion"))?;
    assert_u64(object.get("manifestRevision"), true)?;
    assert_u64(object.get("approverSetRevision"), true)?;
    for key in [
        "approverSetDigest",
        "messageKeyFingerprint",
        "signingKeyFingerprint",
    ] {
        decode(object.get(key), "invalid-field", Some(32))?;
    }
    decode(
        object.get("signingPublicKey"),
        "invalid-field",
        Some(signing_public_key_bytes(signing_suite)),
    )?;
    if object.contains_key("previousSigningKeyFingerprint") {
        decode(
            object.get("previousSigningKeyFingerprint"),
            "invalid-field",
            Some(32),
        )?;
    }
    decode(
        object.get("signature"),
        "invalid-field",
        Some(signature_bytes(signing_suite)),
    )?;
    if object.contains_key("continuitySignature") {
        decode(
            object.get("continuitySignature"),
            "invalid-field",
            if v3 {
                None
            } else {
                Some(signature_bytes(signing_suite))
            },
        )?;
    }
    if object.contains_key("previousSigningKeySuiteId")
        && text(object.get("previousSigningKeySuiteId")).is_none()
    {
        return Err(fail("invalid-field"));
    }
    if !text(object.get("issuedAt")).is_some_and(valid_instant) {
        return Err(fail("invalid-field"));
    }
    Ok(object)
}

/// `^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z$` and a parseable date.
fn valid_instant(value: &str) -> bool {
    let bytes = value.as_bytes();
    let digits = |range: std::ops::Range<usize>| {
        bytes
            .get(range)
            .is_some_and(|part| part.iter().all(u8::is_ascii_digit))
    };
    let head = bytes.len() >= 20
        && digits(0..4)
        && bytes[4] == b'-'
        && digits(5..7)
        && bytes[7] == b'-'
        && digits(8..10)
        && bytes[10] == b'T'
        && digits(11..13)
        && bytes[13] == b':'
        && digits(14..16)
        && bytes[16] == b':'
        && digits(17..19);
    if !head || bytes.last() != Some(&b'Z') {
        return false;
    }
    let fraction = &bytes[19..bytes.len() - 1];
    let fraction_ok = fraction.is_empty()
        || (fraction[0] == b'.'
            && (2..=7).contains(&fraction.len())
            && fraction[1..].iter().all(u8::is_ascii_digit));
    // `Date.parse` (V8) accepts any day 01-31 and rolls it over; only field ranges matter.
    let field = |range: std::ops::Range<usize>| value[range].parse::<u32>().unwrap_or(99);
    let (month, day, hour, minute, second) = (
        field(5..7),
        field(8..10),
        field(11..13),
        field(14..16),
        field(17..19),
    );
    let midnight_end = hour == 24
        && minute == 0
        && second == 0
        && fraction.iter().skip(1).all(|digit| *digit == b'0');
    fraction_ok
        && (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && (hour < 24 || midnight_end)
        && minute < 60
        && second < 60
}

fn manifest_fingerprints_match(manifest: &Map<String, Value>) -> Result<bool, JsError> {
    let suite = manifest_message_suite(manifest);
    let message = decode(
        manifest.get("messagePublicKey"),
        "manifest-fingerprint-mismatch",
        message_public_key_bytes(suite),
    )?;
    if Some(publication_fingerprint(&manifest_publication(manifest))?.as_str())
        != text(manifest.get("signingKeyFingerprint"))
    {
        return Ok(false);
    }
    let computed = key_wrapper_api::compute_recipient_fingerprint(
        suite,
        RECIPIENT_APPROVER_MESSAGE as f64,
        &message,
    )
    .map_err(|code| JsError {
        kind: "KeyWrapperError",
        message: code.to_string(),
    })?;
    let published = decode(
        manifest.get("messageKeyFingerprint"),
        "manifest-fingerprint-mismatch",
        Some(32),
    )?;
    Ok(bool::from(computed.as_slice().ct_eq(&published)))
}

fn verify_manifest_signature(
    domain: &str,
    manifest: &Map<String, Value>,
    field: &str,
    signer: &Value,
    code: &str,
) -> Result<(), JsError> {
    let unsigned = without_signatures(&Value::Object(manifest.clone()));
    let signature = Some(manifest.get(field).cloned().unwrap_or_else(|| json!("")));
    let valid = if signer["signatureSuiteId"].as_str() == Some(ED25519) {
        crate::vault_v2_protocol::decode_base64_url_js(signer.get("publicKey"), Some(32)).is_ok_and(
            |public_key| verify_frozen(domain, &unsigned, signature.as_ref(), &public_key),
        )
    } else {
        verify_suite(domain, &unsigned, signature.as_ref(), signer)
    };
    if valid { Ok(()) } else { Err(fail(code)) }
}

/// `verifyApproverManifest`: wire shape, organization, fingerprints, self-signature and
/// continuity pairing.
pub fn verify_approver_manifest(manifest: &Value, organization_id: &Value) -> Result<(), JsError> {
    let object = assert_manifest_shape(manifest)?;
    if object.get("organizationId") != Some(organization_id) {
        return Err(fail("manifest-organization-mismatch"));
    }
    if !manifest_fingerprints_match(object)? {
        return Err(fail("manifest-fingerprint-mismatch"));
    }
    verify_manifest_signature(
        MANIFEST_SIGNATURE_DOMAIN,
        object,
        "signature",
        &manifest_publication(object),
        "manifest-signature-invalid",
    )?;
    if crate::js_value::defined(object.get("continuitySignature")).is_some()
        && is(object.get("keyVersion"), 1.0)
    {
        return Err(fail("manifest-continuity-invalid"));
    }
    Ok(())
}

fn ed25519_component(publication: &Value) -> Vec<u8> {
    let key = crate::vault_v2_protocol::decode_base64_url_js(publication.get("publicKey"), None)
        .unwrap_or_default();
    if publication["signatureSuiteId"].as_str() == Some(ED25519) {
        key
    } else {
        key[key.len().saturating_sub(32)..].to_vec()
    }
}

/// `verifyApproverManifestChain`: trust-on-first-use chain rules from the pinned predecessor.
pub fn verify_approver_manifest_chain(
    manifests: &[Value],
    organization_id: &Value,
    pin: Option<&Value>,
) -> Result<Option<Value>, JsError> {
    let mut pinned = pin.cloned();
    for manifest in manifests {
        let empty = Map::new();
        let map = manifest.as_object().unwrap_or(&empty);
        let frozen = frozen_manifest(map);
        if let Some(pin) = &pinned
            && frozen
            && pin["signatureSuiteId"].as_str() != Some(ED25519)
        {
            return Err(fail("manifest-legacy-rejected"));
        }
        verify_approver_manifest(manifest, organization_id)?;
        let publication = manifest_publication(map);
        let has_continuity = crate::js_value::defined(map.get("continuitySignature")).is_some();
        if let Some(pin) = &pinned {
            let revision = |value: &Value| {
                crate::canonical_aad::js_bigint_from_string(&crate::js_value::to_js_string(Some(
                    value,
                )))
            };
            if revision(&manifest["manifestRevision"]) <= revision(&pin["manifestRevision"]) {
                return Err(fail("manifest-rollback"));
            }
            let pinned_publication = approver_publication(
                pin["signatureSuiteId"].as_str().unwrap_or_default(),
                &pin["keyVersion"],
                &pin["signingPublicKey"],
            );
            let version = manifest["keyVersion"].as_f64();
            let pinned_version = pin["keyVersion"].as_f64();
            if version == pinned_version {
                if manifest["signingPublicKey"] != pin["signingPublicKey"]
                    || publication["signatureSuiteId"] != pin["signatureSuiteId"]
                    || has_continuity
                {
                    return Err(fail("manifest-signature-invalid"));
                }
                if manifest["messageKeyFingerprint"] != pin["messageKeyFingerprint"] {
                    return Err(fail("manifest-fingerprint-mismatch"));
                }
            } else if version.is_some() && version == pinned_version.map(|version| version + 1.0) {
                if !has_continuity {
                    return Err(fail("manifest-reintroduction-required"));
                }
                if text(map.get("previousSigningKeyFingerprint"))
                    != Some(publication_fingerprint(&pinned_publication)?.as_str())
                    || (!frozen
                        && map.get("previousSigningKeySuiteId") != pin.get("signatureSuiteId"))
                {
                    return Err(fail("manifest-continuity-invalid"));
                }
                if !frozen
                    && ed25519_component(&publication) == ed25519_component(&pinned_publication)
                {
                    return Err(fail("manifest-key-reuse"));
                }
                verify_manifest_signature(
                    CONTINUITY_SIGNATURE_DOMAIN,
                    map,
                    "continuitySignature",
                    &pinned_publication,
                    "manifest-continuity-invalid",
                )?;
            } else {
                return Err(fail("manifest-key-version-skip"));
            }
        }
        pinned = Some(json!({
            "signatureSuiteId": publication["signatureSuiteId"],
            "keyVersion": manifest["keyVersion"],
            "manifestRevision": manifest["manifestRevision"],
            "signingPublicKey": manifest["signingPublicKey"],
            "messageKeyFingerprint": manifest["messageKeyFingerprint"],
        }));
    }
    Ok(pinned)
}

/// The caller's own approver keys: the published fields, the message private key and the
/// signing secret (v1/v2 Ed25519 seed, v3 hybrid seed root) as handles.
pub struct OpenedApproverKeys {
    pub summary: Value,
    pub message_private_key: SecretKey,
    pub signing_secret: SecretKey,
}

fn approver_signing_private_key(
    manifest: &Map<String, Value>,
    secret: &[u8],
) -> Result<Zeroizing<Vec<u8>>, JsError> {
    if secret.len() != 32 {
        return Err(fail("approver-wrap-invalid"));
    }
    if frozen_manifest(manifest) {
        return Ok(Zeroizing::new(secret.to_vec()));
    }
    vault_object::derive_approver_hybrid_signing_key(
        secret,
        &manifest["organizationId"],
        &manifest["keyVersion"],
    )
}

fn signing_secret_reproduces(manifest: &Map<String, Value>, secret: &[u8]) -> bool {
    let Ok(private_key) = approver_signing_private_key(manifest, secret) else {
        return false;
    };
    crate::signature_suite_api::derive_signing_public_key(
        &json!(approver_signing_suite(manifest)),
        &private_key,
    )
    .is_ok_and(|public_key| {
        text(manifest.get("signingPublicKey")) == Some(to_base64_url(&public_key).as_str())
    })
}

/// `openOwnApproverKeys`: opens the caller's two approver wraps and binds them to a manifest
/// whose public keys they must reproduce. `authority` holds `organizationId`, `memberId`,
/// `memberKeyVersion` and `memberKeySuiteId` from authenticated state.
pub fn open_own_approver_keys(
    manifest: &Value,
    wraps: &Value,
    authority: &Value,
    member_private_key: &[u8],
) -> Result<OpenedApproverKeys, JsError> {
    verify_approver_manifest(manifest, &authority["organizationId"])?;
    let map = manifest.as_object().ok_or_else(|| fail("invalid-field"))?;
    let member_suite = crate::js_value::to_js_string(authority.get("memberKeySuiteId"));
    let member_public =
        key_wrapper_api::derive_recipient_public_key(&member_suite, member_private_key).map_err(
            |code| JsError {
                kind: "KeyWrapperError",
                message: code.to_string(),
            },
        )?;
    let member_fingerprint = key_wrapper_api::compute_recipient_fingerprint(
        &member_suite,
        RECIPIENT_MEMBER as f64,
        &member_public,
    )
    .map(|fingerprint| to_base64_url(&fingerprint))
    .map_err(|code| JsError {
        kind: "KeyWrapperError",
        message: code.to_string(),
    })?;
    let signing_purpose = if frozen_manifest(map) {
        PURPOSE_APPROVER_SIGNING_PRIVATE
    } else {
        PURPOSE_APPROVER_HYBRID_SEED_ROOT
    };
    let wraps = wraps.as_array().map(Vec::as_slice).unwrap_or_default();
    let count = |purpose: u64| {
        wraps
            .iter()
            .filter(|wrap| is(wrap["descriptor"].get("purpose"), purpose as f64))
            .count()
    };
    if wraps.len() != 2
        || count(PURPOSE_APPROVER_MESSAGE_PRIVATE) != 1
        || count(signing_purpose) != 1
    {
        return Err(fail("approver-not-recipient"));
    }
    let mut message_private = None;
    let mut signing_secret = None;
    for wrap in wraps {
        let descriptor = &wrap["descriptor"];
        let wrapper_suite = text(descriptor.get("wrapperSuiteId")).unwrap_or(LEGACY_SUITE);
        let same = |field: &str, expected: Option<&Value>| {
            crate::js_value::strict_equal(descriptor.get(field), expected)
        };
        // `CANONICAL_U64.test(value)` and `BigInt(value)` coerce a non-string to text.
        let revision = crate::js_value::to_js_string(descriptor.get("resourceRevision"));
        let within_set = canonical_u64(&revision)
            && revision.parse::<u128>().ok()
                <= text(manifest.get("approverSetRevision"))
                    .and_then(|value| value.parse::<u128>().ok());
        if wrapper_suite != member_suite
            || !is(descriptor.get("scopeBitmap"), APPROVER_WRAP_SCOPE_BITMAP)
            || !same("organizationId", authority.get("organizationId"))
            || !same("memberId", authority.get("memberId"))
            || !is(descriptor.get("recipientKeyKind"), RECIPIENT_MEMBER as f64)
            || !same("recipientKeyVersion", authority.get("memberKeyVersion"))
            || text(descriptor.get("recipientFingerprint")) != Some(member_fingerprint.as_str())
            || !same("wrappedKeyVersion", manifest.get("keyVersion"))
            || !within_set
        {
            return Err(fail("approver-not-recipient"));
        }
        let wire = json!({
            "protocolVersion": 2, "wrapperSuiteId": member_suite, "purpose": descriptor["purpose"],
            "scope": { "organizationId": descriptor["organizationId"], "memberId": descriptor["memberId"] },
            "resourceRevision": descriptor["resourceRevision"], "wrappedKeyVersion": descriptor["wrappedKeyVersion"],
            "recipientKeyKind": descriptor["recipientKeyKind"], "recipientKeyVersion": descriptor["recipientKeyVersion"],
            "recipientFingerprint": descriptor["recipientFingerprint"],
        });
        // Every binding was compared with the authority and the manifest above.
        let opened = crate::vault_key_wrapping::open_for_recipient(
            &json!({ "descriptor": wire, "encodedSealedKeyPackage": wrap["encodedSealedKeyPackage"] }),
            &member_suite,
            member_private_key,
            &json!(RECIPIENT_MEMBER),
        )
        .map_err(|_| fail("approver-wrap-invalid"))?;
        if is(
            descriptor.get("purpose"),
            PURPOSE_APPROVER_MESSAGE_PRIVATE as f64,
        ) {
            message_private = Some(opened);
        } else {
            signing_secret = Some(opened);
        }
    }
    let (Some(message_private), Some(signing_secret)) = (message_private, signing_secret) else {
        return Err(fail("approver-not-recipient"));
    };
    let message_suite = manifest_message_suite(map).to_owned();
    let message_public =
        key_wrapper_api::derive_recipient_public_key(&message_suite, &message_private)
            .map_err(|_| fail("manifest-fingerprint-mismatch"))?;
    if text(map.get("messagePublicKey")) != Some(to_base64_url(&message_public).as_str())
        || !signing_secret_reproduces(map, &signing_secret)
    {
        return Err(fail("manifest-fingerprint-mismatch"));
    }
    Ok(OpenedApproverKeys {
        summary: json!({
            "keyVersion": manifest["keyVersion"],
            "manifest": manifest,
            "messagePublicKey": to_base64_url(&message_public),
            "messageKeyFingerprint": manifest["messageKeyFingerprint"],
            "messageKeySuiteId": message_suite,
        }),
        message_private_key: SecretKey::new(KeyKind::ApproverMessagePrivateKey, message_private)
            .map_err(|_| fail("approver-wrap-invalid"))?,
        signing_secret: SecretKey::new(KeyKind::SigningPrivateKey, signing_secret)
            .map_err(|_| fail("approver-wrap-invalid"))?,
    })
}

/// `computeApproverSetDigest`: `SHA-256("PLDNSUB1SET" || (memberId || u32be(version) ||
/// fingerprint)*)` over the approvers sorted by Member ID bytes.
pub fn compute_approver_set_digest(approvers: &Value) -> Result<String, JsError> {
    let mut rows = Vec::new();
    for approver in approvers.as_array().map(Vec::as_slice).unwrap_or_default() {
        let id = crate::account_kdf::canonical_uuid_bytes(
            text(approver.get("memberId")).unwrap_or_default(),
        )
        .map_err(|_| JsError {
            kind: "Error",
            message: "UUID must be canonical lowercase RFC 4122 text".into(),
        })?;
        rows.push((id, approver));
    }
    rows.sort_by_key(|row| row.0);
    let mut input = b"PLDNSUB1SET".to_vec();
    for (id, approver) in rows {
        let version = number(approver.get("memberKeyVersion"))
            .filter(|version| version.fract() == 0.0 && (0.0..=4_294_967_295.0).contains(version))
            .ok_or_else(|| JsError {
                kind: "Error",
                message: "u32 out of range".into(),
            })?;
        input.extend_from_slice(&id);
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        input.extend_from_slice(&(version as u32).to_be_bytes());
        input.extend_from_slice(&decode(
            approver.get("memberKeyFingerprint"),
            "invalid-field",
            Some(32),
        )?);
    }
    Ok(to_base64_url(&palladin_crypto_primitives::hash::sha256(
        &input,
    )))
}

/// The caller's current approver keys, required to add approvers (re-wrapped as they are) and to
/// rotate (the previous key signs the continuity).
pub struct CurrentApproverKeys<'a> {
    pub message_private_key: &'a [u8],
    pub message_key_suite_id: &'a str,
    pub signing_secret: &'a [u8],
}

fn wrapper_error(code: KeyWrapperCode) -> JsError {
    JsError {
        kind: "KeyWrapperError",
        message: code.to_string(),
    }
}

fn sign_approver_manifest(
    signer: &Value,
    private_key: &[u8],
    domain: &str,
    unsigned: &Value,
) -> Result<String, JsError> {
    crate::vault_signing_key::sign_vault_object(signer, private_key, &json!(domain), unsigned)
        .map_err(|_| fail("manifest-fingerprint-mismatch"))
}

fn seal_approver_wraps(
    recipients: &[&Value],
    message_private_key: &[u8],
    signing_secret: &[u8],
    organization_id: &Value,
    key_version: &Value,
    approver_set_revision: &Value,
) -> Result<Vec<Value>, JsError> {
    let mut wraps = Vec::new();
    for recipient in recipients {
        let suite = present_text(recipient.get("memberKeySuiteId"))
            .unwrap_or(LEGACY_SUITE)
            .to_owned();
        let public_key = decode(recipient.get("memberPublicKey"), "invalid-field", None)?;
        for (purpose, key) in [
            (PURPOSE_APPROVER_MESSAGE_PRIVATE, message_private_key),
            (PURPOSE_APPROVER_HYBRID_SEED_ROOT, signing_secret),
        ] {
            let wrapped = crate::vault_key_wrapping::wrap_key_for_recipient(
                key,
                &json!({ "keySuiteId": suite, "keyKind": RECIPIENT_MEMBER, "keyVersion": recipient["memberKeyVersion"] }),
                &public_key,
                &json!({
                    "purpose": purpose,
                    "scope": { "organizationId": organization_id, "memberId": recipient["memberId"] },
                    "resourceRevision": approver_set_revision,
                    "wrappedKeyVersion": key_version,
                }),
            )?;
            if wrapped["descriptor"].get("recipientFingerprint")
                != recipient.get("memberKeyFingerprint")
            {
                return Err(fail("approver-not-recipient"));
            }
            wraps.push(json!({
                "descriptor": {
                    "wrapperSuiteId": suite, "purpose": purpose, "scopeBitmap": APPROVER_WRAP_SCOPE_BITMAP,
                    "organizationId": organization_id, "memberId": recipient["memberId"],
                    "resourceRevision": approver_set_revision, "wrappedKeyVersion": key_version,
                    "recipientKeyKind": RECIPIENT_MEMBER, "recipientKeyVersion": recipient["memberKeyVersion"],
                    "recipientFingerprint": recipient["memberKeyFingerprint"],
                },
                "encodedSealedKeyPackage": wrapped["encodedSealedKeyPackage"],
            }));
        }
    }
    Ok(wraps)
}

/// `value ?? fallback` for text: absent, `undefined` and `null` fall back.
fn present_text(value: Option<&Value>) -> Option<&str> {
    crate::js_value::defined(value)
        .filter(|value| !value.is_null())
        .and_then(Value::as_str)
}

fn random_32() -> Result<Zeroizing<Vec<u8>>, JsError> {
    palladin_crypto_primitives::rng::array::<32>()
        .map(|bytes| Zeroizing::new(bytes.to_vec()))
        .map_err(|_| JsError {
            kind: "Error",
            message: "randomness unavailable".into(),
        })
}

/// `buildApproverKeySetChange`: the v3 manifest and wraps of one approver key-set change. New key
/// sets get a fresh X-Wing message key and a hybrid signing key derived from a fresh 32-byte
/// root; `addApprovers` re-wraps the published v3 keys; `rotate` is proven by the previous key in
/// its own suite. Generated private keys leave only as wraps. `input` holds `kind`,
/// `organizationId`, `memberId`, `memberKeySuiteId`, `challenge` and `currentManifest`.
pub fn build_approver_key_set_change(
    input: &Value,
    member_private_key: &[u8],
    current_keys: Option<&CurrentApproverKeys<'_>>,
) -> Result<Value, JsError> {
    let kind = input["kind"].as_str().unwrap_or_default();
    let organization_id = &input["organizationId"];
    let challenge = &input["challenge"];
    let member_suite = crate::js_value::to_js_string(input.get("memberKeySuiteId"));
    let member_public =
        key_wrapper_api::derive_recipient_public_key(&member_suite, member_private_key)
            .map_err(wrapper_error)?;
    let member_fingerprint = key_wrapper_api::compute_recipient_fingerprint(
        &member_suite,
        RECIPIENT_MEMBER as f64,
        &member_public,
    )
    .map(|fingerprint| to_base64_url(&fingerprint))
    .map_err(wrapper_error)?;
    let approvers = challenge["approvers"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    if !approvers.iter().any(|approver| {
        approver.get("memberId") == input.get("memberId")
            && approver["memberKeyFingerprint"].as_str() == Some(member_fingerprint.as_str())
    }) {
        return Err(fail("approver-not-recipient"));
    }
    let current = crate::js_value::defined(input.get("currentManifest"))
        .filter(|value| crate::js_value::truthy(Some(value)));
    if kind != "bootstrap" && current.is_none() {
        return Err(fail("missing-field"));
    }
    if matches!(kind, "addApprovers" | "rotate") && current_keys.is_none() {
        return Err(fail("missing-field"));
    }
    let empty = Map::new();
    let current_map = current.and_then(Value::as_object).unwrap_or(&empty);
    let reuse = kind == "addApprovers";
    if reuse && frozen_manifest(current_map) {
        return Err(fail("unsupported-version"));
    }
    let (message_suite, message_private, signing_secret) = match (reuse, current_keys) {
        (true, Some(keys)) => (
            keys.message_key_suite_id.to_owned(),
            Zeroizing::new(keys.message_private_key.to_vec()),
            Zeroizing::new(keys.signing_secret.to_vec()),
        ),
        _ => (ACTIVE_SUITE.to_owned(), random_32()?, random_32()?),
    };
    let current_version = current_map
        .get("keyVersion")
        .and_then(Value::as_f64)
        .unwrap_or(f64::NAN);
    let key_version = match kind {
        "bootstrap" => json!(1),
        _ if reuse => current_map
            .get("keyVersion")
            .cloned()
            .unwrap_or(Value::Null),
        _ => json!(current_version + 1.0),
    };
    let signing_private = vault_object::derive_approver_hybrid_signing_key(
        &signing_secret,
        organization_id,
        &key_version,
    )?;
    let signing_public =
        crate::signature_suite_api::derive_signing_public_key(&json!(HYBRID), &signing_private)
            .map_err(|code| JsError {
                kind: "SignatureSuiteError",
                message: code.code().into(),
            })?;
    let signer = approver_publication(HYBRID, &key_version, &json!(to_base64_url(&signing_public)));
    let message_public =
        key_wrapper_api::derive_recipient_public_key(&message_suite, &message_private)
            .map_err(wrapper_error)?;
    let manifest_revision = if kind == "bootstrap" {
        "1".to_owned()
    } else {
        let text = crate::js_value::to_js_string(current_map.get("manifestRevision"));
        crate::canonical_aad::js_bigint_from_string(&text)
            .map(|value| (value + 1).to_string())
            .ok_or_else(|| JsError {
                kind: "SyntaxError",
                message: format!("Cannot convert {text} to a BigInt"),
            })?
    };
    let message_fingerprint = key_wrapper_api::compute_recipient_fingerprint(
        &message_suite,
        RECIPIENT_APPROVER_MESSAGE as f64,
        &message_public,
    )
    .map_err(wrapper_error)?;
    let mut unsigned = json!({
        "schema": MANIFEST_SCHEMA_V3,
        "contractVersion": 1,
        "protocolVersion": 2,
        "organizationId": organization_id,
        "keyVersion": key_version,
        "manifestRevision": manifest_revision,
        "approverSetRevision": challenge["approverSetRevision"],
        "approverSetDigest": compute_approver_set_digest(&challenge["approvers"])?,
        "messagePublicKey": to_base64_url(&message_public),
        "messageKeyFingerprint": to_base64_url(&message_fingerprint),
        "messageKeySuiteId": message_suite,
        "signingKeySuiteId": HYBRID,
        "signingPublicKey": signer["publicKey"],
        "signingKeyFingerprint": publication_fingerprint(&signer)?,
        "signatureSuiteId": HYBRID,
        "issuedAt": challenge["issuedAt"],
    });
    if kind == "rotate" {
        unsigned["previousSigningKeyFingerprint"] = current_map
            .get("signingKeyFingerprint")
            .cloned()
            .unwrap_or(Value::Null);
        unsigned["previousSigningKeySuiteId"] = json!(approver_signing_suite(current_map));
    }
    let continuity = match (kind, current_keys) {
        ("rotate", Some(keys)) => {
            let previous = approver_signing_private_key(current_map, keys.signing_secret)?;
            Some(sign_approver_manifest(
                &manifest_publication(current_map),
                &previous,
                CONTINUITY_SIGNATURE_DOMAIN,
                &unsigned,
            )?)
        }
        _ => None,
    };
    let signature = sign_approver_manifest(
        &signer,
        &signing_private,
        MANIFEST_SIGNATURE_DOMAIN,
        &unsigned,
    )?;
    let mut manifest = unsigned;
    manifest["signature"] = json!(signature);
    if let Some(continuity) = continuity {
        manifest["continuitySignature"] = json!(continuity);
    }
    match (kind, current) {
        ("rotate" | "addApprovers", Some(current)) => {
            verify_approver_manifest_chain(
                &[current.clone(), manifest.clone()],
                organization_id,
                None,
            )?;
        }
        _ => verify_approver_manifest(&manifest, organization_id)?,
    }
    let recipients: Vec<&Value> = approvers
        .iter()
        .filter(|approver| !reuse || !crate::js_value::truthy(approver.get("hasWrap")))
        .collect();
    if recipients.is_empty() {
        return Err(fail("approver-not-recipient"));
    }
    let wraps = seal_approver_wraps(
        &recipients,
        &message_private,
        &signing_secret,
        organization_id,
        &key_version,
        &challenge["approverSetRevision"],
    )?;
    Ok(json!({ "manifest": manifest, "wraps": wraps }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn approver_accepts_any_address_only_in_payload_v4() {
        let payload = |schema: &str, url: Value| {
            json!({
                "schema": schema,
                "identity": { "entryType": 1, "submissionKind": 1 },
                "label": "Router",
                "content": { "username": "admin", "password": "synthetic", "url": url },
            })
        };
        for url in ["ftp://192.0.2.1", "vnc://host", "192.0.2.1:8291"] {
            assert!(assert_payload_shape(&payload(PAYLOAD_SCHEMA_V4, json!(url))).is_ok());
            for schema in [PAYLOAD_SCHEMA, PAYLOAD_SCHEMA_V2] {
                assert!(assert_payload_shape(&payload(schema, json!(url))).is_err());
            }
        }
        for url in [json!(42), json!("u".repeat(2049))] {
            assert!(assert_payload_shape(&payload(PAYLOAD_SCHEMA_V4, url)).is_err());
        }
    }
}
