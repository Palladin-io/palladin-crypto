//! Opening an Agent's encrypted access reason (Vault protocol 2, purpose 9) on a Member device:
//! scope binding, wrapper/envelope consistency, the Agent's signature (frozen Ed25519 or its
//! current hybrid key), then the Vault Agent Message key, the ReasonDEK and the payload.

use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::canonical_aad::{self, JsError};
use crate::encoding::{from_base64, from_base64_url, to_base64_url};
use crate::js_value::{defined, strict_equal};
use crate::key_wrapper_api::{self, RecipientPublication};
use crate::mcp_objects::McpDocument;
use crate::reason::MCP_CALL_METHOD;
use crate::signature_suite_api;
use crate::vault_entry::{
    assert_envelope_scope, derive_vault_subkey, descriptor_model, open_vault_envelope,
};
use crate::vault_plaintext::schema::mcp as schema;

const MAX_ENCODED_SUITE_PAYLOAD_BYTES: usize = 1024 * 1024;
const MAX_SEALED_KEY_PACKAGE_BYTES: usize = 1168;
const REASON_CONTEXT: &str = "PLDNV2SIG:ENCRYPTED-REASON:";
const ED25519: &str = "palladin-ed25519-v1";

fn error(message: impl Into<String>) -> JsError {
    JsError {
        kind: "Error",
        message: message.into(),
    }
}

fn encoding_error(error_value: crate::encoding::EncodingError) -> JsError {
    error_value.js_error()
}

/// The signed transcript; `signing_key` is `(suite id, key version)` of a hybrid signature.
#[must_use]
pub fn transcript(
    descriptor_bytes: &[u8],
    encoded_payload: &[u8],
    wrapper_suite_id: &str,
    encoded_wrapper: &[u8],
    signing_key: Option<(&str, u32)>,
) -> Vec<u8> {
    let mut output = REASON_CONTEXT.as_bytes().to_vec();
    output.extend_from_slice(&2_u16.to_be_bytes());
    if let Some((suite, version)) = signing_key {
        output.extend_from_slice(&u16::try_from(suite.len()).unwrap_or(u16::MAX).to_be_bytes());
        output.extend_from_slice(suite.as_bytes());
        output.extend_from_slice(&version.to_be_bytes());
    }
    output.extend_from_slice(descriptor_bytes);
    output.extend_from_slice(encoded_payload);
    output.extend_from_slice(
        &u16::try_from(wrapper_suite_id.len())
            .unwrap_or(u16::MAX)
            .to_be_bytes(),
    );
    output.extend_from_slice(wrapper_suite_id.as_bytes());
    output.extend_from_slice(encoded_wrapper);
    output
}

/// `verifyEncryptedReasonSignature`. `signing_key` is `{ signatureSuiteId, agentSigningKeyVersion }`
/// for a hybrid signature; absent means the frozen Ed25519 format.
pub fn verify_signature(
    descriptor_bytes: &[u8],
    encoded_suite_payload: &str,
    wrapper_suite_id: &str,
    encoded_sealed_key_package: &str,
    signature: &Value,
    agent_signing: &Value,
    signing_key: Option<&Value>,
) -> Result<(), JsError> {
    let payload = from_base64_url(encoded_suite_payload, Some(MAX_ENCODED_SUITE_PAYLOAD_BYTES))
        .map_err(encoding_error)?;
    let wrapper = from_base64_url(
        encoded_sealed_key_package,
        Some(MAX_SEALED_KEY_PACKAGE_BYTES),
    )
    .map_err(encoding_error)?;
    let current = defined(agent_signing.get("current"));
    if let Some(signing_key) = signing_key {
        let suite = signing_key.get("signatureSuiteId");
        let Some(current) = current.filter(|_| suite.and_then(Value::as_str) != Some(ED25519))
        else {
            return Err(error(
                "Encrypted reason names an unsupported Agent signing key",
            ));
        };
        if !strict_equal(suite, current.get("signatureSuiteId"))
            || !strict_equal(
                signing_key.get("agentSigningKeyVersion"),
                current.get("keyVersion"),
            )
            || !strict_equal(current.get("keyKind"), Some(&json!(2)))
        {
            return Err(error(
                "Encrypted reason was not signed by the Agent's current signing key",
            ));
        }
        let version = crate::js_value::safe_integer(&signing_key["agentSigningKeyVersion"])
            .and_then(|version| u32::try_from(version).ok())
            .ok_or_else(|| JsError {
                kind: "RangeError",
                message: "Offset is outside the bounds of the DataView".into(),
            })?;
        let suite_text = suite.and_then(Value::as_str).unwrap_or_default();
        let signed = transcript(
            descriptor_bytes,
            &payload,
            wrapper_suite_id,
            &wrapper,
            Some((suite_text, version)),
        );
        let fingerprint =
            signature_suite_api::signing_key_fingerprint(current).map_err(|code| JsError {
                kind: "SignatureSuiteError",
                message: code.code().into(),
            })?;
        let pinned = json!({
            "signatureSuiteId": current.get("signatureSuiteId"),
            "keyKind": current.get("keyKind"),
            "keyVersion": current.get("keyVersion"),
            "fingerprint": to_base64_url(&fingerprint),
        });
        let envelope = json!({ "signatureSuiteId": suite, "signature": signature });
        return signature_suite_api::verify_with_suite(
            &pinned,
            current,
            &envelope,
            &json!(REASON_CONTEXT),
            &signed,
        )
        .map_err(|code| JsError {
            kind: "SignatureSuiteError",
            message: code.code().into(),
        });
    }
    let frozen_accepted =
        current.is_none_or(|current| {
            current.get("signatureSuiteId").and_then(Value::as_str) == Some(ED25519)
        }) || crate::js_value::truthy(agent_signing.get("acceptFrozenAfterRotation"));
    if !frozen_accepted {
        return Err(error(
            "Encrypted reason uses the frozen Ed25519 format after the Agent rotated its signing key",
        ));
    }
    if !strict_equal(agent_signing.get("keyVersion"), Some(&json!(1))) {
        return Err(error("Unsupported Agent signing key version"));
    }
    let public_key_text = agent_signing
        .get("publicKey")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if public_key_text.encode_utf16().count() != 44 {
        return Err(error("Invalid Agent signing public key"));
    }
    let public_key = from_base64(public_key_text).map_err(encoding_error)?;
    let signature = from_base64_url(signature.as_str().unwrap_or_default(), Some(64))
        .map_err(encoding_error)?;
    let signed = transcript(descriptor_bytes, &payload, wrapper_suite_id, &wrapper, None);
    let fingerprint_matches = <&[u8; 32]>::try_from(public_key.as_slice()).is_ok_and(|key| {
        let fingerprint = crate::key_wrapper::compute_key_fingerprint(
            key,
            crate::key_wrapper::RecipientKeyKind::AgentSigning,
        );
        Some(to_base64_url(&fingerprint).as_str())
            == agent_signing.get("keyFingerprint").and_then(Value::as_str)
    });
    if public_key.len() != 32
        || signature.len() != 64
        || !fingerprint_matches
        || !palladin_crypto_primitives::ed25519::verify(&public_key, &signed, &signature)
    {
        return Err(error("Encrypted reason signature is invalid"));
    }
    Ok(())
}

fn context_without_revision(contract: &Value) -> Result<Value, JsError> {
    let mut model = descriptor_model(contract)?;
    if let Some(object) = model.as_object_mut() {
        object.remove("resourceRevision");
    }
    Ok(model)
}

/// The Vault Agent Message private key (Vault private-key envelope, purpose 3) under the Vault
/// key. Organization, Vault and key version come from the caller's authenticated state (the
/// reason wrapper's recipient version), never from the envelope being opened.
pub fn open_agent_message_private_key(
    private_envelope: &Value,
    vault_key: &[u8],
    organization_id: &Value,
    vault_id: &Value,
    key_version: &Value,
) -> Result<Zeroizing<Vec<u8>>, JsError> {
    let descriptor = private_envelope.get("descriptor").unwrap_or(&Value::Null);
    assert_envelope_scope(
        descriptor,
        &json!({ "purpose": 3, "organizationId": organization_id, "vaultId": vault_id }),
    )?;
    if !strict_equal(descriptor.get("keyVersion"), Some(key_version)) {
        return Err(error(
            "Matching Vault Agent Message private key is unavailable",
        ));
    }
    let wrapping_key = derive_vault_subkey(vault_key, &context_without_revision(descriptor)?)?;
    let wrapping =
        json!({ "wrappingVkVersion": descriptor.pointer("/binding/wrappingVaultKeyVersion") });
    open_vault_envelope(private_envelope, wrapping_key.as_slice(), Some(&wrapping))
}

/// `openEncryptedReason`: the reason text after every binding and the signature verify.
pub fn open(
    envelope: &Value,
    private_keys: &[Value],
    vault_key: &[u8],
    agent_signing: &Value,
    expected: &Value,
) -> Result<Zeroizing<String>, JsError> {
    let plaintext = open_plaintext(envelope, private_keys, vault_key, agent_signing, expected)?;
    let decoded: Value = std::str::from_utf8(&plaintext)
        .ok()
        .and_then(|text| serde_json::from_str(text).ok())
        .ok_or_else(invalid_plaintext)?;
    let reason = decoded
        .as_object()
        .filter(|object| object.len() == 1)
        .and_then(|object| object.get("reason"))
        .and_then(Value::as_str)
        .filter(|reason| !reason.is_empty() && reason.encode_utf16().count() <= 4096)
        .ok_or_else(invalid_plaintext)?;
    Ok(Zeroizing::new(reason.to_owned()))
}

/// The `{ reason, mcpScope }` of an MCP access request, with the checks of [`open`]. The
/// request must ask for exactly the `Call` method, in the Agent's hybrid signature format.
pub fn open_mcp_access(
    envelope: &Value,
    private_keys: &[Value],
    vault_key: &[u8],
    agent_signing: &Value,
    expected: &Value,
) -> Result<McpDocument, JsError> {
    if envelope.pointer("/descriptor/binding/requestedMethods") != Some(&json!(MCP_CALL_METHOD))
        || defined(envelope.get("signatureSuiteId")).is_none_or(Value::is_null)
    {
        return Err(error("Encrypted reason is not an MCP access request"));
    }
    let plaintext = open_plaintext(envelope, private_keys, vault_key, agent_signing, expected)?;
    parse_mcp_access(&plaintext)
}

/// What a writer can seal, so the reader enforces the same limit: 4096 bytes with the AEAD tag.
/// An ordinary reason keeps its own released limit.
const MAX_MCP_ACCESS_PLAINTEXT_BYTES: usize = 4080;

fn parse_mcp_access(plaintext: &[u8]) -> Result<McpDocument, JsError> {
    if plaintext.len() > MAX_MCP_ACCESS_PLAINTEXT_BYTES {
        return Err(invalid_plaintext());
    }
    McpDocument::parse(plaintext, schema::access_reason).map_err(|_| invalid_plaintext())
}

fn invalid_plaintext() -> JsError {
    error("Encrypted reason plaintext contract is invalid")
}

fn open_plaintext(
    envelope: &Value,
    private_keys: &[Value],
    vault_key: &[u8],
    agent_signing: &Value,
    expected: &Value,
) -> Result<Zeroizing<Vec<u8>>, JsError> {
    let descriptor = envelope.get("descriptor").unwrap_or(&Value::Null);
    let expect = |field: &str| {
        expected
            .get(field)
            .cloned()
            .unwrap_or(json!({ "__palladinUndefined": true }))
    };
    assert_envelope_scope(
        descriptor,
        &json!({
            "purpose": 9, "organizationId": expect("organizationId"), "vaultId": expect("vaultId"),
            "entryId": expect("entryId"), "grantOrRequestId": expect("grantId"), "agentId": expect("agentId"),
        }),
    )?;
    let wrapper = envelope
        .pointer("/wrappedReasonDek/descriptor")
        .unwrap_or(&Value::Null);
    let private_envelope = private_keys
        .iter()
        .find(|candidate| {
            strict_equal(candidate.pointer("/descriptor/purpose"), Some(&json!(3)))
                && strict_equal(
                    candidate.pointer("/descriptor/keyVersion"),
                    wrapper.get("recipientKeyVersion"),
                )
        })
        .ok_or_else(|| error("Matching Vault Agent Message private key is unavailable"))?;
    let private_descriptor = private_envelope.get("descriptor").unwrap_or(&Value::Null);
    assert_envelope_scope(
        private_descriptor,
        &json!({ "purpose": 3, "organizationId": expect("organizationId"), "vaultId": expect("vaultId") }),
    )?;
    let binding = descriptor.get("binding").unwrap_or(&Value::Null);
    let scope = wrapper.get("scope").unwrap_or(&Value::Null);
    let message_suite = expected.get("vaultAgentMessageKeySuiteId");
    let consistent = strict_equal(
        private_descriptor.get("memberKeyGeneration"),
        descriptor.get("memberKeyGeneration"),
    ) && strict_equal(scope.get("organizationId"), expected.get("organizationId"))
        && strict_equal(scope.get("vaultId"), expected.get("vaultId"))
        && strict_equal(scope.get("entryId"), expected.get("entryId"))
        && strict_equal(scope.get("grantOrRequestId"), expected.get("grantId"))
        && strict_equal(scope.get("agentId"), expected.get("agentId"))
        && strict_equal(wrapper.get("protocolVersion"), Some(&json!(2)))
        && strict_equal(wrapper.get("wrapperSuiteId"), message_suite)
        && strict_equal(binding.get("wrapperSuiteId"), message_suite)
        && strict_equal(wrapper.get("purpose"), Some(&json!(3)))
        && strict_equal(
            wrapper.get("resourceRevision"),
            descriptor.get("resourceRevision"),
        )
        && strict_equal(
            wrapper.get("wrappedKeyVersion"),
            descriptor.get("keyVersion"),
        )
        && strict_equal(
            wrapper.get("memberKeyGeneration"),
            descriptor.get("memberKeyGeneration"),
        )
        && strict_equal(wrapper.get("recipientKeyKind"), Some(&json!(4)))
        && strict_equal(
            wrapper.get("recipientKeyVersion"),
            binding.get("recipientKeyVersion"),
        )
        && strict_equal(
            wrapper.get("recipientFingerprint"),
            binding.get("recipientKeyFingerprint"),
        );
    if !consistent {
        return Err(error(
            "Reason wrapper does not match its encrypted reason envelope",
        ));
    }
    let fingerprint = from_base64_url(
        binding
            .get("recipientKeyFingerprint")
            .and_then(Value::as_str)
            .unwrap_or_default(),
        Some(32),
    )
    .map_err(encoding_error)?;
    let extension = json!({
        "wrapperSuiteId": binding.get("wrapperSuiteId"),
        "recipientKeyVersion": binding.get("recipientKeyVersion"),
        "recipientKeyFingerprint": { "__palladinBytes": crate::encoding::to_base64(&fingerprint) },
        "methods": binding.get("requestedMethods"),
    });
    let descriptor_bytes =
        canonical_aad::encode_envelope_aad(&descriptor_model(descriptor)?, Some(&extension))?;
    let expected_parent = palladin_crypto_primitives::hash::sha256(&descriptor_bytes);
    let supplied_parent = match defined(wrapper.get("parentDescriptorHash"))
        .filter(|value| crate::js_value::truthy(Some(value)))
    {
        Some(value) => {
            from_base64_url(value.as_str().unwrap_or_default(), Some(32)).map_err(encoding_error)?
        }
        None => Vec::new(),
    };
    if supplied_parent.as_slice() != expected_parent.as_slice() {
        return Err(error(
            "Reason wrapper parent descriptor hash does not match",
        ));
    }
    let suite = defined(envelope.get("signatureSuiteId"));
    let version = defined(envelope.get("agentSigningKeyVersion"));
    if suite.is_some() != version.is_some() {
        return Err(error("Encrypted reason signing key is incomplete"));
    }
    let signing_key =
        suite.map(|suite| json!({ "signatureSuiteId": suite, "agentSigningKeyVersion": version }));
    let suite_text = crate::js_value::to_js_string(message_suite);
    verify_signature(
        &descriptor_bytes,
        envelope
            .get("encodedSuitePayload")
            .and_then(Value::as_str)
            .unwrap_or_default(),
        &suite_text,
        envelope
            .pointer("/wrappedReasonDek/encodedSealedKeyPackage")
            .and_then(Value::as_str)
            .unwrap_or_default(),
        envelope.get("agentSignature").unwrap_or(&Value::Null),
        agent_signing,
        signing_key.as_ref(),
    )?;
    let message_private_key = open_agent_message_private_key(
        private_envelope,
        vault_key,
        &expect("organizationId"),
        &expect("vaultId"),
        wrapper.get("recipientKeyVersion").unwrap_or(&Value::Null),
    )?;
    let message_public_key =
        key_wrapper_api::derive_recipient_public_key(&suite_text, &message_private_key).map_err(
            |code| JsError {
                kind: "KeyWrapperError",
                message: code.to_string(),
            },
        )?;
    let mut bound_wrapper = wrapper.clone();
    bound_wrapper["scope"] = json!({
        "organizationId": expect("organizationId"), "vaultId": expect("vaultId"), "entryId": expect("entryId"),
        "grantOrRequestId": expect("grantId"), "agentId": expect("agentId"),
    });
    strip_undefined(&mut bound_wrapper["scope"]);
    let recipient = RecipientPublication {
        key_suite_id: message_suite.cloned().unwrap_or(Value::Null),
        key_kind: json!(4),
        key_version: wrapper
            .get("recipientKeyVersion")
            .cloned()
            .unwrap_or(Value::Null),
        public_key: Some(message_public_key),
        private_key: Some(message_private_key),
    };
    let reason_dek = key_wrapper_api::open_key(
        &bound_wrapper,
        envelope
            .pointer("/wrappedReasonDek/encodedSealedKeyPackage")
            .unwrap_or(&Value::Null),
        Some(&recipient),
    )
    .map_err(|code| JsError {
        kind: "KeyWrapperError",
        message: code.to_string(),
    })?;
    // The ReasonDEK is root key material; the payload key binds the full descriptor scope.
    let mut payload_context = json!({
        "protocolVersion": descriptor.get("protocolVersion"), "cryptoSuiteId": crate::VAULT_XCHACHA_V1,
        "purpose": descriptor.get("purpose"), "organizationId": expect("organizationId"), "vaultId": expect("vaultId"),
        "entryId": expect("entryId"), "grantOrRequestId": expect("grantId"), "agentId": expect("agentId"),
        "keyVersion": descriptor.get("keyVersion"),
    });
    if let Some(generation) =
        defined(descriptor.get("memberKeyGeneration")).filter(|value| !value.is_null())
    {
        payload_context["memberKeyGeneration"] = generation.clone();
    }
    let payload_key = derive_vault_subkey(reason_dek.as_slice(), &payload_context)?;
    let plaintext = open_vault_envelope(envelope, payload_key.as_slice(), Some(&extension))?;
    if plaintext.is_empty() || plaintext.len() > 4096 {
        return Err(invalid_plaintext());
    }
    Ok(plaintext)
}

fn strip_undefined(value: &mut Value) {
    if let Some(object) = value.as_object_mut() {
        object.retain(|_, item| defined(Some(item)).is_some());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_mcp_access_reason_is_read_up_to_the_limit_of_its_writer() {
        let document = |bytes: usize| {
            let text =
                |reason: &str| format!(r#"{{"mcpScope":{{"kind":"all"}},"reason":"{reason}"}}"#);
            text(&"x".repeat(bytes - text("").len()))
        };
        assert!(parse_mcp_access(document(4080).as_bytes()).is_ok());
        assert!(parse_mcp_access(document(4081).as_bytes()).is_err());
    }

    #[test]
    fn hybrid_transcript_carries_the_signing_key_before_the_descriptor() {
        let frozen = transcript(b"D", b"P", "S", b"W", None);
        assert_eq!(
            frozen,
            [REASON_CONTEXT.as_bytes(), &[0, 2], b"DP", &[0, 1], b"SW"].concat()
        );
        let hybrid = transcript(b"D", b"P", "S", b"W", Some(("H", 3)));
        assert_eq!(
            hybrid,
            [
                REASON_CONTEXT.as_bytes(),
                &[0, 2, 0, 1],
                b"H",
                &[0, 0, 0, 3],
                b"DP",
                &[0, 1],
                b"SW"
            ]
            .concat()
        );
    }

    #[test]
    fn rejects_an_unknown_scope_before_any_key_material() {
        let envelope = json!({ "descriptor": { "purpose": 9 } });
        let result = open(
            &envelope,
            &[],
            &[0; 32],
            &json!({}),
            &json!({ "organizationId": "x" }),
        );
        assert!(result.is_err());
    }
}
