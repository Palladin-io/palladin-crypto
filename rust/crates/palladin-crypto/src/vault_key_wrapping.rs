//! Vault-level key wrapping as the web client builds it (`key-wrapper.ts` and
//! `vault-v2-rotation.ts`): a key sealed to a recipient's authenticated publication, the signed
//! AgentWrappedVaultKey, and the Agent Discovery material (wrapped VDK and hybrid VaultManifest).

use serde_json::{Map, Value, json};

use crate::canonical_aad::JsError;
use crate::encoding::{from_base64, to_base64_url};
use crate::key_wrapper_api::{self, KeyWrapperCode, RecipientPublication};
use crate::vault_signing_key::{self, HYBRID_SUITE};

pub const AGENT_WRAPPED_VAULT_KEY_SIGNATURE_DOMAIN: &str = "PLDNV2SIG:AGENT-WRAPPED-VAULT-KEY:";
pub const VAULT_MANIFEST_SIGNATURE_DOMAIN: &str = "PLDNV2SIG:VAULT-MANIFEST:";
const KEY_WRAPPER_PROTOCOL_VERSION: u64 = 2;
const PURPOSE_AGENT_VAULT_DISCOVERY_KEY: u64 = 2;
const PURPOSE_AGENT_VAULT_KEY: u64 = 5;
const RECIPIENT_AGENT_ENCRYPTION: u64 = 1;
const RECIPIENT_VAULT_AGENT_MESSAGE: u64 = 4;
const AGENT_SIGNING_KEY_KIND: f64 = 2.0;
const LEGACY_WRAPPER_SUITE: &str = "palladin-x25519-sealed-box-v1";

fn error(kind: &'static str, message: impl Into<String>) -> JsError {
    JsError {
        kind,
        message: message.into(),
    }
}

fn wrapper_error(code: KeyWrapperCode) -> JsError {
    error("KeyWrapperError", code.to_string())
}

fn mismatch() -> JsError {
    error(
        "VaultSigningKeyMismatchError",
        "Vault signing key does not match its publication",
    )
}

/// Present and not `null`, as `value != null` in JavaScript.
fn present(value: Option<&Value>) -> Option<&Value> {
    crate::js_value::defined(value).filter(|value| !value.is_null())
}

/// `recipientFingerprint`: the suite fingerprint of a recipient publication, base64url.
pub fn recipient_fingerprint(recipient: &Value, public_key: &[u8]) -> Result<String, JsError> {
    let suite = crate::js_value::to_js_string(recipient.get("keySuiteId"));
    let kind = crate::js_value::number(&recipient["keyKind"]).unwrap_or(f64::NAN);
    key_wrapper_api::compute_recipient_fingerprint(&suite, kind, public_key)
        .map(|fingerprint| to_base64_url(&fingerprint))
        .map_err(wrapper_error)
}

/// `wrapKeyForRecipient`: seals `key` with the suite of the recipient's publication; an inactive
/// suite fails with `key-migration-pending`. Absent scope and optional fields are omitted.
pub fn wrap_key_for_recipient(
    key: &[u8],
    recipient: &Value,
    public_key: &[u8],
    binding: &Value,
) -> Result<Value, JsError> {
    let wrapper_suite = key_wrapper_api::sealing_suite_for_recipient_key(&recipient["keySuiteId"])
        .map_err(wrapper_error)?;
    let scope: Map<String, Value> = binding
        .get("scope")
        .and_then(Value::as_object)
        .map(|scope| {
            scope
                .iter()
                .filter(|(_, id)| present(Some(id)).is_some())
                .map(|(field, id)| (field.clone(), id.clone()))
                .collect()
        })
        .unwrap_or_default();
    let mut descriptor = json!({
        "protocolVersion": KEY_WRAPPER_PROTOCOL_VERSION,
        "wrapperSuiteId": wrapper_suite,
        "purpose": binding.get("purpose"),
        "scope": scope,
        "resourceRevision": binding.get("resourceRevision"),
        "wrappedKeyVersion": binding.get("wrappedKeyVersion"),
        "recipientKeyKind": recipient.get("keyKind"),
        "recipientKeyVersion": recipient.get("keyVersion"),
        "recipientFingerprint": recipient_fingerprint(recipient, public_key)?,
    });
    for field in ["memberKeyGeneration", "parentDescriptorHash"] {
        if let Some(value) = present(binding.get(field)) {
            descriptor[field] = value.clone();
        }
    }
    let publication = RecipientPublication {
        key_suite_id: recipient["keySuiteId"].clone(),
        key_kind: recipient["keyKind"].clone(),
        key_version: recipient["keyVersion"].clone(),
        public_key: Some(public_key.to_vec()),
        private_key: None,
    };
    let package =
        key_wrapper_api::seal_key(&descriptor, key, Some(&publication)).map_err(wrapper_error)?;
    Ok(json!({ "descriptor": descriptor, "encodedSealedKeyPackage": package }))
}

/// `unwrapKeyForRecipient`: opens a package addressed to this client's own key, bound to the
/// public key recomputed from `private_key`. `expected` comes from the caller's authenticated
/// state, never from the wrapper: `purpose`, the exact `scope`, `recipientKeyVersion` and
/// `resourceRevision` are required; `wrappedKeyVersion`, `memberKeyGeneration` and
/// `parentDescriptorHash` are compared when given. Any difference fails with
/// `recipient-mismatch` before the package is opened.
pub fn unwrap_key_for_recipient(
    wrapped: &Value,
    key_suite_id: &str,
    private_key: &[u8],
    key_kind: &Value,
    expected: &Value,
) -> Result<zeroize::Zeroizing<Vec<u8>>, JsError> {
    assert_expected_binding(&wrapped["descriptor"], expected)?;
    open_for_recipient(wrapped, key_suite_id, private_key, key_kind)
}

const REQUIRED_BINDINGS: [&str; 4] = [
    "purpose",
    "scope",
    "recipientKeyVersion",
    "resourceRevision",
];
const OPTIONAL_BINDINGS: [&str; 3] = [
    "wrappedKeyVersion",
    "memberKeyGeneration",
    "parentDescriptorHash",
];

fn assert_expected_binding(descriptor: &Value, expected: &Value) -> Result<(), JsError> {
    let malformed = || {
        error(
            "TypeError",
            "unwrapKeyForRecipient requires the expected binding",
        )
    };
    let expected = expected.as_object().ok_or_else(malformed)?;
    if !expected
        .get("scope")
        .and_then(Value::as_object)
        .is_some_and(|scope| !scope.is_empty())
    {
        return Err(malformed());
    }
    // Absent and null scope fields are the same, as the wrapper omits them on the wire.
    let scope_of = |value: Option<&Value>| -> Map<String, Value> {
        value
            .and_then(Value::as_object)
            .map(|scope| {
                scope
                    .iter()
                    .filter(|(_, id)| present(Some(id)).is_some())
                    .map(|(field, id)| (field.clone(), id.clone()))
                    .collect()
            })
            .unwrap_or_default()
    };
    let same = |field: &str| match (present(descriptor.get(field)), present(expected.get(field))) {
        _ if field == "scope" => scope_of(descriptor.get(field)) == scope_of(expected.get(field)),
        (Some(actual), Some(wanted)) => match (actual.as_f64(), wanted.as_f64()) {
            (Some(actual), Some(wanted)) => actual == wanted,
            _ => actual == wanted,
        },
        (None, None) => true,
        _ => false,
    };
    for field in REQUIRED_BINDINGS {
        if present(expected.get(field)).is_none() {
            return Err(malformed());
        }
        if !same(field) {
            return Err(wrapper_error(KeyWrapperCode::RecipientMismatch));
        }
    }
    for field in OPTIONAL_BINDINGS {
        if present(expected.get(field)).is_some() && !same(field) {
            return Err(wrapper_error(KeyWrapperCode::RecipientMismatch));
        }
    }
    Ok(())
}

/// Opens a package addressed to this client's own key; callers have already compared the
/// descriptor with their own authority.
pub(crate) fn open_for_recipient(
    wrapped: &Value,
    key_suite_id: &str,
    private_key: &[u8],
    key_kind: &Value,
) -> Result<zeroize::Zeroizing<Vec<u8>>, JsError> {
    let public_key = key_wrapper_api::derive_recipient_public_key(key_suite_id, private_key)
        .map_err(wrapper_error)?;
    let descriptor = &wrapped["descriptor"];
    let publication = RecipientPublication {
        key_suite_id: json!(key_suite_id),
        key_kind: key_kind.clone(),
        key_version: descriptor["recipientKeyVersion"].clone(),
        public_key: Some(public_key),
        private_key: Some(zeroize::Zeroizing::new(private_key.to_vec())),
    };
    key_wrapper_api::open_key(
        descriptor,
        &wrapped["encodedSealedKeyPackage"],
        Some(&publication),
    )
    .map(|key| zeroize::Zeroizing::new(key.to_vec()))
    .map_err(wrapper_error)
}

fn publication_fingerprint(publication: &Value) -> Result<String, JsError> {
    crate::signature_suite_api::signing_key_fingerprint(publication)
        .map(|fingerprint| to_base64_url(&fingerprint))
        .map_err(|code| error("SignatureSuiteError", code.code()))
}

/// `signAgentWrappedVaultKey`: the successor ProducerSignature; the frozen Ed25519 format is
/// never produced.
pub fn sign_agent_wrapped_vault_key(
    wrapped_vault_key: &Value,
    signing_publication: &Value,
    signing_key: &[u8],
) -> Result<Value, JsError> {
    if signing_publication["signatureSuiteId"].as_str() != Some(HYBRID_SUITE) {
        return Err(mismatch());
    }
    let mut object = json!({
        "signatureSuiteId": signing_publication["signatureSuiteId"],
        "vaultSigningKeyFingerprint": publication_fingerprint(signing_publication)?,
        "vaultSigningKeyVersion": signing_publication["keyVersion"],
        "wrappedVaultKey": wrapped_vault_key,
    });
    let signature = vault_signing_key::sign_vault_object(
        signing_publication,
        signing_key,
        &json!(AGENT_WRAPPED_VAULT_KEY_SIGNATURE_DOMAIN),
        &object,
    )?;
    object["producerSignature"] = json!(signature);
    Ok(object)
}

/// `buildAgentWrappedVaultKey`: the Vault key sealed to the Agent's encryption key for one
/// grant and access epoch, then signed with the Vault's hybrid signing key.
pub fn build_agent_wrapped_vault_key(
    input: &Value,
    vault_key: &[u8],
    signing_publication: &Value,
    signing_key: &[u8],
) -> Result<Value, JsError> {
    let public_key = from_base64(input["agentPublicKey"].as_str().unwrap_or_default())
        .map_err(|error_value| error_value.js_error())?;
    let recipient = json!({
        "keySuiteId": input["agentKeySuiteId"], "keyKind": RECIPIENT_AGENT_ENCRYPTION,
        "keyVersion": input["recipientAgentKeyVersion"],
    });
    let binding = json!({
        "purpose": PURPOSE_AGENT_VAULT_KEY,
        "scope": {
            "organizationId": input["organizationId"], "vaultId": input["vaultId"],
            "grantOrRequestId": input["grantId"], "agentId": input["agentId"],
        },
        "resourceRevision": crate::js_value::to_js_string(input.get("agentAccessEpoch")),
        "wrappedKeyVersion": input["vaultKeyVersion"],
    });
    let wrapped = wrap_key_for_recipient(vault_key, &recipient, &public_key, &binding)?;
    sign_agent_wrapped_vault_key(&wrapped, signing_publication, signing_key)
}

/// client-signing-keys v1 `frozenCanonicalization`: the frozen Ed25519 transcript writes absent
/// wrapper fields as JSON null.
fn frozen_agent_wrapped_vault_key_transcript(unsigned: &Value) -> Value {
    let mut frozen = unsigned.clone();
    let descriptor = &mut frozen["wrappedVaultKey"]["descriptor"];
    for field in ["memberKeyGeneration", "parentDescriptorHash"] {
        if present(descriptor.get(field)).is_none() {
            descriptor[field] = Value::Null;
        }
    }
    for field in ["agentId", "entryId", "grantOrRequestId", "memberId"] {
        if present(descriptor["scope"].get(field)).is_none() {
            descriptor["scope"][field] = Value::Null;
        }
    }
    frozen
}

/// `verifyAgentWrappedVaultKey` against the Vault's authenticated signing key publication.
pub fn verify_agent_wrapped_vault_key(publication: &Value, wrapper: &Value) -> Result<(), JsError> {
    let mut unsigned = wrapper.clone();
    if let Some(fields) = unsigned.as_object_mut() {
        fields.remove("producerSignature");
    }
    vault_signing_key::verify_producer_signature(
        publication,
        &json!(AGENT_WRAPPED_VAULT_KEY_SIGNATURE_DOMAIN),
        wrapper,
        Some(&frozen_agent_wrapped_vault_key_transcript(&unsigned)),
    )
}

/// `agentWrappedVdkDigest`: `SHA-256("PLDNV2DG:AGENT-WRAPPED-VDK:" || u16be(2) || package)`.
pub fn agent_wrapped_vdk_digest(wrapped_vdk: &Value) -> Result<String, JsError> {
    let package = crate::vault_v2_protocol::decode_base64_url_js(
        wrapped_vdk.get("encodedSealedKeyPackage"),
        Some(4096),
    )?;
    let mut input = b"PLDNV2DG:AGENT-WRAPPED-VDK:".to_vec();
    input.extend_from_slice(&2_u16.to_be_bytes());
    input.extend_from_slice(&package);
    Ok(to_base64_url(&palladin_crypto_primitives::hash::sha256(
        &input,
    )))
}

/// `Date.prototype.toISOString()` without a zero fraction, as the web's `canonicalInstant`.
pub fn canonical_instant(now_ms: f64) -> Result<String, JsError> {
    #[allow(clippy::cast_possible_truncation)]
    let nanos = (now_ms as i128) * 1_000_000;
    let instant = time::OffsetDateTime::from_unix_timestamp_nanos(nanos)
        .map_err(|_| error("RangeError", "Invalid time value"))?;
    let millis = instant.millisecond();
    let base = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        instant.year(),
        u8::from(instant.month()),
        instant.day(),
        instant.hour(),
        instant.minute(),
        instant.second()
    );
    Ok(if millis == 0 {
        format!("{base}Z")
    } else {
        format!("{base}.{}Z", format!("{millis:03}").trim_end_matches('0'))
    })
}

/// The Agent Discovery keys: the Vault Agent Message private key and suite, and the Vault's
/// hybrid signing key.
pub struct DiscoveryKeys<'a> {
    pub agent_message_private_key: &'a [u8],
    pub agent_message_key_suite_id: &'a str,
    pub signing_publication: &'a Value,
    pub signing_key: &'a [u8],
}

fn require_discovery_signers(agent: &Value, keys: &DiscoveryKeys<'_>) -> Result<(), JsError> {
    if keys.signing_publication["signatureSuiteId"].as_str() != Some(HYBRID_SUITE) {
        return Err(mismatch());
    }
    let signing = present(agent.get("agentSigningKey"));
    if signing.is_none_or(|key| key["keyKind"].as_f64() != Some(AGENT_SIGNING_KEY_KIND)) {
        return Err(error(
            "AgentSigningKeyUnavailableError",
            "Agent signing key publication is unavailable",
        ));
    }
    Ok(())
}

fn sign_hybrid_discovery(
    agent: &Value,
    scope: &Value,
    versions: &Value,
    keys: &DiscoveryKeys<'_>,
    wrapped_vdk: &Value,
    manifest_revision: &str,
    now_ms: f64,
) -> Result<Value, JsError> {
    require_discovery_signers(agent, keys)?;
    let agent_signing = &agent["agentSigningKey"];
    let publication = keys.signing_publication;
    let message_public = key_wrapper_api::derive_recipient_public_key(
        keys.agent_message_key_suite_id,
        keys.agent_message_private_key,
    )
    .map_err(wrapper_error)?;
    let message_recipient = json!({
        "keySuiteId": keys.agent_message_key_suite_id, "keyKind": RECIPIENT_VAULT_AGENT_MESSAGE,
    });
    let mut unsigned = json!({
        "protocolVersion": crate::vault_v2::PROTOCOL_VERSION,
        "cryptoSuiteId": "palladin-vault-xchacha-v1",
        "wrapperSuiteId": wrapped_vdk["descriptor"]["wrapperSuiteId"],
        "signatureSuiteId": publication["signatureSuiteId"],
        "organizationId": scope["organizationId"],
        "vaultId": scope["vaultId"],
        "agentId": agent["agentId"],
        "agentX25519Fingerprint": wrapped_vdk["descriptor"]["recipientFingerprint"],
        "agentSigningKeySuiteId": agent_signing["signatureSuiteId"],
        "agentSigningKeyVersion": agent_signing["keyVersion"],
        "agentSigningKeyFingerprint": publication_fingerprint(agent_signing)?,
        "vaultSigningPublicKey": publication["publicKey"],
        "vaultSigningKeyFingerprint": publication_fingerprint(publication)?,
        "manifestSigningKeyVersion": publication["keyVersion"],
        "vaultAgentMessagePublicKey": to_base64_url(&message_public),
        "vaultAgentMessageKeyFingerprint": recipient_fingerprint(&message_recipient, &message_public)?,
        "agentMessageKeyVersion": versions["agentMessageKeyVersion"],
        "vdkVersion": versions["vdkVersion"],
        "agentWrappedVdkDigest": agent_wrapped_vdk_digest(wrapped_vdk)?,
        "manifestRevision": manifest_revision,
        "issuedAt": canonical_instant(now_ms)?,
        "minimumAgentRuntimeProtocol": 2,
    });
    if keys.agent_message_key_suite_id != LEGACY_WRAPPER_SUITE {
        unsigned["vaultAgentMessageKeySuiteId"] = json!(keys.agent_message_key_suite_id);
    }
    let signature = vault_signing_key::sign_vault_object(
        publication,
        keys.signing_key,
        &json!(VAULT_MANIFEST_SIGNATURE_DOMAIN),
        &unsigned,
    )?;
    let envelope = json!({
        "protocolVersion": 2, "organizationId": scope["organizationId"], "vaultId": scope["vaultId"],
        "agentId": agent["agentId"], "vdkVersion": versions["vdkVersion"], "wrappedVdk": wrapped_vdk,
        "manifestRevision": manifest_revision, "manifestSignature": signature,
    });
    unsigned["signature"] = json!(signature);
    Ok(json!({ "agentId": agent["agentId"], "envelope": envelope, "manifest": unsigned }))
}

fn next_revision(revision: Option<&Value>) -> Result<String, JsError> {
    let text = crate::js_value::to_js_string(revision);
    crate::canonical_aad::js_bigint_from_string(&text)
        .map(|value| (value + 1).to_string())
        .ok_or_else(|| error("SyntaxError", format!("Cannot convert {text} to a BigInt")))
}

/// `createAgentDiscoveryMaterial`: the VDK sealed with the suite of the Agent's published
/// encryption key and the hybrid VaultManifest naming the Agent's current signing key.
pub fn create_agent_discovery_material(
    agent: &Value,
    scope: &Value,
    versions: &Value,
    vdk: &[u8],
    keys: &DiscoveryKeys<'_>,
    now_ms: f64,
) -> Result<Value, JsError> {
    require_discovery_signers(agent, keys)?;
    let public_key = from_base64(agent["encryptionPublicKey"].as_str().unwrap_or_default())
        .map_err(|error_value| error_value.js_error())?;
    let recipient = json!({
        "keySuiteId": agent["encryptionKeySuiteId"], "keyKind": RECIPIENT_AGENT_ENCRYPTION,
        "keyVersion": agent["recipientKeyVersion"],
    });
    let binding = json!({
        "purpose": PURPOSE_AGENT_VAULT_DISCOVERY_KEY,
        "scope": { "organizationId": scope["organizationId"], "vaultId": scope["vaultId"], "agentId": agent["agentId"] },
        "resourceRevision": crate::js_value::to_js_string(versions.get("vdkVersion")),
        "wrappedKeyVersion": versions["vdkVersion"],
    });
    let wrapped_vdk = wrap_key_for_recipient(vdk, &recipient, &public_key, &binding)?;
    let manifest_revision = match present(agent.get("manifestRevision")) {
        Some(revision) => next_revision(Some(revision))?,
        None => "1".to_owned(),
    };
    sign_hybrid_discovery(
        agent,
        scope,
        versions,
        keys,
        &wrapped_vdk,
        &manifest_revision,
        now_ms,
    )
}

/// `resignAgentDiscoveryMaterial`: keeps the stored wrapped VDK byte for byte and signs the next
/// manifest with the new key, only if the stored manifest verifies with the current key and
/// binds exactly this wrapper, scope, VDK version and the Agent's current recipient key.
#[allow(clippy::too_many_arguments)]
pub fn resign_agent_discovery_material(
    agent: &Value,
    scope: &Value,
    versions: &Value,
    keys: &DiscoveryKeys<'_>,
    stored_envelope: &Value,
    stored_manifest: &Value,
    current_signer: &Value,
    now_ms: f64,
) -> Result<Value, JsError> {
    let refused = |message: &str| error("DiscoveryResignRefusedError", message);
    let descriptor = &stored_envelope["wrappedVdk"]["descriptor"];
    let public_key = from_base64(agent["encryptionPublicKey"].as_str().unwrap_or_default())
        .map_err(|error_value| error_value.js_error())?;
    let expected_recipient = recipient_fingerprint(
        &json!({ "keySuiteId": agent["encryptionKeySuiteId"], "keyKind": RECIPIENT_AGENT_ENCRYPTION }),
        &public_key,
    )?;
    let same =
        |left: Option<&Value>, right: Option<&Value>| crate::js_value::strict_equal(left, right);
    let descriptor_scope = &descriptor["scope"];
    let wrapper_matches = same(
        stored_envelope.get("organizationId"),
        scope.get("organizationId"),
    ) && same(stored_envelope.get("vaultId"), scope.get("vaultId"))
        && same(stored_envelope.get("agentId"), agent.get("agentId"))
        && same(
            stored_envelope.get("vdkVersion"),
            versions.get("vdkVersion"),
        )
        && same(
            descriptor.get("purpose"),
            Some(&json!(PURPOSE_AGENT_VAULT_DISCOVERY_KEY)),
        )
        && same(
            descriptor_scope.get("organizationId"),
            scope.get("organizationId"),
        )
        && same(descriptor_scope.get("vaultId"), scope.get("vaultId"))
        && same(descriptor_scope.get("agentId"), agent.get("agentId"))
        && same(
            descriptor.get("wrappedKeyVersion"),
            versions.get("vdkVersion"),
        )
        && same(
            descriptor.get("recipientKeyKind"),
            Some(&json!(RECIPIENT_AGENT_ENCRYPTION)),
        )
        && same(
            descriptor.get("recipientKeyVersion"),
            agent.get("recipientKeyVersion"),
        )
        && same(
            descriptor.get("recipientFingerprint"),
            Some(&json!(expected_recipient)),
        );
    if !wrapper_matches {
        return Err(refused(
            "Stored Discovery wrapper does not match its Agent and Vault",
        ));
    }
    let mut unsigned = stored_manifest.clone();
    let signature = unsigned
        .as_object_mut()
        .and_then(|fields| fields.remove("signature"));
    let manifest_binds = signature.as_ref().is_some_and(Value::is_string)
        && same(signature.as_ref(), stored_envelope.get("manifestSignature"))
        && same(
            stored_manifest.get("organizationId"),
            scope.get("organizationId"),
        )
        && same(stored_manifest.get("vaultId"), scope.get("vaultId"))
        && same(stored_manifest.get("agentId"), agent.get("agentId"))
        && same(
            stored_manifest.get("vdkVersion"),
            versions.get("vdkVersion"),
        )
        && same(
            stored_manifest.get("manifestRevision"),
            stored_envelope.get("manifestRevision"),
        )
        && same(
            stored_manifest.get("agentX25519Fingerprint"),
            descriptor.get("recipientFingerprint"),
        )
        && same(
            stored_manifest.get("agentWrappedVdkDigest"),
            Some(&json!(agent_wrapped_vdk_digest(
                &stored_envelope["wrappedVdk"]
            )?)),
        );
    if !manifest_binds {
        return Err(refused(
            "Stored Discovery manifest does not bind its wrapped VDK",
        ));
    }
    let verified = (|| -> Result<(), JsError> {
        let fingerprint = publication_fingerprint(current_signer)?;
        let pinned = json!({
            "signatureSuiteId": current_signer["signatureSuiteId"], "keyKind": current_signer["keyKind"],
            "keyVersion": current_signer["keyVersion"], "fingerprint": fingerprint,
        });
        let message = crate::vault_object::signature_input(
            &json!(VAULT_MANIFEST_SIGNATURE_DOMAIN),
            &unsigned,
        )?;
        let envelope = json!({
            "signatureSuiteId": crate::js_value::to_js_string(stored_manifest.get("signatureSuiteId")),
            "signature": signature,
        });
        crate::signature_suite_api::verify_with_suite(
            &pinned,
            current_signer,
            &envelope,
            &json!(VAULT_MANIFEST_SIGNATURE_DOMAIN),
            &message,
        )
        .map_err(|code| error("SignatureSuiteError", code.code()))
    })();
    if verified.is_err() {
        return Err(refused(
            "Stored Discovery manifest is not signed by the current Vault key",
        ));
    }
    let manifest_revision = next_revision(stored_envelope.get("manifestRevision"))?;
    sign_hybrid_discovery(
        agent,
        scope,
        versions,
        keys,
        &stored_envelope["wrappedVdk"],
        &manifest_revision,
        now_ms,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member_wrap() -> (Value, [u8; 32], Value) {
        let seed = [7u8; 32];
        let suite = "palladin-xwing-v1";
        let public_key = key_wrapper_api::derive_recipient_public_key(suite, &seed).unwrap();
        let recipient = json!({ "keySuiteId": suite, "keyKind": 5, "keyVersion": 3 });
        let binding = json!({
            "purpose": 1,
            "scope": { "organizationId": "11111111-1111-4111-8111-111111111111",
                "vaultId": "22222222-2222-4222-8222-222222222222",
                "memberId": "33333333-3333-4333-8333-333333333333" },
            "resourceRevision": "4", "wrappedKeyVersion": 2, "memberKeyGeneration": 1,
        });
        let wrapped =
            wrap_key_for_recipient(&[9u8; 32], &recipient, &public_key, &binding).unwrap();
        let expected = json!({
            "purpose": 1, "scope": binding["scope"], "recipientKeyVersion": 3,
            "resourceRevision": "4", "wrappedKeyVersion": 2,
        });
        (wrapped, seed, expected)
    }

    #[test]
    fn unwrap_requires_the_expected_binding_from_the_caller() {
        let (wrapped, seed, expected) = member_wrap();
        let unwrap = |expected: &Value| {
            unwrap_key_for_recipient(&wrapped, "palladin-xwing-v1", &seed, &json!(5), expected)
                .map(|key| key.to_vec())
        };
        assert_eq!(unwrap(&expected).unwrap(), vec![9u8; 32]);
        let mut with_null = expected.clone();
        with_null["scope"]["entryId"] = Value::Null;
        assert!(unwrap(&with_null).is_ok());

        let mismatch = |change: &dyn Fn(&mut Value)| {
            let mut candidate = expected.clone();
            change(&mut candidate);
            unwrap(&candidate).unwrap_err()
        };
        for change in [
            &(|value: &mut Value| value["purpose"] = json!(5)) as &dyn Fn(&mut Value),
            &|value| value["scope"]["vaultId"] = json!("44444444-4444-4444-8444-444444444444"),
            &|value| value["scope"]["agentId"] = json!("55555555-5555-4555-8555-555555555555"),
            &|value| {
                value["scope"].as_object_mut().unwrap().remove("memberId");
            },
            &|value| value["recipientKeyVersion"] = json!(4),
            &|value| value["resourceRevision"] = json!("5"),
            &|value| value["wrappedKeyVersion"] = json!(3),
            &|value| value["memberKeyGeneration"] = json!(2),
        ] {
            let error = mismatch(change);
            assert_eq!(
                (error.kind, error.message.as_str()),
                ("KeyWrapperError", "recipient-mismatch")
            );
        }
        for change in [
            &(|value: &mut Value| {
                value.as_object_mut().unwrap().remove("resourceRevision");
            }) as &dyn Fn(&mut Value),
            &|value| {
                value.as_object_mut().unwrap().remove("recipientKeyVersion");
            },
            &|value| value["scope"] = json!({}),
            &|value| *value = Value::Null,
        ] {
            assert_eq!(mismatch(change).kind, "TypeError");
        }
    }

    #[test]
    fn canonical_instant_drops_a_zero_fraction() {
        assert_eq!(canonical_instant(0.0).unwrap(), "1970-01-01T00:00:00Z");
        assert_eq!(
            canonical_instant(1_234.0).unwrap(),
            "1970-01-01T00:00:01.234Z"
        );
        assert_eq!(
            canonical_instant(1_230.0).unwrap(),
            "1970-01-01T00:00:01.23Z"
        );
        assert_eq!(
            canonical_instant(1_700_000_000_100.0).unwrap(),
            "2023-11-14T22:13:20.1Z"
        );
    }
}
