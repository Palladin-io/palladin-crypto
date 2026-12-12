//! Key-wrapper and signature-suite facades. Structured arguments arrive as JSON text built by
//! the TypeScript layer from the caller's objects, so JSON types are preserved exactly.

use palladin_crypto::key_wrapper_api::{self, KeyWrapperCode, RecipientPublication};
use palladin_crypto::signature_suite::SignatureSuiteError;
use palladin_crypto::signature_suite_api;
use serde_json::Value;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::error;
use crate::handle::{
    KeyPairHandle, PublishedSigningKey, SecretKeyHandle, handle_error, recipient_key,
};
use palladin_crypto::key_handle::{KeyHandleError, KeyKind};

pub(crate) fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or(Value::Null)
}

pub(crate) fn wrapper_error(code: KeyWrapperCode) -> JsError {
    match code {
        KeyWrapperCode::U16OutOfRange => error("Error", code),
        _ => error("KeyWrapperError", code),
    }
}

pub(crate) fn suite_error(code: SignatureSuiteError) -> JsError {
    error("SignatureSuiteError", code.code())
}

/// `recipient_json` is `null` when the caller passed no publication object.
pub(crate) fn publication(
    recipient_json: &str,
    public_key: Option<Vec<u8>>,
    private_key: Option<Vec<u8>>,
) -> Option<RecipientPublication> {
    let meta = json(recipient_json);
    meta.is_object().then(|| RecipientPublication {
        key_suite_id: meta["keySuiteId"].clone(),
        key_kind: meta["keyKind"].clone(),
        key_version: meta["keyVersion"].clone(),
        public_key,
        private_key: private_key.map(Zeroizing::new),
    })
}

/// Roles a Member or account private key seals and opens through the key wrapper; the
/// descriptor's purpose narrows them further (`KeyKind::wrapped_by_purpose`).
const WRAPPED_KINDS: [KeyKind; 3] = [
    KeyKind::VaultKey,
    KeyKind::VaultDiscoveryKey,
    KeyKind::SigningPrivateKey,
];

#[wasm_bindgen(js_name = keyWrapperSeal)]
pub fn key_wrapper_seal(
    descriptor_json: &str,
    wrapped_key: &SecretKeyHandle,
    recipient_json: &str,
    public_key: Option<Vec<u8>>,
) -> Result<String, JsError> {
    let recipient = publication(recipient_json, public_key, None);
    let descriptor = json(descriptor_json);
    key_wrapper_api::seal_key(
        &descriptor,
        wrapped_key.bytes(&purpose_kinds(&descriptor, &WRAPPED_KINDS))?,
        recipient.as_ref(),
    )
    .map_err(wrapper_error)
}

/// The kinds of `allowed` that the descriptor's purpose may carry.
fn purpose_kinds(descriptor: &serde_json::Value, allowed: &[KeyKind]) -> Vec<KeyKind> {
    KeyKind::wrapped_by_purpose(
        descriptor
            .get("purpose")
            .and_then(serde_json::Value::as_u64),
    )
    .iter()
    .copied()
    .filter(|kind| allowed.contains(kind))
    .collect()
}

/// Key-wrapper purpose of a ReasonDEK, the only key the Vault Agent Message key may open.
const REASON_DEK_PURPOSE: u64 = 3;

/// Opens the package into a handle of `kind`. A Member or account private key opens the
/// wrapped kinds; the Vault Agent Message private key opens only a ReasonDEK (`reason-key`).
#[wasm_bindgen(js_name = keyWrapperOpen)]
pub fn key_wrapper_open(
    descriptor_json: &str,
    package_json: &str,
    recipient_json: &str,
    public_key: Option<Vec<u8>>,
    private_key: &SecretKeyHandle,
    kind: &str,
) -> Result<SecretKeyHandle, JsError> {
    let descriptor = json(descriptor_json);
    let message_key = private_key.kind() == KeyKind::VaultAgentMessagePrivateKey.name();
    let kind = KeyKind::from_name(kind)
        .filter(|kind| {
            if message_key {
                *kind == KeyKind::ReasonKey
                    && descriptor
                        .get("purpose")
                        .and_then(serde_json::Value::as_u64)
                        == Some(REASON_DEK_PURPOSE)
            } else {
                purpose_kinds(&descriptor, &WRAPPED_KINDS).contains(kind)
            }
        })
        .ok_or_else(|| handle_error(KeyHandleError::WrongKind))?;
    let private_bytes = if message_key {
        private_key
            .bytes(&[KeyKind::VaultAgentMessagePrivateKey])?
            .to_vec()
    } else {
        recipient_key(private_key)?
    };
    let recipient = publication(recipient_json, public_key, Some(private_bytes));
    let key = key_wrapper_api::open_key(&descriptor, &json(package_json), recipient.as_ref())
        .map_err(wrapper_error)?;
    SecretKeyHandle::wrap(kind, Zeroizing::new(key.to_vec()))
}

#[wasm_bindgen(js_name = keyWrapperEncodeContext)]
pub fn key_wrapper_encode_context(descriptor_json: &str) -> Result<Vec<u8>, JsError> {
    key_wrapper_api::encode_context(&json(descriptor_json)).map_err(wrapper_error)
}

#[wasm_bindgen(js_name = keyWrapperFingerprint)]
pub fn key_wrapper_fingerprint(
    suite_id: &str,
    key_kind: f64,
    public_key: &[u8],
) -> Result<Vec<u8>, JsError> {
    key_wrapper_api::compute_recipient_fingerprint(suite_id, key_kind, public_key)
        .map(|fingerprint| fingerprint.to_vec())
        .map_err(wrapper_error)
}

#[wasm_bindgen(js_name = keyWrapperSealingSuite)]
pub fn key_wrapper_sealing_suite(suite_json: &str) -> Result<String, JsError> {
    key_wrapper_api::sealing_suite_for_recipient_key(&json(suite_json))
        .map(str::to_owned)
        .map_err(wrapper_error)
}

#[wasm_bindgen(js_name = keyWrapperPublicKey)]
pub fn key_wrapper_public_key(
    suite_id: &str,
    private_key: &SecretKeyHandle,
) -> Result<Vec<u8>, JsError> {
    let private_key = private_key.bytes(&[
        KeyKind::MemberPrivateKey,
        KeyKind::VaultAgentMessagePrivateKey,
        KeyKind::ApproverMessagePrivateKey,
    ])?;
    key_wrapper_api::derive_recipient_public_key(suite_id, private_key).map_err(wrapper_error)
}

/// A new Member recipient key pair of `suite_id` (registration, Member key rotation).
#[wasm_bindgen(js_name = generateMemberKeyPair)]
pub fn generate_member_key_pair(suite_id: &str) -> Result<KeyPairHandle, JsError> {
    let (public_key, private_key) =
        key_wrapper_api::generate_recipient_key_pair(suite_id).map_err(wrapper_error)?;
    Ok(KeyPairHandle::new(
        public_key,
        SecretKeyHandle::from_key(private_key),
    ))
}

#[wasm_bindgen(js_name = signingKeyFingerprint)]
pub fn signing_key_fingerprint(publication_json: &str) -> Result<Vec<u8>, JsError> {
    signature_suite_api::signing_key_fingerprint(&json(publication_json))
        .map(|fingerprint| fingerprint.to_vec())
        .map_err(suite_error)
}

#[wasm_bindgen(js_name = generateSigningKeyPair)]
pub fn generate_signing_key_pair(suite_json: &str) -> Result<KeyPairHandle, JsError> {
    let (public_key, private_key) =
        signature_suite_api::generate_signing_key_pair(&json(suite_json)).map_err(suite_error)?;
    let private_key = SecretKeyHandle::wrap(
        KeyKind::SigningPrivateKey,
        Zeroizing::new(private_key.to_vec()),
    )?;
    Ok(KeyPairHandle::new(public_key.to_vec(), private_key))
}

#[wasm_bindgen(js_name = deriveSigningPublicKey)]
pub fn derive_signing_public_key(
    suite_json: &str,
    private_key: &SecretKeyHandle,
) -> Result<Vec<u8>, JsError> {
    let private_key = private_key.bytes(&[KeyKind::SigningPrivateKey])?;
    signature_suite_api::derive_signing_public_key(&json(suite_json), private_key)
        .map_err(suite_error)
}

#[wasm_bindgen(js_name = signWithSuite)]
pub fn sign_with_suite(
    suite_json: &str,
    private_key: &SecretKeyHandle,
    context_json: &str,
    message: &[u8],
) -> Result<String, JsError> {
    let private_key = private_key.bytes(&[KeyKind::SigningPrivateKey])?;
    signature_suite_api::sign_with_suite(
        &json(suite_json),
        private_key,
        &json(context_json),
        message,
    )
    .map_err(suite_error)
}

#[wasm_bindgen(js_name = verifyWithSuite)]
pub fn verify_with_suite(
    pinned_json: &str,
    publication_json: &str,
    envelope_json: &str,
    context_json: &str,
    message: &[u8],
) -> Result<(), JsError> {
    signature_suite_api::verify_with_suite(
        &json(pinned_json),
        &json(publication_json),
        &json(envelope_json),
        &json(context_json),
        message,
    )
    .map_err(suite_error)
}

#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = keyWrapperSuiteSeal)]
pub fn key_wrapper_suite_seal(
    suite_id: &str,
    wrapped_key: &[u8],
    public_key: &[u8],
    context_hash: &[u8],
) -> Result<Vec<u8>, JsError> {
    key_wrapper_api::suite_seal(suite_id, wrapped_key, public_key, context_hash)
        .map_err(wrapper_error)
}

#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = keyWrapperSuiteOpen)]
pub fn key_wrapper_suite_open(
    suite_id: &str,
    package: &[u8],
    public_key: &[u8],
    private_key: &[u8],
    context_hash: &[u8],
) -> Result<Vec<u8>, JsError> {
    key_wrapper_api::suite_open(suite_id, package, public_key, private_key, context_hash)
        .map(|key| key.to_vec())
        .map_err(wrapper_error)
}

#[wasm_bindgen(js_name = compositeMessageRepresentative)]
pub fn composite_message_representative(
    message: &[u8],
    context: &[u8],
) -> Result<Vec<u8>, JsError> {
    signature_suite_api::composite_message_representative(message, context)
        .map_err(|_| error("RangeError", "Composite context exceeds 255 bytes"))
}

#[wasm_bindgen(js_name = compositePublicKey)]
pub fn composite_public_key(private_key: &SecretKeyHandle) -> Result<Vec<u8>, JsError> {
    let private_key = private_key.bytes(&[KeyKind::SigningPrivateKey])?;
    signature_suite_api::composite_public_key_of(private_key).map_err(suite_error)
}

#[wasm_bindgen(js_name = compositeSign)]
pub fn composite_sign(
    private_key: &SecretKeyHandle,
    message: &[u8],
    context: &[u8],
) -> Result<Vec<u8>, JsError> {
    let private_key = private_key.bytes(&[KeyKind::SigningPrivateKey])?;
    signature_suite_api::composite_sign(private_key, message, context).map_err(composite_error)
}

pub(crate) fn composite_error(error_value: SignatureSuiteError) -> JsError {
    match error_value {
        SignatureSuiteError::InvalidContext => {
            error("RangeError", "Composite context exceeds 255 bytes")
        }
        other => suite_error(other),
    }
}

#[wasm_bindgen(js_name = compositeVerify)]
#[must_use]
pub fn composite_verify(
    public_key: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    signature_suite_api::composite_verify(public_key, message, context, signature)
}

fn js_error(error_value: palladin_crypto::canonical_aad::JsError) -> JsError {
    error(error_value.kind, error_value.message)
}

#[wasm_bindgen(js_name = encodeEnvelopeAad)]
pub fn encode_envelope_aad(
    descriptor_json: &str,
    extension_json: Option<String>,
) -> Result<Vec<u8>, JsError> {
    let extension = extension_json.map(|text| json(&text));
    palladin_crypto::canonical_aad::encode_envelope_aad(&json(descriptor_json), extension.as_ref())
        .map_err(js_error)
}

#[wasm_bindgen(js_name = encodeDeliveryBoundGrantAad)]
pub fn encode_delivery_bound_grant_aad(
    descriptor_json: &str,
    extension_json: &str,
) -> Result<Vec<u8>, JsError> {
    palladin_crypto::canonical_aad::encode_delivery_bound_grant_aad(
        &json(descriptor_json),
        &json(extension_json),
    )
    .map_err(js_error)
}

#[wasm_bindgen(js_name = encodeKdfContext)]
pub fn encode_kdf_context(context_json: &str) -> Result<Vec<u8>, JsError> {
    palladin_crypto::canonical_aad::encode_kdf_context(&json(context_json)).map_err(js_error)
}

#[wasm_bindgen(js_name = computeFieldSetCommitment)]
pub fn compute_field_set_commitment(field_ids_json: &str) -> Result<Vec<u8>, JsError> {
    let ids = json(field_ids_json);
    let ids = ids.as_array().map(Vec::as_slice).unwrap_or_default();
    palladin_crypto::canonical_aad::compute_field_set_commitment(ids)
        .map(|digest| digest.to_vec())
        .map_err(js_error)
}

fn vault_protocol_error(error_value: palladin_crypto::canonical_aad::JsError) -> JsError {
    error(error_value.kind, error_value.message)
}

#[wasm_bindgen(js_name = encodeVaultAad)]
pub fn encode_vault_aad(profile: &str, context_json: &str) -> Result<Vec<u8>, JsError> {
    palladin_crypto::vault_v2_protocol::encode_vault_aad(profile, &json(context_json))
        .map_err(vault_protocol_error)
}

#[wasm_bindgen(js_name = assertVaultEnvelopeBindings)]
pub fn assert_vault_envelope_bindings(profile: &str, context_json: &str) -> Result<(), JsError> {
    palladin_crypto::vault_v2_protocol::assert_envelope_bindings(profile, &json(context_json))
        .map_err(vault_protocol_error)
}

/// Keys a per-envelope Vault protocol 2 ciphertext is sealed under: an encrypted reason under its
/// ReasonDEK, every other data profile under a projection key (`deriveVaultProjectionKeyHandle`).
fn envelope_key<'a>(key: &'a SecretKeyHandle, profile: &str) -> Result<&'a [u8], JsError> {
    if profile == "encrypted-reason" {
        key.bytes(&[KeyKind::ReasonKey])
    } else {
        key.bytes(&[
            KeyKind::VaultKey,
            KeyKind::VaultDiscoveryKey,
            KeyKind::EntryKey,
        ])
    }
}

/// The Vault protocol 2 projection key of `base_key` for `params` (`purpose`, `resourceKind`,
/// coordinates, `keyVersion`, `memberKeyGeneration`), as a handle of the base key's kind. The
/// base must be the key the purpose derives from.
#[wasm_bindgen(js_name = deriveVaultProjectionKeyHandle)]
pub fn derive_vault_projection_key_handle(
    base_key: &SecretKeyHandle,
    params_json: &str,
) -> Result<SecretKeyHandle, JsError> {
    let params = json(params_json);
    let kinds: &[KeyKind] = match params["purpose"].as_str() {
        Some("member-vault-metadata") => &[KeyKind::VaultKey],
        Some("member-index" | "member-secret") => &[KeyKind::EntryKey],
        Some("agent-discovery") => &[KeyKind::VaultDiscoveryKey],
        _ => &[KeyKind::VaultKey, KeyKind::EntryKey],
    };
    let base = base_key.bytes(kinds)?;
    let key = palladin_crypto::vault_v2_protocol::derive_vault_projection_key(base, &params)
        .map_err(vault_protocol_error)?;
    let kind = KeyKind::from_name(&base_key.kind())
        .ok_or_else(|| handle_error(KeyHandleError::WrongKind))?;
    SecretKeyHandle::wrap(
        kind,
        Zeroizing::new(key.expose_for_crypto_operation().to_vec()),
    )
}

#[wasm_bindgen(js_name = decryptVaultEnvelope)]
pub fn decrypt_vault_envelope(
    profile: &str,
    envelope_json: &str,
    key: &SecretKeyHandle,
    expected_context_json: &str,
    minimum_generation_json: &str,
) -> Result<Vec<u8>, JsError> {
    palladin_crypto::vault_v2_protocol::decrypt_vault_envelope(
        profile,
        &json(envelope_json),
        envelope_key(key, profile)?,
        &json(expected_context_json),
        &json(minimum_generation_json),
    )
    .map(|plaintext| plaintext.to_vec())
    .map_err(vault_protocol_error)
}

/// `[nonce, ciphertext]` as unpadded base64url under a fresh nonce.
#[wasm_bindgen(js_name = encryptVaultEnvelope)]
pub fn encrypt_vault_envelope(
    profile: &str,
    context_json: &str,
    plaintext: &[u8],
    key: &SecretKeyHandle,
) -> Result<Vec<String>, JsError> {
    palladin_crypto::vault_v2_protocol::encrypt_vault_envelope(
        profile,
        &json(context_json),
        plaintext,
        envelope_key(key, profile)?,
    )
    .map(|(nonce, ciphertext)| vec![nonce, ciphertext])
    .map_err(vault_protocol_error)
}

/// The Vault Agent Message private key opened under the Vault key, as a handle. `expected_json`
/// holds `organizationId`, `vaultId` and `keyVersion` from authenticated state.
#[wasm_bindgen(js_name = openVaultAgentMessagePrivateKey)]
pub fn open_vault_agent_message_private_key(
    envelope_json: &str,
    vault_key: &SecretKeyHandle,
    expected_json: &str,
) -> Result<SecretKeyHandle, JsError> {
    let expected = json(expected_json);
    let key = palladin_crypto::reason_open::open_agent_message_private_key(
        &json(envelope_json),
        vault_key.bytes(&[KeyKind::VaultKey])?,
        &expected["organizationId"],
        &expected["vaultId"],
        &expected["keyVersion"],
    )
    .map_err(vault_protocol_error)?;
    SecretKeyHandle::wrap(KeyKind::VaultAgentMessagePrivateKey, key)
}

use palladin_crypto::vault_signing_key;

/// The opened `manifestPrivateByVk` plaintext bound to its publication, as a handle.
#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = openedVaultSigningKey)]
pub fn opened_vault_signing_key(
    publication_json: &str,
    plaintext: &[u8],
) -> Result<SecretKeyHandle, JsError> {
    vault_signing_key::opened_vault_signing_key(&json(publication_json), plaintext)
        .map(SecretKeyHandle::from_key)
        .map_err(vault_protocol_error)
}

#[wasm_bindgen(js_name = signVaultObjectWithKey)]
pub fn sign_vault_object_with_key(
    publication_json: &str,
    private_key: &SecretKeyHandle,
    domain_prefix_json: &str,
    unsigned_object_json: &str,
) -> Result<String, JsError> {
    vault_signing_key::sign_vault_object(
        &json(publication_json),
        private_key.bytes(&[KeyKind::SigningPrivateKey])?,
        &json(domain_prefix_json),
        &json(unsigned_object_json),
    )
    .map_err(vault_protocol_error)
}

#[wasm_bindgen(js_name = signVaultSigningKeyContinuity)]
pub fn sign_vault_signing_key_continuity(
    scope_json: &str,
    previous_json: &str,
    previous_key: &SecretKeyHandle,
    next_json: &str,
) -> Result<String, JsError> {
    vault_signing_key::sign_vault_signing_key_continuity(
        &json(scope_json),
        &json(previous_json),
        previous_key.bytes(&[KeyKind::SigningPrivateKey])?,
        &json(next_json),
    )
    .map_err(vault_protocol_error)
}

/// `frozen_unsigned_json` is the frozen transcript form of the unsigned object, if any.
#[wasm_bindgen(js_name = verifyProducerSignature)]
pub fn verify_producer_signature(
    publication_json: &str,
    domain_prefix_json: &str,
    object_json: &str,
    frozen_unsigned_json: Option<String>,
) -> Result<(), JsError> {
    let frozen = frozen_unsigned_json.map(|text| json(&text));
    vault_signing_key::verify_producer_signature(
        &json(publication_json),
        &json(domain_prefix_json),
        &json(object_json),
        frozen.as_ref(),
    )
    .map_err(vault_protocol_error)
}

use palladin_crypto::vault_key_wrapping::{self, DiscoveryKeys};

#[wasm_bindgen(js_name = wrapKeyForRecipient)]
pub fn wrap_key_for_recipient(
    key: &SecretKeyHandle,
    recipient_json: &str,
    public_key: &[u8],
    binding_json: &str,
) -> Result<String, JsError> {
    let binding = json(binding_json);
    vault_key_wrapping::wrap_key_for_recipient(
        key.bytes(&purpose_kinds(&binding, &WRAPPED_KINDS))?,
        &json(recipient_json),
        public_key,
        &binding,
    )
    .map(|wrapped| wrapped.to_string())
    .map_err(vault_protocol_error)
}

#[wasm_bindgen(js_name = recipientFingerprint)]
pub fn recipient_fingerprint(recipient_json: &str, public_key: &[u8]) -> Result<String, JsError> {
    vault_key_wrapping::recipient_fingerprint(&json(recipient_json), public_key)
        .map_err(vault_protocol_error)
}

/// Opens a package addressed to this client's own key into a handle of `kind`.
#[wasm_bindgen(js_name = unwrapKeyForRecipient)]
pub fn unwrap_key_for_recipient(
    wrapped_json: &str,
    key_suite_id: &str,
    private_key: &SecretKeyHandle,
    key_kind_json: &str,
    kind: &str,
    expected_json: &str,
) -> Result<SecretKeyHandle, JsError> {
    let wrapped = json(wrapped_json);
    let kind = KeyKind::from_name(kind)
        .filter(|kind| purpose_kinds(&wrapped["descriptor"], &WRAPPED_KINDS).contains(kind))
        .ok_or_else(|| handle_error(KeyHandleError::WrongKind))?;
    let key = vault_key_wrapping::unwrap_key_for_recipient(
        &wrapped,
        key_suite_id,
        &Zeroizing::new(recipient_key(private_key)?),
        &json(key_kind_json),
        &json(expected_json),
    )
    .map_err(vault_protocol_error)?;
    SecretKeyHandle::wrap(kind, key)
}

#[wasm_bindgen(js_name = buildAgentWrappedVaultKey)]
pub fn build_agent_wrapped_vault_key(
    input_json: &str,
    vault_key: &SecretKeyHandle,
    signing_publication_json: &str,
    signing_key: &SecretKeyHandle,
) -> Result<String, JsError> {
    vault_key_wrapping::build_agent_wrapped_vault_key(
        &json(input_json),
        vault_key.bytes(&[KeyKind::VaultKey])?,
        &json(signing_publication_json),
        signing_key.bytes(&[KeyKind::SigningPrivateKey])?,
    )
    .map(|wrapper| wrapper.to_string())
    .map_err(vault_protocol_error)
}

#[wasm_bindgen(js_name = signAgentWrappedVaultKey)]
pub fn sign_agent_wrapped_vault_key(
    wrapped_json: &str,
    signing_publication_json: &str,
    signing_key: &SecretKeyHandle,
) -> Result<String, JsError> {
    vault_key_wrapping::sign_agent_wrapped_vault_key(
        &json(wrapped_json),
        &json(signing_publication_json),
        signing_key.bytes(&[KeyKind::SigningPrivateKey])?,
    )
    .map(|wrapper| wrapper.to_string())
    .map_err(vault_protocol_error)
}

#[wasm_bindgen(js_name = verifyAgentWrappedVaultKey)]
pub fn verify_agent_wrapped_vault_key(
    publication_json: &str,
    wrapper_json: &str,
) -> Result<(), JsError> {
    vault_key_wrapping::verify_agent_wrapped_vault_key(&json(publication_json), &json(wrapper_json))
        .map_err(vault_protocol_error)
}

#[wasm_bindgen(js_name = agentWrappedVdkDigest)]
pub fn agent_wrapped_vdk_digest(wrapped_json: &str) -> Result<String, JsError> {
    vault_key_wrapping::agent_wrapped_vdk_digest(&json(wrapped_json)).map_err(vault_protocol_error)
}

fn discovery_keys<'a>(
    message_key: &'a SecretKeyHandle,
    message_suite: &'a str,
    signing_publication: &'a serde_json::Value,
    signing_key: &'a SecretKeyHandle,
) -> Result<DiscoveryKeys<'a>, JsError> {
    Ok(DiscoveryKeys {
        agent_message_private_key: message_key.bytes(&[KeyKind::VaultAgentMessagePrivateKey])?,
        agent_message_key_suite_id: message_suite,
        signing_publication,
        signing_key: signing_key.bytes(&[KeyKind::SigningPrivateKey])?,
    })
}

#[wasm_bindgen(js_name = createAgentDiscoveryMaterial)]
#[allow(clippy::too_many_arguments)]
pub fn create_agent_discovery_material(
    agent_json: &str,
    scope_json: &str,
    versions_json: &str,
    vdk: &SecretKeyHandle,
    message_key: &SecretKeyHandle,
    message_suite: &str,
    signing_publication_json: &str,
    signing_key: &SecretKeyHandle,
    now_ms: f64,
) -> Result<String, JsError> {
    let publication = json(signing_publication_json);
    let keys = discovery_keys(message_key, message_suite, &publication, signing_key)?;
    vault_key_wrapping::create_agent_discovery_material(
        &json(agent_json),
        &json(scope_json),
        &json(versions_json),
        vdk.bytes(&[KeyKind::VaultDiscoveryKey])?,
        &keys,
        now_ms,
    )
    .map(|material| material.to_string())
    .map_err(vault_protocol_error)
}

#[wasm_bindgen(js_name = resignAgentDiscoveryMaterial)]
#[allow(clippy::too_many_arguments)]
pub fn resign_agent_discovery_material(
    agent_json: &str,
    scope_json: &str,
    versions_json: &str,
    message_key: &SecretKeyHandle,
    message_suite: &str,
    signing_publication_json: &str,
    signing_key: &SecretKeyHandle,
    stored_envelope_json: &str,
    stored_manifest_json: &str,
    current_signer_json: &str,
    now_ms: f64,
) -> Result<String, JsError> {
    let publication = json(signing_publication_json);
    let keys = discovery_keys(message_key, message_suite, &publication, signing_key)?;
    vault_key_wrapping::resign_agent_discovery_material(
        &json(agent_json),
        &json(scope_json),
        &json(versions_json),
        &keys,
        &json(stored_envelope_json),
        &json(stored_manifest_json),
        &json(current_signer_json),
        now_ms,
    )
    .map(|material| material.to_string())
    .map_err(vault_protocol_error)
}

/// A new Vault's payload; every key is generated and sealed in the core.
#[wasm_bindgen(js_name = createVaultProtocolPayload)]
pub fn create_vault_protocol_payload(
    input_json: &str,
    member_key_suite_id: &str,
    member_private_key: &SecretKeyHandle,
) -> Result<String, JsError> {
    palladin_crypto::create_vault::create_vault_protocol_payload(
        &json(input_json),
        member_key_suite_id,
        &Zeroizing::new(recipient_key(member_private_key)?),
    )
    .map(|payload| payload.to_string())
    .map_err(vault_protocol_error)
}

/// Seals under the Vault-key subkey of the descriptor (`sealVaultDerivedEnvelope`).
#[wasm_bindgen(js_name = sealVaultDerivedEnvelope)]
pub fn seal_vault_derived_envelope(
    root: &SecretKeyHandle,
    descriptor_json: &str,
    plaintext: &[u8],
) -> Result<String, JsError> {
    palladin_crypto::vault_entry::seal_vault_derived_envelope(
        root.bytes(&[KeyKind::VaultKey])?,
        &json(descriptor_json),
        plaintext,
    )
    .map(|envelope| envelope.to_string())
    .map_err(vault_protocol_error)
}

use palladin_crypto::vault_keys;

fn kind_named(name: &str) -> Result<KeyKind, JsError> {
    KeyKind::from_name(name).ok_or_else(|| handle_error(KeyHandleError::WrongKind))
}

/// The Vault Discovery key or Vault Agent Message private key (`kind`) under the Vault key, as a
/// handle. `expected_json` holds `organizationId`, `vaultId` and `keyVersion` from authenticated state.
#[wasm_bindgen(js_name = openVaultDerivedKey)]
pub fn open_vault_derived_key(
    envelope_json: &str,
    vault_key: &SecretKeyHandle,
    expected_json: &str,
    kind: &str,
) -> Result<SecretKeyHandle, JsError> {
    vault_keys::open_vault_derived_key(
        &json(envelope_json),
        vault_key.bytes(&[KeyKind::VaultKey])?,
        &json(expected_json),
        kind_named(kind)?,
    )
    .map(SecretKeyHandle::from_key)
    .map_err(vault_protocol_error)
}

/// The Vault signing key under the Vault key, bound to its authenticated publication.
#[wasm_bindgen(js_name = openVaultSigningKey)]
pub fn open_vault_signing_key(
    envelope_json: &str,
    vault_key: &SecretKeyHandle,
    expected_json: &str,
    publication_json: &str,
) -> Result<SecretKeyHandle, JsError> {
    vault_keys::open_vault_signing_key(
        &json(envelope_json),
        vault_key.bytes(&[KeyKind::VaultKey])?,
        &json(expected_json),
        &json(publication_json),
    )
    .map(SecretKeyHandle::from_key)
    .map_err(vault_protocol_error)
}

/// A fresh hybrid Vault signing key of `key_version` (Vault creation, rotation).
#[wasm_bindgen(js_name = generateVaultSigningKey)]
pub fn generate_vault_signing_key(key_version_json: &str) -> Result<PublishedSigningKey, JsError> {
    let (publication, key) = vault_keys::generate_vault_signing_key(&json(key_version_json))
        .map_err(vault_protocol_error)?;
    Ok(PublishedSigningKey::new(
        publication.to_string(),
        SecretKeyHandle::from_key(key),
    ))
}

#[wasm_bindgen(js_name = sealVaultDerivedKey)]
pub fn seal_vault_derived_key(
    vault_key: &SecretKeyHandle,
    descriptor_json: &str,
    key: &SecretKeyHandle,
) -> Result<String, JsError> {
    vault_keys::seal_vault_derived_key(
        vault_key.bytes(&[KeyKind::VaultKey])?,
        &json(descriptor_json),
        key.key(),
    )
    .map(|envelope| envelope.to_string())
    .map_err(vault_protocol_error)
}

/// The Entry DEK of an `entryDekByVk` envelope for the caller's coordinates, as a handle.
#[wasm_bindgen(js_name = openEntryKey)]
pub fn open_entry_key(
    entry_key_json: &str,
    vault_key: &SecretKeyHandle,
    expected_json: &str,
) -> Result<SecretKeyHandle, JsError> {
    palladin_crypto::vault_entry::open_entry_key(
        &json(entry_key_json),
        vault_key.bytes(&[KeyKind::VaultKey])?,
        &json(expected_json),
    )
    .map(SecretKeyHandle::from_key)
    .map_err(vault_protocol_error)
}

#[wasm_bindgen(js_name = sealEntryKey)]
pub fn seal_entry_key(
    vault_key: &SecretKeyHandle,
    descriptor_json: &str,
    entry_key: &SecretKeyHandle,
) -> Result<String, JsError> {
    palladin_crypto::vault_entry::seal_entry_key(
        vault_key.bytes(&[KeyKind::VaultKey])?,
        &json(descriptor_json),
        entry_key.key(),
    )
    .map(|envelope| envelope.to_string())
    .map_err(vault_protocol_error)
}

/// A per-envelope key profile opened into a handle of `kind`.
#[wasm_bindgen(js_name = decryptVaultEnvelopeKey)]
pub fn decrypt_vault_envelope_key(
    profile: &str,
    envelope_json: &str,
    key: &SecretKeyHandle,
    expected_context_json: &str,
    minimum_generation_json: &str,
    kind: &str,
) -> Result<SecretKeyHandle, JsError> {
    vault_keys::decrypt_vault_envelope_key(
        profile,
        &json(envelope_json),
        envelope_key(key, profile)?,
        &json(expected_context_json),
        &json(minimum_generation_json),
        kind_named(kind)?,
    )
    .map(SecretKeyHandle::from_key)
    .map_err(vault_protocol_error)
}

#[wasm_bindgen(js_name = encryptVaultEnvelopeKey)]
pub fn encrypt_vault_envelope_key(
    profile: &str,
    context_json: &str,
    key: &SecretKeyHandle,
    wrapping_key: &SecretKeyHandle,
) -> Result<Vec<String>, JsError> {
    vault_keys::encrypt_vault_envelope_key(
        profile,
        &json(context_json),
        key.key(),
        envelope_key(wrapping_key, profile)?,
    )
    .map(|(nonce, ciphertext)| vec![nonce, ciphertext])
    .map_err(vault_protocol_error)
}

/// A new Vault Agent Message key pair (Vault creation, rotation).
#[wasm_bindgen(js_name = generateAgentMessageKeyPair)]
pub fn generate_agent_message_key_pair(suite_id: &str) -> Result<KeyPairHandle, JsError> {
    let (public_key, private_key) =
        vault_keys::generate_agent_message_key_pair(suite_id).map_err(vault_protocol_error)?;
    Ok(KeyPairHandle::new(
        public_key,
        SecretKeyHandle::from_key(private_key),
    ))
}
