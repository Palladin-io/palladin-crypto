//! The approver side of Agent Entry Submission, as in `palladin-crypto-wasm`. Structured values
//! cross as JSON text; approver and Member private keys cross only as handles.

use flutter_rust_bridge::frb;
use palladin_crypto::approver_submission::{self, ApproverKeys, CurrentApproverKeys};
use palladin_crypto::key_handle::{KeyHandleError, KeyKind};
use serde_json::Value;

use super::error::CryptoResult;
use super::handle::{handle_error, SecretKeyHandle};
use super::protocol::json;
use super::transfer::core_error;

/// `wireEncoding` and the closed transport shape, checked before any key or signature use.
#[frb(sync)]
pub fn assert_submission_transport_shape(submission_json: String) -> CryptoResult<()> {
    approver_submission::assert_submission_transport_shape(&json(&submission_json))
        .map_err(core_error)
}

/// Verifies and opens a submission in the contract's validation order and returns the payload
/// JSON, which holds plaintext secrets. `authority_json` holds the independent authority
/// (`organizationId`, `submissionId`, `agentId`, `agentSigningKey`); `approver_json` holds
/// `keyVersion`, `messageKeyFingerprint` and `messageKeySuiteId`.
#[frb(sync)]
pub fn open_submission_as_approver(
    submission_json: String,
    authority_json: String,
    approver_json: String,
    message_public_key: Vec<u8>,
    message_private_key: &SecretKeyHandle,
) -> CryptoResult<String> {
    let approver = json(&approver_json);
    let suite = palladin_crypto::js_value::defined(approver.get("messageKeySuiteId"))
        .filter(|value| !value.is_null())
        .and_then(Value::as_str);
    let keys = ApproverKeys {
        key_version: &approver["keyVersion"],
        message_public_key: &message_public_key,
        message_private_key: message_private_key.bytes(&[KeyKind::ApproverMessagePrivateKey])?,
        message_key_fingerprint: &approver["messageKeyFingerprint"],
        message_key_suite_id: suite,
    };
    approver_submission::open_submission_as_approver(
        &json(&submission_json),
        &json(&authority_json),
        &keys,
    )
    .map(|payload| payload.to_string())
    .map_err(core_error)
}

/// Self-contained manifest checks: wire shape, organization, fingerprints, self-signature and
/// continuity pairing. `organization_id_json` is the JSON string of the organization id.
#[frb(sync)]
pub fn verify_approver_manifest(
    manifest_json: String,
    organization_id_json: String,
) -> CryptoResult<()> {
    approver_submission::verify_approver_manifest(
        &json(&manifest_json),
        &json(&organization_id_json),
    )
    .map_err(core_error)
}

/// Trust-on-first-use chain rules from the pinned predecessor; returns the next pin as JSON
/// (`null` for an empty batch without a pin).
#[frb(sync)]
pub fn verify_approver_manifest_chain(
    manifests_json: String,
    organization_id_json: String,
    pin_json: Option<String>,
) -> CryptoResult<String> {
    let manifests = json(&manifests_json);
    let pin = pin_json
        .map(|text| json(&text))
        .filter(|pin| !pin.is_null());
    approver_submission::verify_approver_manifest_chain(
        manifests.as_array().map(Vec::as_slice).unwrap_or_default(),
        &json(&organization_id_json),
        pin.as_ref(),
    )
    .map(|pin| pin.unwrap_or(Value::Null).to_string())
    .map_err(core_error)
}

/// The caller's opened approver keys: the published fields as JSON and two handles, each taken
/// once.
#[frb(opaque)]
pub struct OpenedApproverKeys {
    summary: String,
    message_private_key: Option<SecretKeyHandle>,
    signing_secret: Option<SecretKeyHandle>,
}

impl OpenedApproverKeys {
    /// `{ keyVersion, manifest, messagePublicKey, messageKeyFingerprint, messageKeySuiteId }`.
    #[frb(sync, getter)]
    pub fn summary(&self) -> String {
        self.summary.clone()
    }

    /// The `approver-message-private-key` handle; a second call fails.
    #[frb(sync)]
    pub fn take_message_private_key(&mut self) -> CryptoResult<SecretKeyHandle> {
        self.message_private_key
            .take()
            .ok_or_else(|| handle_error(KeyHandleError::WrongKind))
    }

    /// The approver signing secret handle; a second call fails.
    #[frb(sync)]
    pub fn take_signing_secret(&mut self) -> CryptoResult<SecretKeyHandle> {
        self.signing_secret
            .take()
            .ok_or_else(|| handle_error(KeyHandleError::WrongKind))
    }
}

/// Opens the caller's two approver wraps and binds them to a manifest whose public keys they
/// must reproduce. `authority_json` holds `organizationId`, `memberId`, `memberKeyVersion` and
/// `memberKeySuiteId`.
#[frb(sync)]
pub fn open_own_approver_keys(
    manifest_json: String,
    wraps_json: String,
    authority_json: String,
    member_private_key: &SecretKeyHandle,
) -> CryptoResult<OpenedApproverKeys> {
    let opened = approver_submission::open_own_approver_keys(
        &json(&manifest_json),
        &json(&wraps_json),
        &json(&authority_json),
        &member_private_key.recipient_bytes()?,
    )
    .map_err(core_error)?;
    Ok(OpenedApproverKeys {
        summary: opened.summary.to_string(),
        message_private_key: Some(SecretKeyHandle::from_key(opened.message_private_key)),
        signing_secret: Some(SecretKeyHandle::from_key(opened.signing_secret)),
    })
}

#[frb(sync)]
pub fn compute_approver_set_digest(approvers_json: String) -> CryptoResult<String> {
    approver_submission::compute_approver_set_digest(&json(&approvers_json)).map_err(core_error)
}

/// One approver key-set change (`addApprovers`, `rotate`, `rebootstrap`) with the caller's
/// opened current approver keys; returns `{ manifest, wraps }` as JSON.
#[frb(sync)]
pub fn build_approver_key_set_change(
    input_json: String,
    member_private_key: &SecretKeyHandle,
    current_message_key: &SecretKeyHandle,
    current_signing_secret: &SecretKeyHandle,
) -> CryptoResult<String> {
    let input = json(&input_json);
    let suite =
        palladin_crypto::js_value::to_js_string(input.pointer("/currentKeys/messageKeySuiteId"));
    let current = CurrentApproverKeys {
        message_private_key: current_message_key.bytes(&[KeyKind::ApproverMessagePrivateKey])?,
        message_key_suite_id: &suite,
        signing_secret: current_signing_secret.bytes(&[KeyKind::SigningPrivateKey])?,
    };
    key_set_change(&input, member_private_key, Some(&current))
}

/// The first key set of an organization (`bootstrap`), which has no current approver keys.
#[frb(sync)]
pub fn build_first_approver_key_set(
    input_json: String,
    member_private_key: &SecretKeyHandle,
) -> CryptoResult<String> {
    key_set_change(&json(&input_json), member_private_key, None)
}

fn key_set_change(
    input: &Value,
    member_private_key: &SecretKeyHandle,
    current: Option<&CurrentApproverKeys<'_>>,
) -> CryptoResult<String> {
    approver_submission::build_approver_key_set_change(
        input,
        &member_private_key.recipient_bytes()?,
        current,
    )
    .map(|change| change.to_string())
    .map_err(core_error)
}
