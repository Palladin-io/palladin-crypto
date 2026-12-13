//! The approver side of Agent Entry Submission. Structured values cross as JSON text.

use palladin_crypto::approver_submission::{self, ApproverKeys};
use palladin_crypto::key_handle::{KeyHandleError, KeyKind};
use wasm_bindgen::prelude::*;

use crate::error;
use crate::handle::{SecretKeyHandle, handle_error};
use crate::protocol::json;

fn submission_error(error_value: palladin_crypto::canonical_aad::JsError) -> JsError {
    error(error_value.kind, error_value.message)
}

#[wasm_bindgen(js_name = assertSubmissionTransportShape)]
pub fn assert_submission_transport_shape(submission_json: &str) -> Result<(), JsError> {
    approver_submission::assert_submission_transport_shape(&json(submission_json))
        .map_err(submission_error)
}

/// `approver_json` holds `keyVersion`, `messageKeyFingerprint` and `messageKeySuiteId`.
#[wasm_bindgen(js_name = openSubmissionAsApprover)]
pub fn open_submission_as_approver(
    submission_json: &str,
    authority_json: &str,
    approver_json: &str,
    message_public_key: &[u8],
    message_private_key: &SecretKeyHandle,
) -> Result<String, JsError> {
    let approver = json(approver_json);
    let suite = palladin_crypto::js_value::defined(approver.get("messageKeySuiteId"))
        .filter(|value| !value.is_null())
        .and_then(serde_json::Value::as_str);
    let keys = ApproverKeys {
        key_version: &approver["keyVersion"],
        message_public_key,
        message_private_key: message_private_key.bytes(&[KeyKind::ApproverMessagePrivateKey])?,
        message_key_fingerprint: &approver["messageKeyFingerprint"],
        message_key_suite_id: suite,
    };
    approver_submission::open_submission_as_approver(
        &json(submission_json),
        &json(authority_json),
        &keys,
    )
    .map(|payload| payload.to_string())
    .map_err(submission_error)
}

#[wasm_bindgen(js_name = verifyApproverManifest)]
pub fn verify_approver_manifest(
    manifest_json: &str,
    organization_id_json: &str,
) -> Result<(), JsError> {
    approver_submission::verify_approver_manifest(&json(manifest_json), &json(organization_id_json))
        .map_err(submission_error)
}

/// The next pin as JSON (`null` for an empty batch without a pin).
#[wasm_bindgen(js_name = verifyApproverManifestChain)]
pub fn verify_approver_manifest_chain(
    manifests_json: &str,
    organization_id_json: &str,
    pin_json: Option<String>,
) -> Result<String, JsError> {
    let manifests = json(manifests_json);
    let pin = pin_json
        .map(|text| json(&text))
        .filter(|pin| !pin.is_null());
    approver_submission::verify_approver_manifest_chain(
        manifests.as_array().map(Vec::as_slice).unwrap_or_default(),
        &json(organization_id_json),
        pin.as_ref(),
    )
    .map(|pin| pin.unwrap_or(serde_json::Value::Null).to_string())
    .map_err(submission_error)
}

/// The caller's opened approver keys: the published fields and two handles, each taken once.
#[wasm_bindgen]
pub struct OpenedApproverKeys {
    summary: String,
    message_private_key: Option<SecretKeyHandle>,
    signing_secret: Option<SecretKeyHandle>,
}

#[wasm_bindgen]
impl OpenedApproverKeys {
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn summary(&self) -> String {
        self.summary.clone()
    }

    #[wasm_bindgen(js_name = takeMessagePrivateKey)]
    pub fn take_message_private_key(&mut self) -> Result<SecretKeyHandle, JsError> {
        self.message_private_key
            .take()
            .ok_or_else(|| handle_error(KeyHandleError::WrongKind))
    }

    #[wasm_bindgen(js_name = takeSigningSecret)]
    pub fn take_signing_secret(&mut self) -> Result<SecretKeyHandle, JsError> {
        self.signing_secret
            .take()
            .ok_or_else(|| handle_error(KeyHandleError::WrongKind))
    }
}

#[wasm_bindgen(js_name = openOwnApproverKeys)]
pub fn open_own_approver_keys(
    manifest_json: &str,
    wraps_json: &str,
    authority_json: &str,
    member_private_key: &SecretKeyHandle,
) -> Result<OpenedApproverKeys, JsError> {
    let member = zeroize::Zeroizing::new(crate::handle::recipient_key(member_private_key)?);
    let opened = approver_submission::open_own_approver_keys(
        &json(manifest_json),
        &json(wraps_json),
        &json(authority_json),
        &member,
    )
    .map_err(submission_error)?;
    Ok(OpenedApproverKeys {
        summary: opened.summary.to_string(),
        message_private_key: Some(SecretKeyHandle::from_key(opened.message_private_key)),
        signing_secret: Some(SecretKeyHandle::from_key(opened.signing_secret)),
    })
}

#[wasm_bindgen(js_name = computeApproverSetDigest)]
pub fn compute_approver_set_digest(approvers_json: &str) -> Result<String, JsError> {
    approver_submission::compute_approver_set_digest(&json(approvers_json))
        .map_err(submission_error)
}

/// One approver key-set change. `has_current_keys` says whether the two current-key handles are
/// the caller's opened approver keys (required to add approvers and to rotate).
#[wasm_bindgen(js_name = buildApproverKeySetChange)]
pub fn build_approver_key_set_change(
    input_json: &str,
    member_private_key: &SecretKeyHandle,
    current_message_key: &SecretKeyHandle,
    current_signing_secret: &SecretKeyHandle,
) -> Result<String, JsError> {
    let input = json(input_json);
    let suite =
        palladin_crypto::js_value::to_js_string(input.pointer("/currentKeys/messageKeySuiteId"));
    let current = approver_submission::CurrentApproverKeys {
        message_private_key: current_message_key.bytes(&[KeyKind::ApproverMessagePrivateKey])?,
        message_key_suite_id: &suite,
        signing_secret: current_signing_secret.bytes(&[KeyKind::SigningPrivateKey])?,
    };
    key_set_change(&input, member_private_key, Some(&current))
}

/// The first key set of an organization, which has no current approver keys.
#[wasm_bindgen(js_name = buildFirstApproverKeySet)]
pub fn build_first_approver_key_set(
    input_json: &str,
    member_private_key: &SecretKeyHandle,
) -> Result<String, JsError> {
    key_set_change(&json(input_json), member_private_key, None)
}

fn key_set_change(
    input: &serde_json::Value,
    member_private_key: &SecretKeyHandle,
    current: Option<&approver_submission::CurrentApproverKeys<'_>>,
) -> Result<String, JsError> {
    let member = zeroize::Zeroizing::new(crate::handle::recipient_key(member_private_key)?);
    approver_submission::build_approver_key_set_change(input, &member, current)
        .map(|change| change.to_string())
        .map_err(submission_error)
}
