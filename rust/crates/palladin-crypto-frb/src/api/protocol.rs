//! Key-wrapper, signature-suite and canonical-AAD facades. Structured arguments arrive as JSON
//! text so JSON types are preserved exactly for the contract's strict checks.

use flutter_rust_bridge::frb;
use palladin_crypto::key_wrapper_api::{self, KeyWrapperCode, RecipientPublication};
use palladin_crypto::signature_suite::SignatureSuiteError;
use palladin_crypto::signature_suite_api;
use serde_json::Value;
use zeroize::Zeroizing;

use super::error::{CryptoResult, PalladinCryptoException};
use super::handle::{handle_error, SecretKeyHandle};
use palladin_crypto::key_handle::{KeyHandleError, KeyKind};

pub(crate) fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or(Value::Null)
}

pub(crate) fn wrapper_error(code: KeyWrapperCode) -> PalladinCryptoException {
    match code {
        KeyWrapperCode::U16OutOfRange => PalladinCryptoException::new("Error", code),
        _ => PalladinCryptoException::new("KeyWrapperError", code),
    }
}

pub(crate) fn suite_error(code: SignatureSuiteError) -> PalladinCryptoException {
    PalladinCryptoException::new("SignatureSuiteError", code.code())
}

/// `recipient_json` is `null` when the caller has no publication object.
pub(crate) fn publication(
    recipient_json: &str,
    public_key: Option<Vec<u8>>,
    private_key: Option<Zeroizing<Vec<u8>>>,
) -> Option<RecipientPublication> {
    let meta = json(recipient_json);
    meta.is_object().then(|| RecipientPublication {
        key_suite_id: meta["keySuiteId"].clone(),
        key_kind: meta["keyKind"].clone(),
        key_version: meta["keyVersion"].clone(),
        public_key,
        private_key,
    })
}

/// Seals a 32-byte key with fresh randomness; returns the canonical base64url package.
#[frb(sync)]
pub fn key_wrapper_seal(
    descriptor_json: String,
    wrapped_key: &SecretKeyHandle,
    recipient_json: String,
    public_key: Option<Vec<u8>>,
) -> CryptoResult<String> {
    let descriptor = json(&descriptor_json);
    let recipient = publication(&recipient_json, public_key, None);
    key_wrapper_api::seal_key(
        &descriptor,
        wrapped_key.bytes(&purpose_kinds(&descriptor))?,
        recipient.as_ref(),
    )
    .map_err(wrapper_error)
}

/// Kinds a Member-held key-wrapper package may carry.
const WRAPPED_KINDS: [KeyKind; 2] = [KeyKind::VaultKey, KeyKind::VaultDiscoveryKey];

/// The wrapped kinds the descriptor's purpose names, so a wrapper cannot relabel a key's role.
fn purpose_kinds(descriptor: &Value) -> Vec<KeyKind> {
    KeyKind::wrapped_by_purpose(descriptor.get("purpose").and_then(Value::as_u64))
        .iter()
        .copied()
        .filter(|kind| WRAPPED_KINDS.contains(kind))
        .collect()
}

/// Key-wrapper purpose of a ReasonDEK, the only key the Vault Agent Message key may open.
const REASON_DEK_PURPOSE: u64 = 3;

/// Opens a base64url package into a handle of `kind`; descriptor and recipient come from
/// authenticated state. A Member or account private key opens the kind its purpose names; the Vault
/// Agent Message private key opens only a ReasonDEK (`reason-key`).
#[frb(sync)]
pub fn key_wrapper_open(
    descriptor_json: String,
    encoded_package: String,
    recipient_json: String,
    public_key: Option<Vec<u8>>,
    private_key: &SecretKeyHandle,
    kind: String,
) -> CryptoResult<SecretKeyHandle> {
    let descriptor = json(&descriptor_json);
    let message_key = private_key.kind() == KeyKind::VaultAgentMessagePrivateKey.name();
    let kind = KeyKind::from_name(&kind)
        .filter(|kind| {
            if message_key {
                *kind == KeyKind::ReasonKey
                    && descriptor.get("purpose").and_then(Value::as_u64) == Some(REASON_DEK_PURPOSE)
            } else {
                purpose_kinds(&descriptor).contains(kind)
            }
        })
        .ok_or_else(|| handle_error(KeyHandleError::WrongKind))?;
    let private_bytes = if message_key {
        Zeroizing::new(
            private_key
                .bytes(&[KeyKind::VaultAgentMessagePrivateKey])?
                .to_vec(),
        )
    } else {
        private_key.recipient_bytes()?
    };
    let recipient = publication(&recipient_json, public_key, Some(private_bytes));
    let key = key_wrapper_api::open_key(
        &descriptor,
        &Value::String(encoded_package),
        recipient.as_ref(),
    )
    .map_err(wrapper_error)?;
    SecretKeyHandle::wrap(kind, Zeroizing::new(key.to_vec()))
}

#[frb(sync)]
pub fn key_wrapper_encode_context(descriptor_json: String) -> CryptoResult<Vec<u8>> {
    key_wrapper_api::encode_context(&json(&descriptor_json)).map_err(wrapper_error)
}

#[frb(sync)]
pub fn key_wrapper_fingerprint(
    suite_id: String,
    key_kind: f64,
    public_key: Vec<u8>,
) -> CryptoResult<Vec<u8>> {
    key_wrapper_api::compute_recipient_fingerprint(&suite_id, key_kind, &public_key)
        .map(|fingerprint| fingerprint.to_vec())
        .map_err(wrapper_error)
}

#[frb(sync)]
pub fn key_wrapper_public_key(
    suite_id: String,
    private_key: &SecretKeyHandle,
) -> CryptoResult<Vec<u8>> {
    let private_key = private_key.bytes(&[
        KeyKind::MemberPrivateKey,
        KeyKind::VaultAgentMessagePrivateKey,
        KeyKind::ApproverMessagePrivateKey,
    ])?;
    key_wrapper_api::derive_recipient_public_key(&suite_id, private_key).map_err(wrapper_error)
}

#[frb(sync)]
pub fn signing_key_fingerprint(publication_json: String) -> CryptoResult<Vec<u8>> {
    signature_suite_api::signing_key_fingerprint(&json(&publication_json))
        .map(|fingerprint| fingerprint.to_vec())
        .map_err(suite_error)
}

#[frb(sync)]
pub fn derive_signing_public_key(
    suite_id: String,
    private_key: &SecretKeyHandle,
) -> CryptoResult<Vec<u8>> {
    let private_key = private_key.bytes(&[KeyKind::SigningPrivateKey])?;
    signature_suite_api::derive_signing_public_key(&Value::String(suite_id), private_key)
        .map_err(suite_error)
}

/// Returns the encoded signature envelope (hedged ML-DSA).
#[frb(sync)]
pub fn sign_with_suite(
    suite_id: String,
    private_key: &SecretKeyHandle,
    context_json: String,
    message: Vec<u8>,
) -> CryptoResult<String> {
    let private_key = private_key.bytes(&[KeyKind::SigningPrivateKey])?;
    signature_suite_api::sign_with_suite(
        &Value::String(suite_id),
        private_key,
        &json(&context_json),
        &message,
    )
    .map_err(suite_error)
}

/// The suite comes from the pinned publication, never from the envelope.
#[frb(sync)]
pub fn verify_with_suite(
    pinned_json: String,
    publication_json: String,
    envelope_json: String,
    context_json: String,
    message: Vec<u8>,
) -> CryptoResult<()> {
    signature_suite_api::verify_with_suite(
        &json(&pinned_json),
        &json(&publication_json),
        &json(&envelope_json),
        &json(&context_json),
        &message,
    )
    .map_err(suite_error)
}

/// RFC 10073 message representative `M'` (vectors).
#[frb(sync)]
pub fn composite_message_representative(
    message: Vec<u8>,
    context: Vec<u8>,
) -> CryptoResult<Vec<u8>> {
    signature_suite_api::composite_message_representative(&message, &context).map_err(|_| {
        PalladinCryptoException::new("RangeError", "Composite context exceeds 255 bytes")
    })
}

/// `palladin-ed25519-mldsa65-v1` public key of `ML-DSA seed || Ed25519 seed`.
#[frb(sync)]
pub fn composite_public_key(private_key: &SecretKeyHandle) -> CryptoResult<Vec<u8>> {
    let private_key = private_key.bytes(&[KeyKind::SigningPrivateKey])?;
    signature_suite_api::composite_public_key_of(private_key).map_err(suite_error)
}

/// Composite signature with a raw context (hedged ML-DSA).
#[frb(sync)]
pub fn composite_sign(
    private_key: &SecretKeyHandle,
    message: Vec<u8>,
    context: Vec<u8>,
) -> CryptoResult<Vec<u8>> {
    let private_key = private_key.bytes(&[KeyKind::SigningPrivateKey])?;
    signature_suite_api::composite_sign(private_key, &message, &context).map_err(composite_error)
}

pub(crate) fn composite_error(error_value: SignatureSuiteError) -> PalladinCryptoException {
    match error_value {
        SignatureSuiteError::InvalidContext => {
            PalladinCryptoException::new("RangeError", "Composite context exceeds 255 bytes")
        }
        other => suite_error(other),
    }
}

#[frb(sync)]
pub fn composite_verify(
    public_key: Vec<u8>,
    message: Vec<u8>,
    context: Vec<u8>,
    signature: Vec<u8>,
) -> bool {
    signature_suite_api::composite_verify(&public_key, &message, &context, &signature)
}

/// A generated key pair: the public key and the private key as a handle, taken once.
#[frb(opaque)]
pub struct KeyPairHandle {
    public_key: Vec<u8>,
    private_key: Option<SecretKeyHandle>,
}

impl KeyPairHandle {
    pub(crate) fn new(public_key: Vec<u8>, private_key: SecretKeyHandle) -> Self {
        Self {
            public_key,
            private_key: Some(private_key),
        }
    }

    #[frb(sync, getter)]
    pub fn public_key(&self) -> Vec<u8> {
        self.public_key.clone()
    }

    /// The private key; a second call fails.
    #[frb(sync)]
    pub fn take_private_key(&mut self) -> CryptoResult<SecretKeyHandle> {
        self.private_key
            .take()
            .ok_or_else(|| handle_error(KeyHandleError::WrongKind))
    }
}

/// A fresh Member key pair under the wrapper suite `suite_id`.
#[frb(sync)]
pub fn generate_member_key_pair(suite_id: String) -> CryptoResult<KeyPairHandle> {
    let (public_key, private_key) =
        key_wrapper_api::generate_recipient_key_pair(&suite_id).map_err(wrapper_error)?;
    Ok(KeyPairHandle::new(
        public_key,
        SecretKeyHandle::from_key(private_key),
    ))
}
