//! `SecretKeyHandle`: the JavaScript side of `palladin_crypto::key_handle::SecretKey`. The glue
//! is generated with `--weak-refs`, so an unreachable handle is also freed (and zeroed) by a
//! FinalizationRegistry; `free()` remains the deterministic path.

use palladin_crypto::key_handle::{KeyHandleError, KeyKind, SecretKey};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::error;

#[wasm_bindgen]
pub struct SecretKeyHandle(SecretKey);

pub(crate) fn handle_error(code: KeyHandleError) -> JsError {
    error("KeyHandleError", code)
}

fn kind(name: &str) -> Result<KeyKind, JsError> {
    KeyKind::from_name(name).ok_or_else(|| handle_error(KeyHandleError::WrongKind))
}

/// A key-wrapper recipient private key for the byte-oriented publication types.
pub(crate) fn recipient_key(handle: &SecretKeyHandle) -> Result<Vec<u8>, JsError> {
    handle
        .bytes(&[KeyKind::MemberPrivateKey, KeyKind::AccountPrivateKey])
        .map(<[u8]>::to_vec)
}

impl SecretKeyHandle {
    pub(crate) fn from_key(key: SecretKey) -> Self {
        Self(key)
    }

    pub(crate) fn wrap(kind: KeyKind, bytes: Zeroizing<Vec<u8>>) -> Result<Self, JsError> {
        SecretKey::new(kind, bytes).map(Self).map_err(handle_error)
    }

    pub(crate) fn key(&self) -> &SecretKey {
        &self.0
    }

    pub(crate) fn bytes(&self, kinds: &[KeyKind]) -> Result<&[u8], JsError> {
        self.0.require(kinds).map_err(handle_error)
    }
}

#[wasm_bindgen]
impl SecretKeyHandle {
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn kind(&self) -> String {
        self.0.kind().name().to_owned()
    }

    /// Same kind and bytes, compared in constant time; reveals nothing else.
    #[must_use]
    pub fn matches(&self, other: &SecretKeyHandle) -> bool {
        self.0.matches(&other.0)
    }

    /// Transitional (decision 34): imports a key a consumer still holds as bytes. Removed
    /// with the byte APIs after the second consumer round.
    #[wasm_bindgen(js_name = importBytes)]
    pub fn import_bytes(kind_name: &str, bytes: Vec<u8>) -> Result<SecretKeyHandle, JsError> {
        Ok(Self(SecretKey::from_caller_bytes(
            kind(kind_name)?,
            Zeroizing::new(bytes),
        )))
    }

    /// Transitional (decision 34): the bytes for a consumer that still takes them. Removed
    /// with the byte APIs after the second consumer round.
    #[wasm_bindgen(js_name = exportBytes)]
    #[must_use]
    pub fn export_bytes(&self) -> Vec<u8> {
        self.0
            .require(&[self.0.kind()])
            .map(<[u8]>::to_vec)
            .unwrap_or_default()
    }

    /// The Master Key for the native device envelope only (decision 27).
    #[wasm_bindgen(js_name = exportForDeviceEnvelope)]
    pub fn export_for_device_envelope(&self) -> Result<Vec<u8>, JsError> {
        self.0
            .export_for_device_envelope()
            .map(|bytes| bytes.to_vec())
            .map_err(handle_error)
    }

    /// The Master Key opened from the native device envelope.
    #[wasm_bindgen(js_name = importFromDeviceEnvelope)]
    pub fn import_from_device_envelope(mut bytes: Vec<u8>) -> Result<SecretKeyHandle, JsError> {
        SecretKey::import_from_device_envelope(&mut bytes)
            .map(Self)
            .map_err(handle_error)
    }
}

/// A public key with its private key handle, taken once.
#[wasm_bindgen]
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
}

#[wasm_bindgen]
impl KeyPairHandle {
    #[wasm_bindgen(getter, js_name = publicKey)]
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        self.public_key.clone()
    }

    #[wasm_bindgen(js_name = takePrivateKey)]
    pub fn take_private_key(&mut self) -> Result<SecretKeyHandle, JsError> {
        self.private_key
            .take()
            .ok_or_else(|| handle_error(KeyHandleError::WrongKind))
    }
}

/// A signing key publication with its private key handle, taken once.
#[wasm_bindgen]
pub struct PublishedSigningKey {
    publication: String,
    private_key: Option<SecretKeyHandle>,
}

impl PublishedSigningKey {
    pub(crate) fn new(publication: String, private_key: SecretKeyHandle) -> Self {
        Self {
            publication,
            private_key: Some(private_key),
        }
    }
}

#[wasm_bindgen]
impl PublishedSigningKey {
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn publication(&self) -> String {
        self.publication.clone()
    }

    #[wasm_bindgen(js_name = takePrivateKey)]
    pub fn take_private_key(&mut self) -> Result<SecretKeyHandle, JsError> {
        self.private_key
            .take()
            .ok_or_else(|| handle_error(KeyHandleError::WrongKind))
    }
}
