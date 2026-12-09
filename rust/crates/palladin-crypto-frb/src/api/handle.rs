//! `SecretKeyHandle`: the Dart side of `palladin_crypto::key_handle::SecretKey`, a RustOpaque
//! object. Dropping the last Dart reference (or `dispose()`) drops the key, which zeroes it.

use flutter_rust_bridge::frb;
use palladin_crypto::key_handle::{KeyHandleError, KeyKind, SecretKey};
use zeroize::Zeroizing;

use super::error::{CryptoResult, PalladinCryptoException};

#[frb(opaque)]
pub struct SecretKeyHandle(SecretKey);

pub(crate) fn handle_error(code: KeyHandleError) -> PalladinCryptoException {
    PalladinCryptoException::new("KeyHandleError", code)
}

/// Symmetric kinds a client may create fresh.
const GENERATED_KINDS: [KeyKind; 4] = [
    KeyKind::VaultKey,
    KeyKind::VaultDiscoveryKey,
    KeyKind::EntryKey,
    KeyKind::ReasonKey,
];

/// Symmetric Vault keys that seal Vault ciphertext.
pub(crate) const VAULT_SYMMETRIC_KINDS: [KeyKind; 4] = GENERATED_KINDS;

fn kind(name: &str) -> CryptoResult<KeyKind> {
    KeyKind::from_name(name).ok_or_else(|| handle_error(KeyHandleError::WrongKind))
}

impl SecretKeyHandle {
    pub(crate) fn wrap(kind: KeyKind, bytes: Zeroizing<Vec<u8>>) -> CryptoResult<Self> {
        SecretKey::new(kind, bytes).map(Self).map_err(handle_error)
    }

    pub(crate) fn bytes(&self, kinds: &[KeyKind]) -> CryptoResult<&[u8]> {
        self.0.require(kinds).map_err(handle_error)
    }

    /// A key-wrapper recipient private key: a Member key or the account private key.
    pub(crate) fn recipient_bytes(&self) -> CryptoResult<Zeroizing<Vec<u8>>> {
        self.bytes(&[KeyKind::MemberPrivateKey, KeyKind::AccountPrivateKey])
            .map(|bytes| Zeroizing::new(bytes.to_vec()))
    }

    #[frb(sync, getter)]
    pub fn kind(&self) -> String {
        self.0.kind().name().to_owned()
    }

    /// Same kind and bytes, compared in constant time; reveals nothing else.
    #[frb(sync)]
    pub fn matches(&self, other: &SecretKeyHandle) -> bool {
        self.0.matches(&other.0)
    }

    pub(crate) fn from_key(key: SecretKey) -> Self {
        Self(key)
    }

    pub(crate) fn key_kind(&self) -> KeyKind {
        self.0.kind()
    }

    /// A fresh random symmetric key of a generated kind: `vault-key`, `vault-discovery-key`,
    /// `entry-key` or `reason-key`.
    #[frb(sync)]
    pub fn generate(kind_name: String) -> CryptoResult<SecretKeyHandle> {
        let kind = kind(&kind_name)?;
        if !GENERATED_KINDS.contains(&kind) {
            return Err(handle_error(KeyHandleError::WrongKind));
        }
        let bytes = palladin_crypto_primitives::rng::array::<32>()
            .map_err(|_| PalladinCryptoException::new("Error", "randomness unavailable"))?;
        Self::wrap(kind, Zeroizing::new(bytes.to_vec()))
    }

    /// Transitional (decision 34): imports a key a consumer still holds as bytes. Removed
    /// with the byte APIs after the second consumer round.
    #[frb(sync)]
    pub fn import_bytes(kind_name: String, bytes: Vec<u8>) -> CryptoResult<SecretKeyHandle> {
        Ok(Self(SecretKey::from_caller_bytes(
            kind(&kind_name)?,
            Zeroizing::new(bytes),
        )))
    }

    /// Transitional (decision 34): the bytes for a consumer that still takes them. Removed
    /// with the byte APIs after the second consumer round.
    #[frb(sync)]
    pub fn export_bytes(&self) -> Vec<u8> {
        self.0
            .require(&[self.0.kind()])
            .map(<[u8]>::to_vec)
            .unwrap_or_default()
    }

    /// The Master Key for the native biometric device envelope only (decision 27).
    #[frb(sync)]
    pub fn export_for_device_envelope(&self) -> CryptoResult<Vec<u8>> {
        self.0
            .export_for_device_envelope()
            .map(|bytes| bytes.to_vec())
            .map_err(handle_error)
    }

    /// The Master Key opened natively from the device envelope.
    #[frb(sync)]
    pub fn import_from_device_envelope(mut bytes: Vec<u8>) -> CryptoResult<SecretKeyHandle> {
        SecretKey::import_from_device_envelope(&mut bytes)
            .map(Self)
            .map_err(handle_error)
    }
}
