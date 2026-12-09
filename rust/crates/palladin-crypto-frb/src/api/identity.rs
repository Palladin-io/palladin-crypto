use flutter_rust_bridge::frb;
use palladin_crypto::account_kdf::{self, IdentityOutputs, SecretKeyError};
use palladin_crypto::key_handle::{KeyHandleError, KeyKind};
use zeroize::Zeroizing;

use super::error::{CryptoResult, PalladinCryptoException};
use super::handle::SecretKeyHandle;

/// Identity KDF outputs: the server authentication credential and the Master Key handle,
/// taken once.
#[frb(opaque)]
pub struct IdentityKeyMaterial {
    auth_credential: Vec<u8>,
    master_key: Option<SecretKeyHandle>,
}

impl IdentityKeyMaterial {
    #[frb(sync, getter)]
    pub fn auth_credential(&self) -> Vec<u8> {
        self.auth_credential.clone()
    }

    #[frb(sync)]
    pub fn take_master_key(&mut self) -> CryptoResult<SecretKeyHandle> {
        self.master_key
            .take()
            .ok_or_else(|| super::handle::handle_error(KeyHandleError::WrongKind))
    }
}

fn outputs(value: IdentityOutputs) -> CryptoResult<IdentityKeyMaterial> {
    Ok(IdentityKeyMaterial {
        auth_credential: value.auth_credential.to_vec(),
        master_key: Some(SecretKeyHandle::wrap(
            KeyKind::MasterKey,
            Zeroizing::new(value.master_key.to_vec()),
        )?),
    })
}

fn secret_key_error(error_value: SecretKeyError) -> PalladinCryptoException {
    PalladinCryptoException::new("SecretKeyError", error_value.code())
}

/// Identity KDF v1 (password only). Argon2id runs on a worker thread.
pub fn identity_v1_derive(
    password: String,
    account_id: String,
    kdf_salt: Vec<u8>,
) -> CryptoResult<IdentityKeyMaterial> {
    let password = Zeroizing::new(password);
    account_kdf::derive_v1(&password, &account_id, &kdf_salt)
        .map_err(|error_value| PalladinCryptoException::new("Error", error_value))
        .and_then(outputs)
}

/// Identity KDF v2 (password + Account Secret). Argon2id runs on a worker thread.
pub fn identity_v2_derive(
    password: String,
    account_secret: Vec<u8>,
    account_id: String,
    kdf_salt: Vec<u8>,
) -> CryptoResult<IdentityKeyMaterial> {
    let password = Zeroizing::new(password);
    let account_secret = Zeroizing::new(account_secret);
    account_kdf::derive_v2(&password, &account_secret, &account_id, &kdf_salt)
        .map_err(|error_value| PalladinCryptoException::new("Error", error_value))
        .and_then(outputs)
}

#[frb(sync)]
pub fn identity_v1_outputs_from_root(
    root: Vec<u8>,
    account_id: String,
    salt: Vec<u8>,
) -> CryptoResult<IdentityKeyMaterial> {
    let root = Zeroizing::new(root);
    account_kdf::derive_v1_outputs_from_root(&root, &account_id, &salt)
        .map_err(|_| {
            PalladinCryptoException::new(
                "TypeError",
                "Identity account ID must be an RFC 4122 UUID",
            )
        })
        .and_then(outputs)
}

#[frb(sync)]
pub fn identity_v2_prehash(password: Vec<u8>, account_secret: Vec<u8>) -> CryptoResult<Vec<u8>> {
    let password = Zeroizing::new(password);
    let account_secret = Zeroizing::new(account_secret);
    account_kdf::account_secret_password_prehash(&password, &account_secret)
        .map(|prehash| prehash.to_vec())
        .map_err(|error_value| PalladinCryptoException::new("Error", error_value))
}

#[frb(sync)]
pub fn identity_v2_outputs_from_root(
    root: Vec<u8>,
    account_id: String,
    salt: Vec<u8>,
) -> CryptoResult<IdentityKeyMaterial> {
    let root = Zeroizing::new(root);
    account_kdf::derive_v2_outputs_from_root(&root, &account_id, &salt)
        .map_err(|_| {
            PalladinCryptoException::new("Error", "UUID must be canonical lowercase RFC 4122 text")
        })
        .and_then(outputs)
}

#[frb(sync)]
pub fn format_secret_key(account_id: String, account_secret: Vec<u8>) -> CryptoResult<String> {
    let account_secret = Zeroizing::new(account_secret);
    account_kdf::format_secret_key(&account_id, &account_secret)
        .map(|display| display.to_string())
        .map_err(secret_key_error)
}

#[frb(sync)]
pub fn parse_secret_key(account_id: String, display: String) -> CryptoResult<Vec<u8>> {
    let display = Zeroizing::new(display);
    account_kdf::parse_secret_key(&account_id, &display)
        .map(|secret| secret.to_vec())
        .map_err(secret_key_error)
}

#[frb(sync)]
pub fn encode_emergency_kit_qr(
    account_id: String,
    account_secret: Vec<u8>,
) -> CryptoResult<String> {
    let account_secret = Zeroizing::new(account_secret);
    account_kdf::encode_emergency_kit_qr(&account_id, &account_secret)
        .map(|kit| kit.to_string())
        .map_err(secret_key_error)
}

#[frb(sync)]
pub fn parse_emergency_kit_qr(account_id: String, payload: String) -> CryptoResult<Vec<u8>> {
    let payload = Zeroizing::new(payload);
    account_kdf::parse_emergency_kit_qr(&account_id, &payload)
        .map(|secret| secret.to_vec())
        .map_err(secret_key_error)
}

/// The Recovery Key from the recovery phrase (UTF-8, as entered) and its salt. Argon2id runs
/// on a worker thread, never on the caller's.
pub fn derive_recovery_key(phrase: String, salt: Vec<u8>) -> CryptoResult<SecretKeyHandle> {
    let phrase = Zeroizing::new(phrase);
    account_kdf::derive_recovery_key(&phrase, &salt)
        .map(SecretKeyHandle::from_key)
        .map_err(|_| PalladinCryptoException::new("RangeError", "Invalid recovery phrase or salt"))
}
