use flutter_rust_bridge::frb;
use palladin_crypto::account_kdf::{self, IdentityOutputs, SecretKeyError};
use zeroize::Zeroizing;

use super::error::{CryptoResult, PalladinCryptoException};

/// Identity KDF outputs: the server authentication credential and the Master Key.
pub struct IdentityKeyMaterial {
    pub auth_credential: Vec<u8>,
    pub master_key: Vec<u8>,
}

fn outputs(value: IdentityOutputs) -> IdentityKeyMaterial {
    IdentityKeyMaterial {
        auth_credential: value.auth_credential.to_vec(),
        master_key: value.master_key.to_vec(),
    }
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
        .map(outputs)
        .map_err(|error_value| PalladinCryptoException::new("Error", error_value))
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
        .map(outputs)
        .map_err(|error_value| PalladinCryptoException::new("Error", error_value))
}

#[frb(sync)]
pub fn identity_v1_outputs_from_root(
    root: Vec<u8>,
    account_id: String,
    salt: Vec<u8>,
) -> CryptoResult<IdentityKeyMaterial> {
    let root = Zeroizing::new(root);
    account_kdf::derive_v1_outputs_from_root(&root, &account_id, &salt)
        .map(outputs)
        .map_err(|_| {
            PalladinCryptoException::new(
                "TypeError",
                "Identity account ID must be an RFC 4122 UUID",
            )
        })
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
        .map(outputs)
        .map_err(|_| {
            PalladinCryptoException::new("Error", "UUID must be canonical lowercase RFC 4122 text")
        })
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
