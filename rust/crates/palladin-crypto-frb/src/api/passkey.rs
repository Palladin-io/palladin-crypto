//! Passkeys for external services: WebAuthn registration, assertion and key import.

use flutter_rust_bridge::frb;
use palladin_crypto::passkey::{self, PasskeyAlgorithm, PasskeyError};
use palladin_crypto::vault_plaintext::checked_member_secret;
use zeroize::Zeroizing;

use super::error::{CryptoResult, PalladinCryptoException};
use super::plaintext::{json, plaintext_error};

pub(super) fn passkey_error(code: PasskeyError) -> PalladinCryptoException {
    PalladinCryptoException::new("PasskeyError", code)
}

/// A checked key of an import: the COSE algorithm and the canonical PKCS#8 encoding to store.
pub struct PasskeyPrivateKey {
    pub algorithm: i32,
    pub pkcs8: Vec<u8>,
}

/// ML-DSA-65 (-49) whenever the service accepts it, else ES256 (-7). An empty list means the
/// WebAuthn defaults; a list without a supported algorithm fails with `unsupported-algorithm`.
#[frb(sync)]
pub fn passkey_select_algorithm(algorithms: Vec<i32>) -> CryptoResult<i32> {
    let accepted: Vec<i64> = algorithms.into_iter().map(i64::from).collect();
    PasskeyAlgorithm::select(&accepted)
        .map(|algorithm| algorithm.cose() as i32)
        .map_err(passkey_error)
}

/// Creates a credential for `{rpId, rpName, userHandle, username, userDisplayName, algorithms,
/// createdAt}`. The result is `{content, attestationObject, authenticatorData, publicKey,
/// publicKeyAlgorithm}` with base64url bytes; `content` is the MemberSecret content and holds the
/// private key. Save the Entry before answering the service. The caller authorizes the rpId first,
/// as for `passkey_sign`.
#[frb(sync)]
pub fn passkey_create(input_json: String) -> CryptoResult<String> {
    passkey::create_credential(&json(&input_json))
        .map(|created| created.as_value().to_string())
        .map_err(passkey_error)
}

/// Signs `authenticatorData || clientDataHash` with the passkey of a MemberSecret for exactly
/// `expected_rp_id`.
///
/// SECURITY: nothing here checks an origin. The caller takes it from the operating system, never
/// from the request body, checks that the rpId belongs to it (HTTPS and Public Suffix List, or the
/// app's verified domain) and obtains the user's approval. The result is `{credentialId, authenticatorData, signature, userHandle}`
/// with base64url bytes.
#[frb(sync)]
pub fn passkey_sign(
    secret_json: String,
    expected_rp_id: String,
    client_data_hash: Vec<u8>,
) -> CryptoResult<String> {
    let secret_json = Zeroizing::new(secret_json);
    let secret = checked_member_secret(&json(&secret_json)).map_err(plaintext_error)?;
    passkey::sign_assertion(&secret, &expected_rp_id, &client_data_hash)
        .map(|assertion| assertion.to_string())
        .map_err(passkey_error)
}

#[frb(sync)]
pub fn passkey_normalize_private_key(pkcs8: Vec<u8>) -> CryptoResult<PasskeyPrivateKey> {
    let pkcs8 = Zeroizing::new(pkcs8);
    passkey::normalize_private_key(&pkcs8)
        .map(|(algorithm, key)| PasskeyPrivateKey {
            algorithm: algorithm.cose() as i32,
            pkcs8: key.to_vec(),
        })
        .map_err(passkey_error)
}
