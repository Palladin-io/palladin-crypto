//! Passkeys for external services: WebAuthn registration and assertion over a `passkey`
//! MemberSecret.
//!
//! SECURITY: this module does not decide whether a page may use an rpId. The caller must take the
//! origin from the browser or operating system, never from the page, and check that the rpId is
//! the origin's host or a registrable parent of it (HTTPS, Public Suffix List) and that the user
//! approved the operation in Palladin's own UI. The flags below assert that approval.

mod key;

use palladin_crypto_primitives::{hash, rng};
use serde_json::{Value, json};
use zeroize::{Zeroize, Zeroizing};

use crate::encoding::{from_base64_url, to_base64_url};
use crate::js_value::safe_integer;
use crate::vault_plaintext::js::zeroize_json;
use crate::vault_plaintext::{MemberSecret, validate_passkey_content};

pub use key::PasskeyAlgorithm;
use key::PrivateKey;

/// Palladin's authenticator model identifier, `9d00a881-d4d0-4a34-b970-0e931d06e6ac`. Permanent:
/// services store it with each credential.
pub const AAGUID: [u8; 16] = [
    0x9d, 0x00, 0xa8, 0x81, 0xd4, 0xd0, 0x4a, 0x34, 0xb9, 0x70, 0x0e, 0x93, 0x1d, 0x06, 0xe6, 0xac,
];

const CREDENTIAL_ID_BYTES: usize = 32;
const CLIENT_DATA_HASH_BYTES: usize = 32;

const USER_PRESENT: u8 = 0x01;
const USER_VERIFIED: u8 = 0x04;
const BACKUP_ELIGIBLE: u8 = 0x08;
const BACKUP_STATE: u8 = 0x10;
const ATTESTED_CREDENTIAL_DATA: u8 = 0x40;
/// An unlocked Vault is the user verification and every passkey is synchronized.
const ASSERTION_FLAGS: u8 = USER_PRESENT | USER_VERIFIED | BACKUP_ELIGIBLE | BACKUP_STATE;

/// Never carries a field value or key material.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum PasskeyError {
    #[error("unsupported-algorithm")]
    UnsupportedAlgorithm,
    #[error("invalid-key")]
    InvalidKey,
    /// An RFC 9881 `expandedKey` without its seed, which the stored seed form cannot represent.
    #[error("expanded-key-only")]
    ExpandedKeyOnly,
    #[error("invalid-input")]
    InvalidInput,
    #[error("not-a-passkey")]
    NotAPasskey,
    #[error("rp-id-mismatch")]
    RpIdMismatch,
    #[error("invalid-client-data-hash")]
    InvalidClientDataHash,
    #[error("operation-failed")]
    OperationFailed,
}

/// JSON `{content, attestationObject, authenticatorData, publicKey, publicKeyAlgorithm}` with
/// base64url bytes; `content` holds the private key, so the value is wiped on drop.
pub struct CreatedPasskey(Value);

impl CreatedPasskey {
    #[must_use]
    pub fn as_value(&self) -> &Value {
        &self.0
    }
}

impl Drop for CreatedPasskey {
    fn drop(&mut self) {
        zeroize_json(&mut self.0);
    }
}

/// Creates a credential for `{rpId, rpName, userHandle, username, userDisplayName, algorithms,
/// createdAt}`. `algorithms` are the COSE identifiers of the service's `public-key` parameters;
/// pass an empty list only when the service sent an empty one.
pub fn create_credential(input: &Value) -> Result<CreatedPasskey, PasskeyError> {
    let algorithm = select_algorithm(&input["algorithms"])?;
    let credential_id =
        rng::array::<CREDENTIAL_ID_BYTES>().map_err(|_| PasskeyError::OperationFailed)?;
    create_with(input, &credential_id, &PrivateKey::generate(algorithm)?)
}

/// [`create_credential`] with a fixed credential ID and PKCS#8 key, to reproduce vectors.
#[cfg(feature = "test-vectors")]
pub fn create_credential_with_randomness(
    input: &Value,
    credential_id: &[u8; CREDENTIAL_ID_BYTES],
    private_key: &[u8],
) -> Result<CreatedPasskey, PasskeyError> {
    let key = PrivateKey::from_pkcs8(private_key)?;
    if select_algorithm(&input["algorithms"])? != key.algorithm {
        return Err(PasskeyError::InvalidKey);
    }
    create_with(input, credential_id, &key)
}

/// [`PasskeyAlgorithm::select`] over a JSON array of COSE identifiers.
pub fn select_algorithm(accepted: &Value) -> Result<PasskeyAlgorithm, PasskeyError> {
    let accepted: Vec<i64> = accepted
        .as_array()
        .and_then(|items| items.iter().map(safe_integer).collect())
        .ok_or(PasskeyError::InvalidInput)?;
    PasskeyAlgorithm::select(&accepted)
}

fn create_with(
    input: &Value,
    credential_id: &[u8; CREDENTIAL_ID_BYTES],
    key: &PrivateKey,
) -> Result<CreatedPasskey, PasskeyError> {
    const FIELDS: [&str; 7] = [
        "rpId",
        "rpName",
        "userHandle",
        "username",
        "userDisplayName",
        "algorithms",
        "createdAt",
    ];
    let object = input
        .as_object()
        .filter(|object| {
            object.len() == FIELDS.len() && FIELDS.iter().all(|field| object.contains_key(*field))
        })
        .ok_or(PasskeyError::InvalidInput)?;
    // Only an imported passkey may lack the user handle.
    let rp_id = object["rpId"].as_str().ok_or(PasskeyError::InvalidInput)?;
    if !object["userHandle"].is_string() {
        return Err(PasskeyError::InvalidInput);
    }
    let private_key = key.to_pkcs8()?;
    let mut created = CreatedPasskey(json!({
        "content": {
            "credentialId": to_base64_url(credential_id),
            "rpId": rp_id,
            "rpName": object["rpName"],
            "userHandle": object["userHandle"],
            "username": object["username"],
            "userDisplayName": object["userDisplayName"],
            "algorithm": key.algorithm.cose(),
            "privateKey": to_base64_url(&private_key),
            "createdAt": object["createdAt"],
            "notes": null,
            "customFields": [],
        },
    }));
    validate_passkey_content(&created.0["content"]).map_err(|_| PasskeyError::InvalidInput)?;
    let public_key = key.public_key()?;
    let mut authenticator_data =
        authenticator_data(rp_id, ASSERTION_FLAGS | ATTESTED_CREDENTIAL_DATA);
    authenticator_data.extend_from_slice(&AAGUID);
    authenticator_data.extend_from_slice(&(CREDENTIAL_ID_BYTES as u16).to_be_bytes());
    authenticator_data.extend_from_slice(credential_id);
    authenticator_data.extend_from_slice(&public_key.to_cose());
    created.0["attestationObject"] = json!(to_base64_url(&attestation_object(&authenticator_data)));
    created.0["authenticatorData"] = json!(to_base64_url(&authenticator_data));
    created.0["publicKey"] = json!(to_base64_url(&public_key.to_spki()));
    created.0["publicKeyAlgorithm"] = json!(key.algorithm.cose());
    Ok(created)
}

/// `rpIdHash || flags || signCount`. The counter stays 0: a synchronized passkey has no single
/// device that could count.
fn authenticator_data(rp_id: &str, flags: u8) -> Vec<u8> {
    let mut data = hash::sha256(rp_id.as_bytes()).to_vec();
    data.push(flags);
    data.extend_from_slice(&[0; 4]);
    data
}

/// CTAP2 canonical CBOR of `{"fmt": "none", "attStmt": {}, "authData": data}`. `data` is always
/// longer than 127 bytes and shorter than 64 KiB.
fn attestation_object(data: &[u8]) -> Vec<u8> {
    let mut object = b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData".to_vec();
    match u8::try_from(data.len()) {
        Ok(length) => object.extend_from_slice(&[0x58, length]),
        Err(_) => {
            object.push(0x59);
            object.extend_from_slice(&(data.len() as u16).to_be_bytes());
        }
    }
    object.extend_from_slice(data);
    object
}

/// Signs one assertion with the passkey of a validated MemberSecret. `expected_rp_id` is the rpId
/// the caller authorized for the live origin, never the one read from the Entry. The result is
/// JSON `{credentialId, authenticatorData, signature, userHandle}` with base64url bytes.
pub fn sign_assertion(
    secret: &MemberSecret,
    expected_rp_id: &str,
    client_data_hash: &[u8],
) -> Result<Value, PasskeyError> {
    sign_with(secret, expected_rp_id, client_data_hash, None)
}

/// [`sign_assertion`] with fixed ML-DSA randomness, to reproduce vectors.
#[cfg(feature = "test-vectors")]
pub fn sign_assertion_with_randomness(
    secret: &MemberSecret,
    expected_rp_id: &str,
    client_data_hash: &[u8],
    randomness: &[u8; 32],
) -> Result<Value, PasskeyError> {
    sign_with(
        secret,
        expected_rp_id,
        client_data_hash,
        Some(crate::Fixed(randomness)),
    )
}

fn sign_with(
    secret: &MemberSecret,
    expected_rp_id: &str,
    client_data_hash: &[u8],
    randomness: Option<crate::Fixed<'_, 32>>,
) -> Result<Value, PasskeyError> {
    let secret = secret.as_value();
    if secret["entryType"] != "passkey" {
        return Err(PasskeyError::NotAPasskey);
    }
    sign_content(
        &secret["content"],
        expected_rp_id,
        client_data_hash,
        randomness,
    )
}

fn sign_content(
    content: &Value,
    expected_rp_id: &str,
    client_data_hash: &[u8],
    randomness: Option<crate::Fixed<'_, 32>>,
) -> Result<Value, PasskeyError> {
    if client_data_hash.len() != CLIENT_DATA_HASH_BYTES {
        return Err(PasskeyError::InvalidClientDataHash);
    }
    if content["rpId"] != expected_rp_id {
        return Err(PasskeyError::RpIdMismatch);
    }
    let key = content_private_key(content)?;
    let authenticator_data = authenticator_data(expected_rp_id, ASSERTION_FLAGS);
    let signature = key.sign(
        &[&authenticator_data[..], client_data_hash].concat(),
        randomness,
    )?;
    Ok(json!({
        "credentialId": content["credentialId"],
        "authenticatorData": to_base64_url(&authenticator_data),
        "signature": to_base64_url(&signature),
        "userHandle": content["userHandle"],
    }))
}

/// The passkey an Agent runtime received through a Grant. It signs assertions and never exposes
/// its private key; the rpId it signs for comes from the authenticated Grant, not from the page.
pub struct AgentPasskey(Value);

impl AgentPasskey {
    /// `content` is authenticated passkey content (Grant payload or MemberSecret) with at least
    /// `credentialId`, `rpId`, `userHandle`, `algorithm` and `privateKey`.
    pub(crate) fn from_authenticated_content(content: &Value) -> Result<Self, PasskeyError> {
        let passkey = Self(json!({
            "credentialId": content["credentialId"],
            "rpId": content["rpId"],
            "userHandle": content["userHandle"],
            "algorithm": content["algorithm"],
            "privateKey": content["privateKey"],
        }));
        let valid_id = passkey.0["credentialId"]
            .as_str()
            .and_then(|id| from_base64_url(id, Some(1023)).ok())
            .is_some_and(|bytes| bytes.len() >= 16);
        let valid_handle = match &passkey.0["userHandle"] {
            Value::Null => true,
            Value::String(handle) => {
                from_base64_url(handle, Some(64)).is_ok_and(|bytes| !bytes.is_empty())
            }
            _ => false,
        };
        if !valid_id
            || !valid_handle
            || !passkey.0["rpId"].as_str().is_some_and(is_rp_id)
            || !has_valid_private_key(&passkey.0)
        {
            return Err(PasskeyError::InvalidInput);
        }
        Ok(passkey)
    }

    /// The rpId bound to this passkey by the Grant.
    #[must_use]
    pub fn rp_id(&self) -> &str {
        self.0["rpId"].as_str().unwrap_or_default()
    }

    /// Signs one assertion like [`sign_assertion`]. `expected_rp_id` is the rpId the runtime
    /// authorized for the browser-reported origin; another passkey's site fails with
    /// `rp-id-mismatch`.
    pub fn sign_assertion(
        &self,
        expected_rp_id: &str,
        client_data_hash: &[u8],
    ) -> Result<Value, PasskeyError> {
        sign_content(&self.0, expected_rp_id, client_data_hash, None)
    }
}

impl Drop for AgentPasskey {
    fn drop(&mut self) {
        zeroize_json(&mut self.0);
    }
}

impl std::fmt::Debug for AgentPasskey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("AgentPasskey([REDACTED])")
    }
}

/// Checks a PKCS#8 key from an import and returns its COSE algorithm and the canonical PKCS#8
/// encoding Palladin stores.
pub fn normalize_private_key(
    pkcs8: &[u8],
) -> Result<(PasskeyAlgorithm, Zeroizing<Vec<u8>>), PasskeyError> {
    let key = PrivateKey::from_pkcs8(pkcs8)?;
    Ok((key.algorithm, key.to_pkcs8()?))
}

/// The key of a passkey `content`, which must belong to its declared `algorithm`.
fn content_private_key(content: &Value) -> Result<PrivateKey, PasskeyError> {
    let encoded = content["privateKey"]
        .as_str()
        .ok_or(PasskeyError::InvalidKey)?;
    let der = Zeroizing::new(
        from_base64_url(encoded, Some(key::MAX_PKCS8_BYTES))
            .map_err(|_| PasskeyError::InvalidKey)?,
    );
    let key = PrivateKey::from_pkcs8(&der)?;
    if safe_integer(&content["algorithm"]) == Some(key.algorithm.cose()) {
        Ok(key)
    } else {
        Err(PasskeyError::InvalidKey)
    }
}

pub(crate) fn has_valid_private_key(content: &Value) -> bool {
    content_private_key(content).is_ok()
}

/// Writers store one encoding per key; an invalid key is left for the validation to reject.
pub(crate) fn canonicalize_private_key(content: &mut Value) {
    let Ok(canonical) = content_private_key(content).and_then(|key| key.to_pkcs8()) else {
        return;
    };
    if let Some(Value::String(stored)) = content.get_mut("privateKey") {
        let mut previous = std::mem::replace(stored, to_base64_url(&canonical));
        previous.zeroize();
    }
}

/// A WebAuthn rpId as Palladin stores it: a lower-case ASCII (punycode) domain, or `localhost`.
/// No port, scheme, IP address or trailing dot. Whether it is a public suffix is the caller's
/// check.
pub(crate) fn is_rp_id(text: &str) -> bool {
    let label = |label: &str| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    };
    text.len() <= 253
        && text.split('.').all(label)
        // The WHATWG host parser also refuses invalid punycode and reads `127.1` as an address.
        && matches!(url::Host::parse(text), Ok(url::Host::Domain(host)) if host == text)
}
