//! Seals and signatures with caller-chosen randomness or nonces, only to reproduce shared vectors
//! in tests. The deterministic core functions exist only with the `test-vectors` feature, which
//! production builds never enable; without it every function here fails closed.

#![cfg_attr(not(feature = "test-vectors"), allow(unused_variables))]

use flutter_rust_bridge::frb;

use super::error::{CryptoResult, PalladinCryptoException};
use super::primitives::EncapsulationBytes;
use super::transfer::TransferEnvelope;

#[cfg(feature = "test-vectors")]
use {
    super::{primitives, protocol, transfer},
    palladin_crypto::device_pairing::{self, PairingSession},
    palladin_crypto::qr_sign_in::{self, QrSignInMaterial, QrSignInSession},
    palladin_crypto::{key_wrapper_api, signature_suite_api, vault_entry},
    palladin_crypto_primitives::xwing,
    serde_json::Value,
    zeroize::Zeroizing,
};

#[cfg(not(feature = "test-vectors"))]
fn unavailable<T>() -> CryptoResult<T> {
    Err(PalladinCryptoException::new(
        "Error",
        "Deterministic vector functions are not built into this library",
    ))
}

#[cfg(feature = "test-vectors")]
fn fixed<const N: usize>(bytes: Vec<u8>, name: &str) -> CryptoResult<Zeroizing<[u8; N]>> {
    let bytes = Zeroizing::new(bytes);
    <[u8; N]>::try_from(bytes.as_slice())
        .map(Zeroizing::new)
        .map_err(|_| PalladinCryptoException::new("RangeError", format!("Invalid {name} length")))
}

/// Whether this library was built with the deterministic vector functions.
#[frb(sync)]
pub fn vector_functions_available() -> bool {
    cfg!(feature = "test-vectors")
}

#[frb(sync)]
pub fn xwing_encapsulate_for_vectors(
    public_key: Vec<u8>,
    randomness: Vec<u8>,
) -> CryptoResult<EncapsulationBytes> {
    #[cfg(feature = "test-vectors")]
    {
        let randomness = fixed::<{ xwing::ENCAPSULATION_RANDOMNESS_BYTES }>(
            randomness,
            "X-Wing encapsulation randomness",
        )?;
        let (ciphertext, shared) = xwing::encapsulate_deterministic(&public_key, &randomness)
            .map_err(primitives::primitive_error)?;
        Ok(EncapsulationBytes {
            ciphertext: ciphertext.to_vec(),
            shared_secret: shared.to_vec(),
        })
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

#[frb(sync)]
pub fn mldsa65_sign_for_vectors(
    seed: Vec<u8>,
    message: Vec<u8>,
    context: Vec<u8>,
    randomness: Vec<u8>,
) -> CryptoResult<Vec<u8>> {
    #[cfg(feature = "test-vectors")]
    {
        let seed = Zeroizing::new(seed);
        let randomness = fixed::<32>(randomness, "ML-DSA randomness")?;
        palladin_mldsa::SigningKey::from_seed(&seed)
            .and_then(|key| key.sign_with_randomness(&message, &context, &randomness))
            .map_err(primitives::mldsa_error)
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

#[frb(sync)]
pub fn key_wrapper_seal_for_vectors(
    descriptor_json: String,
    wrapped_key: Vec<u8>,
    recipient_json: String,
    public_key: Option<Vec<u8>>,
    randomness: Vec<u8>,
) -> CryptoResult<String> {
    #[cfg(feature = "test-vectors")]
    {
        let wrapped_key = Zeroizing::new(wrapped_key);
        let randomness = fixed::<64>(randomness, "X-Wing encapsulation randomness")?;
        let recipient = protocol::publication(&recipient_json, public_key, None);
        key_wrapper_api::seal_key_with_randomness(
            &protocol::json(&descriptor_json),
            &wrapped_key,
            recipient.as_ref(),
            &randomness,
        )
        .map_err(protocol::wrapper_error)
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

#[frb(sync)]
pub fn sign_with_suite_for_vectors(
    suite_id: String,
    private_key: Vec<u8>,
    context_json: String,
    message: Vec<u8>,
    mldsa_randomness: Vec<u8>,
) -> CryptoResult<String> {
    #[cfg(feature = "test-vectors")]
    {
        let private_key = Zeroizing::new(private_key);
        let randomness = fixed::<32>(mldsa_randomness, "ML-DSA randomness")?;
        signature_suite_api::sign_with_suite_with_randomness(
            &Value::String(suite_id),
            &private_key,
            &protocol::json(&context_json),
            &message,
            &randomness,
        )
        .map_err(protocol::suite_error)
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

#[frb(sync)]
pub fn composite_sign_for_vectors(
    private_key: Vec<u8>,
    message: Vec<u8>,
    context: Vec<u8>,
    mldsa_randomness: Vec<u8>,
) -> CryptoResult<Vec<u8>> {
    #[cfg(feature = "test-vectors")]
    {
        let private_key = Zeroizing::new(private_key);
        let randomness = fixed::<32>(mldsa_randomness, "ML-DSA randomness")?;
        signature_suite_api::composite_sign_with_randomness(
            &private_key,
            &message,
            &context,
            &randomness,
        )
        .map_err(protocol::composite_error)
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

#[frb(sync)]
pub fn pairing_seal_for_vectors(
    account_id: String,
    transfer_id: String,
    challenge: String,
    recipient_public_key: Vec<u8>,
    account_secret: Vec<u8>,
    encapsulation_randomness: Vec<u8>,
) -> CryptoResult<TransferEnvelope> {
    #[cfg(feature = "test-vectors")]
    {
        let account_secret = Zeroizing::new(account_secret);
        let randomness = fixed::<64>(encapsulation_randomness, "X-Wing encapsulation randomness")?;
        let session = PairingSession {
            account_id: &account_id,
            transfer_id: &transfer_id,
            challenge: &challenge,
        };
        device_pairing::seal_account_secret_with_randomness(
            &session,
            &recipient_public_key,
            &account_secret,
            &randomness,
        )
        .map(|(kem_ciphertext, ciphertext)| TransferEnvelope {
            kem_ciphertext,
            ciphertext,
        })
        .map_err(transfer::core_error)
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

#[frb(sync)]
#[allow(clippy::too_many_arguments)]
pub fn qr_sign_in_seal_for_vectors(
    account_id: String,
    sign_in_id: String,
    challenge: String,
    recipient_public_key_digest: String,
    served_challenge: String,
    recipient_public_key: Option<Vec<u8>>,
    member_private_key: Option<Vec<u8>>,
    member_key_version: f64,
    member_key_suite_id: Option<String>,
    account_secret: Option<Vec<u8>>,
    encapsulation_randomness: Vec<u8>,
) -> CryptoResult<TransferEnvelope> {
    #[cfg(feature = "test-vectors")]
    {
        let member_private_key = member_private_key.map(Zeroizing::new);
        let account_secret = account_secret.map(Zeroizing::new);
        let randomness = fixed::<64>(encapsulation_randomness, "X-Wing encapsulation randomness")?;
        let session = QrSignInSession {
            account_id: &account_id,
            sign_in_id: &sign_in_id,
            challenge: &challenge,
            recipient_public_key_digest: &recipient_public_key_digest,
        };
        let material = QrSignInMaterial {
            member_private_key: member_private_key.as_deref().map(Vec::as_slice),
            member_key_version,
            member_key_suite_id: member_key_suite_id.as_deref(),
            account_secret: account_secret.as_deref().map(Vec::as_slice),
        };
        qr_sign_in::seal_with_randomness(
            &session,
            &served_challenge,
            recipient_public_key.as_deref(),
            &material,
            &randomness,
        )
        .map(|(kem_ciphertext, ciphertext)| TransferEnvelope {
            kem_ciphertext,
            ciphertext,
        })
        .map_err(transfer::core_error)
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

/// `palladin-vault-xchacha-v1` payload under a caller-chosen 24-byte nonce.
#[frb(sync)]
pub fn vault_xchacha_seal_for_vectors(
    plaintext: Vec<u8>,
    key: Vec<u8>,
    aad: Vec<u8>,
    nonce: Vec<u8>,
) -> CryptoResult<Vec<u8>> {
    #[cfg(feature = "test-vectors")]
    {
        let plaintext = Zeroizing::new(plaintext);
        let key = Zeroizing::new(key);
        let nonce = fixed::<24>(nonce, "XChaCha20 nonce")?;
        vault_entry::vault_xchacha_seal_with_nonce(&key, &plaintext, &aad, &nonce)
            .map_err(transfer::core_error)
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

#[frb(sync)]
pub fn seal_account_private_key_for_vectors(
    private_key: Vec<u8>,
    wrapping_key: Vec<u8>,
    nonce: Vec<u8>,
) -> CryptoResult<Vec<u8>> {
    #[cfg(feature = "test-vectors")]
    {
        let private_key = Zeroizing::new(private_key);
        let wrapping_key = Zeroizing::new(wrapping_key);
        let nonce = fixed::<24>(nonce, "secretbox nonce")?;
        palladin_crypto::account_private_key::seal_account_private_key_with_nonce(
            &private_key,
            &wrapping_key,
            &nonce,
        )
        .map_err(|error_value| PalladinCryptoException::new("AccountPrivateKeyError", error_value))
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

#[frb(sync)]
pub fn seal_presentation_asset_for_vectors(
    plaintext: Vec<u8>,
    mime: String,
    scope_json: String,
    base_key: Vec<u8>,
    nonce: Vec<u8>,
) -> CryptoResult<Vec<u8>> {
    #[cfg(feature = "test-vectors")]
    {
        use palladin_crypto::presentation_asset::{self as asset, AssetMediaType, AssetScope};
        let base_key = Zeroizing::new(base_key);
        let nonce = fixed::<24>(nonce, "XChaCha20 nonce")?;
        let failure = |code: &str| PalladinCryptoException::new("PresentationAssetError", code);
        let media =
            AssetMediaType::from_mime(&mime).ok_or_else(|| failure("unsupported-format"))?;
        let scope = AssetScope::from_json(&protocol::json(&scope_json))
            .map_err(|error_value| failure(error_value.code()))?;
        asset::seal_presentation_asset_with_nonce(&plaintext, media, &scope, &base_key, &nonce)
            .map_err(|error_value| failure(error_value.code()))
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

/// `encryptVaultEnvelope` under a caller-chosen 24-byte nonce; the key stays bytes here only.
#[frb(sync)]
pub fn encrypt_vault_envelope_for_vectors(
    profile: String,
    context_json: String,
    plaintext: Vec<u8>,
    key: Vec<u8>,
    nonce: Vec<u8>,
) -> CryptoResult<super::vault::VaultEnvelopeCiphertext> {
    #[cfg(feature = "test-vectors")]
    {
        let plaintext = Zeroizing::new(plaintext);
        let key = Zeroizing::new(key);
        let nonce = fixed::<24>(nonce, "XChaCha20 nonce")?;
        let context: Value = serde_json::from_str(&context_json).unwrap_or(Value::Null);
        palladin_crypto::vault_v2_protocol::encrypt_vault_envelope_with_nonce(
            &profile, &context, &plaintext, &key, &nonce,
        )
        .map(|(nonce, ciphertext)| super::vault::VaultEnvelopeCiphertext { nonce, ciphertext })
        .map_err(transfer::core_error)
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}
