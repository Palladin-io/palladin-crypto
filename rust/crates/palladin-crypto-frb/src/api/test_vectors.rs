//! Seals and signatures with caller-chosen randomness or nonces, only to reproduce shared vectors
//! in tests. The deterministic core functions exist only with the `test-vectors` feature, which
//! production builds never enable; without it every function here fails closed.

#![cfg_attr(not(feature = "test-vectors"), allow(unused_variables))]

use flutter_rust_bridge::frb;

use super::error::{CryptoResult, PalladinCryptoException};
use super::identity::IdentityKeyMaterial;
use super::primitives::{EncapsulationBytes, KeyPairBytes};
use super::script::OpenedScriptPackage;
use super::transfer::TransferEnvelope;

#[cfg(feature = "test-vectors")]
use {
    super::identity::outputs,
    super::primitives::{mldsa_error, primitive_error},
    super::protocol::json,
    super::script::ScriptReferenceSecret,
    super::transfer::core_error,
    super::{primitives, protocol, transfer},
    palladin_crypto::account_kdf,
    palladin_crypto::device_pairing::{self, PairingSession},
    palladin_crypto::qr_sign_in::{self, QrSignInMaterial, QrSignInSession},
    palladin_crypto::script_execution_producer as producer,
    palladin_crypto::{key_wrapper_api, signature_suite_api, vault_entry},
    palladin_crypto_primitives::argon2id::{self, Argon2idParams},
    palladin_crypto_primitives::{aead, ed25519, kdf, sealed_box, secretbox, x25519, xwing},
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

/// Opens a key-wrapper package to raw key bytes with a raw recipient private key, as the
/// Agent side does; vector and interop tests only.
#[frb(sync)]
pub fn key_wrapper_open_for_vectors(
    descriptor_json: String,
    encoded_package: String,
    recipient_json: String,
    public_key: Option<Vec<u8>>,
    private_key: Vec<u8>,
) -> CryptoResult<Vec<u8>> {
    #[cfg(feature = "test-vectors")]
    {
        let recipient = protocol::publication(
            &recipient_json,
            public_key,
            Some(Zeroizing::new(private_key)),
        );
        key_wrapper_api::open_key(
            &protocol::json(&descriptor_json),
            &serde_json::Value::String(encoded_package),
            recipient.as_ref(),
        )
        .map(|key| key.to_vec())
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

// Byte-key primitives and KDF stages kept only to build test inputs (decision 34).

#[frb(sync)]
pub fn hmac_sha256(key: Vec<u8>, message: Vec<u8>) -> CryptoResult<Vec<u8>> {
    #[cfg(feature = "test-vectors")]
    {
        let key = Zeroizing::new(key);
        let message = Zeroizing::new(message);
        Ok(kdf::hmac_sha256(&key, &message).to_vec())
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

/// libsodium `crypto_secretbox_easy` (XSalsa20-Poly1305).
#[frb(sync)]
pub fn secretbox_seal(plaintext: Vec<u8>, nonce: Vec<u8>, key: Vec<u8>) -> CryptoResult<Vec<u8>> {
    #[cfg(feature = "test-vectors")]
    {
        let plaintext = Zeroizing::new(plaintext);
        let key = Zeroizing::new(key);
        secretbox::seal(&key, &nonce, &plaintext).map_err(primitive_error)
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

/// libsodium `crypto_secretbox_open_easy`; every failure has libsodium's message.
#[frb(sync)]
pub fn secretbox_open(ciphertext: Vec<u8>, nonce: Vec<u8>, key: Vec<u8>) -> CryptoResult<Vec<u8>> {
    #[cfg(feature = "test-vectors")]
    {
        let key = Zeroizing::new(key);
        secretbox::open(&key, &nonce, &ciphertext).map_err(|_| {
            PalladinCryptoException::new("Error", "wrong secret key for the given ciphertext")
        })
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

/// libsodium `crypto_aead_xchacha20poly1305_ietf_encrypt`: `ciphertext || tag(16)`.
#[frb(sync)]
pub fn xchacha_seal(
    plaintext: Vec<u8>,
    aad: Vec<u8>,
    nonce: Vec<u8>,
    key: Vec<u8>,
) -> CryptoResult<Vec<u8>> {
    #[cfg(feature = "test-vectors")]
    {
        let plaintext = Zeroizing::new(plaintext);
        let key = Zeroizing::new(key);
        aead::xchacha20poly1305_seal(&key, &nonce, &plaintext, &aad).map_err(primitive_error)
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

#[frb(sync)]
pub fn xchacha_open(
    ciphertext: Vec<u8>,
    aad: Vec<u8>,
    nonce: Vec<u8>,
    key: Vec<u8>,
) -> CryptoResult<Vec<u8>> {
    #[cfg(feature = "test-vectors")]
    {
        let key = Zeroizing::new(key);
        aead::xchacha20poly1305_open(&key, &nonce, &ciphertext, &aad).map_err(|_| {
            PalladinCryptoException::new("Error", "ciphertext cannot be decrypted using that key")
        })
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

/// libsodium `crypto_box_seal`.
#[frb(sync)]
pub fn box_seal(plaintext: Vec<u8>, recipient_public_key: Vec<u8>) -> CryptoResult<Vec<u8>> {
    #[cfg(feature = "test-vectors")]
    {
        let plaintext = Zeroizing::new(plaintext);
        sealed_box::seal(&plaintext, &recipient_public_key).map_err(primitive_error)
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

/// libsodium `crypto_box_seal_open`.
#[frb(sync)]
pub fn box_seal_open(
    sealed: Vec<u8>,
    public_key: Vec<u8>,
    private_key: Vec<u8>,
) -> CryptoResult<Vec<u8>> {
    #[cfg(feature = "test-vectors")]
    {
        let private_key = Zeroizing::new(private_key);
        sealed_box::open(&sealed, &public_key, &private_key)
            .map(|plaintext| plaintext.to_vec())
            .map_err(|_| {
                PalladinCryptoException::new("Error", "incorrect key pair for the given ciphertext")
            })
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

#[frb(sync)]
pub fn box_keypair() -> CryptoResult<KeyPairBytes> {
    #[cfg(feature = "test-vectors")]
    {
        let (private_key, public_key) = x25519::generate().map_err(primitive_error)?;
        Ok(KeyPairBytes {
            public_key: public_key.to_vec(),
            private_key: private_key.to_vec(),
        })
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

/// Argon2id raw hash, byte-identical to libsodium `crypto_pwhash` (ALG_ARGON2ID13).
/// Runs on a worker thread, never on the Dart UI isolate.
pub fn argon2id(
    password: Vec<u8>,
    salt: Vec<u8>,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    output_bytes: u32,
) -> CryptoResult<Vec<u8>> {
    #[cfg(feature = "test-vectors")]
    {
        let password = Zeroizing::new(password);
        let params = Argon2idParams {
            memory_kib,
            iterations,
            parallelism,
            output_bytes: output_bytes as usize,
        };
        argon2id::derive(&password, &salt, params)
            .map(|output| output.to_vec())
            .map_err(primitive_error)
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

/// Ed25519 key pair from a 32-byte seed. `private_key` is the seed.
#[frb(sync)]
pub fn ed25519_seed_keypair(seed: Vec<u8>) -> CryptoResult<KeyPairBytes> {
    #[cfg(feature = "test-vectors")]
    {
        let seed = Zeroizing::new(seed);
        let public_key = ed25519::public_key(&seed).map_err(primitive_error)?;
        Ok(KeyPairBytes {
            public_key: public_key.to_vec(),
            private_key: seed.to_vec(),
        })
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

#[frb(sync)]
pub fn ed25519_sign(seed: Vec<u8>, message: Vec<u8>) -> CryptoResult<Vec<u8>> {
    #[cfg(feature = "test-vectors")]
    {
        let seed = Zeroizing::new(seed);
        ed25519::sign(&seed, &message)
            .map(|signature| signature.to_vec())
            .map_err(primitive_error)
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

/// ML-DSA-65 public key from a 32-byte seed (mldsa-native).
#[frb(sync)]
pub fn mldsa65_public_key(seed: Vec<u8>) -> CryptoResult<Vec<u8>> {
    #[cfg(feature = "test-vectors")]
    {
        let seed = Zeroizing::new(seed);
        palladin_mldsa::SigningKey::from_seed(&seed)
            .and_then(|key| key.public_key())
            .map(|key| key.to_vec())
            .map_err(mldsa_error)
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

/// Hedged ML-DSA-65 signing.
#[frb(sync)]
pub fn mldsa65_sign(seed: Vec<u8>, message: Vec<u8>, context: Vec<u8>) -> CryptoResult<Vec<u8>> {
    #[cfg(feature = "test-vectors")]
    {
        let seed = Zeroizing::new(seed);
        palladin_mldsa::SigningKey::from_seed(&seed)
            .and_then(|key| key.sign(&message, &context))
            .map_err(mldsa_error)
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

#[frb(sync)]
pub fn identity_v1_outputs_from_root(
    root: Vec<u8>,
    account_id: String,
    salt: Vec<u8>,
) -> CryptoResult<IdentityKeyMaterial> {
    #[cfg(feature = "test-vectors")]
    {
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
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

#[frb(sync)]
pub fn identity_v2_prehash(password: Vec<u8>, account_secret: Vec<u8>) -> CryptoResult<Vec<u8>> {
    #[cfg(feature = "test-vectors")]
    {
        let password = Zeroizing::new(password);
        let account_secret = Zeroizing::new(account_secret);
        account_kdf::account_secret_password_prehash(&password, &account_secret)
            .map(|prehash| prehash.to_vec())
            .map_err(|error_value| PalladinCryptoException::new("Error", error_value))
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

#[frb(sync)]
pub fn identity_v2_outputs_from_root(
    root: Vec<u8>,
    account_id: String,
    salt: Vec<u8>,
) -> CryptoResult<IdentityKeyMaterial> {
    #[cfg(feature = "test-vectors")]
    {
        let root = Zeroizing::new(root);
        account_kdf::derive_v2_outputs_from_root(&root, &account_id, &salt)
            .map_err(|_| {
                PalladinCryptoException::new(
                    "Error",
                    "UUID must be canonical lowercase RFC 4122 text",
                )
            })
            .and_then(outputs)
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

#[frb(sync)]
pub fn qr_sign_in_open(
    account_id: String,
    sign_in_id: String,
    challenge: String,
    seed: Vec<u8>,
    kem_ciphertext: String,
    ciphertext: String,
) -> CryptoResult<Vec<u8>> {
    #[cfg(feature = "test-vectors")]
    {
        let seed = Zeroizing::new(seed);
        let session = QrSignInSession {
            account_id: &account_id,
            sign_in_id: &sign_in_id,
            challenge: &challenge,
            recipient_public_key_digest: "",
        };
        qr_sign_in::open(&session, &seed, &kem_ciphertext, &ciphertext)
            .map(|plaintext| plaintext.to_vec())
            .map_err(core_error)
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

/// `openScriptExecutionPackage` against the expected context from authenticated state.
#[frb(sync)]
pub fn script_open_package(
    package_json: String,
    recipient_key_suite_id: String,
    recipient_private_key: Vec<u8>,
    expected_json: String,
) -> CryptoResult<OpenedScriptPackage> {
    #[cfg(feature = "test-vectors")]
    {
        let private_key = Zeroizing::new(recipient_private_key);
        let opened = producer::open_package(
            &json(&package_json),
            &recipient_key_suite_id,
            &private_key,
            &json(&expected_json),
        )
        .map_err(core_error)?;
        Ok(OpenedScriptPackage {
            binding_and_manifest_json: serde_json::json!({
                "binding": opened.binding,
                "manifest": opened.manifest,
            })
            .to_string(),
            entries: opened
                .entries
                .into_iter()
                .map(
                    |(entry_id, entry_revision, payload)| ScriptReferenceSecret {
                        entry_id,
                        entry_revision,
                        encoded_member_secret: payload.to_vec(),
                    },
                )
                .collect(),
        })
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

/// The bytes of a key handle, only to compare a test result with a vector. Production builds
/// have no byte export apart from the Master Key device envelope (decision 27).
#[frb(sync)]
pub fn export_key_bytes(key: &super::handle::SecretKeyHandle) -> CryptoResult<Vec<u8>> {
    #[cfg(feature = "test-vectors")]
    {
        Ok(key.bytes_for_tests())
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

#[frb(sync)]
pub fn hkdf_sha256(
    ikm: Vec<u8>,
    salt: Vec<u8>,
    info: Vec<u8>,
    length: u32,
) -> CryptoResult<Vec<u8>> {
    #[cfg(feature = "test-vectors")]
    {
        let ikm = Zeroizing::new(ikm);
        kdf::hkdf_sha256(&ikm, &salt, &info, length as usize)
            .map(|output| output.to_vec())
            .map_err(primitive_error)
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

/// libsodium `crypto_scalarmult_base`.
#[frb(sync)]
pub fn scalar_mult_base(private_key: Vec<u8>) -> CryptoResult<Vec<u8>> {
    #[cfg(feature = "test-vectors")]
    {
        let private_key = Zeroizing::new(private_key);
        x25519::public_key(&private_key)
            .map(|key| key.to_vec())
            .map_err(primitive_error)
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

/// X-Wing (draft-10) key pair from a 32-byte seed. `private_key` is the seed.
#[frb(sync)]
pub fn xwing_seed_keypair(seed: Vec<u8>) -> CryptoResult<KeyPairBytes> {
    #[cfg(feature = "test-vectors")]
    {
        let seed = Zeroizing::new(seed);
        let pair = xwing::XWingKeyPair::from_seed(&seed).map_err(primitive_error)?;
        Ok(KeyPairBytes {
            public_key: pair.public_key().to_vec(),
            private_key: seed.to_vec(),
        })
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

/// X-Wing encapsulation with fresh randomness.
#[frb(sync)]
pub fn xwing_encapsulate(public_key: Vec<u8>) -> CryptoResult<EncapsulationBytes> {
    #[cfg(feature = "test-vectors")]
    {
        let (ciphertext, shared) = xwing::encapsulate(&public_key).map_err(primitive_error)?;
        Ok(EncapsulationBytes {
            ciphertext: ciphertext.to_vec(),
            shared_secret: shared.to_vec(),
        })
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

#[frb(sync)]
pub fn xwing_decapsulate(ciphertext: Vec<u8>, seed: Vec<u8>) -> CryptoResult<Vec<u8>> {
    #[cfg(feature = "test-vectors")]
    {
        let seed = Zeroizing::new(seed);
        xwing::XWingKeyPair::from_seed(&seed)
            .and_then(|pair| pair.decapsulate(&ciphertext))
            .map(|shared| shared.to_vec())
            .map_err(primitive_error)
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

/// A key handle from bytes, only to build test inputs from vectors.
#[frb(sync)]
pub fn import_key_bytes(
    kind_name: String,
    bytes: Vec<u8>,
) -> CryptoResult<super::handle::SecretKeyHandle> {
    #[cfg(feature = "test-vectors")]
    {
        super::handle::SecretKeyHandle::from_bytes_for_tests(&kind_name, bytes)
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

/// The `palladin-vault-xchacha-v1` subkey: HKDF-SHA-256 of `root` with a zero salt and the
/// descriptor's KDF `info`; vector tests only (production derives inside the descriptor pair).
#[frb(sync)]
pub fn derive_suite_subkey(
    root: &super::handle::SecretKeyHandle,
    info: Vec<u8>,
) -> CryptoResult<super::handle::SecretKeyHandle> {
    #[cfg(feature = "test-vectors")]
    {
        let key = kdf::hkdf_sha256(
            root.bytes(&super::handle::VAULT_SYMMETRIC_KINDS)?,
            &[0_u8; 32],
            &info,
            32,
        )
        .map_err(|_| PalladinCryptoException::new("Error", "HKDF failed"))?;
        super::handle::SecretKeyHandle::wrap(root.key_kind(), Zeroizing::new(key.to_vec()))
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

/// Generic suite seal under an already derived subkey with caller AAD; vector tests only.
#[frb(sync)]
pub fn vault_xchacha_seal(
    plaintext: Vec<u8>,
    key: &super::handle::SecretKeyHandle,
    aad: Vec<u8>,
) -> CryptoResult<Vec<u8>> {
    #[cfg(feature = "test-vectors")]
    {
        let plaintext = Zeroizing::new(plaintext);
        let key =
            super::vault::suite_key(key.bytes(&super::handle::VAULT_SYMMETRIC_KINDS)?.to_vec())?;
        palladin_crypto::XChaChaVaultSuite::seal(&key, &plaintext, &aad)
            .map(|payload| payload.as_bytes().to_vec())
            .map_err(|_| super::vault::payload_error())
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

/// Generic suite open under an already derived subkey with caller AAD; vector tests only.
#[frb(sync)]
pub fn vault_xchacha_open(
    payload: Vec<u8>,
    key: &super::handle::SecretKeyHandle,
    aad: Vec<u8>,
) -> CryptoResult<Vec<u8>> {
    #[cfg(feature = "test-vectors")]
    {
        use secrecy::ExposeSecret;
        let key =
            super::vault::suite_key(key.bytes(&super::handle::VAULT_SYMMETRIC_KINDS)?.to_vec())?;
        let payload = palladin_crypto::EncodedSuitePayload::from_bytes(payload)
            .map_err(|_| super::vault::payload_error())?;
        palladin_crypto::XChaChaVaultSuite::open(&key, &payload, &aad)
            .map(|plaintext| plaintext.expose_secret().to_vec())
            .map_err(|_| {
                PalladinCryptoException::new(
                    "Error",
                    "ciphertext cannot be decrypted using that key",
                )
            })
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

/// Canonical `PLDNKDF2` HKDF info of a KDF context model; vector tests only.
#[frb(sync)]
pub fn encode_kdf_context(context_json: String) -> CryptoResult<Vec<u8>> {
    #[cfg(feature = "test-vectors")]
    {
        palladin_crypto::canonical_aad::encode_kdf_context(&json(&context_json)).map_err(
            |error_value| PalladinCryptoException::new(error_value.kind, error_value.message),
        )
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

/// `{ submission, agentSigningKey, agentSigningSecret }` of an Agent submission with a fresh
/// Agent key; any content is sealed, without the contract rules, so tests can send content an
/// approver must refuse.
#[frb(sync)]
pub fn build_test_agent_submission(
    identity_json: String,
    approver_manifest_json: String,
    content_json: String,
    label: Option<String>,
    agent_access_epoch: u32,
) -> CryptoResult<String> {
    #[cfg(feature = "test-vectors")]
    {
        let built = palladin_crypto::submission_test_vectors::build(
            &json(&identity_json),
            &json(&approver_manifest_json),
            &json(&content_json),
            label.as_deref(),
            u64::from(agent_access_epoch),
        )
        .map_err(submission_error)?;
        Ok(serde_json::json!({
            "submission": built.submission,
            "agentSigningKey": built.agent_signing_key,
            "agentSigningSecret": palladin_crypto::encoding::to_base64_url(&built.agent_signing_secret),
        })
        .to_string())
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

/// `passkeyCreate` with a fixed credential ID and PKCS#8 key.
#[frb(sync)]
pub fn passkey_create_for_vectors(
    input_json: String,
    credential_id: Vec<u8>,
    private_key: Vec<u8>,
) -> CryptoResult<String> {
    #[cfg(feature = "test-vectors")]
    {
        let credential_id = fixed::<32>(credential_id, "credential ID")?;
        palladin_crypto::passkey::create_credential_with_randomness(
            &json(&input_json),
            &credential_id,
            &private_key,
        )
        .map(|created| created.as_value().to_string())
        .map_err(super::passkey::passkey_error)
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

/// `passkeySign` with fixed ML-DSA randomness; 32 zero bytes is the FIPS 204 deterministic variant.
#[frb(sync)]
pub fn passkey_sign_for_vectors(
    secret_json: String,
    expected_rp_id: String,
    client_data_hash: Vec<u8>,
    randomness: Vec<u8>,
) -> CryptoResult<String> {
    #[cfg(feature = "test-vectors")]
    {
        let randomness = fixed::<32>(randomness, "ML-DSA randomness")?;
        let secret = palladin_crypto::vault_plaintext::checked_member_secret(&json(&secret_json))
            .map_err(super::plaintext::plaintext_error)?;
        palladin_crypto::passkey::sign_assertion_with_randomness(
            &secret,
            &expected_rp_id,
            &client_data_hash,
            &randomness,
        )
        .map(|assertion| assertion.to_string())
        .map_err(super::passkey::passkey_error)
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

/// `{ envelope, agentSigningKey }`: an MCP access request sealed to the Vault Agent message key by
/// a fresh hybrid Agent key, for `mcpOpenAccessReason`.
#[frb(sync)]
pub fn mcp_seal_access_reason(
    reason: String,
    scope_json: String,
    context_json: String,
    vault_message_public_key: Vec<u8>,
) -> CryptoResult<String> {
    #[cfg(feature = "test-vectors")]
    {
        palladin_crypto::mcp_json::test_vectors::seal_access_reason(
            &reason,
            &json(&scope_json),
            &json(&context_json),
            &vault_message_public_key,
        )
        .map(|sealed| sealed.to_string())
        .map_err(core_error)
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

/// `{ envelope, agentSigningKey }`: the details of one MCP call sealed by a fresh hybrid Agent key,
/// for `mcpOpenCallDetails`.
#[frb(sync)]
pub fn mcp_seal_call_details(
    tool: String,
    arguments_json: String,
    context_json: String,
    vault_message_public_key: Vec<u8>,
) -> CryptoResult<String> {
    #[cfg(feature = "test-vectors")]
    {
        palladin_crypto::mcp_json::test_vectors::seal_call_details(
            &tool,
            &json(&arguments_json),
            &json(&context_json),
            &vault_message_public_key,
        )
        .map(|sealed| sealed.to_string())
        .map_err(core_error)
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

/// The payload of an McpAccess package as its Agent opens it, for tests of member clients; a
/// member app never acts as an Agent. `agent_private_key` is the Agent's X-Wing seed.
#[frb(sync)]
pub fn mcp_open_access_package(
    package_json: String,
    agent_private_key: Vec<u8>,
    expected_json: String,
) -> CryptoResult<String> {
    #[cfg(feature = "test-vectors")]
    {
        let agent_private_key = Zeroizing::new(agent_private_key);
        palladin_crypto::mcp_json::test_vectors::open_access_package(
            &json(&package_json),
            &agent_private_key,
            &json(&expected_json),
        )
        .map(|opened| opened.payload().to_string())
        .map_err(core_error)
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

/// The submission signed again by the Agent key after a test edited its fields.
#[frb(sync)]
pub fn resign_test_agent_submission(
    submission_json: String,
    agent_signing_secret: Vec<u8>,
) -> CryptoResult<String> {
    #[cfg(feature = "test-vectors")]
    {
        let secret = Zeroizing::new(agent_signing_secret);
        palladin_crypto::submission_test_vectors::resign(&json(&submission_json), &secret)
            .map(|submission| submission.to_string())
            .map_err(submission_error)
    }
    #[cfg(not(feature = "test-vectors"))]
    unavailable()
}

#[cfg(feature = "test-vectors")]
fn submission_error(code: palladin_crypto::SubmissionError) -> PalladinCryptoException {
    PalladinCryptoException::new("AgentSubmissionCryptoError", code.code())
}
