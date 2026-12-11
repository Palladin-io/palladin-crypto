#[cfg(feature = "test-vectors")]
use palladin_crypto_primitives::argon2id::{self, Argon2idParams};
use palladin_crypto_primitives::{PrimitiveError, ed25519, hash, kdf, rng, xwing};
#[cfg(feature = "test-vectors")]
use palladin_crypto_primitives::{sealed_box, secretbox, x25519};
use wasm_bindgen::prelude::*;

use crate::error;

pub(crate) fn primitive_error(error_value: PrimitiveError) -> JsError {
    error("Error", error_value)
}

#[wasm_bindgen(js_name = randomBytes)]
pub fn random_bytes(length: usize) -> Result<Vec<u8>, JsError> {
    let mut bytes = vec![0_u8; length];
    rng::fill(&mut bytes).map_err(primitive_error)?;
    Ok(bytes)
}

/// Uniform integer in `0..bound` (rejection sampling).
#[wasm_bindgen(js_name = randomBelow)]
pub fn random_below(bound: u32) -> Result<u32, JsError> {
    rng::uniform_below(bound).map_err(primitive_error)
}

#[wasm_bindgen(js_name = sha256)]
#[must_use]
pub fn sha256(input: &[u8]) -> Vec<u8> {
    hash::sha256(input).to_vec()
}

#[wasm_bindgen(js_name = hkdfSha256)]
pub fn hkdf_sha256(
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
    length: usize,
) -> Result<Vec<u8>, JsError> {
    kdf::hkdf_sha256(ikm, salt, info, length)
        .map(|output| output.to_vec())
        .map_err(primitive_error)
}

/// `nonce(24) || crypto_secretbox(plaintext)` under a fresh nonce.
#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = secretboxSeal)]
pub fn secretbox_seal(plaintext: &[u8], key: &[u8]) -> Result<Vec<u8>, JsError> {
    let nonce = rng::array::<24>().map_err(primitive_error)?;
    let ciphertext = secretbox::seal(key, &*nonce, plaintext).map_err(primitive_error)?;
    let mut sealed = Vec::with_capacity(nonce.len() + ciphertext.len());
    sealed.extend_from_slice(&*nonce);
    sealed.extend_from_slice(&ciphertext);
    Ok(sealed)
}

/// libsodium's message for any `crypto_secretbox_open_easy` failure.
#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = secretboxOpen)]
pub fn secretbox_open(ciphertext: &[u8], nonce: &[u8], key: &[u8]) -> Result<Vec<u8>, JsError> {
    secretbox::open(key, nonce, ciphertext)
        .map_err(|_| error("Error", "wrong secret key for the given ciphertext"))
}

#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = boxSeal)]
pub fn box_seal(plaintext: &[u8], recipient_public_key: &[u8]) -> Result<Vec<u8>, JsError> {
    sealed_box::seal(plaintext, recipient_public_key).map_err(primitive_error)
}

#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = boxSealOpen)]
pub fn box_seal_open(
    sealed: &[u8],
    public_key: &[u8],
    private_key: &[u8],
) -> Result<Vec<u8>, JsError> {
    sealed_box::open(sealed, public_key, private_key)
        .map(|plaintext| plaintext.to_vec())
        .map_err(|_| error("Error", "incorrect key pair for the given ciphertext"))
}

/// `[publicKey(32) || privateKey(32)]` of a fresh X25519 key pair.
#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = boxKeypair)]
pub fn box_keypair() -> Result<Vec<u8>, JsError> {
    let (private_key, public_key) = x25519::generate().map_err(primitive_error)?;
    Ok([public_key.as_slice(), private_key.as_slice()].concat())
}

#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = scalarMultBase)]
pub fn scalar_mult_base(private_key: &[u8]) -> Result<Vec<u8>, JsError> {
    x25519::public_key(private_key)
        .map(|key| key.to_vec())
        .map_err(primitive_error)
}

#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = argon2id)]
pub fn argon2id_derive(
    password: &[u8],
    salt: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    output_bytes: usize,
) -> Result<Vec<u8>, JsError> {
    let params = Argon2idParams {
        memory_kib,
        iterations,
        parallelism,
        output_bytes,
    };
    argon2id::derive(password, salt, params)
        .map(|output| output.to_vec())
        .map_err(primitive_error)
}

#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = ed25519PublicKey)]
pub fn ed25519_public_key(private_key: &[u8]) -> Result<Vec<u8>, JsError> {
    ed25519::public_key(private_key)
        .map(|key| key.to_vec())
        .map_err(primitive_error)
}

#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = ed25519Sign)]
pub fn ed25519_sign(private_key: &[u8], message: &[u8]) -> Result<Vec<u8>, JsError> {
    ed25519::sign(private_key, message)
        .map(|signature| signature.to_vec())
        .map_err(primitive_error)
}

#[wasm_bindgen(js_name = ed25519Verify)]
#[must_use]
pub fn ed25519_verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    ed25519::verify(public_key, message, signature)
}

#[wasm_bindgen(js_name = xwingPublicKey)]
pub fn xwing_public_key(seed: &[u8]) -> Result<Vec<u8>, JsError> {
    xwing::XWingKeyPair::from_seed(seed)
        .map(|pair| pair.public_key().to_vec())
        .map_err(primitive_error)
}

/// `[ciphertext(1120) || sharedSecret(32)]` with fresh randomness.
#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = xwingEncapsulate)]
pub fn xwing_encapsulate(public_key: &[u8]) -> Result<Vec<u8>, JsError> {
    let (ciphertext, shared) = xwing::encapsulate(public_key).map_err(primitive_error)?;
    Ok([ciphertext.as_slice(), shared.as_slice()].concat())
}

#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = xwingDecapsulate)]
pub fn xwing_decapsulate(ciphertext: &[u8], seed: &[u8]) -> Result<Vec<u8>, JsError> {
    xwing::XWingKeyPair::from_seed(seed)
        .and_then(|pair| pair.decapsulate(ciphertext))
        .map(|shared| shared.to_vec())
        .map_err(primitive_error)
}

#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = mldsa65PublicKey)]
pub fn mldsa65_public_key(seed: &[u8]) -> Result<Vec<u8>, JsError> {
    palladin_mldsa::SigningKey::from_seed(seed)
        .and_then(|key| key.public_key())
        .map(|key| key.to_vec())
        .map_err(|error_value| error("Error", error_value))
}

/// Hedged ML-DSA-65 signing.
#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = mldsa65Sign)]
pub fn mldsa65_sign(seed: &[u8], message: &[u8], context: &[u8]) -> Result<Vec<u8>, JsError> {
    palladin_mldsa::SigningKey::from_seed(seed)
        .and_then(|key| key.sign(message, context))
        .map_err(|error_value| error("Error", error_value))
}

#[wasm_bindgen(js_name = mldsa65Verify)]
#[must_use]
pub fn mldsa65_verify(public_key: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> bool {
    palladin_mldsa::verify(public_key, message, context, signature)
}

/// `palladin-vault-xchacha-v1` payload: `nonce(24) || ciphertext || tag(16)` with a fresh nonce.
#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = vaultXChaChaSeal)]
pub fn vault_xchacha_seal(plaintext: &[u8], key: &[u8], aad: &[u8]) -> Result<Vec<u8>, JsError> {
    let key: [u8; 32] = key
        .try_into()
        .map_err(|_| error("RangeError", "XChaCha20-Poly1305 key must be 32 bytes"))?;
    let key = secrecy::SecretBox::new(Box::new(key));
    palladin_crypto::XChaChaVaultSuite::seal(&key, plaintext, aad)
        .map(|payload| payload.as_bytes().to_vec())
        .map_err(|_| {
            error(
                "RangeError",
                "Encoded suite payload must be between 40 and 1048576 bytes",
            )
        })
}

#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = vaultXChaChaOpen)]
pub fn vault_xchacha_open(payload: &[u8], key: &[u8], aad: &[u8]) -> Result<Vec<u8>, JsError> {
    let key: [u8; 32] = key
        .try_into()
        .map_err(|_| error("RangeError", "XChaCha20-Poly1305 key must be 32 bytes"))?;
    let key = secrecy::SecretBox::new(Box::new(key));
    let payload =
        palladin_crypto::EncodedSuitePayload::from_bytes(payload.to_vec()).map_err(|_| {
            error(
                "RangeError",
                "Encoded suite payload must be between 40 and 1048576 bytes",
            )
        })?;
    palladin_crypto::XChaChaVaultSuite::open(&key, &payload, aad)
        .map(|plaintext| {
            use secrecy::ExposeSecret;
            plaintext.expose_secret().to_vec()
        })
        .map_err(|_| error("Error", "ciphertext cannot be decrypted using that key"))
}

#[wasm_bindgen(js_name = constantTimeEqual)]
#[must_use]
pub fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    palladin_crypto_primitives::constant_time_equal(left, right)
}

/// A fresh 24-word English BIP-39 recovery phrase (256 bits of entropy).
#[wasm_bindgen(js_name = generateRecoveryPhrase)]
pub fn generate_recovery_phrase() -> Result<Vec<String>, JsError> {
    palladin_crypto::recovery_phrase::generate_recovery_phrase()
        .map(|words| words.into_iter().map(str::to_owned).collect())
        .map_err(|_| error("Error", "randomness unavailable"))
}

#[wasm_bindgen(js_name = isValidRecoveryPhrase)]
#[must_use]
#[allow(clippy::needless_pass_by_value)]
pub fn is_valid_recovery_phrase(words: Vec<String>) -> bool {
    palladin_crypto::recovery_phrase::is_valid_recovery_phrase(&words)
}

/// Upper-case hex SHA-1 for the Pwned Passwords range lookup; not a security digest.
#[wasm_bindgen(js_name = hibpSha1Hex)]
#[must_use]
pub fn hibp_sha1_hex(password: &str) -> String {
    palladin_crypto::hibp::hibp_sha1_hex(password)
}
