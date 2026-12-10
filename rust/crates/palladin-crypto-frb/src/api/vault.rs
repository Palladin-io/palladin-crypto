//! Vault protocol 2 canonical encodings and the XChaCha Vault suite. Descriptor models arrive
//! as JSON in the facade transport (`{"__palladinBigInt": "<decimal>"}` for 64-bit values,
//! byte strings as arrays of numbers).

use flutter_rust_bridge::frb;
use palladin_crypto::canonical_aad::{self, JsError};
use palladin_crypto::{vault_entry, vault_keys};
use palladin_crypto::{EncodedSuitePayload, XChaChaVaultSuite};
use secrecy::{ExposeSecret, SecretBox};
use serde_json::Value;
use zeroize::Zeroizing;

use super::error::{CryptoResult, PalladinCryptoException};
use super::handle::{SecretKeyHandle, VAULT_SYMMETRIC_KINDS};
use palladin_crypto::key_handle::KeyKind;

fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or(Value::Null)
}

fn core_error(error_value: JsError) -> PalladinCryptoException {
    PalladinCryptoException::new(error_value.kind, error_value.message)
}

fn suite_key(key: Vec<u8>) -> CryptoResult<SecretBox<[u8; 32]>> {
    let key = Zeroizing::new(key);
    let fixed: [u8; 32] = key.as_slice().try_into().map_err(|_| {
        PalladinCryptoException::new("RangeError", "XChaCha20-Poly1305 key must be 32 bytes")
    })?;
    Ok(SecretBox::new(Box::new(fixed)))
}

fn payload_error() -> PalladinCryptoException {
    PalladinCryptoException::new(
        "RangeError",
        "Encoded suite payload must be between 40 and 1048576 bytes",
    )
}

/// Canonical `PLDNENV2` AAD of a descriptor model and its purpose extension.
#[frb(sync)]
pub fn encode_envelope_aad(
    descriptor_json: String,
    extension_json: Option<String>,
) -> CryptoResult<Vec<u8>> {
    let extension = extension_json.map(|text| json(&text));
    canonical_aad::encode_envelope_aad(&json(&descriptor_json), extension.as_ref())
        .map_err(core_error)
}

/// Grant AAD that also binds the delivery policy (the deployed canonical API).
#[frb(sync)]
pub fn encode_delivery_bound_grant_aad(
    descriptor_json: String,
    extension_json: String,
) -> CryptoResult<Vec<u8>> {
    canonical_aad::encode_delivery_bound_grant_aad(&json(&descriptor_json), &json(&extension_json))
        .map_err(core_error)
}

/// Canonical `PLDNKDF2` HKDF info of a KDF context model.
#[frb(sync)]
pub fn encode_kdf_context(context_json: String) -> CryptoResult<Vec<u8>> {
    canonical_aad::encode_kdf_context(&json(&context_json)).map_err(core_error)
}

#[frb(sync)]
pub fn compute_field_set_commitment(field_ids: Vec<String>) -> CryptoResult<Vec<u8>> {
    let ids: Vec<Value> = field_ids.into_iter().map(Value::String).collect();
    canonical_aad::compute_field_set_commitment(&ids)
        .map(|digest| digest.to_vec())
        .map_err(core_error)
}

/// HKDF-SHA-256 subkey of `root` under the canonical KDF context; the subkey keeps the root's
/// kind.
#[frb(sync)]
pub fn derive_vault_subkey(
    root: &SecretKeyHandle,
    context_json: String,
) -> CryptoResult<SecretKeyHandle> {
    let key =
        vault_entry::derive_vault_subkey(root.bytes(&VAULT_SYMMETRIC_KINDS)?, &json(&context_json))
            .map_err(core_error)?;
    SecretKeyHandle::wrap(root.key_kind(), Zeroizing::new(key.to_vec()))
}

/// The `palladin-vault-xchacha-v1` subkey: HKDF-SHA-256 of `root` with a zero salt and the
/// descriptor's KDF `info`; the subkey keeps the root's kind.
#[frb(sync)]
pub fn derive_suite_subkey(root: &SecretKeyHandle, info: Vec<u8>) -> CryptoResult<SecretKeyHandle> {
    let key = palladin_crypto_primitives::kdf::hkdf_sha256(
        root.bytes(&VAULT_SYMMETRIC_KINDS)?,
        &[0_u8; 32],
        &info,
        32,
    )
    .map_err(|_| PalladinCryptoException::new("Error", "HKDF failed"))?;
    SecretKeyHandle::wrap(root.key_kind(), Zeroizing::new(key.to_vec()))
}

fn suite_key_of(key: &SecretKeyHandle) -> CryptoResult<SecretBox<[u8; 32]>> {
    suite_key(key.bytes(&VAULT_SYMMETRIC_KINDS)?.to_vec())
}

/// `palladin-vault-xchacha-v1` payload `nonce(24) || ciphertext || tag(16)` with a fresh nonce.
#[frb(sync)]
pub fn vault_xchacha_seal(
    plaintext: Vec<u8>,
    key: &SecretKeyHandle,
    aad: Vec<u8>,
) -> CryptoResult<Vec<u8>> {
    let plaintext = Zeroizing::new(plaintext);
    let key = suite_key_of(key)?;
    XChaChaVaultSuite::seal(&key, &plaintext, &aad)
        .map(|payload| payload.as_bytes().to_vec())
        .map_err(|_| payload_error())
}

#[frb(sync)]
pub fn vault_xchacha_open(
    payload: Vec<u8>,
    key: &SecretKeyHandle,
    aad: Vec<u8>,
) -> CryptoResult<Vec<u8>> {
    let key = suite_key_of(key)?;
    let payload = EncodedSuitePayload::from_bytes(payload).map_err(|_| payload_error())?;
    XChaChaVaultSuite::open(&key, &payload, &aad)
        .map(|plaintext| plaintext.expose_secret().to_vec())
        .map_err(|_| {
            PalladinCryptoException::new("Error", "ciphertext cannot be decrypted using that key")
        })
}

/// RFC 8785 canonical JSON of the Vault protocol's closed value subset.
#[frb(sync)]
pub fn canonical_vault_json(value_json: String) -> CryptoResult<String> {
    palladin_crypto::vault_object::canonical_json(&json(&value_json)).map_err(core_error)
}

/// `domainPrefix || u16 2 || canonical JSON` signed by Vault-key signatures.
#[frb(sync)]
pub fn vault_signature_input(
    domain_prefix: String,
    unsigned_object_json: String,
) -> CryptoResult<Vec<u8>> {
    palladin_crypto::vault_object::signature_input(
        &Value::String(domain_prefix),
        &json(&unsigned_object_json),
    )
    .map_err(core_error)
}

/// Vault signing-key continuity transcript between two publications.
#[frb(sync)]
pub fn vault_signing_key_continuity_transcript(
    scope_json: String,
    previous_json: String,
    next_json: String,
) -> CryptoResult<Vec<u8>> {
    palladin_crypto::vault_object::continuity_transcript(
        &json(&scope_json),
        &json(&previous_json),
        &json(&next_json),
    )
    .map_err(core_error)
}

/// EncryptedReason agent-signature transcript; the hybrid header is present only with both
/// `signing_suite_id` and `signing_key_version`.
#[frb(sync)]
pub fn encrypted_reason_transcript(
    descriptor_aad: Vec<u8>,
    encoded_suite_payload: Vec<u8>,
    wrapper_suite_id: String,
    encoded_sealed_key_package: Vec<u8>,
    signing_suite_id: Option<String>,
    signing_key_version: Option<u32>,
) -> Vec<u8> {
    let signing = signing_suite_id.as_deref().zip(signing_key_version);
    palladin_crypto::reason_open::transcript(
        &descriptor_aad,
        &encoded_suite_payload,
        &wrapper_suite_id,
        &encoded_sealed_key_package,
        signing,
    )
}

/// Canonical lowercase RFC 9562 text (versions 1–8, RFC variant), as the TS facade accepts.
fn canonical_uuid(value: &str) -> CryptoResult<uuid::Uuid> {
    let parsed = uuid::Uuid::try_parse(value)
        .ok()
        .filter(|id| id.hyphenated().to_string() == value)
        .filter(|id| matches!(id.get_version_num(), 1..=8))
        .filter(|id| id.get_variant() == uuid::Variant::RFC4122);
    parsed.ok_or_else(|| {
        PalladinCryptoException::new("Error", "UUID must be canonical lowercase RFC 4122 text")
    })
}

fn vault_v2_error(error_value: palladin_crypto::CryptoError) -> PalladinCryptoException {
    PalladinCryptoException::new("Error", error_value)
}

/// Vault protocol 2 projection key (`PLDNV2HK` salt, `palladin:vault-v2:` info).
#[frb(sync)]
#[allow(clippy::too_many_arguments)]
pub fn derive_vault_projection_key(
    base_key: &SecretKeyHandle,
    resource_kind: u16,
    organization_id: String,
    vault_id: String,
    entry_id: Option<String>,
    key_version: u32,
    member_key_generation: u32,
    purpose_id: u16,
) -> CryptoResult<SecretKeyHandle> {
    let context = palladin_crypto::HkdfContext {
        resource_kind,
        organization_id: canonical_uuid(&organization_id)?,
        vault_id: canonical_uuid(&vault_id)?,
        entry_id: entry_id.as_deref().map(canonical_uuid).transpose()?,
        key_version,
        member_key_generation,
        purpose_id,
    };
    let key =
        palladin_crypto::derive_projection_key(base_key.bytes(&VAULT_SYMMETRIC_KINDS)?, context)
            .map_err(vault_v2_error)?;
    SecretKeyHandle::wrap(
        base_key.key_kind(),
        Zeroizing::new(key.expose_for_crypto_operation().to_vec()),
    )
}

/// `SHA-256(PLDNV2FP || u16 2 || u16 kind || raw 32-byte key)`.
#[frb(sync)]
pub fn vault_public_key_fingerprint(key_kind: u16, public_key: Vec<u8>) -> CryptoResult<Vec<u8>> {
    palladin_crypto::key_fingerprint(key_kind, &public_key)
        .map(|fingerprint| fingerprint.to_vec())
        .map_err(vault_v2_error)
}

/// `encodeVaultAad` of one Vault protocol 2 AAD profile over its context object.
#[frb(sync)]
pub fn encode_vault_aad(profile: String, context_json: String) -> CryptoResult<Vec<u8>> {
    palladin_crypto::vault_v2_protocol::encode_vault_aad(&profile, &json(&context_json))
        .map_err(core_error)
}

/// `assertEnvelopeBindings`: the envelope context against its profile's binding rules.
#[frb(sync)]
pub fn assert_vault_envelope_bindings(profile: String, context_json: String) -> CryptoResult<()> {
    palladin_crypto::vault_v2_protocol::assert_envelope_bindings(&profile, &json(&context_json))
        .map_err(core_error)
}

/// `deriveVaultProjectionKey` of vault-v2-kdf.ts over its params object.
#[frb(sync)]
pub fn derive_vault_protocol_projection_key(
    base_key: &SecretKeyHandle,
    params_json: String,
) -> CryptoResult<SecretKeyHandle> {
    let key = palladin_crypto::vault_v2_protocol::derive_vault_projection_key(
        base_key.bytes(&VAULT_SYMMETRIC_KINDS)?,
        &json(&params_json),
    )
    .map_err(core_error)?;
    SecretKeyHandle::wrap(
        base_key.key_kind(),
        Zeroizing::new(key.expose_for_crypto_operation().to_vec()),
    )
}

/// The sealing key of a `profile` envelope; a ReasonDEK seals only the encrypted reason.
fn envelope_key<'a>(key: &'a SecretKeyHandle, profile: &str) -> CryptoResult<&'a [u8]> {
    if profile == "encrypted-reason" {
        key.bytes(&[KeyKind::ReasonKey])
    } else {
        key.bytes(&ENVELOPE_KEY_KINDS)
    }
}

/// Keys a per-envelope Vault protocol 2 ciphertext is sealed under.
const ENVELOPE_KEY_KINDS: [KeyKind; 3] = [
    KeyKind::VaultKey,
    KeyKind::VaultDiscoveryKey,
    KeyKind::EntryKey,
];

/// Opens a per-envelope Vault protocol 2 ciphertext against the expected context from
/// authenticated state.
#[frb(sync)]
pub fn decrypt_vault_envelope(
    profile: String,
    envelope_json: String,
    key: &SecretKeyHandle,
    expected_context_json: String,
    minimum_generation_json: String,
) -> CryptoResult<Vec<u8>> {
    palladin_crypto::vault_v2_protocol::decrypt_vault_envelope(
        &profile,
        &json(&envelope_json),
        envelope_key(key, &profile)?,
        &json(&expected_context_json),
        &json(&minimum_generation_json),
    )
    .map(|plaintext| plaintext.to_vec())
    .map_err(core_error)
}

/// `(nonce, ciphertext)` as unpadded base64url under a fresh nonce.
pub struct VaultEnvelopeCiphertext {
    pub nonce: String,
    pub ciphertext: String,
}

#[frb(sync)]
pub fn encrypt_vault_envelope(
    profile: String,
    context_json: String,
    plaintext: Vec<u8>,
    key: &SecretKeyHandle,
) -> CryptoResult<VaultEnvelopeCiphertext> {
    let plaintext = Zeroizing::new(plaintext);
    palladin_crypto::vault_v2_protocol::encrypt_vault_envelope(
        &profile,
        &json(&context_json),
        &plaintext,
        envelope_key(key, &profile)?,
    )
    .map(|(nonce, ciphertext)| VaultEnvelopeCiphertext { nonce, ciphertext })
    .map_err(core_error)
}

/// The Vault Agent Message private key (Vault private-key envelope, purpose 3) under the Vault
/// key. Organization, Vault and key version come from authenticated state (the reason
/// wrapper's recipient version), never from the envelope being opened.
#[frb(sync)]
pub fn open_agent_message_private_key(
    private_envelope_json: String,
    vault_key: &SecretKeyHandle,
    organization_id: String,
    vault_id: String,
    key_version: u32,
) -> CryptoResult<SecretKeyHandle> {
    let key = palladin_crypto::reason_open::open_agent_message_private_key(
        &json(&private_envelope_json),
        vault_key.bytes(&[KeyKind::VaultKey])?,
        &Value::String(organization_id),
        &Value::String(vault_id),
        &Value::from(key_version),
    )
    .map_err(core_error)?;
    SecretKeyHandle::wrap(KeyKind::VaultAgentMessagePrivateKey, key)
}

fn key_kind(name: &str) -> CryptoResult<KeyKind> {
    KeyKind::from_name(name).ok_or_else(|| {
        super::handle::handle_error(palladin_crypto::key_handle::KeyHandleError::WrongKind)
    })
}

/// `decryptVaultEnvelope` of a key profile (entry-key-wrapper, vault-discovery-key,
/// vault-private-key) straight into a handle of `kind`.
#[frb(sync)]
pub fn decrypt_vault_envelope_key(
    profile: String,
    envelope_json: String,
    key: &SecretKeyHandle,
    expected_context_json: String,
    minimum_generation_json: String,
    kind: String,
) -> CryptoResult<SecretKeyHandle> {
    vault_keys::decrypt_vault_envelope_key(
        &profile,
        &json(&envelope_json),
        envelope_key(key, &profile)?,
        &json(&expected_context_json),
        &json(&minimum_generation_json),
        key_kind(&kind)?,
    )
    .map(SecretKeyHandle::from_key)
    .map_err(core_error)
}

/// `encryptVaultEnvelope` of a key handle for a key profile under `key`.
#[frb(sync)]
pub fn encrypt_vault_envelope_key(
    profile: String,
    context_json: String,
    wrapped: &SecretKeyHandle,
    key: &SecretKeyHandle,
) -> CryptoResult<VaultEnvelopeCiphertext> {
    vault_keys::encrypt_vault_envelope_key(
        &profile,
        &json(&context_json),
        wrapped.key(),
        envelope_key(key, &profile)?,
    )
    .map(|(nonce, ciphertext)| VaultEnvelopeCiphertext { nonce, ciphertext })
    .map_err(core_error)
}

/// The Vault Discovery key or Vault Agent Message private key under the Vault key.
/// `expected_json` holds `organizationId`, `vaultId` and `keyVersion` from authenticated state.
#[frb(sync)]
pub fn open_vault_derived_key(
    envelope_json: String,
    vault_key: &SecretKeyHandle,
    expected_json: String,
    kind: String,
) -> CryptoResult<SecretKeyHandle> {
    vault_keys::open_vault_derived_key(
        &json(&envelope_json),
        vault_key.bytes(&[KeyKind::VaultKey])?,
        &json(&expected_json),
        key_kind(&kind)?,
    )
    .map(SecretKeyHandle::from_key)
    .map_err(core_error)
}

/// The Vault signing key under the Vault key, bound to its authenticated publication.
#[frb(sync)]
pub fn open_vault_signing_key(
    envelope_json: String,
    vault_key: &SecretKeyHandle,
    expected_json: String,
    publication_json: String,
) -> CryptoResult<SecretKeyHandle> {
    vault_keys::open_vault_signing_key(
        &json(&envelope_json),
        vault_key.bytes(&[KeyKind::VaultKey])?,
        &json(&expected_json),
        &json(&publication_json),
    )
    .map(SecretKeyHandle::from_key)
    .map_err(core_error)
}

/// Seals a Vault Discovery, Agent Message or signing key under the Vault key; the key kind
/// must be the one the descriptor purpose names. Returns the envelope JSON.
#[frb(sync)]
pub fn seal_vault_derived_key(
    vault_key: &SecretKeyHandle,
    descriptor_json: String,
    key: &SecretKeyHandle,
) -> CryptoResult<String> {
    vault_keys::seal_vault_derived_key(
        vault_key.bytes(&[KeyKind::VaultKey])?,
        &json(&descriptor_json),
        key.key(),
    )
    .map(|envelope| envelope.to_string())
    .map_err(core_error)
}

/// The entry DEK under the Vault key; `expected_json` holds `organizationId`, `vaultId` and
/// `entryId` from authenticated state.
#[frb(sync)]
pub fn open_entry_key(
    entry_key_json: String,
    vault_key: &SecretKeyHandle,
    expected_json: String,
) -> CryptoResult<SecretKeyHandle> {
    vault_entry::open_entry_key(
        &json(&entry_key_json),
        vault_key.bytes(&[KeyKind::VaultKey])?,
        &json(&expected_json),
    )
    .map(SecretKeyHandle::from_key)
    .map_err(core_error)
}

/// Seals the entry DEK under the Vault key; returns the envelope JSON.
#[frb(sync)]
pub fn seal_entry_key(
    vault_key: &SecretKeyHandle,
    descriptor_json: String,
    entry_key: &SecretKeyHandle,
) -> CryptoResult<String> {
    vault_entry::seal_entry_key(
        vault_key.bytes(&[KeyKind::VaultKey])?,
        &json(&descriptor_json),
        entry_key.key(),
    )
    .map(|envelope| envelope.to_string())
    .map_err(core_error)
}

/// A fresh hybrid Vault signing key: its publication JSON and the private key, taken once.
#[frb(opaque)]
pub struct GeneratedVaultSigningKey {
    publication_json: String,
    private_key: Option<SecretKeyHandle>,
}

impl GeneratedVaultSigningKey {
    #[frb(sync, getter)]
    pub fn publication_json(&self) -> String {
        self.publication_json.clone()
    }

    /// The private key; a second call fails.
    #[frb(sync)]
    pub fn take_private_key(&mut self) -> CryptoResult<SecretKeyHandle> {
        self.private_key.take().ok_or_else(|| {
            super::handle::handle_error(palladin_crypto::key_handle::KeyHandleError::WrongKind)
        })
    }
}

#[frb(sync)]
pub fn generate_vault_signing_key(key_version: u32) -> CryptoResult<GeneratedVaultSigningKey> {
    let (publication, key) =
        vault_keys::generate_vault_signing_key(&Value::from(key_version)).map_err(core_error)?;
    Ok(GeneratedVaultSigningKey {
        publication_json: publication.to_string(),
        private_key: Some(SecretKeyHandle::from_key(key)),
    })
}

/// A fresh Vault Agent Message key pair under the wrapper suite `suite_id`.
#[frb(sync)]
pub fn generate_agent_message_key_pair(
    suite_id: String,
) -> CryptoResult<super::protocol::KeyPairHandle> {
    let (public_key, key) =
        vault_keys::generate_agent_message_key_pair(&suite_id).map_err(core_error)?;
    Ok(super::protocol::KeyPairHandle::new(
        public_key,
        SecretKeyHandle::from_key(key),
    ))
}

/// Kinds a `palladin-vault-xchacha-v1` payload may carry as its plaintext.
const CARRIED_KINDS: [KeyKind; 3] = [
    KeyKind::VaultDiscoveryKey,
    KeyKind::EntryKey,
    KeyKind::ReasonKey,
];

fn carried_kind(name: &str) -> CryptoResult<KeyKind> {
    key_kind(name).and_then(|kind| {
        if CARRIED_KINDS.contains(&kind) {
            Ok(kind)
        } else {
            Err(super::handle::handle_error(
                palladin_crypto::key_handle::KeyHandleError::WrongKind,
            ))
        }
    })
}

/// `vaultXchachaOpen` of a payload whose plaintext is a key, straight into a handle of `kind`.
#[frb(sync)]
pub fn vault_xchacha_open_key(
    payload: Vec<u8>,
    key: &SecretKeyHandle,
    aad: Vec<u8>,
    kind: String,
) -> CryptoResult<SecretKeyHandle> {
    let kind = carried_kind(&kind)?;
    let opened = Zeroizing::new(vault_xchacha_open(payload, key, aad)?);
    SecretKeyHandle::wrap(kind, Zeroizing::new(opened.to_vec()))
}

/// `vaultXchachaSeal` of a key (`wrapped`, a DEK or VDK) under `key`.
#[frb(sync)]
pub fn vault_xchacha_seal_key(
    wrapped: &SecretKeyHandle,
    key: &SecretKeyHandle,
    aad: Vec<u8>,
) -> CryptoResult<Vec<u8>> {
    vault_xchacha_seal(wrapped.bytes(&CARRIED_KINDS)?.to_vec(), key, aad)
}
