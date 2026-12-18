//! Vault protocol 2 envelopes over JSON contracts (`VaultEnvelopeContract`), the per-purpose
//! subkey derivation, and the canonical Entry envelope set (Entry DEK wrap, MemberIndex,
//! MemberSecret, AgentDiscovery) shared by every client.
//!
//! Scope and revision checks compare each envelope with the caller's expected coordinates,
//! never with values taken from another envelope of the same set.

use secrecy::{ExposeSecret, SecretBox};
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::canonical_aad::{self, JsError, range_error, type_error};
use crate::encoding::{from_base64_url, to_base64_url};
use crate::js_value::{defined, strict_equal};
use crate::suite::{EncodedSuitePayload, VAULT_XCHACHA_V1, XChaChaVaultSuite};
use crate::vault_plaintext::{self, MemberSecret};

const MAX_ENCODED_SUITE_PAYLOAD_BYTES: usize = 1024 * 1024;
const ENTRY_DEK_BY_VK: f64 = 8.0;
const MEMBER_INDEX: u64 = 5;
const MEMBER_SECRET: u64 = 6;
const AGENT_DISCOVERY: u64 = 7;
const DELETE_OPERATION: u64 = 5;

fn error(message: impl Into<String>) -> JsError {
    JsError {
        kind: "Error",
        message: message.into(),
    }
}

pub(crate) fn plaintext_error(error_value: vault_plaintext::PlaintextError) -> JsError {
    JsError {
        kind: error_value.js_kind(),
        message: error_value.to_string(),
    }
}

/// `toEnvelopeDescriptor`: the descriptor model of a wire contract (protocol 2, XChaCha only).
pub fn descriptor_model(contract: &Value) -> Result<Value, JsError> {
    to_descriptor(contract)
}

/// XChaCha20-Poly1305 Vault suite payload under an already encoded canonical AAD.
pub fn seal_with_aad(plaintext: &[u8], key: &[u8], aad: &[u8]) -> Result<Vec<u8>, JsError> {
    XChaChaVaultSuite::seal(&secret_key(key)?, plaintext, aad)
        .map(|payload| payload.as_bytes().to_vec())
        .map_err(|_| range_error("Encoded suite payload must be between 40 and 1048576 bytes"))
}

fn to_descriptor(contract: &Value) -> Result<Value, JsError> {
    #[allow(clippy::float_cmp)]
    let protocol_ok =
        defined(contract.get("protocolVersion")).and_then(crate::js_value::number) == Some(2.0);
    if !protocol_ok
        || contract.get("cryptoSuiteId").and_then(Value::as_str) != Some(VAULT_XCHACHA_V1)
    {
        return Err(error("Unsupported or downgraded Vault envelope protocol"));
    }
    let scope = contract.get("scope").ok_or_else(|| {
        type_error("Cannot read properties of undefined (reading 'organizationId')")
    })?;
    let revision = parse_revision(contract.get("resourceRevision"))?;
    let mut descriptor = Map::new();
    descriptor.insert(
        "protocolVersion".into(),
        contract["protocolVersion"].clone(),
    );
    descriptor.insert("cryptoSuiteId".into(), contract["cryptoSuiteId"].clone());
    descriptor.insert(
        "purpose".into(),
        contract
            .get("purpose")
            .cloned()
            .unwrap_or(json!({"__palladinUndefined": true})),
    );
    for field in ["organizationId", "vaultId"] {
        descriptor.insert(
            field.into(),
            scope
                .get(field)
                .cloned()
                .unwrap_or(json!({"__palladinUndefined": true})),
        );
    }
    for field in ["entryId", "grantOrRequestId", "agentId", "memberId"] {
        if let Some(value) = defined(scope.get(field)).filter(|value| !value.is_null()) {
            descriptor.insert(field.into(), value.clone());
        }
    }
    descriptor.insert(
        "resourceRevision".into(),
        json!({ "__palladinBigInt": revision.to_string() }),
    );
    descriptor.insert(
        "keyVersion".into(),
        contract
            .get("keyVersion")
            .cloned()
            .unwrap_or(json!({"__palladinUndefined": true})),
    );
    if let Some(generation) =
        defined(contract.get("memberKeyGeneration")).filter(|value| !value.is_null())
    {
        descriptor.insert("memberKeyGeneration".into(), generation.clone());
    }
    Ok(Value::Object(descriptor))
}

fn parse_revision(value: Option<&Value>) -> Result<u64, JsError> {
    let text = value.and_then(Value::as_str).unwrap_or_default();
    let canonical = !text.is_empty()
        && !text.starts_with('0')
        && text.bytes().all(|byte| byte.is_ascii_digit());
    if !canonical {
        return Err(type_error(
            "Resource revision must be a positive canonical decimal",
        ));
    }
    text.parse()
        .map_err(|_| range_error("Resource revision exceeds UInt64"))
}

/// HKDF-SHA-256 of `root` under the canonical `PLDNKDF2` context.
pub fn derive_vault_subkey(root: &[u8], context: &Value) -> Result<Zeroizing<[u8; 32]>, JsError> {
    let info = canonical_aad::encode_kdf_context(context)?;
    let output = palladin_crypto_primitives::kdf::hkdf_sha256(root, &[0_u8; 32], &info, 32)
        .map_err(|_| range_error("Invalid HKDF output length"))?;
    let mut key = Zeroizing::new([0_u8; 32]);
    key.copy_from_slice(&output);
    Ok(key)
}

fn secret_key(key: &[u8]) -> Result<SecretBox<[u8; 32]>, JsError> {
    let key: [u8; 32] = key
        .try_into()
        .map_err(|_| range_error("XChaCha20-Poly1305 key must be 32 bytes"))?;
    Ok(SecretBox::new(Box::new(key)))
}

/// `sealVaultEnvelope`: the contract with its canonical base64url suite payload.
pub fn seal_vault_envelope(
    contract: &Value,
    plaintext: &[u8],
    key: &[u8],
    extension: Option<&Value>,
) -> Result<Value, JsError> {
    let descriptor = to_descriptor(contract)?;
    let aad = canonical_aad::encode_envelope_aad(&descriptor, extension)?;
    let payload = XChaChaVaultSuite::seal(&secret_key(key)?, plaintext, &aad)
        .map_err(|_| range_error("Encoded suite payload must be between 40 and 1048576 bytes"))?;
    Ok(json!({ "descriptor": contract, "encodedSuitePayload": to_base64_url(payload.as_bytes()) }))
}

/// `seal_vault_envelope` with an explicit nonce (`vault_xchacha_seal_with_nonce`), only to
/// reproduce shared vectors.
#[cfg(feature = "test-vectors")]
pub fn seal_vault_envelope_with_nonce(
    contract: &Value,
    plaintext: &[u8],
    key: &[u8],
    extension: Option<&Value>,
    nonce: &[u8; 24],
) -> Result<Value, JsError> {
    let descriptor = to_descriptor(contract)?;
    let aad = canonical_aad::encode_envelope_aad(&descriptor, extension)?;
    let payload = XChaChaVaultSuite::seal_with_nonce(&secret_key(key)?, plaintext, &aad, *nonce)
        .map_err(|_| range_error("Encoded suite payload must be between 40 and 1048576 bytes"))?;
    Ok(json!({ "descriptor": contract, "encodedSuitePayload": to_base64_url(payload.as_bytes()) }))
}

/// Vault XChaCha20-Poly1305 suite payload (`nonce || ciphertext`) under an explicit nonce and
/// canonical AAD, only to reproduce shared vectors.
#[cfg(feature = "test-vectors")]
pub fn vault_xchacha_seal_with_nonce(
    key: &[u8],
    plaintext: &[u8],
    canonical_aad: &[u8],
    nonce: &[u8; 24],
) -> Result<Vec<u8>, JsError> {
    XChaChaVaultSuite::seal_with_nonce(&secret_key(key)?, plaintext, canonical_aad, *nonce)
        .map(|payload| payload.as_bytes().to_vec())
        .map_err(|_| range_error("Encoded suite payload must be between 40 and 1048576 bytes"))
}

/// `openVaultEnvelope`: authenticates the payload under the descriptor's canonical AAD.
pub fn open_vault_envelope(
    envelope: &Value,
    key: &[u8],
    extension: Option<&Value>,
) -> Result<Zeroizing<Vec<u8>>, JsError> {
    let contract = envelope.get("descriptor").unwrap_or(&Value::Null);
    let descriptor = to_descriptor(contract)?;
    let aad = canonical_aad::encode_envelope_aad(&descriptor, extension)?;
    let encoded = envelope
        .get("encodedSuitePayload")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let payload =
        from_base64_url(encoded, Some(MAX_ENCODED_SUITE_PAYLOAD_BYTES)).map_err(|error_value| {
            JsError {
                kind: if matches!(
                    error_value,
                    crate::encoding::EncodingError::EncodedTooLong
                        | crate::encoding::EncodingError::DecodedTooLong
                ) {
                    "RangeError"
                } else {
                    "TypeError"
                },
                message: error_value.to_string(),
            }
        })?;
    let key = secret_key(key)?;
    let payload = EncodedSuitePayload::from_bytes(payload)
        .map_err(|_| range_error("Encoded suite payload must be between 40 and 1048576 bytes"))?;
    XChaChaVaultSuite::open(&key, &payload, &aad)
        .map(|plaintext| Zeroizing::new(plaintext.expose_secret().to_vec()))
        .map_err(|_| error("ciphertext cannot be decrypted using that key"))
}

/// `assertEnvelopeScope`: purpose and every scope identifier equal the caller's expectation.
pub fn assert_envelope_scope(descriptor: &Value, expected: &Value) -> Result<(), JsError> {
    let scope = descriptor.get("scope").unwrap_or(&Value::Null);
    let absent_as_null =
        |value: Option<&Value>| defined(value).filter(|value| !value.is_null()).cloned();
    // `(scope.x ?? undefined) !== expected.x`: only the envelope side maps null to absent.
    let same = |field: &str| {
        strict_equal(
            absent_as_null(scope.get(field)).as_ref(),
            expected.get(field),
        )
    };
    let matches = strict_equal(descriptor.get("purpose"), expected.get("purpose"))
        && strict_equal(scope.get("organizationId"), expected.get("organizationId"))
        && strict_equal(scope.get("vaultId"), expected.get("vaultId"))
        && ["entryId", "grantOrRequestId", "agentId", "memberId"]
            .iter()
            .all(|field| same(field));
    if !matches {
        return Err(error(
            "Envelope descriptor does not match the outer resource scope",
        ));
    }
    Ok(())
}

fn assert_entry_envelope(
    descriptor: &Value,
    expected: &Value,
    purpose: f64,
) -> Result<(), JsError> {
    let mut scope_expectation = Map::new();
    for field in ["organizationId", "vaultId", "entryId"] {
        if let Some(value) = expected.get(field) {
            scope_expectation.insert(field.into(), value.clone());
        }
    }
    scope_expectation.insert("purpose".into(), json!(purpose));
    assert_envelope_scope(descriptor, &Value::Object(scope_expectation))?;
    #[allow(clippy::float_cmp)]
    if purpose != ENTRY_DEK_BY_VK
        && !strict_equal(descriptor.get("resourceRevision"), expected.get("revision"))
    {
        return Err(error(
            "Envelope descriptor does not match the outer Entry revision",
        ));
    }
    Ok(())
}

/// `{ protocolVersion, cryptoSuiteId, purpose, organizationId, vaultId, entryId?, keyVersion,
/// memberKeyGeneration? }` taken from an Entry envelope contract, as `derived()` builds it.
fn entry_kdf_context(descriptor: &Value) -> Value {
    let scope = descriptor.get("scope").unwrap_or(&Value::Null);
    let mut context = Map::new();
    context.insert("protocolVersion".into(), json!(2));
    context.insert("cryptoSuiteId".into(), json!(VAULT_XCHACHA_V1));
    context.insert(
        "purpose".into(),
        descriptor.get("purpose").cloned().unwrap_or(Value::Null),
    );
    context.insert(
        "organizationId".into(),
        scope.get("organizationId").cloned().unwrap_or(Value::Null),
    );
    context.insert(
        "vaultId".into(),
        scope.get("vaultId").cloned().unwrap_or(Value::Null),
    );
    if let Some(entry) = defined(scope.get("entryId")).filter(|value| !value.is_null()) {
        context.insert("entryId".into(), entry.clone());
    }
    context.insert(
        "keyVersion".into(),
        descriptor.get("keyVersion").cloned().unwrap_or(Value::Null),
    );
    if let Some(generation) =
        defined(descriptor.get("memberKeyGeneration")).filter(|value| !value.is_null())
    {
        context.insert("memberKeyGeneration".into(), generation.clone());
    }
    Value::Object(context)
}

fn derived(root: &[u8], descriptor: &Value) -> Result<Zeroizing<[u8; 32]>, JsError> {
    derive_vault_subkey(root, &entry_kdf_context(descriptor))
}

/// The AgentDiscovery plaintext of an Entry under the Vault Discovery key, as the agent opens
/// it; only to simulate the agent in consumers' tests.
#[cfg(feature = "test-vectors")]
pub fn open_agent_discovery_envelope(
    envelope: &Value,
    vault_discovery_key: &[u8],
) -> Result<Zeroizing<Vec<u8>>, JsError> {
    let descriptor = envelope.get("descriptor").unwrap_or(&Value::Null);
    #[allow(clippy::float_cmp)]
    if descriptor.get("purpose").and_then(Value::as_f64) != Some(AGENT_DISCOVERY as f64) {
        return Err(error("Expected an AgentDiscovery envelope"));
    }
    let key = derived(vault_discovery_key, descriptor)?;
    open_vault_envelope(envelope, key.as_slice(), None)
}

/// Which Entry-key member-key generations may open an envelope of an older generation.
#[derive(Clone, Copy, PartialEq, Eq)]
enum GenerationRule {
    Equal,
    /// Vault-key rotation re-wraps every retained Entry key to the new generation but leaves
    /// historical envelopes at theirs; the envelope's own generation stays in its KDF context
    /// and AAD, so only a key generation lower than the envelope's is refused.
    KeyAtLeastEnvelope,
}

fn generations_compatible(
    key: Option<&Value>,
    envelope: Option<&Value>,
    rule: GenerationRule,
) -> bool {
    if strict_equal(key, envelope) {
        return true;
    }
    rule == GenerationRule::KeyAtLeastEnvelope
        && matches!(
            (key.and_then(Value::as_u64), envelope.and_then(Value::as_u64)),
            (Some(key), Some(envelope)) if key > envelope
        )
}

/// Opens the Entry DEK, then one Entry envelope of `purpose`, for the caller's coordinates.
fn open_entry_envelope(
    entry_key: &Value,
    envelope: &Value,
    vault_key: &[u8],
    expected: &Value,
    purpose: u64,
    generation_rule: GenerationRule,
    mismatch: &str,
) -> Result<Zeroizing<Vec<u8>>, JsError> {
    let key_descriptor = entry_key.get("descriptor").unwrap_or(&Value::Null);
    let descriptor = envelope.get("descriptor").unwrap_or(&Value::Null);
    #[allow(clippy::cast_precision_loss)]
    let purpose_number = purpose as f64;
    assert_entry_envelope(key_descriptor, expected, ENTRY_DEK_BY_VK)?;
    assert_entry_envelope(descriptor, expected, purpose_number)?;
    if !strict_equal(
        key_descriptor.get("keyVersion"),
        descriptor.get("keyVersion"),
    ) || !generations_compatible(
        key_descriptor.get("memberKeyGeneration"),
        descriptor.get("memberKeyGeneration"),
        generation_rule,
    ) {
        return Err(error(mismatch));
    }
    let wrap_key = derived(vault_key, key_descriptor)?;
    let wrapping =
        json!({ "wrappingVkVersion": key_descriptor["binding"]["wrappingVaultKeyVersion"] });
    let dek = open_vault_envelope(entry_key, wrap_key.as_slice(), Some(&wrapping))?;
    let key = derived(&dek, descriptor)?;
    let extension = (purpose == MEMBER_SECRET)
        .then(|| json!({ "operation": descriptor["binding"]["operation"] }));
    open_vault_envelope(envelope, key.as_slice(), extension.as_ref())
}

pub fn open_member_index(
    entry_key: &Value,
    envelope: &Value,
    vault_key: &[u8],
    expected: &Value,
) -> Result<Value, JsError> {
    let bytes = open_entry_envelope(
        entry_key,
        envelope,
        vault_key,
        expected,
        MEMBER_INDEX,
        GenerationRule::Equal,
        "Entry key and Member Index envelopes do not share the same key coordinates",
    )?;
    vault_plaintext::parse_member_index(&bytes)
        .map(|index| index.as_value().clone())
        .map_err(plaintext_error)
}

pub fn open_current_member_secret(
    entry_key: &Value,
    envelope: &Value,
    vault_key: &[u8],
    expected: &Value,
) -> Result<MemberSecret, JsError> {
    open_member_secret_with(
        entry_key,
        envelope,
        vault_key,
        expected,
        GenerationRule::Equal,
    )
}

/// A MemberSecret of any retained revision: the Entry key may carry a newer member-key
/// generation than the envelope (after Vault-key rotation), never an older one.
pub fn open_historical_member_secret(
    entry_key: &Value,
    envelope: &Value,
    vault_key: &[u8],
    expected: &Value,
) -> Result<MemberSecret, JsError> {
    open_member_secret_with(
        entry_key,
        envelope,
        vault_key,
        expected,
        GenerationRule::KeyAtLeastEnvelope,
    )
}

fn open_member_secret_with(
    entry_key: &Value,
    envelope: &Value,
    vault_key: &[u8],
    expected: &Value,
    generation_rule: GenerationRule,
) -> Result<MemberSecret, JsError> {
    let bytes = open_entry_envelope(
        entry_key,
        envelope,
        vault_key,
        expected,
        MEMBER_SECRET,
        generation_rule,
        "Entry key and Member Secret envelopes do not share the same key coordinates",
    )?;
    vault_plaintext::parse_member_secret(&bytes).map_err(plaintext_error)
}

fn entry_descriptor(
    coordinates: &Value,
    revision: &Value,
    purpose: u64,
    key_version: &Value,
    binding: Value,
) -> Value {
    json!({
        "protocolVersion": 2,
        "cryptoSuiteId": VAULT_XCHACHA_V1,
        "purpose": purpose,
        "scope": {
            "organizationId": coordinates.get("organizationId").cloned().unwrap_or(Value::Null),
            "vaultId": coordinates.get("vaultId").cloned().unwrap_or(Value::Null),
            "entryId": coordinates.get("entryId").cloned().unwrap_or(Value::Null),
        },
        "resourceRevision": revision,
        "keyVersion": key_version,
        "memberKeyGeneration": coordinates.get("memberKeyGeneration").cloned().unwrap_or(Value::Null),
        "binding": binding,
    })
}

/// `sealCurrentCanonicalEntry`: a fresh Entry DEK wrapped under the Vault key, and the
/// MemberIndex, MemberSecret and (if discoverable) AgentDiscovery envelopes.
pub fn seal_current_canonical_entry(
    coordinates: &Value,
    secret: &MemberSecret,
    vault_key: &[u8],
    vault_discovery_key: &[u8],
    operation: &Value,
) -> Result<Value, JsError> {
    let entry_dek = palladin_crypto_primitives::rng::array::<32>()
        .map_err(|_| error("randomness unavailable"))?;
    seal_canonical_entry_under(
        coordinates,
        secret,
        entry_dek.as_slice(),
        vault_key,
        vault_discovery_key,
        operation,
    )
}

/// `resealCurrentCanonicalEntry`: the envelope set of [`seal_current_canonical_entry`] under the
/// caller's existing Entry DEK, so revisions that share its key version stay readable. The key
/// version is required: it must name the version that DEK already has.
pub fn reseal_current_canonical_entry(
    coordinates: &Value,
    secret: &MemberSecret,
    entry_key: &[u8],
    vault_key: &[u8],
    vault_discovery_key: &[u8],
    operation: &Value,
) -> Result<Value, JsError> {
    if defined(coordinates.get("entryKeyVersion"))
        .and_then(Value::as_u64)
        .is_none_or(|version| version == 0)
    {
        return Err(type_error(
            "An existing Entry key requires its positive entryKeyVersion",
        ));
    }
    if entry_key.len() != 32 {
        return Err(error("Entry DEK must be 32 bytes"));
    }
    seal_canonical_entry_under(
        coordinates,
        secret,
        entry_key,
        vault_key,
        vault_discovery_key,
        operation,
    )
}

/// Moves an Entry whose type this core does not know to Recently Deleted: the current MemberIndex
/// and MemberSecret are sealed again byte for byte under a fresh Entry DEK, so a newer client can
/// restore them unchanged. `current` is `{ entryKey, memberIndex, memberSecret, revision,
/// memberIndexRevision }`; its envelopes must carry the scope of `coordinates`. The plaintext is
/// neither interpreted nor returned, and a known type is refused.
pub fn reseal_unsupported_entry_for_deletion(
    coordinates: &Value,
    current: &Value,
    vault_key: &[u8],
) -> Result<Value, JsError> {
    let (index_bytes, secret_bytes) = open_unsupported_entry(coordinates, current, vault_key)?;
    let entry_dek = palladin_crypto_primitives::rng::array::<32>()
        .map_err(|_| error("randomness unavailable"))?;
    seal_entry_plaintexts(
        coordinates,
        &index_bytes,
        &secret_bytes,
        entry_dek.as_slice(),
        vault_key,
        &json!(DELETE_OPERATION),
    )
    .map(Value::Object)
}

/// Vault-key rotation of an Entry whose type this core does not know, at its unchanged revision:
/// the current MemberIndex, MemberSecret and (when `current.agentDiscovery` is present)
/// AgentDiscovery are sealed again byte for byte for the target generation, Vault key and Vault
/// Discovery key. Like [`reseal_current_canonical_entry`] it keeps the Entry DEK, so earlier
/// revisions sharing its key version stay readable, and the MemberSecret keeps its operation.
/// `current` is the deletion shape plus optional `agentDiscovery` and `agentDiscoveryRevision`;
/// `coordinates.entryKeyVersion` must name the current Entry key's version. The plaintext and
/// the DEK are neither interpreted nor returned, and a known type is refused.
pub fn reseal_unsupported_entry_for_rotation(
    coordinates: &Value,
    current: &Value,
    current_keys: (&[u8], &[u8]),
    target_keys: (&[u8], &[u8]),
) -> Result<Value, JsError> {
    let ((current_vault_key, current_discovery_key), (target_vault_key, target_discovery_key)) =
        (current_keys, target_keys);
    let entry_key_version = defined(coordinates.get("entryKeyVersion"))
        .and_then(Value::as_u64)
        .filter(|version| *version > 0)
        .ok_or_else(|| type_error("An existing Entry key requires its positive entryKeyVersion"))?;
    if current["entryKey"]["descriptor"]["keyVersion"].as_u64() != Some(entry_key_version) {
        return Err(error(
            "Entry key does not have the caller's entryKeyVersion",
        ));
    }
    let (index_bytes, secret_bytes) =
        open_unsupported_entry(coordinates, current, current_vault_key)?;
    let entry_dek = open_entry_key(&current["entryKey"], current_vault_key, coordinates)?;
    let entry_dek = entry_dek
        .require(&[crate::key_handle::KeyKind::EntryKey])
        .map_err(|_| error("key-kind"))?;
    // Authenticated: the operation is part of the MemberSecret AAD opened above.
    let operation = &current["memberSecret"]["descriptor"]["binding"]["operation"];
    let mut envelopes = seal_entry_plaintexts(
        coordinates,
        &index_bytes,
        &secret_bytes,
        entry_dek,
        target_vault_key,
        operation,
    )?;
    let agent_discovery =
        match defined(current.get("agentDiscovery")).filter(|value| !value.is_null()) {
            Some(envelope) => {
                let descriptor = envelope.get("descriptor").unwrap_or(&Value::Null);
                let mut expected = coordinates.clone();
                expected["revision"] = current
                    .get("agentDiscoveryRevision")
                    .cloned()
                    .unwrap_or(Value::Null);
                #[allow(clippy::cast_precision_loss)]
                assert_entry_envelope(descriptor, &expected, AGENT_DISCOVERY as f64)?;
                let bytes = open_vault_envelope(
                    envelope,
                    derived(current_discovery_key, descriptor)?.as_slice(),
                    None,
                )?;
                let target = entry_descriptor(
                    coordinates,
                    &revision_of(coordinates, "agentDiscoveryRevision"),
                    AGENT_DISCOVERY,
                    coordinates.get("vdkVersion").unwrap_or(&Value::Null),
                    json!({}),
                );
                let key = derived(target_discovery_key, &target)?;
                seal_vault_envelope(&target, &bytes, key.as_slice(), None)?
            }
            None => Value::Null,
        };
    envelopes.insert("agentDiscovery".into(), agent_discovery);
    Ok(Value::Object(envelopes))
}

type Plaintext = Zeroizing<Vec<u8>>;

/// The MemberIndex and MemberSecret bytes of the current revision of an Entry whose MemberIndex
/// reads as `unsupported`; a known type is refused.
fn open_unsupported_entry(
    coordinates: &Value,
    current: &Value,
    vault_key: &[u8],
) -> Result<(Plaintext, Plaintext), JsError> {
    let open = |envelope: &str, revision: &str, purpose: u64| {
        let mut expected = coordinates.clone();
        expected["revision"] = current.get(revision).cloned().unwrap_or(Value::Null);
        open_entry_envelope(
            &current["entryKey"],
            &current[envelope],
            vault_key,
            &expected,
            purpose,
            GenerationRule::Equal,
            "Entry envelopes do not share the same key coordinates",
        )
    };
    if !coordinates.is_object() {
        return Err(type_error("Entry coordinates must be an object"));
    }
    let index_bytes = open("memberIndex", "memberIndexRevision", MEMBER_INDEX)?;
    let index = vault_plaintext::parse_member_index(&index_bytes).map_err(plaintext_error)?;
    if index.as_value()["entryType"] != vault_plaintext::UNSUPPORTED_ENTRY_TYPE {
        return Err(error(
            "Only an Entry of an unsupported type can be resealed unread",
        ));
    }
    let secret_bytes = open("memberSecret", "revision", MEMBER_SECRET)?;
    Ok((index_bytes, secret_bytes))
}

/// Seals caller-chosen plaintext bytes, so consumers' tests can hold an Entry of a future type.
/// `discovery` is the AgentDiscovery plaintext and the Vault Discovery key, when there is one.
#[cfg(feature = "test-vectors")]
pub fn seal_entry_plaintexts_for_tests(
    coordinates: &Value,
    index_bytes: &[u8],
    secret_bytes: &[u8],
    vault_key: &[u8],
    discovery: Option<(&[u8], &[u8])>,
) -> Result<Value, JsError> {
    let entry_dek = palladin_crypto_primitives::rng::array::<32>()
        .map_err(|_| error("randomness unavailable"))?;
    let mut envelopes = seal_entry_plaintexts(
        coordinates,
        index_bytes,
        secret_bytes,
        entry_dek.as_slice(),
        vault_key,
        &json!(1),
    )?;
    if let Some((discovery_bytes, vault_discovery_key)) = discovery {
        let descriptor = entry_descriptor(
            coordinates,
            &revision_of(coordinates, "agentDiscoveryRevision"),
            AGENT_DISCOVERY,
            coordinates.get("vdkVersion").unwrap_or(&Value::Null),
            json!({}),
        );
        let key = derived(vault_discovery_key, &descriptor)?;
        envelopes.insert(
            "agentDiscovery".into(),
            seal_vault_envelope(&descriptor, discovery_bytes, key.as_slice(), None)?,
        );
    }
    Ok(Value::Object(envelopes))
}

/// `coordinates[field]`, or the Entry revision when the caller gave none.
fn revision_of(coordinates: &Value, field: &str) -> Value {
    defined(coordinates.get(field))
        .filter(|value| !value.is_null())
        .or_else(|| coordinates.get("revision"))
        .cloned()
        .unwrap_or(Value::Null)
}

fn seal_canonical_entry_under(
    coordinates: &Value,
    secret: &MemberSecret,
    entry_dek: &[u8],
    vault_key: &[u8],
    vault_discovery_key: &[u8],
    operation: &Value,
) -> Result<Value, JsError> {
    let index = vault_plaintext::project_member_index(secret).map_err(plaintext_error)?;
    let discovery = vault_plaintext::project_agent_discovery(secret).map_err(plaintext_error)?;
    let discovery_descriptor = entry_descriptor(
        coordinates,
        &revision_of(coordinates, "agentDiscoveryRevision"),
        AGENT_DISCOVERY,
        coordinates.get("vdkVersion").unwrap_or(&Value::Null),
        json!({}),
    );
    let discovery_key = derived(vault_discovery_key, &discovery_descriptor)?;
    let secret_bytes =
        vault_plaintext::encode_member_secret(secret.as_value()).map_err(plaintext_error)?;
    let index_bytes = index.to_canonical_bytes().map_err(plaintext_error)?;
    let mut envelopes = seal_entry_plaintexts(
        coordinates,
        &index_bytes,
        &secret_bytes,
        entry_dek,
        vault_key,
        operation,
    )?;
    let agent_discovery = match discovery {
        Some(discovery) => {
            let bytes = discovery.to_canonical_bytes().map_err(plaintext_error)?;
            seal_vault_envelope(
                &discovery_descriptor,
                &bytes,
                discovery_key.as_slice(),
                None,
            )?
        }
        None => Value::Null,
    };
    envelopes.insert("agentDiscovery".into(), agent_discovery);
    Ok(Value::Object(envelopes))
}

/// The Entry DEK under the Vault key, and the MemberIndex and MemberSecret bytes under that DEK.
fn seal_entry_plaintexts(
    coordinates: &Value,
    index_bytes: &[u8],
    secret_bytes: &[u8],
    entry_dek: &[u8],
    vault_key: &[u8],
    operation: &Value,
) -> Result<Map<String, Value>, JsError> {
    let entry_key_version = defined(coordinates.get("entryKeyVersion"))
        .filter(|value| !value.is_null())
        .cloned()
        .unwrap_or(json!(1));
    let vault_key_version = coordinates
        .get("vaultKeyVersion")
        .cloned()
        .unwrap_or(Value::Null);
    let key_descriptor = entry_descriptor(
        coordinates,
        &revision_of(coordinates, "entryKeyRevision"),
        8,
        &entry_key_version,
        json!({ "wrappingVaultKeyVersion": vault_key_version }),
    );
    let index_descriptor = entry_descriptor(
        coordinates,
        &revision_of(coordinates, "memberIndexRevision"),
        MEMBER_INDEX,
        &entry_key_version,
        json!({}),
    );
    let secret_descriptor = entry_descriptor(
        coordinates,
        &revision_of(coordinates, "revision"),
        MEMBER_SECRET,
        &entry_key_version,
        json!({ "operation": operation }),
    );
    let entry_wrap_key = derived(vault_key, &key_descriptor)?;
    let index_key = derived(entry_dek, &index_descriptor)?;
    let secret_key_bytes = derived(entry_dek, &secret_descriptor)?;
    let mut envelopes = Map::new();
    envelopes.insert(
        "entryKey".into(),
        seal_vault_envelope(
            &key_descriptor,
            entry_dek,
            entry_wrap_key.as_slice(),
            Some(&json!({ "wrappingVkVersion": vault_key_version })),
        )?,
    );
    envelopes.insert(
        "memberIndex".into(),
        seal_vault_envelope(&index_descriptor, index_bytes, index_key.as_slice(), None)?,
    );
    envelopes.insert(
        "memberSecret".into(),
        seal_vault_envelope(
            &secret_descriptor,
            secret_bytes,
            secret_key_bytes.as_slice(),
            Some(&json!({ "operation": operation })),
        )?,
    );
    Ok(envelopes)
}

/// `String(value)` of a caller value (numbers in JavaScript form).
fn js_string(value: Option<&Value>) -> String {
    crate::js_value::to_js_string(value)
}

/// `sealMemberVaultMetadata`: the next metadata revision under the current key version.
pub fn seal_member_vault_metadata(
    outer: &Value,
    current: &Value,
    metadata: &Value,
    vault_key: &[u8],
) -> Result<Value, JsError> {
    let descriptor = current.get("descriptor").unwrap_or(&Value::Null);
    let expected = json!({
        "purpose": 1,
        "organizationId": outer.get("organizationId").cloned().unwrap_or(Value::Null),
        "vaultId": outer.get("id").cloned().unwrap_or(Value::Null),
    });
    assert_envelope_scope(descriptor, &expected)?;
    if !strict_equal(
        descriptor.get("memberKeyGeneration"),
        outer.get("memberKeyGeneration"),
    ) {
        return Err(error(
            "Vault metadata generation does not match the outer Vault",
        ));
    }
    let revision =
        crate::canonical_aad::js_bigint_from_string(&js_string(descriptor.get("resourceRevision")))
            .ok_or_else(|| JsError {
                kind: "SyntaxError",
                message: "Cannot convert string to a BigInt".into(),
            })?
            + 1;
    let next = json!({
        "protocolVersion": 2,
        "cryptoSuiteId": VAULT_XCHACHA_V1,
        "purpose": 1,
        "scope": { "organizationId": outer["organizationId"], "vaultId": outer["id"] },
        "resourceRevision": revision.to_string(),
        "keyVersion": descriptor.get("keyVersion").cloned().unwrap_or(Value::Null),
        "memberKeyGeneration": outer.get("memberKeyGeneration").cloned().unwrap_or(Value::Null),
        "binding": {},
    });
    let key = derived(vault_key, &next)?;
    let plaintext =
        vault_plaintext::encode_member_vault_metadata(metadata).map_err(plaintext_error)?;
    seal_vault_envelope(&next, &plaintext, key.as_slice(), None)
}

/// `openMemberVaultKey`: the frozen Member-VK rule, then the key-wrapper open.
pub fn open_member_vault_key(
    envelope: &Value,
    recipient: Option<&crate::key_wrapper_api::RecipientPublication>,
) -> Result<Zeroizing<[u8; 32]>, JsError> {
    let wrapped = envelope.get("wrappedVaultKey").unwrap_or(&Value::Null);
    let descriptor = wrapped.get("descriptor").unwrap_or(&Value::Null);
    let member_kind = recipient.map(|recipient| &recipient.key_kind);
    let valid = strict_equal(descriptor.get("purpose"), Some(&json!(1)))
        && strict_equal(member_kind, Some(&json!(5)))
        && descriptor.get("resourceRevision").and_then(Value::as_str)
            == Some(js_string(descriptor.get("wrappedKeyVersion")).as_str());
    if !valid {
        return Err(error("Invalid Member Vault-key wrapper descriptor"));
    }
    crate::key_wrapper_api::open_key(
        descriptor,
        wrapped
            .get("encodedSealedKeyPackage")
            .unwrap_or(&Value::Null),
        recipient,
    )
    .map_err(|code| JsError {
        kind: "KeyWrapperError",
        message: code.to_string(),
    })
}

/// The Entry DEK of an `entryDekByVk` envelope, for the caller's Entry coordinates, as a handle.
pub fn open_entry_key(
    entry_key: &Value,
    vault_key: &[u8],
    expected: &Value,
) -> Result<crate::key_handle::SecretKey, JsError> {
    let descriptor = entry_key.get("descriptor").unwrap_or(&Value::Null);
    assert_entry_envelope(descriptor, expected, ENTRY_DEK_BY_VK)?;
    let wrap_key = derived(vault_key, descriptor)?;
    let wrapping = json!({ "wrappingVkVersion": descriptor["binding"]["wrappingVaultKeyVersion"] });
    let dek = open_vault_envelope(entry_key, wrap_key.as_slice(), Some(&wrapping))?;
    crate::key_handle::SecretKey::new(crate::key_handle::KeyKind::EntryKey, dek)
        .map_err(|_| error("Entry DEK must be 32 bytes"))
}

/// Seals an Entry DEK handle under the Vault key for an `entryDekByVk` descriptor.
pub fn seal_entry_key(
    vault_key: &[u8],
    descriptor: &Value,
    entry_key: &crate::key_handle::SecretKey,
) -> Result<Value, JsError> {
    let dek = entry_key
        .require(&[crate::key_handle::KeyKind::EntryKey])
        .map_err(|_| error("key-kind"))?;
    let wrap_key = derived(vault_key, descriptor)?;
    let wrapping = json!({ "wrappingVkVersion": descriptor["binding"]["wrappingVaultKeyVersion"] });
    seal_vault_envelope(descriptor, dek, wrap_key.as_slice(), Some(&wrapping))
}

/// The root key role a data envelope purpose is derived from. Key-bearing purposes (2 VDK,
/// 3 Agent Message private key, 4 manifest signing private key, 8 Entry DEK) have none: they open
/// only through the handle-returning operations.
fn descriptor_envelope_root(purpose: Option<u64>) -> Option<crate::key_handle::KeyKind> {
    use crate::key_handle::KeyKind;
    match purpose {
        Some(1) => Some(KeyKind::VaultKey),
        Some(5 | 6 | 10) => Some(KeyKind::EntryKey),
        Some(7) => Some(KeyKind::VaultDiscoveryKey),
        Some(9) => Some(KeyKind::ReasonKey),
        _ => None,
    }
}

/// The per-purpose subkey and canonical AAD of a data envelope (descriptor model, as
/// `encode_envelope_aad` takes it, and its purpose extension), after the role checks.
fn descriptor_envelope_keys(
    model: &Value,
    extension: Option<&Value>,
    root: &crate::key_handle::SecretKey,
) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>), JsError> {
    if model.get("cryptoSuiteId").and_then(Value::as_str) != Some(VAULT_XCHACHA_V1) {
        return Err(error("Unsupported or downgraded Vault envelope protocol"));
    }
    let purpose = model.get("purpose").and_then(Value::as_u64);
    let kind = descriptor_envelope_root(purpose)
        .ok_or_else(|| error("Vault key envelopes open only as key handles"))?;
    let root = root.require(&[kind]).map_err(|_| error("key-kind"))?;
    let aad = if purpose == Some(10) {
        canonical_aad::encode_delivery_bound_grant_aad(model, extension.unwrap_or(&Value::Null))?
    } else {
        canonical_aad::encode_envelope_aad(model, extension)?
    };
    Ok((derive_vault_subkey(root, model)?, aad))
}

/// Seals a data envelope under the subkey of `root` for the descriptor model; returns the suite
/// payload `nonce || ciphertext`. The root must be the role the purpose is derived from.
pub fn seal_descriptor_envelope(
    model: &Value,
    extension: Option<&Value>,
    root: &crate::key_handle::SecretKey,
    plaintext: &[u8],
) -> Result<Vec<u8>, JsError> {
    let (key, aad) = descriptor_envelope_keys(model, extension, root)?;
    seal_with_aad(plaintext, key.as_slice(), &aad)
}

/// Opens a data envelope sealed by `seal_descriptor_envelope`.
pub fn open_descriptor_envelope(
    model: &Value,
    extension: Option<&Value>,
    root: &crate::key_handle::SecretKey,
    payload: &[u8],
) -> Result<Zeroizing<Vec<u8>>, JsError> {
    let (key, aad) = descriptor_envelope_keys(model, extension, root)?;
    let payload = EncodedSuitePayload::from_bytes(payload.to_vec())
        .map_err(|_| range_error("Encoded suite payload must be between 40 and 1048576 bytes"))?;
    XChaChaVaultSuite::open(&secret_key(key.as_slice())?, &payload, &aad)
        .map(|plaintext| Zeroizing::new(plaintext.expose_secret().to_vec()))
        .map_err(|_| error("ciphertext cannot be decrypted using that key"))
}

/// `sealVaultDerivedEnvelope`: seals under the Vault-key (or other root) subkey of the
/// descriptor, with the VK-version binding when the descriptor carries one.
pub fn seal_vault_derived_envelope(
    root: &[u8],
    contract: &Value,
    plaintext: &[u8],
) -> Result<Value, JsError> {
    let mut context = to_descriptor(contract)?;
    if let Some(object) = context.as_object_mut() {
        object.remove("resourceRevision");
    }
    let key = derive_vault_subkey(root, &context)?;
    let wrapping = contract
        .get("binding")
        .and_then(|binding| binding.get("wrappingVaultKeyVersion"))
        .map(|version| json!({ "wrappingVkVersion": version }));
    seal_vault_envelope(contract, plaintext, key.as_slice(), wrapping.as_ref())
}

/// `openVaultDerivedEnvelope`: an envelope keyed by a Vault-key subkey with a VK-version binding.
pub fn open_vault_derived_envelope(
    envelope: &Value,
    vault_key: &[u8],
) -> Result<Zeroizing<Vec<u8>>, JsError> {
    let contract = envelope.get("descriptor").unwrap_or(&Value::Null);
    let model = to_descriptor(contract)?;
    let mut context = model.clone();
    if let Some(object) = context.as_object_mut() {
        object.remove("resourceRevision");
    }
    let key = derive_vault_subkey(vault_key, &context)?;
    let wrapping = json!({ "wrappingVkVersion": contract["binding"]["wrappingVaultKeyVersion"] });
    open_vault_envelope(envelope, key.as_slice(), Some(&wrapping))
}

fn assert_metadata_matches_vault(vault: &Value) -> Result<Value, JsError> {
    let envelope = vault.get("memberVaultMetadata").unwrap_or(&Value::Null);
    let descriptor = envelope.get("descriptor").unwrap_or(&Value::Null);
    if !strict_equal(
        descriptor.get("keyVersion"),
        vault.pointer("/currentKeyEpoch/vaultKeyVersion"),
    ) {
        return Err(error(
            "Vault metadata key version does not match the outer Vault",
        ));
    }
    let model = to_descriptor(descriptor)?;
    let revision = crate::js_value::bigint(&model["resourceRevision"])
        .unwrap_or_default()
        .to_string();
    if !strict_equal(
        Some(&Value::String(revision)),
        vault.get("metadataRevision"),
    ) {
        return Err(error(
            "Vault metadata revision does not match the outer Vault",
        ));
    }
    let expected = json!({
        "purpose": 1,
        "organizationId": vault.get("organizationId").cloned().unwrap_or(Value::Null),
        "vaultId": vault.get("id").cloned().unwrap_or(Value::Null),
    });
    assert_envelope_scope(descriptor, &expected)?;
    if !strict_equal(
        descriptor.get("memberKeyGeneration"),
        vault.get("memberKeyGeneration"),
    ) {
        return Err(error(
            "Vault metadata generation does not match the outer Vault",
        ));
    }
    Ok(model)
}

pub fn open_member_vault_metadata(vault: &Value, vault_key: &[u8]) -> Result<Value, JsError> {
    let model = assert_metadata_matches_vault(vault)?;
    let mut context = model;
    if let Some(object) = context.as_object_mut() {
        object.remove("resourceRevision");
    }
    let key = derive_vault_subkey(vault_key, &context)?;
    let plaintext = open_vault_envelope(
        vault.get("memberVaultMetadata").unwrap_or(&Value::Null),
        key.as_slice(),
        None,
    )?;
    vault_plaintext::parse_member_vault_metadata(&plaintext)
        .map(|metadata| metadata.as_value().clone())
        .map_err(plaintext_error)
}

/// `openVaultProjection`: binds the Member VK wrapper to the outer Vault and Member, opens the
/// Vault key, then the metadata. Returns `(metadata, vault key)`.
pub fn open_vault_projection(
    vault: &Value,
    recipient: Option<&crate::key_wrapper_api::RecipientPublication>,
    member_id: &Value,
) -> Result<(Value, Zeroizing<[u8; 32]>), JsError> {
    let descriptor = vault
        .pointer("/memberVaultKey/wrappedVaultKey/descriptor")
        .unwrap_or(&Value::Null);
    let scope = descriptor.get("scope").unwrap_or(&Value::Null);
    let version = vault.pointer("/currentKeyEpoch/vaultKeyVersion");
    let matches = strict_equal(scope.get("organizationId"), vault.get("organizationId"))
        && strict_equal(scope.get("vaultId"), vault.get("id"))
        && strict_equal(scope.get("memberId"), Some(member_id))
        && strict_equal(
            descriptor.get("memberKeyGeneration"),
            vault.get("memberKeyGeneration"),
        )
        && descriptor.get("resourceRevision").and_then(Value::as_str)
            == Some(js_string(version).as_str())
        && strict_equal(descriptor.get("wrappedKeyVersion"), version);
    if !matches {
        return Err(error(
            "Member Vault-key envelope does not match the outer Vault",
        ));
    }
    assert_metadata_matches_vault(vault)?;
    let vault_key = open_member_vault_key(
        vault.get("memberVaultKey").unwrap_or(&Value::Null),
        recipient,
    )?;
    let metadata = open_member_vault_metadata(vault, vault_key.as_slice())?;
    Ok((metadata, vault_key))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret() -> MemberSecret {
        vault_plaintext::checked_member_secret(&json!({
            "schema": "palladin.member-secret.v1", "memberLabel": "Synthetic", "agentLabel": null,
            "discoverable": false, "description": null, "icon": null, "color": null, "entryType": "key",
            "agentFieldAccess": {
                "memberLabel": "never", "agentLabel": "never", "description": "never", "icon": "never",
                "color": "never", "entryType": "never", "key.value": "onGrantValue", "notes": "never"
            },
            "content": { "value": "synthetic-key", "notes": null, "customFields": [] }
        }))
        .unwrap()
    }

    fn data_envelope(purpose: u64) -> (Value, Option<Value>, crate::key_handle::KeyKind) {
        use crate::key_handle::KeyKind;
        let mut model = json!({
            "protocolVersion": 2, "cryptoSuiteId": VAULT_XCHACHA_V1, "purpose": purpose,
            "organizationId": "11111111-1111-4111-8111-111111111111",
            "vaultId": "22222222-2222-4222-8222-222222222222",
            "resourceRevision": 7, "keyVersion": 3, "memberKeyGeneration": 2,
        });
        if purpose != 1 && purpose != 7 {
            model["entryId"] = json!("33333333-3333-4333-8333-333333333333");
        }
        if purpose == 9 || purpose == 10 {
            model["grantOrRequestId"] = json!("44444444-4444-4444-8444-444444444444");
            model["agentId"] = json!("55555555-5555-4555-8555-555555555555");
        }
        let fingerprint = json!(vec![0x5a; 32]);
        let (extension, kind) = match purpose {
            1 => (None, KeyKind::VaultKey),
            5 => (None, KeyKind::EntryKey),
            6 => (Some(json!({ "operation": 1 })), KeyKind::EntryKey),
            7 => (None, KeyKind::VaultDiscoveryKey),
            9 => (
                Some(
                    json!({ "wrapperSuiteId": "palladin-xwing-v1", "recipientKeyVersion": 4,
                "recipientKeyFingerprint": fingerprint, "methods": 1 }),
                ),
                KeyKind::ReasonKey,
            ),
            _ => (
                Some(
                    json!({ "entryRevision": 6, "wrapperSuiteId": "palladin-xwing-v1",
                "recipientKeyVersion": 4, "recipientKeyFingerprint": fingerprint, "methods": 3,
                "deliveryPolicy": 0, "fieldSetCommitment": vec![0xa5; 32] }),
                ),
                KeyKind::EntryKey,
            ),
        };
        (model, extension, kind)
    }

    fn root(kind: crate::key_handle::KeyKind) -> crate::key_handle::SecretKey {
        crate::key_handle::SecretKey::new(kind, Zeroizing::new(vec![3; 32])).unwrap()
    }

    #[test]
    fn descriptor_envelopes_round_trip_like_the_generic_primitives() {
        for purpose in [1, 5, 6, 7, 9, 10] {
            let (model, extension, kind) = data_envelope(purpose);
            let key = root(kind);
            let sealed =
                seal_descriptor_envelope(&model, extension.as_ref(), &key, b"synthetic").unwrap();
            let opened =
                open_descriptor_envelope(&model, extension.as_ref(), &key, &sealed).unwrap();
            assert_eq!(opened.as_slice(), b"synthetic", "purpose {purpose}");
            // The subkey and AAD equal what a client built from the generic primitives.
            let aad = if purpose == 10 {
                canonical_aad::encode_delivery_bound_grant_aad(&model, extension.as_ref().unwrap())
            } else {
                canonical_aad::encode_envelope_aad(&model, extension.as_ref())
            }
            .unwrap();
            let subkey = derive_vault_subkey(&[3; 32], &model).unwrap();
            let manual = seal_with_aad(b"generic", subkey.as_slice(), &aad).unwrap();
            assert_eq!(
                open_descriptor_envelope(&model, extension.as_ref(), &key, &manual)
                    .unwrap()
                    .as_slice(),
                b"generic"
            );
            let mut moved = model.clone();
            moved["vaultId"] = json!("66666666-6666-4666-8666-666666666666");
            assert!(open_descriptor_envelope(&moved, extension.as_ref(), &key, &sealed).is_err());
        }
    }

    #[test]
    fn descriptor_envelopes_refuse_key_purposes_and_other_roots() {
        use crate::key_handle::KeyKind;
        let wrapping = json!({ "wrappingVkVersion": 1 });
        for purpose in [2, 3, 4, 8] {
            let (mut model, _, _) = data_envelope(1);
            model["purpose"] = json!(purpose);
            let message =
                seal_descriptor_envelope(&model, Some(&wrapping), &root(KeyKind::VaultKey), b"k")
                    .unwrap_err()
                    .message;
            assert_eq!(message, "Vault key envelopes open only as key handles");
            assert!(
                open_descriptor_envelope(
                    &model,
                    Some(&wrapping),
                    &root(KeyKind::VaultKey),
                    &[0; 48]
                )
                .is_err()
            );
        }
        for (purpose, wrong) in [
            (1, KeyKind::EntryKey),
            (6, KeyKind::VaultKey),
            (7, KeyKind::VaultKey),
            (9, KeyKind::EntryKey),
            (10, KeyKind::MasterKey),
        ] {
            let (model, extension, _) = data_envelope(purpose);
            let error = seal_descriptor_envelope(&model, extension.as_ref(), &root(wrong), b"x")
                .unwrap_err();
            assert_eq!(error.message, "key-kind", "purpose {purpose}");
        }
        let (mut model, extension, kind) = data_envelope(5);
        model["cryptoSuiteId"] = json!("palladin-other-v1");
        assert!(seal_descriptor_envelope(&model, extension.as_ref(), &root(kind), b"x").is_err());
    }

    #[test]
    fn canonical_entry_round_trips_and_binds_the_coordinates() {
        let coordinates = json!({
            "organizationId": "11111111-1111-4111-8111-111111111111",
            "vaultId": "22222222-2222-4222-8222-222222222222",
            "entryId": "33333333-3333-4333-8333-333333333333",
            "revision": "7", "vaultKeyVersion": 2, "vdkVersion": 3, "memberKeyGeneration": 4
        });
        let vault_key = [5_u8; 32];
        let sealed =
            seal_current_canonical_entry(&coordinates, &secret(), &vault_key, &[6; 32], &json!(1))
                .unwrap();
        assert!(sealed["agentDiscovery"].is_null());
        let expected = json!({
            "organizationId": "11111111-1111-4111-8111-111111111111",
            "vaultId": "22222222-2222-4222-8222-222222222222",
            "entryId": "33333333-3333-4333-8333-333333333333",
            "revision": "7"
        });
        let opened = open_current_member_secret(
            &sealed["entryKey"],
            &sealed["memberSecret"],
            &vault_key,
            &expected,
        )
        .unwrap();
        assert_eq!(opened.as_value()["content"]["value"], "synthetic-key");
        let mut moved = expected.clone();
        moved["entryId"] = json!("44444444-4444-4444-8444-444444444444");
        assert!(
            open_current_member_secret(
                &sealed["entryKey"],
                &sealed["memberSecret"],
                &vault_key,
                &moved
            )
            .is_err()
        );
        assert!(
            open_current_member_secret(
                &sealed["entryKey"],
                &sealed["memberSecret"],
                &[9; 32],
                &expected
            )
            .is_err()
        );
        let index = open_member_index(
            &sealed["entryKey"],
            &sealed["memberIndex"],
            &vault_key,
            &expected,
        )
        .unwrap();
        assert_eq!(index["memberLabel"], "Synthetic");
    }

    fn rotation_coordinates(generation: u64) -> Value {
        json!({
            "organizationId": "11111111-1111-4111-8111-111111111111",
            "vaultId": "22222222-2222-4222-8222-222222222222",
            "entryId": "33333333-3333-4333-8333-333333333333",
            "revision": "7", "entryKeyVersion": 2, "vaultKeyVersion": generation,
            "vdkVersion": 1, "memberKeyGeneration": generation
        })
    }

    fn rotation_expected() -> Value {
        json!({
            "organizationId": "11111111-1111-4111-8111-111111111111",
            "vaultId": "22222222-2222-4222-8222-222222222222",
            "entryId": "33333333-3333-4333-8333-333333333333",
            "revision": "7"
        })
    }

    /// The Entry key re-wrapped under `vault_key` with the given generation and key version.
    fn rewrapped(
        entry_key: &Value,
        old_vault_key: &[u8],
        vault_key: &[u8],
        generation: u64,
        key_version: u64,
    ) -> Value {
        let dek = open_entry_key(entry_key, old_vault_key, &rotation_expected()).unwrap();
        let mut descriptor = entry_key["descriptor"].clone();
        descriptor["memberKeyGeneration"] = json!(generation);
        descriptor["keyVersion"] = json!(key_version);
        descriptor["binding"]["wrappingVaultKeyVersion"] = json!(generation);
        seal_entry_key(vault_key, &descriptor, &dek).unwrap()
    }

    #[test]
    fn historical_member_secret_opens_with_an_entry_key_of_a_newer_generation() {
        let (old_vk, new_vk) = ([5_u8; 32], [8_u8; 32]);
        let sealed = seal_current_canonical_entry(
            &rotation_coordinates(4),
            &secret(),
            &old_vk,
            &[6; 32],
            &json!(1),
        )
        .unwrap();
        let expected = rotation_expected();
        let rotated = rewrapped(&sealed["entryKey"], &old_vk, &new_vk, 5, 2);
        let history = &sealed["memberSecret"];

        let opened = open_historical_member_secret(&rotated, history, &new_vk, &expected).unwrap();
        assert_eq!(opened.as_value()["content"]["value"], "synthetic-key");
        assert!(open_current_member_secret(&rotated, history, &new_vk, &expected).is_err());
        assert!(
            open_historical_member_secret(&sealed["entryKey"], history, &old_vk, &expected).is_ok()
        );

        let older = rewrapped(&sealed["entryKey"], &old_vk, &new_vk, 3, 2);
        assert!(open_historical_member_secret(&older, history, &new_vk, &expected).is_err());
        let other_version = rewrapped(&sealed["entryKey"], &old_vk, &new_vk, 5, 3);
        assert!(
            open_historical_member_secret(&other_version, history, &new_vk, &expected).is_err()
        );
        assert!(open_historical_member_secret(&rotated, history, &old_vk, &expected).is_err());
        for (field, value) in [
            ("organizationId", "44444444-4444-4444-8444-444444444444"),
            ("vaultId", "44444444-4444-4444-8444-444444444444"),
            ("entryId", "44444444-4444-4444-8444-444444444444"),
            ("revision", "8"),
        ] {
            let mut moved = expected.clone();
            moved[field] = json!(value);
            assert!(
                open_historical_member_secret(&rotated, history, &new_vk, &moved).is_err(),
                "{field}"
            );
        }
        // The envelope's own generation and operation are authenticated, not trusted.
        let mut relabelled = history.clone();
        relabelled["descriptor"]["memberKeyGeneration"] = json!(5);
        assert!(open_historical_member_secret(&rotated, &relabelled, &new_vk, &expected).is_err());
        let mut operation = history.clone();
        operation["descriptor"]["binding"]["operation"] = json!(2);
        assert!(open_historical_member_secret(&rotated, &operation, &new_vk, &expected).is_err());
        let mut missing = history.clone();
        missing["descriptor"]
            .as_object_mut()
            .unwrap()
            .remove("memberKeyGeneration");
        assert!(open_historical_member_secret(&rotated, &missing, &new_vk, &expected).is_err());
    }

    #[test]
    fn reseal_keeps_the_entry_dek_so_earlier_revisions_stay_readable() {
        let (old_vk, new_vk) = ([5_u8; 32], [8_u8; 32]);
        let sealed = seal_current_canonical_entry(
            &rotation_coordinates(4),
            &secret(),
            &old_vk,
            &[6; 32],
            &json!(1),
        )
        .unwrap();
        let expected = rotation_expected();
        let dek = open_entry_key(&sealed["entryKey"], &old_vk, &expected).unwrap();
        let dek_bytes = dek
            .require(&[crate::key_handle::KeyKind::EntryKey])
            .unwrap();
        let resealed = reseal_current_canonical_entry(
            &rotation_coordinates(5),
            &secret(),
            dek_bytes,
            &new_vk,
            &[6; 32],
            &json!(3),
        )
        .unwrap();
        assert!(!resealed.to_string().contains("synthetic-key"));
        for envelope in ["entryKey", "memberIndex", "memberSecret"] {
            let descriptor = &resealed[envelope]["descriptor"];
            assert_eq!(descriptor["memberKeyGeneration"], 5, "{envelope}");
            assert_eq!(descriptor["keyVersion"], 2, "{envelope}");
        }
        assert_eq!(
            resealed["memberSecret"]["descriptor"]["resourceRevision"],
            "7"
        );
        assert_eq!(
            resealed["memberSecret"]["descriptor"]["binding"]["operation"],
            3
        );

        let current = open_current_member_secret(
            &resealed["entryKey"],
            &resealed["memberSecret"],
            &new_vk,
            &expected,
        )
        .unwrap();
        assert_eq!(current.as_value()["content"]["value"], "synthetic-key");
        let index = open_member_index(
            &resealed["entryKey"],
            &resealed["memberIndex"],
            &new_vk,
            &expected,
        )
        .unwrap();
        assert_eq!(index["memberLabel"], "Synthetic");
        let same_dek = open_entry_key(&resealed["entryKey"], &new_vk, &expected).unwrap();
        assert!(
            same_dek
                .require(&[crate::key_handle::KeyKind::EntryKey])
                .unwrap()
                == dek_bytes
        );
        assert!(
            open_historical_member_secret(
                &resealed["entryKey"],
                &sealed["memberSecret"],
                &new_vk,
                &expected
            )
            .is_ok()
        );
        assert!(
            open_current_member_secret(
                &resealed["entryKey"],
                &resealed["memberSecret"],
                &old_vk,
                &expected
            )
            .is_err()
        );
    }

    #[test]
    fn reseal_requires_the_existing_key_version_and_a_dek() {
        let mut coordinates = rotation_coordinates(5);
        coordinates
            .as_object_mut()
            .unwrap()
            .remove("entryKeyVersion");
        let error = reseal_current_canonical_entry(
            &coordinates,
            &secret(),
            &[1; 32],
            &[8; 32],
            &[6; 32],
            &json!(1),
        )
        .unwrap_err();
        assert_eq!(error.kind, "TypeError");
        coordinates["entryKeyVersion"] = json!(0);
        assert!(
            reseal_current_canonical_entry(
                &coordinates,
                &secret(),
                &[1; 32],
                &[8; 32],
                &[6; 32],
                &json!(1)
            )
            .is_err()
        );
        assert!(
            reseal_current_canonical_entry(
                &rotation_coordinates(5),
                &secret(),
                &[1; 16],
                &[8; 32],
                &[6; 32],
                &json!(1)
            )
            .is_err()
        );
    }

    const FUTURE_INDEX: &[u8] = br#"{"color":null,"customIndex":[],"description":null,"entryType":"futureType","icon":{"kind":"glyph","value":"key"},"memberLabel":"Future entry","schema":"palladin.member-index.v1","urlDomain":"example.com","username":"alice"}"#;
    // Not canonical and not a known schema: only a byte-for-byte reseal keeps it.
    const FUTURE_SECRET: &[u8] = br#"{"z":"future secret","entryType":"futureType","a":[1.5]}"#;
    const FUTURE_DISCOVERY: &[u8] = br#"{"schema":"future-discovery","x":1}"#;
    const ROTATION_KEYS: ([u8; 32], [u8; 32], [u8; 32], [u8; 32]) =
        ([5; 32], [6; 32], [8; 32], [7; 32]);

    /// An unsupported Entry at generation 4 (revision 7, index revision 6, discovery revision 7)
    /// under a fixed DEK, and its earlier MemberSecret at revision 6 under the same DEK.
    fn unsupported_entry(index: &[u8]) -> (Value, Value) {
        let (old_vk, old_vdk, _, _) = ROTATION_KEYS;
        let mut coordinates = rotation_coordinates(4);
        coordinates["memberIndexRevision"] = json!("6");
        let mut envelopes = seal_entry_plaintexts(
            &coordinates,
            index,
            FUTURE_SECRET,
            &[9; 32],
            &old_vk,
            &json!(2),
        )
        .unwrap();
        let discovery = entry_descriptor(
            &coordinates,
            &json!("7"),
            AGENT_DISCOVERY,
            &json!(1),
            json!({}),
        );
        let key = derived(&old_vdk, &discovery).unwrap();
        envelopes.insert(
            "agentDiscovery".into(),
            seal_vault_envelope(&discovery, FUTURE_DISCOVERY, key.as_slice(), None).unwrap(),
        );
        for (field, revision) in [
            ("revision", "7"),
            ("memberIndexRevision", "6"),
            ("agentDiscoveryRevision", "7"),
        ] {
            envelopes.insert(field.into(), json!(revision));
        }
        coordinates["revision"] = json!("6");
        let history = seal_entry_plaintexts(
            &coordinates,
            index,
            b"{\"older\":true}",
            &[9; 32],
            &old_vk,
            &json!(1),
        )
        .unwrap();
        (Value::Object(envelopes), history["memberSecret"].clone())
    }

    fn rotation_target() -> Value {
        let mut coordinates = rotation_coordinates(5);
        coordinates["memberIndexRevision"] = json!("6");
        coordinates["agentDiscoveryRevision"] = json!("7");
        coordinates["entryKeyRevision"] = json!("2");
        coordinates["vdkVersion"] = json!(2);
        coordinates
    }

    fn rotate(coordinates: &Value, current: &Value) -> Result<Value, JsError> {
        let (old_vk, old_vdk, new_vk, new_vdk) = ROTATION_KEYS;
        reseal_unsupported_entry_for_rotation(
            coordinates,
            current,
            (&old_vk, &old_vdk),
            (&new_vk, &new_vdk),
        )
    }

    fn opened(
        entry_key: &Value,
        envelope: &Value,
        revision: &str,
        purpose: u64,
        rule: GenerationRule,
    ) -> Vec<u8> {
        let mut expected = rotation_expected();
        expected["revision"] = json!(revision);
        open_entry_envelope(
            entry_key,
            envelope,
            &ROTATION_KEYS.2,
            &expected,
            purpose,
            rule,
            "mismatch",
        )
        .unwrap()
        .to_vec()
    }

    #[test]
    fn rotation_reseals_an_unsupported_entry_byte_for_byte_under_its_entry_dek() {
        let (current, history) = unsupported_entry(FUTURE_INDEX);
        let rotated = rotate(&rotation_target(), &current).unwrap();
        let text = rotated.to_string();
        assert!(!text.contains("future") && !text.contains("Future"));
        for envelope in ["entryKey", "memberIndex", "memberSecret", "agentDiscovery"] {
            assert_eq!(
                rotated[envelope]["descriptor"]["memberKeyGeneration"], 5,
                "{envelope}"
            );
        }
        assert_eq!(rotated["entryKey"]["descriptor"]["resourceRevision"], "2");
        assert_eq!(
            rotated["memberIndex"]["descriptor"]["resourceRevision"],
            "6"
        );
        assert_eq!(
            rotated["memberSecret"]["descriptor"]["resourceRevision"],
            "7"
        );
        assert_eq!(
            rotated["memberSecret"]["descriptor"]["binding"]["operation"],
            2
        );
        assert_eq!(rotated["agentDiscovery"]["descriptor"]["keyVersion"], 2);

        let dek =
            open_entry_key(&rotated["entryKey"], &ROTATION_KEYS.2, &rotation_expected()).unwrap();
        assert_eq!(
            dek.require(&[crate::key_handle::KeyKind::EntryKey])
                .unwrap(),
            &[9; 32]
        );
        let entry_key = &rotated["entryKey"];
        assert_eq!(
            opened(
                entry_key,
                &rotated["memberIndex"],
                "6",
                MEMBER_INDEX,
                GenerationRule::Equal
            ),
            FUTURE_INDEX
        );
        assert_eq!(
            opened(
                entry_key,
                &rotated["memberSecret"],
                "7",
                MEMBER_SECRET,
                GenerationRule::Equal
            ),
            FUTURE_SECRET
        );
        assert_eq!(
            opened(
                entry_key,
                &history,
                "6",
                MEMBER_SECRET,
                GenerationRule::KeyAtLeastEnvelope
            ),
            b"{\"older\":true}"
        );
        let discovery = &rotated["agentDiscovery"];
        let key = derived(&ROTATION_KEYS.3, &discovery["descriptor"]).unwrap();
        assert_eq!(
            open_vault_envelope(discovery, key.as_slice(), None)
                .unwrap()
                .as_slice(),
            FUTURE_DISCOVERY
        );
        let index = open_member_index(entry_key, &rotated["memberIndex"], &ROTATION_KEYS.2, &{
            let mut expected = rotation_expected();
            expected["revision"] = json!("6");
            expected
        })
        .unwrap();
        assert_eq!(index["entryType"], "unsupported");

        let mut without = current.clone();
        without.as_object_mut().unwrap().remove("agentDiscovery");
        assert!(rotate(&rotation_target(), &without).unwrap()["agentDiscovery"].is_null());
    }

    #[test]
    fn rotation_of_an_unsupported_entry_refuses_wrong_keys_bindings_and_revisions() {
        let (current, _) = unsupported_entry(FUTURE_INDEX);
        let mut coordinates = rotation_coordinates(4);
        coordinates["memberIndexRevision"] = json!("6");
        let other = seal_entry_plaintexts(
            &coordinates,
            FUTURE_INDEX,
            FUTURE_SECRET,
            &[4; 32],
            &ROTATION_KEYS.0,
            &json!(2),
        )
        .unwrap();
        let (old_vk, old_vdk, new_vk, new_vdk) = ROTATION_KEYS;
        let target = rotation_target();
        let with = |field: &str, value: Value| {
            let mut changed = current.clone();
            changed[field] = value;
            changed
        };
        let mut tampered = current["memberSecret"].clone();
        let payload = tampered["encodedSuitePayload"].as_str().unwrap().to_owned();
        let last = if payload.ends_with('A') { "B" } else { "A" };
        tampered["encodedSuitePayload"] = json!(format!("{}{last}", &payload[..payload.len() - 1]));
        let mut moved = current["agentDiscovery"].clone();
        moved["descriptor"]["scope"]["entryId"] = json!("44444444-4444-4444-8444-444444444444");
        let mut wrong_generation = current["memberSecret"].clone();
        wrong_generation["descriptor"]["memberKeyGeneration"] = json!(3);

        let known_index = String::from_utf8(FUTURE_INDEX.to_vec())
            .unwrap()
            .replace("futureType", "key");
        let cases: Vec<(&str, Result<Value, JsError>)> = vec![
            (
                "known type",
                rotate(&target, &unsupported_entry(known_index.as_bytes()).0),
            ),
            (
                "tampered MemberSecret",
                rotate(&target, &with("memberSecret", tampered)),
            ),
            (
                "other Entry's MemberSecret",
                rotate(
                    &target,
                    &with("memberSecret", other["memberSecret"].clone()),
                ),
            ),
            (
                "MemberSecret generation",
                rotate(&target, &with("memberSecret", wrong_generation)),
            ),
            ("revision", rotate(&target, &with("revision", json!("6")))),
            (
                "discovery revision",
                rotate(&target, &with("agentDiscoveryRevision", json!("6"))),
            ),
            (
                "discovery of another Entry",
                rotate(&target, &with("agentDiscovery", moved)),
            ),
            (
                "another Entry",
                rotate(
                    &{
                        let mut changed = target.clone();
                        changed["entryId"] = json!("44444444-4444-4444-8444-444444444444");
                        changed
                    },
                    &current,
                ),
            ),
            (
                "key version",
                rotate(
                    &{
                        let mut changed = target.clone();
                        changed["entryKeyVersion"] = json!(3);
                        changed
                    },
                    &current,
                ),
            ),
            (
                "no key version",
                rotate(
                    &{
                        let mut changed = target.clone();
                        changed.as_object_mut().unwrap().remove("entryKeyVersion");
                        changed
                    },
                    &current,
                ),
            ),
            (
                "current Vault key",
                reseal_unsupported_entry_for_rotation(
                    &target,
                    &current,
                    (&new_vk, &old_vdk),
                    (&new_vk, &new_vdk),
                ),
            ),
            (
                "current Discovery key",
                reseal_unsupported_entry_for_rotation(
                    &target,
                    &current,
                    (&old_vk, &new_vdk),
                    (&new_vk, &new_vdk),
                ),
            ),
        ];
        for (name, result) in cases {
            assert!(result.is_err(), "{name}");
        }
    }
}
