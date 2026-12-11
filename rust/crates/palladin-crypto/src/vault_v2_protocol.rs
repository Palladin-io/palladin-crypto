//! Vault protocol 2 AAD and projection keys from a JSON context (`vault-v2-protocol.ts` and
//! `vault-v2-kdf.ts` in the TypeScript client), on top of the typed `vault_v2` module.

use serde_json::Value;
use uuid::Uuid;

use crate::canonical_aad::JsError;
use crate::vault_v2::{
    self, AadField, AadProfile, AadValue, HkdfContext, PROTOCOL_VERSION, SecretBytes,
};

const ALGORITHM_SUITE: u16 = 1;

fn error(message: impl Into<String>) -> JsError {
    JsError {
        kind: "Error",
        message: message.into(),
    }
}

#[derive(Clone, Copy)]
enum Kind {
    U16,
    U32,
    U64,
    Uuid,
    Bytes,
    Instant,
}

/// `(tag, type, source, constant, optional)`; `header.` sources read the envelope header.
type Binding = (u8, Kind, &'static str, Option<u64>, bool);

const COMMON: [Binding; 4] = [
    (1, Kind::U16, "header.protocolVersion", None, false),
    (2, Kind::U16, "header.algorithmSuite", None, false),
    (4, Kind::Uuid, "organizationId", None, false),
    (5, Kind::Uuid, "vaultId", None, false),
];

fn profile(name: &str) -> Option<(AadProfile, Vec<Binding>)> {
    use Kind::{Bytes, Instant, U16, U32, U64, Uuid};
    let (profile, specific): (AadProfile, Vec<Binding>) = match name {
        "member-vault-metadata" => (
            AadProfile::MemberVaultMetadata,
            vec![
                (3, U16, "header.resourceKind", Some(1), false),
                (7, U16, "header.projectionKind", Some(1), false),
                (8, U64, "metadataRevision", None, false),
                (9, U32, "header.keyVersion", None, false),
                (10, U32, "header.memberKeyGeneration", None, false),
            ],
        ),
        "member-index" => (
            AadProfile::MemberIndex,
            vec![
                (3, U16, "header.resourceKind", Some(2), false),
                (6, Uuid, "entryId", None, false),
                (7, U16, "header.projectionKind", Some(2), false),
                (8, U64, "memberIndexRevision", None, false),
                (9, U32, "header.keyVersion", None, false),
                (10, U32, "header.memberKeyGeneration", None, false),
            ],
        ),
        "member-secret" => (
            AadProfile::MemberSecret,
            vec![
                (3, U16, "header.resourceKind", Some(2), false),
                (6, Uuid, "entryId", None, false),
                (7, U16, "header.projectionKind", Some(3), false),
                (8, U64, "revision", None, false),
                (9, U32, "header.keyVersion", None, false),
                (10, U32, "header.memberKeyGeneration", None, false),
                (20, U16, "operation", None, false),
            ],
        ),
        "agent-discovery" => (
            AadProfile::AgentDiscovery,
            vec![
                (3, U16, "header.resourceKind", Some(2), false),
                (6, Uuid, "entryId", None, false),
                (7, U16, "header.projectionKind", Some(4), false),
                (8, U64, "agentDiscoveryRevision", None, false),
                (9, U32, "vdkVersion", None, false),
                (10, U32, "header.memberKeyGeneration", None, false),
            ],
        ),
        "entry-key-wrapper" => (
            AadProfile::EntryKeyWrapper,
            vec![
                (3, U16, "header.resourceKind", Some(2), false),
                (6, Uuid, "entryId", None, false),
                (7, U16, "header.projectionKind", Some(8), false),
                (8, U64, "wrapperRevision", None, false),
                (9, U32, "keyVersion", None, false),
                (10, U32, "memberKeyGeneration", None, false),
                (21, U32, "wrappingKeyVersion", None, false),
            ],
        ),
        "vault-private-key" => (
            AadProfile::VaultPrivateKey,
            vec![
                (3, U16, "header.resourceKind", Some(1), false),
                (7, U16, "header.projectionKind", Some(7), false),
                (8, U64, "privateKeyRevision", None, false),
                (9, U32, "privateKeyVersion", None, false),
                (10, U32, "memberKeyGeneration", None, false),
                (21, U32, "wrappingKeyVersion", None, false),
                (22, U16, "privateKeyKind", None, false),
            ],
        ),
        "vault-discovery-key" => (
            AadProfile::VaultDiscoveryKey,
            vec![
                (3, U16, "header.resourceKind", Some(1), false),
                (7, U16, "header.projectionKind", Some(12), false),
                (8, U64, "discoveryKeyRevision", None, false),
                (9, U32, "vdkVersion", None, false),
                (10, U32, "memberKeyGeneration", None, false),
                (21, U32, "wrappingKeyVersion", None, false),
            ],
        ),
        "encrypted-reason" => (
            AadProfile::EncryptedReason,
            vec![
                (3, U16, "header.resourceKind", Some(3), false),
                (6, Uuid, "entryId", None, false),
                (7, U16, "header.projectionKind", Some(5), false),
                (8, U64, "requestRevision", None, false),
                (9, U32, "reasonKeyVersion", None, false),
                (10, U32, "header.memberKeyGeneration", None, false),
                (12, Uuid, "grantRequestId", None, false),
                (13, Uuid, "agentId", None, false),
                (14, U16, "requestedMethods", None, false),
                (17, U32, "agentMessageKeyVersion", None, false),
                (
                    18,
                    Bytes,
                    "recipientAgentMessageKeyFingerprint",
                    None,
                    false,
                ),
            ],
        ),
        "grant-payload" => (
            AadProfile::GrantPayload,
            vec![
                (3, U16, "header.resourceKind", Some(4), false),
                (6, Uuid, "entryId", None, false),
                (7, U16, "header.projectionKind", Some(6), false),
                (8, U64, "grantEnvelopeRevision", None, false),
                (9, U32, "grantKeyVersion", None, false),
                (10, U32, "header.memberKeyGeneration", None, false),
                (11, Uuid, "grantId", None, false),
                (13, Uuid, "agentId", None, false),
                (14, U16, "approvedMethods", None, false),
                (15, Instant, "expiresAt", None, true),
                (16, U32, "useLimit", None, true),
                (17, U32, "recipientAgentKeyVersion", None, false),
                (18, Bytes, "recipientAgentKeyFingerprint", None, false),
                (19, U64, "entryRevision", None, false),
            ],
        ),
        _ => return None,
    };
    Some((profile, COMMON.iter().copied().chain(specific).collect()))
}

fn read<'a>(context: &'a Value, source: &str) -> Option<&'a Value> {
    let value = match source.strip_prefix("header.") {
        Some(field) => context.get("header")?.get(field),
        None => context.get(source),
    };
    crate::js_value::defined(value).filter(|value| !value.is_null())
}

fn integer(value: &Value, maximum: u64, message: &str) -> Result<u64, JsError> {
    crate::js_value::safe_integer(value)
        .and_then(|number| u64::try_from(number).ok())
        .filter(|number| *number <= maximum)
        .ok_or_else(|| error(message))
}

fn encode(kind: Kind, value: &Value) -> Result<AadValue, JsError> {
    Ok(match kind {
        Kind::U16 => AadValue::U16(integer(value, 0xffff, "u16 out of range")? as u16),
        Kind::U32 => AadValue::U32(integer(value, 0xffff_ffff, "u32 out of range")? as u32),
        Kind::U64 => {
            let text = value
                .as_str()
                .ok_or_else(|| error("u64 must be canonical decimal"))?;
            let parsed = js_bigint(text).ok_or_else(|| JsError {
                kind: "SyntaxError",
                message: format!("Cannot convert {text} to a BigInt"),
            })?;
            let parsed = u64::try_from(parsed).map_err(|_| error("u64 out of range"))?;
            if parsed.to_string() != text {
                return Err(error("u64 must be canonical decimal"));
            }
            AadValue::U64(parsed)
        }
        Kind::Uuid => {
            let text = value
                .as_str()
                .filter(|text| crate::vault_plaintext::schema::is_canonical_uuid(text))
                .ok_or_else(|| error("UUID must be canonical lowercase RFC 4122 text"))?;
            AadValue::Uuid(
                Uuid::parse_str(text)
                    .map_err(|_| error("UUID must be canonical lowercase RFC 4122 text"))?,
            )
        }
        Kind::Bytes => {
            let text = value
                .as_str()
                .ok_or_else(|| error("invalid unpadded base64url"))?;
            let bytes = crate::encoding::from_base64_url(text, None)
                .map_err(|_| error("invalid unpadded base64url"))?;
            if bytes.len() > 64 {
                return Err(error("AAD bytes exceed 64-byte limit"));
            }
            AadValue::Bytes(bytes)
        }
        Kind::Instant => {
            let text = value
                .as_str()
                .ok_or_else(|| error("string must be NFC without NUL"))?;
            if !crate::vault_plaintext::js::is_nfc(text) || text.contains('\0') {
                return Err(error("string must be NFC without NUL"));
            }
            if text.len() > 27 {
                return Err(error("AAD instant exceeds 27-byte limit"));
            }
            AadValue::Instant(text.to_owned())
        }
    })
}

/// JavaScript `BigInt(string)`: trimmed, empty is zero, `0x`/`0o`/`0b` prefixes, or an optionally
/// signed decimal; `None` where JavaScript throws `SyntaxError`.
fn js_bigint(text: &str) -> Option<i128> {
    let trimmed = crate::vault_plaintext::js::js_trim(text);
    if trimmed.is_empty() {
        return Some(0);
    }
    for (prefix, radix) in [
        ("0x", 16),
        ("0X", 16),
        ("0o", 8),
        ("0O", 8),
        ("0b", 2),
        ("0B", 2),
    ] {
        if let Some(digits) = trimmed.strip_prefix(prefix) {
            return (!digits.is_empty() && digits.chars().all(|c| c.is_digit(radix)))
                .then(|| i128::from_str_radix(digits, radix).ok())
                .flatten();
        }
    }
    let (sign, digits) = match trimmed.as_bytes()[0] {
        b'-' => (-1, &trimmed[1..]),
        b'+' => (1, &trimmed[1..]),
        _ => (1, trimmed),
    };
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    // Anything past i128 is out of the u64 range anyway.
    Some(digits.parse::<i128>().unwrap_or(i128::MAX) * sign)
}

/// `encodeVaultAad`: the TLV AAD of `profile` with the values read from `context`.
pub fn encode_vault_aad(profile_name: &str, context: &Value) -> Result<Vec<u8>, JsError> {
    let (profile, bindings) =
        profile(profile_name).ok_or_else(|| error("unsupported Vault AAD profile"))?;
    let header = context.get("header").unwrap_or(&Value::Null);
    if header.get("protocolVersion").and_then(Value::as_u64) != Some(u64::from(PROTOCOL_VERSION)) {
        return Err(error("unsupported Vault protocol version"));
    }
    if header.get("algorithmSuite").and_then(Value::as_u64) != Some(u64::from(ALGORITHM_SUITE)) {
        return Err(error("unsupported Vault algorithm suite"));
    }
    let mut fields = Vec::with_capacity(bindings.len());
    for (tag, kind, source, constant, optional) in bindings {
        let Some(value) = read(context, source) else {
            if optional {
                continue;
            }
            return Err(error(format!("{profile_name} missing {source}")));
        };
        if let Some(constant) = constant
            && value.as_f64() != Some(constant as f64)
        {
            return Err(error(format!("{profile_name} header/profile mismatch")));
        }
        fields.push(AadField {
            tag,
            value: encode(kind, value)?,
        });
    }
    fields.sort_by_key(|field| field.tag);
    vault_v2::encode_aad(profile, &fields).map_err(|_| error("invalid Vault AAD"))
}

/// `assertEnvelopeBindings`: the AAD encodes and the envelope header repeats the revision,
/// key version and Member key generation of the independent context.
pub fn assert_envelope_bindings(profile_name: &str, context: &Value) -> Result<(), JsError> {
    encode_vault_aad(profile_name, context)?;
    let header = &context["header"];
    let revision = match profile_name {
        "member-vault-metadata" => "metadataRevision",
        "member-index" => "memberIndexRevision",
        "member-secret" => "revision",
        "agent-discovery" => "agentDiscoveryRevision",
        "entry-key-wrapper" => "wrapperRevision",
        "vault-private-key" => "privateKeyRevision",
        "vault-discovery-key" => "discoveryKeyRevision",
        "encrypted-reason" => "requestRevision",
        _ => "grantEnvelopeRevision",
    };
    if context.get(revision) != header.get("resourceRevision") {
        return Err(error("resource revision/header mismatch"));
    }
    let key = match profile_name {
        "agent-discovery" | "vault-discovery-key" => Some("vdkVersion"),
        "entry-key-wrapper" => Some("keyVersion"),
        "vault-private-key" => Some("privateKeyVersion"),
        "encrypted-reason" => Some("reasonKeyVersion"),
        "grant-payload" => Some("grantKeyVersion"),
        _ => None,
    };
    if let Some(key) = key
        && context.get(key) != header.get("keyVersion")
    {
        return Err(error("key version/header mismatch"));
    }
    if matches!(
        profile_name,
        "entry-key-wrapper" | "vault-private-key" | "vault-discovery-key"
    ) && context.get("memberKeyGeneration") != header.get("memberKeyGeneration")
    {
        return Err(error("member generation/header mismatch"));
    }
    Ok(())
}

/// `deriveVaultProjectionKey`: the HKDF-SHA256 projection key of a Vault or Entry resource.
pub fn derive_vault_projection_key(
    base_key: &[u8],
    params: &Value,
) -> Result<SecretBytes, JsError> {
    if base_key.len() != 32 {
        return Err(error("Vault protocol base key must be 32 bytes"));
    }
    let purpose_id = match params["purpose"].as_str() {
        Some("member-vault-metadata") => 1,
        Some("member-index") => 2,
        Some("member-secret") => 3,
        Some("agent-discovery") => 4,
        Some("encrypted-asset") => 5,
        _ => return Err(error("unsupported Vault KDF purpose")),
    };
    let resource_kind = integer(&params["resourceKind"], 0xffff, "u16 out of range")? as u16;
    let entry_id = crate::js_value::defined(params.get("entryId")).filter(|value| !value.is_null());
    if (resource_kind == 2)
        != entry_id.is_some_and(|id| id.as_str().is_some_and(|id| !id.is_empty()))
    {
        return Err(error("entryId presence must match resource kind"));
    }
    let uuid = |value: &Value| match encode(Kind::Uuid, value)? {
        AadValue::Uuid(uuid) => Ok(uuid),
        _ => Err(error("UUID must be canonical lowercase RFC 4122 text")),
    };
    let context = HkdfContext {
        resource_kind,
        organization_id: uuid(&params["organizationId"])?,
        vault_id: uuid(&params["vaultId"])?,
        entry_id: entry_id.map(uuid).transpose()?,
        key_version: integer(&params["keyVersion"], 0xffff_ffff, "u32 out of range")? as u32,
        member_key_generation: integer(
            &params["memberKeyGeneration"],
            0xffff_ffff,
            "u32 out of range",
        )? as u32,
        purpose_id,
    };
    vault_v2::derive_projection_key(base_key, context)
        .map_err(|_| error("invalid Vault KDF context"))
}
/// The authenticated ciphertext ceiling of one projection in the per-envelope format.
fn maximum_ciphertext_bytes(profile_name: &str) -> Option<usize> {
    Some(match profile_name {
        "member-vault-metadata" | "agent-discovery" => 16_384,
        "member-index" => 32_768,
        "member-secret" | "grant-payload" => 262_144,
        "entry-key-wrapper" => 48,
        "vault-private-key" | "encrypted-reason" => 4_096,
        "vault-discovery-key" => 256,
        _ => return None,
    })
}

/// `decodeBase64Url(value, maximumBytes)` of the TypeScript client, error for error.
pub(crate) fn decode_base64_url_js(
    value: Option<&Value>,
    maximum: Option<usize>,
) -> Result<Vec<u8>, JsError> {
    let type_error = || JsError {
        kind: "TypeError",
        message: "base64url value must be a string".into(),
    };
    let text = match value {
        Some(Value::String(text)) => text.as_str(),
        _ => return Err(type_error()),
    };
    if !text
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(error("invalid unpadded base64url"));
    }
    if maximum.is_some_and(|maximum| text.len() > (maximum * 4).div_ceil(3)) {
        return Err(error("base64url payload exceeds limit"));
    }
    if text.len() % 4 == 1 {
        return Err(JsError {
            kind: "DOMException",
            message: "The string to be decoded is not correctly encoded.".into(),
        });
    }
    let bytes = crate::encoding::from_base64_url(text, None).map_err(|code| {
        error(if code == crate::encoding::EncodingError::NonCanonical {
            "non-canonical base64url"
        } else {
            "invalid unpadded base64url"
        })
    })?;
    if maximum.is_some_and(|maximum| bytes.len() > maximum) {
        return Err(error("decoded payload exceeds limit"));
    }
    Ok(bytes)
}

/// `decryptVaultEnvelope`: opens a per-envelope Vault protocol 2 ciphertext (`header.nonce` and
/// `ciphertext` or `wrappedEntryDekByVk`) whose plaintext is data. Profiles that carry a key
/// (Entry DEK, Vault private key, VDK) open only as a key handle through
/// `vault_keys::decrypt_vault_envelope_key`, so no facade can return their key bytes.
pub fn decrypt_vault_envelope(
    profile_name: &str,
    envelope: &Value,
    key: &[u8],
    expected_context: &Value,
    minimum_generation: &Value,
) -> Result<zeroize::Zeroizing<Vec<u8>>, JsError> {
    if !crate::vault_keys::profile_kinds(profile_name).is_empty() {
        return Err(error("Vault key envelopes open only as key handles"));
    }
    open_vault_envelope(
        profile_name,
        envelope,
        key,
        expected_context,
        minimum_generation,
    )
}

/// Opens any per-envelope Vault protocol 2 ciphertext. The envelope's AAD must equal the AAD of
/// the independently built `expected_context`, never one derived from the envelope alone.
pub(crate) fn open_vault_envelope(
    profile_name: &str,
    envelope: &Value,
    key: &[u8],
    expected_context: &Value,
    minimum_generation: &Value,
) -> Result<zeroize::Zeroizing<Vec<u8>>, JsError> {
    use subtle::ConstantTimeEq;
    if key.len() != 32 {
        return Err(error("Vault envelope key must be 32 bytes"));
    }
    assert_envelope_bindings(profile_name, envelope)?;
    assert_envelope_bindings(profile_name, expected_context)?;
    let aad = encode_vault_aad(profile_name, envelope)?;
    let expected_aad = encode_vault_aad(profile_name, expected_context)?;
    if aad.len() != expected_aad.len() || !bool::from(aad.ct_eq(&expected_aad)) {
        return Err(error("Vault envelope authenticated context mismatch"));
    }
    let generation = crate::js_value::defined(envelope["header"].get("memberKeyGeneration"));
    let integer = |value: Option<&Value>| {
        value
            .and_then(crate::js_value::number)
            .filter(|number| number.is_finite() && number.fract() == 0.0)
    };
    match (integer(generation), integer(Some(minimum_generation))) {
        (Some(actual), Some(minimum)) if actual >= minimum => {}
        _ => return Err(error("stale key generation")),
    }
    let nonce = decode_base64_url_js(envelope["header"].get("nonce"), None)?;
    if nonce.len() != 24 {
        return Err(error("Vault envelope nonce must be 24 bytes"));
    }
    let ciphertext = match crate::js_value::defined(envelope.get("ciphertext"))
        .filter(|value| !value.is_null())
    {
        Some(value) => Some(value),
        None => crate::js_value::defined(envelope.get("wrappedEntryDekByVk"))
            .filter(|value| !value.is_null()),
    };
    if !crate::js_value::truthy(ciphertext) {
        return Err(error("missing Vault ciphertext"));
    }
    let ciphertext = decode_base64_url_js(ciphertext, maximum_ciphertext_bytes(profile_name))?;
    palladin_crypto_primitives::aead::xchacha20poly1305_open(key, &nonce, &ciphertext, &aad)
        .map(zeroize::Zeroizing::new)
        .map_err(|_| error("ciphertext cannot be decrypted using that key"))
}

/// `encryptVaultEnvelope`: `(nonce, ciphertext)` as unpadded base64url under a fresh nonce.
pub fn encrypt_vault_envelope(
    profile_name: &str,
    context: &Value,
    plaintext: &[u8],
    key: &[u8],
) -> Result<(String, String), JsError> {
    let nonce = palladin_crypto_primitives::rng::array::<24>()
        .map_err(|_| error("randomness unavailable"))?;
    encrypt_with(profile_name, context, plaintext, key, &nonce)
}

/// `encrypt_vault_envelope` with an explicit nonce, only to reproduce shared vectors.
#[cfg(feature = "test-vectors")]
pub fn encrypt_vault_envelope_with_nonce(
    profile_name: &str,
    context: &Value,
    plaintext: &[u8],
    key: &[u8],
    nonce: &[u8; 24],
) -> Result<(String, String), JsError> {
    encrypt_with(profile_name, context, plaintext, key, nonce)
}

fn encrypt_with(
    profile_name: &str,
    context: &Value,
    plaintext: &[u8],
    key: &[u8],
    nonce: &[u8; 24],
) -> Result<(String, String), JsError> {
    if key.len() != 32 {
        return Err(error("Vault envelope key must be 32 bytes"));
    }
    if maximum_ciphertext_bytes(profile_name).is_some_and(|maximum| plaintext.len() + 16 > maximum)
    {
        return Err(error("Vault plaintext exceeds envelope limit"));
    }
    assert_envelope_bindings(profile_name, context)?;
    let aad = encode_vault_aad(profile_name, context)?;
    let ciphertext =
        palladin_crypto_primitives::aead::xchacha20poly1305_seal(key, nonce, plaintext, &aad)
            .map_err(|_| error("Vault envelope key must be 32 bytes"))?;
    Ok((
        crate::encoding::to_base64_url(nonce),
        crate::encoding::to_base64_url(&ciphertext),
    ))
}

#[cfg(test)]
mod envelope_tests {
    use serde_json::Value;

    use super::*;

    fn fixture(path: &str) -> Value {
        let root = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../vectors/protocol/vault-v2/fixtures/v2/"
        );
        serde_json::from_str(&std::fs::read_to_string(format!("{root}{path}")).unwrap()).unwrap()
    }

    fn open(
        vector: &Value,
        envelope: &Value,
        expected: &Value,
        key_hex: &str,
    ) -> Result<Vec<u8>, JsError> {
        open_vault_envelope(
            vector["aadProfile"].as_str().unwrap(),
            envelope,
            &hex::decode(key_hex).unwrap(),
            expected,
            &expected["header"]["memberKeyGeneration"],
        )
        .map(|plaintext| plaintext.to_vec())
    }

    #[test]
    fn key_envelopes_never_open_as_bytes() {
        let envelopes = fixture("vectors/envelopes.json");
        let mut keys = 0;
        for vector in envelopes["aeadVectors"].as_array().unwrap() {
            let profile = vector["aadProfile"].as_str().unwrap();
            let envelope = &vector["envelope"];
            let key = hex::decode(vector["decryptionKeyHex"].as_str().unwrap()).unwrap();
            let generation = &envelope["header"]["memberKeyGeneration"];
            let opened = decrypt_vault_envelope(profile, envelope, &key, envelope, generation);
            if crate::vault_keys::profile_kinds(profile).is_empty() {
                assert!(opened.is_ok(), "{}", vector["id"]);
            } else {
                keys += 1;
                assert_eq!(
                    opened.err().map(|error| error.message),
                    Some("Vault key envelopes open only as key handles".to_owned())
                );
            }
        }
        assert!(keys >= 3);
    }

    #[test]
    fn opens_the_cross_client_aead_vectors_and_rejects_corruptions() {
        let envelopes = fixture("vectors/envelopes.json");
        let rotation = fixture("vectors/rotation.json");
        let vectors: Vec<&Value> = envelopes["aeadVectors"]
            .as_array()
            .unwrap()
            .iter()
            .chain(rotation["pendingAeadVectors"].as_array().unwrap())
            .collect();
        for vector in &vectors {
            let key = vector["decryptionKeyHex"].as_str().unwrap();
            let plaintext = open(vector, &vector["envelope"], &vector["envelope"], key).unwrap();
            assert_eq!(
                hex::encode(plaintext),
                vector["plaintextHex"],
                "{}",
                vector["id"]
            );
        }
        let by_id = |id: &Value| vectors.iter().find(|vector| vector["id"] == *id).copied();
        let mut rejected = 0;
        for case in fixture("negative/corruption.json")["cases"]
            .as_array()
            .unwrap()
        {
            let Some(source) = by_id(&case["sourceVector"]) else {
                continue;
            };
            let target = case.get("targetVector").and_then(&by_id).unwrap_or(source);
            let key = case["decryptionKeyHex"]
                .as_str()
                .unwrap_or_else(|| source["decryptionKeyHex"].as_str().unwrap());
            if case.get("envelope").is_none() {
                continue;
            }
            assert!(
                open(target, &case["envelope"], &target["envelope"], key).is_err(),
                "{}",
                case["id"]
            );
            rejected += 1;
        }
        assert!(rejected >= 8, "{rejected}");
    }

    #[test]
    fn seals_what_it_opens_under_a_fresh_nonce() {
        let envelopes = fixture("vectors/envelopes.json");
        let vector = &envelopes["aeadVectors"][0];
        let profile = vector["aadProfile"].as_str().unwrap();
        let key = hex::decode(vector["decryptionKeyHex"].as_str().unwrap()).unwrap();
        let (nonce, ciphertext) =
            encrypt_vault_envelope(profile, &vector["envelope"], b"synthetic", &key).unwrap();
        let mut envelope = vector["envelope"].clone();
        envelope["header"]["nonce"] = Value::from(nonce.clone());
        envelope["ciphertext"] = Value::from(ciphertext);
        let opened = open(
            vector,
            &envelope,
            &vector["envelope"],
            vector["decryptionKeyHex"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(opened, b"synthetic");
        let (again, _) =
            encrypt_vault_envelope(profile, &vector["envelope"], b"synthetic", &key).unwrap();
        assert_ne!(again, nonce);
        assert!(
            open_vault_envelope(
                profile,
                &envelope,
                &key,
                &vector["envelope"],
                &Value::from(99)
            )
            .is_err()
        );
    }
}
