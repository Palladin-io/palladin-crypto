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
