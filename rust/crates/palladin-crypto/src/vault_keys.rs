//! Keys sealed under the Vault key, opened into and sealed from handles: the Vault Discovery
//! key, the Vault Agent Message private key and the Vault signing key (Vault-key-derived
//! envelopes, purposes 2–4), the per-envelope key profiles, and new Agent Message and signing keys.

use serde_json::{Value, json};

use crate::canonical_aad::JsError;
use crate::key_handle::{KeyKind, SecretKey};

fn error(message: &str) -> JsError {
    JsError {
        kind: "Error",
        message: message.into(),
    }
}

fn kind_error() -> JsError {
    JsError {
        kind: "KeyHandleError",
        message: "key-kind".into(),
    }
}

/// The Vault-key-derived envelope purpose that carries `kind`.
fn derived_purpose(kind: KeyKind) -> Result<u64, JsError> {
    match kind {
        KeyKind::VaultDiscoveryKey => Ok(2),
        KeyKind::VaultAgentMessagePrivateKey => Ok(3),
        KeyKind::SigningPrivateKey => Ok(4),
        _ => Err(kind_error()),
    }
}

/// Opens the purpose-`kind` envelope after binding organization, Vault and key version to
/// `expected` from authenticated state, never to the envelope itself.
fn open_derived(
    envelope: &Value,
    vault_key: &[u8],
    expected: &Value,
    kind: KeyKind,
) -> Result<zeroize::Zeroizing<Vec<u8>>, JsError> {
    let descriptor = envelope.get("descriptor").unwrap_or(&Value::Null);
    crate::vault_entry::assert_envelope_scope(
        descriptor,
        &json!({ "purpose": derived_purpose(kind)?, "organizationId": expected["organizationId"], "vaultId": expected["vaultId"] }),
    )?;
    if !crate::js_value::strict_equal(descriptor.get("keyVersion"), expected.get("keyVersion")) {
        return Err(error(
            "Vault key envelope does not match the expected key version",
        ));
    }
    crate::vault_entry::open_vault_derived_envelope(envelope, vault_key)
}

/// The Vault Discovery key or Vault Agent Message private key under the Vault key, as a handle.
/// `expected` holds `organizationId`, `vaultId` and `keyVersion` from authenticated state.
pub fn open_vault_derived_key(
    envelope: &Value,
    vault_key: &[u8],
    expected: &Value,
    kind: KeyKind,
) -> Result<SecretKey, JsError> {
    if kind == KeyKind::SigningPrivateKey {
        return Err(kind_error());
    }
    let key = open_derived(envelope, vault_key, expected, kind)?;
    SecretKey::new(kind, key).map_err(|_| error("Vault key envelope does not hold a key"))
}

/// The Vault signing key under the Vault key, bound to its authenticated publication.
pub fn open_vault_signing_key(
    envelope: &Value,
    vault_key: &[u8],
    expected: &Value,
    publication: &Value,
) -> Result<SecretKey, JsError> {
    let plaintext = open_derived(envelope, vault_key, expected, KeyKind::SigningPrivateKey)?;
    crate::vault_signing_key::opened_vault_signing_key(publication, &plaintext)
}

/// Seals a key handle under the Vault key; its kind must be the one the purpose names.
pub fn seal_vault_derived_key(
    vault_key: &[u8],
    descriptor: &Value,
    key: &SecretKey,
) -> Result<Value, JsError> {
    let purpose = descriptor.get("purpose").and_then(Value::as_u64);
    let bytes = key
        .require(&[
            KeyKind::VaultDiscoveryKey,
            KeyKind::VaultAgentMessagePrivateKey,
            KeyKind::SigningPrivateKey,
        ])
        .map_err(|_| kind_error())?;
    if purpose != Some(derived_purpose(key.kind())?) {
        return Err(kind_error());
    }
    crate::vault_entry::seal_vault_derived_envelope(vault_key, descriptor, bytes)
}

/// A fresh hybrid Vault signing key of `key_version` (Vault creation, rotation).
pub fn generate_vault_signing_key(key_version: &Value) -> Result<(Value, SecretKey), JsError> {
    crate::vault_signing_key::generate_hybrid_vault_signing_key(key_version)
}

/// The key kinds a per-envelope profile may carry.
pub(crate) fn profile_kinds(profile: &str) -> &'static [KeyKind] {
    match profile {
        "entry-key-wrapper" => &[KeyKind::EntryKey],
        "vault-discovery-key" => &[KeyKind::VaultDiscoveryKey],
        "vault-private-key" => &[
            KeyKind::VaultAgentMessagePrivateKey,
            KeyKind::SigningPrivateKey,
        ],
        _ => &[],
    }
}

/// `decryptVaultEnvelope` of a key profile into a handle of `kind`.
pub fn decrypt_vault_envelope_key(
    profile: &str,
    envelope: &Value,
    key: &[u8],
    expected_context: &Value,
    minimum_generation: &Value,
    kind: KeyKind,
) -> Result<SecretKey, JsError> {
    if !profile_kinds(profile).contains(&kind) {
        return Err(kind_error());
    }
    let opened = crate::vault_v2_protocol::open_vault_envelope(
        profile,
        envelope,
        key,
        expected_context,
        minimum_generation,
    )?;
    SecretKey::new(kind, opened).map_err(|_| error("Vault key envelope does not hold a key"))
}

/// `encryptVaultEnvelope` of a key handle for a key profile.
pub fn encrypt_vault_envelope_key(
    profile: &str,
    context: &Value,
    key: &SecretKey,
    wrapping_key: &[u8],
) -> Result<(String, String), JsError> {
    let bytes = key
        .require(profile_kinds(profile))
        .map_err(|_| kind_error())?;
    crate::vault_v2_protocol::encrypt_vault_envelope(profile, context, bytes, wrapping_key)
}

/// A new Vault Agent Message key pair of `suite_id` (Vault creation, rotation).
pub fn generate_agent_message_key_pair(suite_id: &str) -> Result<(Vec<u8>, SecretKey), JsError> {
    let (public_key, member) = crate::key_wrapper_api::generate_recipient_key_pair(suite_id)
        .map_err(|code| JsError {
            kind: "KeyWrapperError",
            message: code.to_string(),
        })?;
    let bytes = member
        .require(&[KeyKind::MemberPrivateKey])
        .map_err(|_| kind_error())?;
    let key = SecretKey::new(
        KeyKind::VaultAgentMessagePrivateKey,
        zeroize::Zeroizing::new(bytes.to_vec()),
    )
    .map_err(|_| kind_error())?;
    Ok((public_key, key))
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use zeroize::Zeroizing;

    use super::*;

    const ORGANIZATION: &str = "00112233-4455-6677-8899-aabbccddeeff";
    const VAULT: &str = "11112222-3333-4444-8555-666677778888";

    fn descriptor(purpose: u64) -> Value {
        json!({
            "protocolVersion": 2, "cryptoSuiteId": crate::VAULT_XCHACHA_V1, "purpose": purpose,
            "scope": { "organizationId": ORGANIZATION, "vaultId": VAULT },
            "resourceRevision": "1", "keyVersion": 1, "memberKeyGeneration": 1, "binding": { "wrappingVaultKeyVersion": 1 },
        })
    }

    fn expected(key_version: u64) -> Value {
        json!({ "organizationId": ORGANIZATION, "vaultId": VAULT, "keyVersion": key_version })
    }

    #[test]
    fn derived_key_envelopes_round_trip_by_kind_and_refuse_other_kinds() {
        let vault_key = [7_u8; 32];
        let (_, message) = generate_agent_message_key_pair("palladin-xwing-v1").unwrap();
        let sealed = seal_vault_derived_key(&vault_key, &descriptor(3), &message).unwrap();
        let opened = open_vault_derived_key(
            &sealed,
            &vault_key,
            &expected(1),
            KeyKind::VaultAgentMessagePrivateKey,
        )
        .unwrap();
        assert!(opened.matches(&message));
        assert!(
            open_vault_derived_key(
                &sealed,
                &vault_key,
                &expected(1),
                KeyKind::VaultDiscoveryKey
            )
            .is_err()
        );
        assert!(
            open_vault_derived_key(
                &sealed,
                &vault_key,
                &expected(2),
                KeyKind::VaultAgentMessagePrivateKey
            )
            .is_err()
        );
        assert!(seal_vault_derived_key(&vault_key, &descriptor(2), &message).is_err());
        let discovery =
            SecretKey::new(KeyKind::VaultDiscoveryKey, Zeroizing::new(vec![3; 32])).unwrap();
        let sealed = seal_vault_derived_key(&vault_key, &descriptor(2), &discovery).unwrap();
        assert!(
            open_vault_derived_key(
                &sealed,
                &vault_key,
                &expected(1),
                KeyKind::VaultDiscoveryKey
            )
            .unwrap()
            .matches(&discovery)
        );
    }

    #[test]
    fn vault_signing_key_opens_only_against_its_publication() {
        let vault_key = [7_u8; 32];
        let (publication, signing) = generate_vault_signing_key(&json!(1)).unwrap();
        let sealed = seal_vault_derived_key(&vault_key, &descriptor(4), &signing).unwrap();
        assert!(
            open_vault_signing_key(&sealed, &vault_key, &expected(1), &publication)
                .unwrap()
                .matches(&signing)
        );
        assert!(
            open_vault_derived_key(
                &sealed,
                &vault_key,
                &expected(1),
                KeyKind::SigningPrivateKey
            )
            .is_err()
        );
        let (other, _) = generate_vault_signing_key(&json!(1)).unwrap();
        assert!(open_vault_signing_key(&sealed, &vault_key, &expected(1), &other).is_err());
    }
}
