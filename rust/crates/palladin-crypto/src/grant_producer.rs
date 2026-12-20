//! Grant envelope producer (canonical Vault protocol 2, purpose 10): projects the approved
//! MemberSecret fields to GrantPayload v1 or v2, seals it under a fresh grant DEK with the
//! delivery-bound grant AAD, and wraps the DEK to the Agent's published encryption key.

use serde_json::{Value, json};

use crate::canonical_aad::{self, JsError, js_bigint_from_string, range_error, type_error};
use crate::encoding::{from_base64, to_base64_url};
use crate::js_value::{defined, number, safe_integer, to_js_string};
use crate::key_wrapper_api::{self, KeyWrapperCode, RecipientPublication};
use crate::vault_entry;
use crate::vault_plaintext::{self, MemberSecret};

const AGENT_ENCRYPTION: u16 = 1;
const GRANT_DEK_PURPOSE: u16 = 4;

fn error(message: impl Into<String>) -> JsError {
    JsError {
        kind: "Error",
        message: message.into(),
    }
}

fn wrapper_error(code: KeyWrapperCode) -> JsError {
    JsError {
        kind: if code == KeyWrapperCode::U16OutOfRange {
            "Error"
        } else {
            "KeyWrapperError"
        },
        message: code.to_string(),
    }
}

fn plaintext_error(error_value: vault_plaintext::PlaintextError) -> JsError {
    JsError {
        kind: error_value.js_kind(),
        message: error_value.to_string(),
    }
}

/// `BigInt(value)` for the string and number inputs a caller supplies.
fn js_bigint(value: Option<&Value>) -> Result<i128, JsError> {
    match defined(value) {
        Some(Value::String(text)) => js_bigint_from_string(text).ok_or_else(|| JsError {
            kind: "SyntaxError",
            message: "Cannot convert string to a BigInt".into(),
        }),
        Some(candidate) if number(candidate).is_some() => {
            safe_integer(candidate).map(i128::from).ok_or_else(|| {
                range_error(
                    "The number cannot be converted to a BigInt because it is not an integer",
                )
            })
        }
        Some(candidate) if crate::js_value::bigint(candidate).is_some() => {
            Ok(crate::js_value::bigint(candidate).unwrap_or_default())
        }
        Some(Value::Bool(flag)) => Ok(i128::from(*flag)),
        _ => Err(type_error("Cannot convert value to a BigInt")),
    }
}

/// `value < 1` with JavaScript coercion (undefined is NaN and never smaller).
fn js_less_than_one(value: Option<&Value>) -> bool {
    match defined(value) {
        None => false,
        Some(Value::Null) => true,
        Some(Value::Bool(flag)) => !flag,
        Some(Value::String(text)) => {
            let trimmed = crate::vault_plaintext::js::js_trim(text);
            trimmed.is_empty() || trimmed.parse::<f64>().is_ok_and(|number| number < 1.0)
        }
        Some(candidate) => number(candidate).is_some_and(|number| number < 1.0),
    }
}

/// An expiry as `{ seconds, nanoseconds }`: from the caller (TypeScript computes it with
/// `Date.parse`) or parsed here as RFC 3339 with up to nine fractional digits.
fn expiry_instant(input: &Value) -> Result<Option<Value>, JsError> {
    if let Some(instant) = defined(input.get("expiresAtInstant")) {
        if instant.as_str() == Some("invalid") {
            return Err(type_error("Invalid grant expiry"));
        }
        return Ok(Some(instant.clone()));
    }
    let Some(text) =
        defined(input.get("expiresAt")).filter(|value| crate::js_value::truthy(Some(value)))
    else {
        return Ok(None);
    };
    let text = text
        .as_str()
        .ok_or_else(|| type_error("Invalid grant expiry"))?;
    let parsed = time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339)
        .map_err(|_| type_error("Invalid grant expiry"))?;
    Ok(Some(json!({
        "seconds": { "__palladinBigInt": parsed.unix_timestamp().to_string() },
        "nanoseconds": parsed.nanosecond(),
    })))
}

/// The GrantPayload v5 rule for Hermes and Playwright, which the Agent runtime also enforces.
fn delivers_browser_channels(payload: &Value) -> bool {
    let fields = payload["fields"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    matches!(payload["entryType"].as_str(), Some("key" | "credential"))
        && fields.iter().any(|field| {
            matches!(field["id"].as_str(), Some("key.url" | "credential.url"))
                && field["value"].as_str().is_some_and(|url| !url.is_empty())
        })
}

/// Builds one grant envelope. `version` 1 projects TOTP to its code at `now_ms`; version 2
/// carries the operation-time TOTP source; version 3 adds the custom field labels; version 4
/// carries only a passkey; version 5 is version 3 with the Hermes and Playwright methods, or a
/// passkey in the version 4 shape.
pub fn build_grant_envelope(
    input: &Value,
    secret: &MemberSecret,
    version: u8,
    now_ms: f64,
) -> Result<Value, JsError> {
    if !(1..=5).contains(&version) {
        return Err(range_error("Unknown GrantPayload version"));
    }
    // A granular Grant never approves Call; only v5 registers Hermes and Playwright.
    let payload_methods = if version == 5 {
        crate::grant_methods::CREDENTIAL_DELIVERY_MASK
    } else {
        crate::grant_methods::PAYLOAD_V3_MASK
    };
    let methods = defined(input.get("approvedMethods"))
        .and_then(safe_integer)
        .filter(|methods| *methods >= 1 && *methods & !i64::from(payload_methods) == 0);
    let Some(methods) = methods else {
        return Err(range_error(if version == 5 {
            "Grant methods must use the registered Get/Exec/Inject/Hermes/Playwright mask"
        } else {
            "Grant methods must use the registered Get/Exec/Inject mask"
        }));
    };
    if js_bigint(input.get("grantEnvelopeRevision"))? < 1
        || js_less_than_one(input.get("grantKeyVersion"))
    {
        return Err(range_error("Grant envelope revisions must be positive"));
    }
    let mut field_ids: Vec<String> = input
        .get("approvedFieldIds")
        .and_then(Value::as_array)
        .map(|ids| ids.iter().map(|id| to_js_string(Some(id))).collect())
        .unwrap_or_default();
    crate::vault_plaintext::js::js_sort(&mut field_ids);
    field_ids.dedup();
    if field_ids.is_empty() {
        return Err(error("Grant payload requires at least one approved field"));
    }
    let passkey = secret.as_value()["entryType"] == "passkey";
    if (version == 4 && !passkey) || (passkey && version < 4) {
        return Err(error(
            "A passkey Grant uses GrantPayload v4 or v5, and v4 carries nothing but a passkey",
        ));
    }
    // A passkey is used, never read: the Agent may only sign through Inject.
    if passkey
        && (methods != 4 || defined(input.get("deliveryPolicy")).and_then(safe_integer) != Some(2))
    {
        return Err(range_error("A passkey Grant is inject-only"));
    }
    let access = secret.as_value()["agentFieldAccess"].as_object();
    for id in field_ids.iter().filter(|_| !passkey) {
        let mode = access
            .and_then(|access| access.get(id))
            .and_then(Value::as_str);
        if !matches!(
            mode,
            Some("onGrantValue" | "onGrantDerived" | "onGrantRuntime")
        ) {
            return Err(error(format!(
                "Field {id} is not grantable by its agent-access policy"
            )));
        }
    }
    let payload = if passkey && version == 4 {
        vault_plaintext::project_passkey_grant_payload(secret, &field_ids)
    } else if version == 5 {
        vault_plaintext::project_grant_payload_v5(secret, &field_ids)
    } else if version == 3 {
        vault_plaintext::project_grant_payload_v3(secret, &field_ids)
    } else if version == 2 {
        vault_plaintext::project_grant_payload_v2(secret, &field_ids)
    } else {
        vault_plaintext::project_grant_payload(secret, &field_ids, now_ms)
    }
    .map_err(plaintext_error)?;
    if methods & i64::from(crate::grant_methods::HERMES | crate::grant_methods::PLAYWRIGHT) != 0
        && !delivers_browser_channels(payload.as_value())
    {
        return Err(range_error(
            "Hermes and Playwright require a key or credential with a URL",
        ));
    }
    let payload_field_ids: Vec<Value> = if passkey {
        field_ids.iter().map(|id| json!(id)).collect()
    } else {
        payload.as_value()["fields"]
            .as_array()
            .map(|fields| fields.iter().map(|field| field["id"].clone()).collect())
            .unwrap_or_default()
    };
    let suite = key_wrapper_api::sealing_suite_for_recipient_key(
        input.get("agentKeySuiteId").unwrap_or(&Value::Null),
    )
    .map_err(wrapper_error)?;
    let public_key =
        from_base64(&to_js_string(input.get("agentPublicKey"))).map_err(|_| JsError {
            kind: "DOMException",
            message: "The string to be decoded is not correctly encoded.".into(),
        })?;
    let fingerprint = key_wrapper_api::compute_recipient_fingerprint(
        suite,
        f64::from(AGENT_ENCRYPTION),
        &public_key,
    )
    .map_err(wrapper_error)?;
    let commitment = canonical_aad::compute_field_set_commitment(&payload_field_ids)?;
    let expires_at = expiry_instant(input)?;
    let delivery_policy = defined(input.get("deliveryPolicy"))
        .filter(|value| !value.is_null())
        .cloned()
        .unwrap_or(json!(0));
    let present = |field: &str| defined(input.get(field)).cloned().unwrap_or(Value::Null);
    let binding = json!({
        "entryRevision": present("entryRevision"),
        "wrapperSuiteId": suite,
        "recipientKeyVersion": present("recipientKeyVersion"),
        "recipientKeyFingerprint": to_base64_url(&fingerprint),
        "approvedMethods": methods,
        "deliveryPolicy": delivery_policy,
        "fieldSetCommitment": to_base64_url(&commitment),
        "expiresAt": present("expiresAt"),
        "remainingUses": present("remainingUses"),
    });
    let scope = json!({
        "organizationId": present("organizationId"),
        "vaultId": present("vaultId"),
        "entryId": present("entryId"),
        "grantOrRequestId": present("grantId"),
        "agentId": present("agentId"),
    });
    let descriptor = json!({
        "protocolVersion": 2,
        "cryptoSuiteId": crate::VAULT_XCHACHA_V1,
        "purpose": 10,
        "scope": scope,
        "resourceRevision": present("grantEnvelopeRevision"),
        "keyVersion": present("grantKeyVersion"),
        "memberKeyGeneration": present("memberKeyGeneration"),
        "binding": binding,
    });
    let mut extension = json!({
        "entryRevision": { "__palladinBigInt": js_bigint(input.get("entryRevision"))?.to_string() },
        "wrapperSuiteId": suite,
        "recipientKeyVersion": present("recipientKeyVersion"),
        "recipientKeyFingerprint": { "__palladinBytes": crate::encoding::to_base64(&fingerprint) },
        "methods": methods,
        "deliveryPolicy": delivery_policy,
        "fieldSetCommitment": { "__palladinBytes": crate::encoding::to_base64(&commitment) },
    });
    if let Some(instant) = expires_at {
        extension["expiresAt"] = instant;
    }
    if let Some(uses) = defined(input.get("remainingUses")) {
        extension["remainingUses"] = uses.clone();
    }
    let dek = palladin_crypto_primitives::rng::array::<32>()
        .map_err(|_| error("randomness unavailable"))?;
    let plaintext = payload.to_canonical_bytes().map_err(plaintext_error)?;
    let model = vault_entry::descriptor_model(&descriptor)?;
    let mut kdf_context = model.clone();
    if let Some(object) = kdf_context.as_object_mut() {
        object.remove("resourceRevision");
    }
    let payload_key = vault_entry::derive_vault_subkey(dek.as_slice(), &kdf_context)?;
    let descriptor_bytes = canonical_aad::encode_delivery_bound_grant_aad(&model, &extension)?;
    let sealed = vault_entry::seal_with_aad(&plaintext, payload_key.as_slice(), &descriptor_bytes)?;
    let parent_hash = palladin_crypto_primitives::hash::sha256(&descriptor_bytes);
    let wrapper_descriptor = json!({
        "protocolVersion": crate::key_wrapper::PROTOCOL_VERSION,
        "wrapperSuiteId": suite,
        "purpose": GRANT_DEK_PURPOSE,
        "scope": scope,
        "resourceRevision": present("grantEnvelopeRevision"),
        "wrappedKeyVersion": present("grantKeyVersion"),
        "memberKeyGeneration": present("memberKeyGeneration"),
        "recipientKeyKind": AGENT_ENCRYPTION,
        "recipientKeyVersion": present("recipientKeyVersion"),
        "recipientFingerprint": to_base64_url(&fingerprint),
        "parentDescriptorHash": to_base64_url(&parent_hash),
    });
    let recipient = RecipientPublication {
        key_suite_id: present("agentKeySuiteId"),
        key_kind: json!(AGENT_ENCRYPTION),
        key_version: present("recipientKeyVersion"),
        public_key: Some(public_key),
        private_key: None,
    };
    let encoded_package =
        key_wrapper_api::seal_key(&wrapper_descriptor, dek.as_slice(), Some(&recipient))
            .map_err(wrapper_error)?;
    Ok(json!({
        "descriptor": descriptor,
        "encodedSuitePayload": to_base64_url(&sealed),
        "wrappedGrantDek": { "descriptor": wrapper_descriptor, "encodedSealedKeyPackage": encoded_package },
        "fieldIds": payload_field_ids,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key_wrapper::{EncryptionIdentity, WrapperSuite};

    fn passkey_secret(rp_id_access: &str) -> MemberSecret {
        let vectors: Value = serde_json::from_str(include_str!(
            "../../../../vectors/local/passkey-v1/vectors.json"
        ))
        .unwrap();
        let mut secret = vectors["memberSecrets"][0]["memberSecret"].clone();
        secret["agentFieldAccess"]["passkey.rpId"] = json!(rp_id_access);
        vault_plaintext::checked_member_secret(&secret).unwrap()
    }

    fn passkey_input(identity: &EncryptionIdentity) -> Value {
        json!({
            "organizationId": "11111111-1111-4111-8111-111111111111", "vaultId": "22222222-2222-4222-8222-222222222222",
            "entryId": "33333333-3333-4333-8333-333333333333", "grantId": "44444444-4444-4444-8444-444444444444",
            "agentId": "55555555-5555-4555-8555-555555555555", "entryRevision": "9", "memberKeyGeneration": 2,
            "agentPublicKey": crate::encoding::to_base64(identity.public_key()), "agentKeySuiteId": "palladin-xwing-v1",
            "recipientKeyVersion": 3, "grantEnvelopeRevision": "4", "grantKeyVersion": 1,
            "approvedFieldIds": vault_plaintext::PASSKEY_GRANT_FIELD_IDS, "approvedMethods": 4, "deliveryPolicy": 2,
            "expiresAt": "2030-01-01T00:00:00Z"
        })
    }

    fn passkey_context(requested_method: u16) -> crate::CredentialEnvelopeContext<'static> {
        crate::CredentialEnvelopeContext {
            organization_id: "11111111-1111-4111-8111-111111111111",
            vault_id: "22222222-2222-4222-8222-222222222222",
            grant_id: "44444444-4444-4444-8444-444444444444",
            agent_id: "55555555-5555-4555-8555-555555555555",
            entry_id: "33333333-3333-4333-8333-333333333333",
            approved_methods: 4,
            requested_vault_id: "22222222-2222-4222-8222-222222222222",
            requested_entry_id: "33333333-3333-4333-8333-333333333333",
            requested_method,
        }
    }

    #[test]
    fn a_passkey_grant_lets_the_agent_sign_only_for_its_rp_id_through_inject() {
        let identity =
            EncryptionIdentity::from_suite_private_key(WrapperSuite::XWingV1, vec![7; 32]).unwrap();
        let envelope = build_grant_envelope(
            &passkey_input(&identity),
            &passkey_secret("discovery"),
            4,
            0.0,
        )
        .unwrap();
        assert_eq!(
            envelope["fieldIds"],
            json!(vault_plaintext::PASSKEY_GRANT_FIELD_IDS)
        );
        let envelope: crate::EncryptedCredential = serde_json::from_value(envelope).unwrap();
        let keys = crate::AgentEncryptionKeys::new(
            EncryptionIdentity::from_suite_private_key(WrapperSuite::XWingV1, vec![7; 32]).unwrap(),
            None,
        )
        .unwrap();
        let now = time::OffsetDateTime::now_utc();
        let decrypted =
            crate::decrypt_passkey_credential_at(&envelope, &keys, &passkey_context(4), now)
                .unwrap();
        let passkey = decrypted.passkey();
        assert_eq!(passkey.rp_id(), "login.example.com");
        assert!(format!("{decrypted:?}").contains("REDACTED"));
        let assertion = passkey
            .sign_assertion("login.example.com", &[9; 32])
            .unwrap();
        assert_eq!(
            assertion["userHandle"],
            "exxxAIRfC0fMh-r_k1gNtXlt4iZ7aV3GpspFIKeaiR0"
        );
        assert!(assertion.get("privateKey").is_none());
        assert_eq!(
            passkey.sign_assertion("example.com", &[9; 32]).unwrap_err(),
            crate::passkey::PasskeyError::RpIdMismatch
        );
        // Get is refused by the inject-only binding even if a caller asks for it.
        assert!(
            crate::decrypt_passkey_credential_at(&envelope, &keys, &passkey_context(1), now)
                .is_err()
        );
        // The ordinary credential path never opens a passkey payload.
        assert!(crate::decrypt_credential_at(&envelope, &keys, &passkey_context(4), now).is_err());
        let mut narrowed = envelope;
        narrowed.field_ids.retain(|id| id != "passkey.rpId");
        assert!(
            crate::decrypt_passkey_credential_at(&narrowed, &keys, &passkey_context(4), now)
                .is_err()
        );
    }

    #[test]
    fn a_v5_passkey_grant_opens_for_signing_and_stays_inject_only() {
        let identity =
            EncryptionIdentity::from_suite_private_key(WrapperSuite::XWingV1, vec![7; 32]).unwrap();
        let input = passkey_input(&identity);
        let secret = passkey_secret("discovery");
        let envelope = build_grant_envelope(&input, &secret, 5, 0.0).unwrap();
        let envelope: crate::EncryptedCredential = serde_json::from_value(envelope).unwrap();
        let keys = crate::AgentEncryptionKeys::new(identity, None).unwrap();
        let now = time::OffsetDateTime::now_utc();
        let decrypted =
            crate::decrypt_passkey_credential_at(&envelope, &keys, &passkey_context(4), now)
                .unwrap();
        assert_eq!(decrypted.passkey().rp_id(), "login.example.com");
        assert!(crate::decrypt_credential_at(&envelope, &keys, &passkey_context(4), now).is_err());
        for methods in [16, 32, 20] {
            let mut wrong = input.clone();
            wrong["approvedMethods"] = json!(methods);
            assert!(
                build_grant_envelope(&wrong, &secret, 5, 0.0).is_err(),
                "{methods}"
            );
        }
        assert!(build_grant_envelope(&input, &secret, 6, 0.0).is_err());
    }

    #[test]
    fn a_passkey_grant_is_inject_only_and_carries_exactly_the_signing_fields() {
        let identity =
            EncryptionIdentity::from_suite_private_key(WrapperSuite::XWingV1, vec![7; 32]).unwrap();
        let input = passkey_input(&identity);
        let secret = passkey_secret("discovery");
        let refused = |input: &Value, secret: &MemberSecret, version: u8| {
            build_grant_envelope(input, secret, version, 0.0).is_err()
        };
        assert!(refused(&input, &secret, 3));
        for (field, value) in [
            ("approvedMethods", json!(5)),
            ("deliveryPolicy", json!(0)),
            (
                "approvedFieldIds",
                json!(["passkey.credentialId", "passkey.privateKey"]),
            ),
            ("approvedFieldIds", json!(["passkey.rpName"])),
        ] {
            let mut wrong = input.clone();
            wrong[field] = value;
            assert!(refused(&wrong, &secret, 4), "{field}");
        }
        let mut private_key_never = passkey_secret("discovery").as_value().clone();
        private_key_never["agentFieldAccess"]["passkey.privateKey"] = json!("never");
        let private_key_never = vault_plaintext::checked_member_secret(&private_key_never).unwrap();
        assert!(refused(&input, &private_key_never, 4));
        assert!(vault_plaintext::list_grantable_field_ids(&private_key_never).is_empty());
        assert_eq!(
            vault_plaintext::list_grantable_field_ids(&passkey_secret("onGrantRuntime")),
            vault_plaintext::PASSKEY_GRANT_FIELD_IDS.to_vec()
        );
        let key = vault_plaintext::checked_member_secret(&json!({
            "schema": "palladin.member-secret.v1", "memberLabel": "Synthetic", "agentLabel": null,
            "discoverable": false, "description": null, "icon": null, "color": null, "entryType": "key",
            "agentFieldAccess": {
                "memberLabel": "never", "agentLabel": "never", "description": "never", "icon": "never",
                "color": "never", "entryType": "never", "key.value": "onGrantValue", "notes": "never"
            },
            "content": { "value": "synthetic-key", "notes": null, "customFields": [] }
        }))
        .unwrap();
        let mut key_input = input.clone();
        key_input["approvedFieldIds"] = json!(["key.value"]);
        assert!(refused(&key_input, &key, 4));
    }

    #[test]
    fn v5_grant_envelope_approves_hermes_and_playwright_for_a_key_with_a_url() {
        let identity =
            EncryptionIdentity::from_suite_private_key(WrapperSuite::XWingV1, vec![7; 32]).unwrap();
        let secret = vault_plaintext::checked_member_secret(&json!({
            "schema": "palladin.member-secret.v1", "memberLabel": "Synthetic", "agentLabel": null,
            "discoverable": false, "description": null, "icon": null, "color": null, "entryType": "key",
            "agentFieldAccess": {
                "memberLabel": "never", "agentLabel": "never", "description": "never", "icon": "never",
                "color": "never", "entryType": "never", "key.value": "onGrantValue", "key.url": "onGrantValue",
                "notes": "never"
            },
            "content": { "value": "synthetic-key", "url": "https://api.example.test", "notes": null, "customFields": [] }
        }))
        .unwrap();
        let input = json!({
            "organizationId": "11111111-1111-4111-8111-111111111111", "vaultId": "22222222-2222-4222-8222-222222222222",
            "entryId": "33333333-3333-4333-8333-333333333333", "grantId": "44444444-4444-4444-8444-444444444444",
            "agentId": "55555555-5555-4555-8555-555555555555", "entryRevision": "9", "memberKeyGeneration": 2,
            "agentPublicKey": crate::encoding::to_base64(identity.public_key()), "agentKeySuiteId": "palladin-xwing-v1",
            "recipientKeyVersion": 3, "grantEnvelopeRevision": "4", "grantKeyVersion": 1,
            "approvedFieldIds": ["key.url", "key.value"], "approvedMethods": 53
        });
        let envelope = build_grant_envelope(&input, &secret, 5, 0.0).unwrap();
        assert_eq!(
            envelope["descriptor"]["binding"]["approvedMethods"],
            json!(53)
        );
    }

    #[test]
    fn grant_envelope_opens_with_the_agent_key_and_binds_its_descriptor() {
        let identity =
            EncryptionIdentity::from_suite_private_key(WrapperSuite::XWingV1, vec![7; 32]).unwrap();
        let secret = vault_plaintext::checked_member_secret(&json!({
            "schema": "palladin.member-secret.v1", "memberLabel": "Synthetic", "agentLabel": null,
            "discoverable": false, "description": null, "icon": null, "color": null, "entryType": "key",
            "agentFieldAccess": {
                "memberLabel": "never", "agentLabel": "never", "description": "never", "icon": "never",
                "color": "never", "entryType": "never", "key.value": "onGrantValue", "notes": "never"
            },
            "content": { "value": "synthetic-key", "notes": null, "customFields": [] }
        }))
        .unwrap();
        let input = json!({
            "organizationId": "11111111-1111-4111-8111-111111111111", "vaultId": "22222222-2222-4222-8222-222222222222",
            "entryId": "33333333-3333-4333-8333-333333333333", "grantId": "44444444-4444-4444-8444-444444444444",
            "agentId": "55555555-5555-4555-8555-555555555555", "entryRevision": "9", "memberKeyGeneration": 2,
            "agentPublicKey": crate::encoding::to_base64(identity.public_key()), "agentKeySuiteId": "palladin-xwing-v1",
            "recipientKeyVersion": 3, "grantEnvelopeRevision": "4", "grantKeyVersion": 1,
            "approvedFieldIds": ["key.value"], "approvedMethods": 1, "expiresAt": "2030-01-01T00:00:00Z"
        });
        let envelope = build_grant_envelope(&input, &secret, 2, 0.0).unwrap();
        assert_eq!(envelope["fieldIds"], json!(["key.value"]));
        let recipient = RecipientPublication {
            key_suite_id: json!("palladin-xwing-v1"),
            key_kind: json!(1),
            key_version: json!(3),
            public_key: Some(identity.public_key().to_vec()),
            private_key: Some(zeroize::Zeroizing::new(vec![7; 32])),
        };
        let dek = key_wrapper_api::open_key(
            &envelope["wrappedGrantDek"]["descriptor"],
            &envelope["wrappedGrantDek"]["encodedSealedKeyPackage"],
            Some(&recipient),
        )
        .unwrap();
        let model = vault_entry::descriptor_model(&envelope["descriptor"]).unwrap();
        let mut context = model.clone();
        context.as_object_mut().unwrap().remove("resourceRevision");
        assert!(vault_entry::derive_vault_subkey(dek.as_slice(), &context).is_ok());
        let mut wrong = input.clone();
        wrong["approvedMethods"] = json!(17);
        assert_eq!(
            build_grant_envelope(&wrong, &secret, 3, 0.0)
                .unwrap_err()
                .message,
            "Grant methods must use the registered Get/Exec/Inject mask"
        );
        for methods in [8, 9, 64, 65] {
            wrong["approvedMethods"] = json!(methods);
            assert_eq!(
                build_grant_envelope(&wrong, &secret, 5, 0.0)
                    .unwrap_err()
                    .message,
                "Grant methods must use the registered Get/Exec/Inject/Hermes/Playwright mask"
            );
        }
        wrong["approvedMethods"] = json!(17);
        assert_eq!(
            build_grant_envelope(&wrong, &secret, 5, 0.0)
                .unwrap_err()
                .message,
            "Hermes and Playwright require a key or credential with a URL"
        );
        let mut wrong = input.clone();
        wrong["approvedFieldIds"] = json!(["notes"]);
        assert_eq!(
            build_grant_envelope(&wrong, &secret, 2, 0.0)
                .unwrap_err()
                .message,
            "Field notes is not grantable by its agent-access policy"
        );
    }
}
