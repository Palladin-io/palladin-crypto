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
    use vault_plaintext::PlaintextError;
    let kind = match error_value {
        PlaintextError::Schema => "PlaintextSchemaError",
        PlaintextError::InvalidJson | PlaintextError::DuplicateProperty(_) => "SyntaxError",
        PlaintextError::InvalidUtf8
        | PlaintextError::NonCanonicalNumber
        | PlaintextError::UnsupportedCanonical => "TypeError",
        _ => "Error",
    };
    JsError {
        kind,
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

/// Builds one grant envelope. `version` 1 projects TOTP to its code at `now_ms`; version 2
/// carries the operation-time TOTP source.
pub fn build_grant_envelope(
    input: &Value,
    secret: &MemberSecret,
    version: u8,
    now_ms: f64,
) -> Result<Value, JsError> {
    let methods = defined(input.get("approvedMethods"))
        .and_then(safe_integer)
        .filter(|methods| (1..=7).contains(methods));
    let Some(methods) = methods else {
        return Err(range_error(
            "Grant methods must use the registered Get/Exec/Inject mask",
        ));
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
    let access = secret.as_value()["agentFieldAccess"].as_object();
    for id in &field_ids {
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
    let payload = if version == 2 {
        vault_plaintext::project_grant_payload_v2(secret, &field_ids)
    } else {
        vault_plaintext::project_grant_payload(secret, &field_ids, now_ms)
    }
    .map_err(plaintext_error)?;
    let payload_field_ids: Vec<Value> = payload.as_value()["fields"]
        .as_array()
        .map(|fields| fields.iter().map(|field| field["id"].clone()).collect())
        .unwrap_or_default();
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
        key_wrapper_api::seal_key(&wrapper_descriptor, dek.as_slice(), Some(&recipient), None)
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
        wrong["approvedFieldIds"] = json!(["notes"]);
        assert_eq!(
            build_grant_envelope(&wrong, &secret, 2, 0.0)
                .unwrap_err()
                .message,
            "Field notes is not grantable by its agent-access policy"
        );
    }
}
