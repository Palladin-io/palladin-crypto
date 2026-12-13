//! The Vault signing key as the web client handles it (`vault-signing-key.ts`): binding an opened
//! `manifestPrivateByVk` plaintext to the Vault's authenticated publication, hybrid key
//! generation, object and continuity signatures, and the ProducerSignature check.

use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::canonical_aad::JsError;
use crate::encoding::to_base64_url;
use crate::key_handle::{KeyKind, SecretKey};
use crate::signature_suite::SignatureSuiteError;
use crate::signature_suite_api;
use crate::vault_object;

pub const VAULT_SIGNING_KEY_KIND: u64 = 3;
pub const ED25519_SUITE: &str = "palladin-ed25519-v1";
pub const HYBRID_SUITE: &str = "palladin-ed25519-mldsa65-v1";

fn mismatch() -> JsError {
    JsError {
        kind: "VaultSigningKeyMismatchError",
        message: "Vault signing key does not match its publication".into(),
    }
}

fn suite_error(code: SignatureSuiteError) -> JsError {
    JsError {
        kind: "SignatureSuiteError",
        message: code.code().into(),
    }
}

fn public_key_matches(
    publication: &Value,
    private_key: &[u8],
) -> Result<bool, SignatureSuiteError> {
    let derived = signature_suite_api::derive_signing_public_key(
        &publication["signatureSuiteId"],
        private_key,
    )?;
    Ok(publication["publicKey"].as_str() == Some(to_base64_url(&derived).as_str()))
}

/// Binds an opened `manifestPrivateByVk` plaintext to the publication of that key version. The
/// suite comes from the publication, never from the plaintext length (Ed25519 and hybrid keys
/// are both 64 bytes); the frozen Ed25519 form may be a 32-byte seed or libsodium's
/// `seed || publicKey`.
pub fn opened_vault_signing_key(
    publication: &Value,
    plaintext: &[u8],
) -> Result<SecretKey, JsError> {
    if publication["keyKind"].as_f64() != Some(VAULT_SIGNING_KEY_KIND as f64) {
        return Err(mismatch());
    }
    let suite = publication["signatureSuiteId"].as_str();
    let private_key = if suite == Some(ED25519_SUITE) {
        if plaintext.len() != 32 && plaintext.len() != 64 {
            return Err(mismatch());
        }
        let seed = Zeroizing::new(plaintext[..32].to_vec());
        if plaintext.len() == 64 {
            let signing = crate::signature_suite::ed25519_signing_key(&seed);
            let mut expanded = Zeroizing::new(seed.to_vec());
            expanded.extend_from_slice(signing.verifying_key().as_bytes());
            if !bool::from(expanded.as_slice().ct_eq(plaintext)) {
                return Err(mismatch());
            }
        }
        seed
    } else if suite == Some(HYBRID_SUITE) && plaintext.len() == 64 {
        Zeroizing::new(plaintext.to_vec())
    } else {
        return Err(mismatch());
    };
    if !public_key_matches(publication, &private_key).unwrap_or(false) {
        return Err(mismatch());
    }
    SecretKey::new(KeyKind::SigningPrivateKey, private_key).map_err(|_| mismatch())
}

/// A fresh hybrid Vault signing key of `key_version`: its publication and the private key.
pub fn generate_hybrid_vault_signing_key(
    key_version: &Value,
) -> Result<(Value, SecretKey), JsError> {
    let (public_key, private_key) =
        signature_suite_api::generate_signing_key_pair(&json!(HYBRID_SUITE))
            .map_err(suite_error)?;
    let publication = json!({
        "signatureSuiteId": HYBRID_SUITE,
        "keyKind": VAULT_SIGNING_KEY_KIND,
        "keyVersion": key_version,
        "publicKey": to_base64_url(&public_key),
    });
    let key = SecretKey::new(KeyKind::SigningPrivateKey, private_key).map_err(|_| mismatch())?;
    Ok((publication, key))
}

/// `signVaultObjectWithSuite`: `domain || u16be(2) || RFC 8785` signed in the suite of the
/// publication, after checking the private key belongs to it.
pub fn sign_vault_object(
    publication: &Value,
    private_key: &[u8],
    domain_prefix: &Value,
    unsigned_object: &Value,
) -> Result<String, JsError> {
    if !public_key_matches(publication, private_key).map_err(suite_error)? {
        return Err(JsError {
            kind: "Error",
            message: "Signing key does not match its publication".into(),
        });
    }
    let message = vault_object::signature_input(domain_prefix, unsigned_object)?;
    signature_suite_api::sign_with_suite(
        &publication["signatureSuiteId"],
        private_key,
        domain_prefix,
        &message,
    )
    .map_err(suite_error)
}

/// Continuity proof by the current key (in its own suite) introducing `next` as the next
/// hybrid key version.
pub fn sign_vault_signing_key_continuity(
    scope: &Value,
    previous: &Value,
    previous_key: &[u8],
    next: &Value,
) -> Result<String, JsError> {
    let next_version = next["keyVersion"].as_f64();
    let expected_version = previous["keyVersion"].as_f64().map(|version| version + 1.0);
    if next_version.is_none()
        || next_version != expected_version
        || next["signatureSuiteId"].as_str() != Some(HYBRID_SUITE)
    {
        return Err(mismatch());
    }
    let transcript = vault_object::continuity_transcript(scope, previous, next)?;
    signature_suite_api::sign_with_suite(
        &previous["signatureSuiteId"],
        previous_key,
        &json!(vault_object::CONTINUITY_CONTEXT),
        &transcript,
    )
    .map_err(suite_error)
}

/// ProducerSignature check against the Vault's authenticated publication. A frozen object (no
/// `signatureSuiteId`) is accepted only while that publication is Ed25519 and is verified over
/// `frozen_unsigned` when the caller supplies its frozen transcript form; a successor object
/// must name the publication's suite.
pub fn verify_producer_signature(
    publication: &Value,
    domain_prefix: &Value,
    object: &Value,
    frozen_unsigned: Option<&Value>,
) -> Result<(), JsError> {
    let mut unsigned = object.clone();
    let signature = unsigned
        .as_object_mut()
        .and_then(|fields| fields.remove("producerSignature"))
        .unwrap_or(Value::Null);
    let suite = crate::js_value::defined(object.get("signatureSuiteId"));
    let publication_suite = publication["signatureSuiteId"].as_str();
    match suite {
        None if publication_suite != Some(ED25519_SUITE) => return Err(mismatch()),
        Some(value) if value.as_str() == Some(ED25519_SUITE) => return Err(mismatch()),
        _ => {}
    }
    let fingerprint =
        signature_suite_api::signing_key_fingerprint(publication).map_err(suite_error)?;
    let pinned = json!({
        "signatureSuiteId": publication["signatureSuiteId"],
        "keyKind": publication["keyKind"],
        "keyVersion": publication["keyVersion"],
        "fingerprint": to_base64_url(&fingerprint),
    });
    if !crate::js_value::strict_equal(
        object.get("vaultSigningKeyVersion"),
        publication.get("keyVersion"),
    ) || object.get("vaultSigningKeyFingerprint") != Some(&pinned["fingerprint"])
    {
        return Err(mismatch());
    }
    let transcript_object = match (suite, frozen_unsigned) {
        (None, Some(frozen)) => frozen,
        _ => &unsigned,
    };
    let message = vault_object::signature_input(domain_prefix, transcript_object)?;
    let envelope = json!({
        "signatureSuiteId": suite.cloned().unwrap_or_else(|| json!(ED25519_SUITE)),
        "signature": signature,
    });
    signature_suite_api::verify_with_suite(&pinned, publication, &envelope, domain_prefix, &message)
        .map_err(suite_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binds_keys_to_their_publication_and_signs_continuity() {
        let (publication, key) = generate_hybrid_vault_signing_key(&json!(1)).unwrap();
        let bytes = key.require(&[KeyKind::SigningPrivateKey]).unwrap().to_vec();
        let reopened = opened_vault_signing_key(&publication, &bytes).unwrap();
        assert!(reopened.matches(&key));
        let mut wrong = publication.clone();
        wrong["keyKind"] = json!(2);
        assert_eq!(
            opened_vault_signing_key(&wrong, &bytes).unwrap_err().kind,
            "VaultSigningKeyMismatchError"
        );
        let mut ed25519 = publication.clone();
        ed25519["signatureSuiteId"] = json!(ED25519_SUITE);
        assert!(opened_vault_signing_key(&ed25519, &bytes).is_err());

        let scope = json!({ "organizationId": "00112233-4455-6677-8899-aabbccddeeff", "vaultId": "11112222-3333-4444-8555-666677778888" });
        let (next, _) = generate_hybrid_vault_signing_key(&json!(2)).unwrap();
        assert!(sign_vault_signing_key_continuity(&scope, &publication, &bytes, &next).is_ok());
        let (skipped, _) = generate_hybrid_vault_signing_key(&json!(3)).unwrap();
        assert!(sign_vault_signing_key_continuity(&scope, &publication, &bytes, &skipped).is_err());

        let domain = json!("PLDNV2SIG:TEST:");
        let fingerprint =
            to_base64_url(&signature_suite_api::signing_key_fingerprint(&publication).unwrap());
        let mut object = json!({ "signatureSuiteId": HYBRID_SUITE, "vaultSigningKeyVersion": 1, "vaultSigningKeyFingerprint": fingerprint, "value": "x" });
        let signature = sign_vault_object(&publication, &bytes, &domain, &object).unwrap();
        object["producerSignature"] = json!(signature);
        assert!(verify_producer_signature(&publication, &domain, &object, None).is_ok());
        object["value"] = json!("y");
        assert_eq!(
            verify_producer_signature(&publication, &domain, &object, None)
                .unwrap_err()
                .kind,
            "SignatureSuiteError"
        );
    }
}
