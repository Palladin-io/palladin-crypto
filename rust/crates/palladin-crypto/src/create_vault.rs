//! The payload of a new Vault (web `create-vault-protocol.ts`): fresh Vault key, Vault Discovery
//! key, Vault Agent Message key and hybrid Vault signing key, the creator's wrapped Vault key and
//! the Vault-key-derived envelopes. Every key is generated and sealed inside the core.

use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::canonical_aad::JsError;
use crate::encoding::to_base64_url;
use crate::key_handle::KeyKind;
use crate::key_wrapper_api;
use crate::vault_entry::seal_vault_derived_envelope;
use crate::vault_key_wrapping::{recipient_fingerprint, wrap_key_for_recipient};
use crate::vault_signing_key;

const ACTIVE_WRAPPER_SUITE: &str = "palladin-xwing-v1";
const RECIPIENT_MEMBER_ENCRYPTION: u64 = 5;
const RECIPIENT_VAULT_AGENT_MESSAGE: u64 = 4;
const PURPOSE_MEMBER_VAULT_KEY: u64 = 1;
const ENVELOPE_MEMBER_VAULT_METADATA: u64 = 1;
const ENVELOPE_DISCOVERY_KEY: u64 = 2;
const ENVELOPE_AGENT_MESSAGE_PRIVATE: u64 = 3;
const ENVELOPE_MANIFEST_PRIVATE: u64 = 4;

fn random_key() -> Result<Zeroizing<[u8; 32]>, JsError> {
    palladin_crypto_primitives::rng::array::<32>().map_err(|_| JsError {
        kind: "Error",
        message: "randomness unavailable".into(),
    })
}

fn descriptor(input: &Value, purpose: u64, binding: Value) -> Value {
    json!({
        "protocolVersion": 2,
        "cryptoSuiteId": crate::VAULT_XCHACHA_V1,
        "purpose": purpose,
        "scope": { "organizationId": input["organizationId"], "vaultId": input["vaultId"] },
        "resourceRevision": "1",
        "keyVersion": 1,
        "memberKeyGeneration": 1,
        "binding": binding,
    })
}

/// `createVaultProtocolPayload`. `input` holds `vaultId`, `organizationId`, `memberId`,
/// `memberKeyVersion` and the `metadata`; the creator's Member private key and its suite come
/// from the authenticated account.
pub fn create_vault_protocol_payload(
    input: &Value,
    member_key_suite_id: &str,
    member_private_key: &[u8],
) -> Result<Value, JsError> {
    let member_key_version = &input["memberKeyVersion"];
    let positive_integer = crate::js_value::number(member_key_version)
        .is_some_and(|version| version.is_finite() && version.fract() == 0.0 && version > 0.0);
    if !positive_integer {
        return Err(JsError {
            kind: "RangeError",
            message: "Member key version must be positive".into(),
        });
    }
    let vault_key = random_key()?;
    let discovery_key = random_key()?;
    let wrapper_error = |code: key_wrapper_api::KeyWrapperCode| JsError {
        kind: "KeyWrapperError",
        message: code.to_string(),
    };
    let member_public_key =
        key_wrapper_api::derive_recipient_public_key(member_key_suite_id, member_private_key)
            .map_err(wrapper_error)?;
    let (agent_message_public, agent_message_private) =
        key_wrapper_api::generate_recipient_key_pair(ACTIVE_WRAPPER_SUITE)
            .map_err(wrapper_error)?;
    let (signing_publication, signing_private) =
        vault_signing_key::generate_hybrid_vault_signing_key(&json!(1))?;
    let metadata = crate::vault_plaintext::encode_member_vault_metadata(&input["metadata"])
        .map_err(crate::vault_entry::plaintext_error)?;
    let creator_vault_key = wrap_key_for_recipient(
        vault_key.as_slice(),
        &json!({ "keySuiteId": member_key_suite_id, "keyKind": RECIPIENT_MEMBER_ENCRYPTION, "keyVersion": member_key_version }),
        &member_public_key,
        &json!({
            "purpose": PURPOSE_MEMBER_VAULT_KEY,
            "scope": { "organizationId": input["organizationId"], "vaultId": input["vaultId"], "memberId": input["memberId"] },
            "resourceRevision": "1",
            "wrappedKeyVersion": 1,
            "memberKeyGeneration": 1,
        }),
    )?;
    let wrapping = json!({ "wrappingVaultKeyVersion": 1 });
    let seal = |purpose, binding: &Value, plaintext: &[u8]| {
        seal_vault_derived_envelope(
            vault_key.as_slice(),
            &descriptor(input, purpose, binding.clone()),
            plaintext,
        )
    };
    let member_vault_metadata = seal(ENVELOPE_MEMBER_VAULT_METADATA, &json!({}), &metadata)?;
    let discovery = seal(ENVELOPE_DISCOVERY_KEY, &wrapping, discovery_key.as_slice())?;
    let agent_private = seal(
        ENVELOPE_AGENT_MESSAGE_PRIVATE,
        &wrapping,
        agent_message_private
            .require(&[KeyKind::MemberPrivateKey])
            .map_err(|_| JsError {
                kind: "Error",
                message: "key-kind".into(),
            })?,
    )?;
    let signing_private_bytes = signing_private
        .require(&[KeyKind::SigningPrivateKey])
        .map_err(|_| JsError {
            kind: "Error",
            message: "key-kind".into(),
        })?;
    let signing_envelope = seal(ENVELOPE_MANIFEST_PRIVATE, &wrapping, signing_private_bytes)?;
    let signing_fingerprint = crate::signature_suite_api::signing_key_fingerprint(
        &signing_publication,
    )
    .map_err(|code| JsError {
        kind: "SignatureSuiteError",
        message: code.code().into(),
    })?;
    Ok(json!({
        "vaultId": input["vaultId"],
        "memberVaultMetadata": member_vault_metadata,
        "currentKeyEpoch": { "vaultKeyVersion": 1, "vdkVersion": 1, "agentMessageKeyVersion": 1, "manifestSigningKeyVersion": 1 },
        "creatorVaultKey": { "wrappedVaultKey": creator_vault_key },
        "discoveryKey": discovery,
        "vaultPrivateKeys": [agent_private, signing_envelope],
        "vaultAgentMessagePublicKey": {
            "protocolVersion": 2, "schemeId": ACTIVE_WRAPPER_SUITE, "keyKind": "agentMessage", "keyVersion": 1,
            "encodedPublicKey": to_base64_url(&agent_message_public),
            "fingerprint": recipient_fingerprint(
                &json!({ "keySuiteId": ACTIVE_WRAPPER_SUITE, "keyKind": RECIPIENT_VAULT_AGENT_MESSAGE }),
                &agent_message_public,
            )?,
        },
        "vaultManifestSigningPublicKey": {
            "protocolVersion": 2, "schemeId": signing_publication["signatureSuiteId"], "keyKind": "manifestSigning",
            "keyVersion": signing_publication["keyVersion"], "encodedPublicKey": signing_publication["publicKey"],
            "fingerprint": to_base64_url(&signing_fingerprint),
        },
    }))
}
