//! Exports with caller-supplied randomness or nonces that reproduce shared vectors. Compiled
//! only with the `test-vectors` feature, never into the published package.

use palladin_crypto::{
    device_pairing, key_wrapper_api, passkey, qr_sign_in, signature_suite_api, vault_entry,
};
use palladin_crypto_primitives::xwing;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::entry::{core_error, pairing_session, qr_session};
use crate::error;
use crate::passkey::passkey_error;
use crate::plaintext::plaintext_error;
use crate::primitives::primitive_error;
use crate::protocol::{composite_error, json, publication, suite_error, wrapper_error};

fn fixed<const N: usize>(bytes: &[u8], name: &str) -> Result<Zeroizing<[u8; N]>, JsError> {
    <[u8; N]>::try_from(bytes)
        .map(Zeroizing::new)
        .map_err(|_| error("RangeError", format!("Invalid {name} length")))
}

#[wasm_bindgen(js_name = xwingEncapsulateWithRandomness)]
pub fn xwing_encapsulate_with_randomness(
    public_key: &[u8],
    randomness: &[u8],
) -> Result<Vec<u8>, JsError> {
    let randomness = fixed::<64>(randomness, "X-Wing encapsulation randomness")?;
    let (ciphertext, shared) =
        xwing::encapsulate_deterministic(public_key, &randomness).map_err(primitive_error)?;
    Ok([ciphertext.as_slice(), shared.as_slice()].concat())
}

#[wasm_bindgen(js_name = mldsa65SignWithRandomness)]
pub fn mldsa65_sign_with_randomness(
    seed: &[u8],
    message: &[u8],
    context: &[u8],
    randomness: &[u8],
) -> Result<Vec<u8>, JsError> {
    let randomness = fixed::<32>(randomness, "ML-DSA randomness")?;
    palladin_mldsa::SigningKey::from_seed(seed)
        .and_then(|key| key.sign_with_randomness(message, context, &randomness))
        .map_err(|error_value| error("Error", error_value))
}

#[wasm_bindgen(js_name = passkeyCreateWithRandomness)]
pub fn passkey_create_with_randomness(
    input_json: &str,
    credential_id: &[u8],
    private_key: &[u8],
) -> Result<String, JsError> {
    let credential_id = fixed::<32>(credential_id, "credential ID")?;
    passkey::create_credential_with_randomness(&json(input_json), &credential_id, private_key)
        .map(|created| created.as_value().to_string())
        .map_err(passkey_error)
}

#[wasm_bindgen(js_name = passkeySignWithRandomness)]
pub fn passkey_sign_with_randomness(
    secret_json: &str,
    expected_rp_id: &str,
    client_data_hash: &[u8],
    randomness: &[u8],
) -> Result<String, JsError> {
    let randomness = fixed::<32>(randomness, "ML-DSA randomness")?;
    let secret = palladin_crypto::vault_plaintext::checked_member_secret(&json(secret_json))
        .map_err(plaintext_error)?;
    passkey::sign_assertion_with_randomness(&secret, expected_rp_id, client_data_hash, &randomness)
        .map(|assertion| assertion.to_string())
        .map_err(passkey_error)
}

/// Seals key bytes for any purpose, to build fixtures; production seals only handles of the
/// role the purpose carries.
#[wasm_bindgen(js_name = keyWrapperSealBytes)]
pub fn key_wrapper_seal_bytes(
    descriptor_json: &str,
    wrapped_key: &[u8],
    recipient_json: &str,
    public_key: Option<Vec<u8>>,
) -> Result<String, JsError> {
    let recipient = publication(recipient_json, public_key, None);
    key_wrapper_api::seal_key(&json(descriptor_json), wrapped_key, recipient.as_ref())
        .map_err(wrapper_error)
}

/// Opens a package of any purpose into bytes, to check fixtures.
#[wasm_bindgen(js_name = keyWrapperOpenBytes)]
pub fn key_wrapper_open_bytes(
    descriptor_json: &str,
    package_json: &str,
    recipient_json: &str,
    public_key: Option<Vec<u8>>,
    private_key: Vec<u8>,
) -> Result<Vec<u8>, JsError> {
    let recipient = publication(recipient_json, public_key, Some(private_key));
    key_wrapper_api::open_key(
        &json(descriptor_json),
        &json(package_json),
        recipient.as_ref(),
    )
    .map(|key| key.to_vec())
    .map_err(wrapper_error)
}

#[wasm_bindgen(js_name = keyWrapperSealWithRandomness)]
pub fn key_wrapper_seal_with_randomness(
    descriptor_json: &str,
    wrapped_key: &[u8],
    recipient_json: &str,
    public_key: Option<Vec<u8>>,
    randomness: &[u8],
) -> Result<String, JsError> {
    let randomness = fixed::<64>(randomness, "X-Wing encapsulation randomness")?;
    let recipient = publication(recipient_json, public_key, None);
    key_wrapper_api::seal_key_with_randomness(
        &json(descriptor_json),
        wrapped_key,
        recipient.as_ref(),
        &randomness,
    )
    .map_err(wrapper_error)
}

#[wasm_bindgen(js_name = keyWrapperSuiteSealWithRandomness)]
pub fn key_wrapper_suite_seal_with_randomness(
    suite_id: &str,
    wrapped_key: &[u8],
    public_key: &[u8],
    context_hash: &[u8],
    randomness: &[u8],
) -> Result<Vec<u8>, JsError> {
    let randomness = fixed::<64>(randomness, "X-Wing encapsulation randomness")?;
    key_wrapper_api::suite_seal_with_randomness(
        suite_id,
        wrapped_key,
        public_key,
        context_hash,
        &randomness,
    )
    .map_err(wrapper_error)
}

#[wasm_bindgen(js_name = signWithSuiteWithRandomness)]
pub fn sign_with_suite_with_randomness(
    suite_json: &str,
    private_key: &[u8],
    context_json: &str,
    message: &[u8],
    mldsa_randomness: &[u8],
) -> Result<String, JsError> {
    let randomness = fixed::<32>(mldsa_randomness, "ML-DSA randomness")?;
    signature_suite_api::sign_with_suite_with_randomness(
        &json(suite_json),
        private_key,
        &json(context_json),
        message,
        &randomness,
    )
    .map_err(suite_error)
}

#[wasm_bindgen(js_name = compositeSignWithRandomness)]
pub fn composite_sign_with_randomness(
    private_key: &[u8],
    message: &[u8],
    context: &[u8],
    mldsa_randomness: &[u8],
) -> Result<Vec<u8>, JsError> {
    let randomness = fixed::<32>(mldsa_randomness, "ML-DSA randomness")?;
    signature_suite_api::composite_sign_with_randomness(private_key, message, context, &randomness)
        .map_err(composite_error)
}

/// `[kemCiphertext, ciphertext]` (base64url).
#[wasm_bindgen(js_name = pairingSealWithRandomness)]
pub fn pairing_seal_with_randomness(
    session: Vec<String>,
    recipient_public_key: &[u8],
    account_secret: &[u8],
    randomness: &[u8],
) -> Result<Vec<String>, JsError> {
    let randomness = fixed::<64>(randomness, "X-Wing encapsulation randomness")?;
    device_pairing::seal_account_secret_with_randomness(
        &pairing_session(&session),
        recipient_public_key,
        account_secret,
        &randomness,
    )
    .map(|(kem, ciphertext)| vec![kem, ciphertext])
    .map_err(core_error)
}

/// `[kemCiphertext, ciphertext]`; material as in `qrSignInSeal`.
#[wasm_bindgen(js_name = qrSignInSealWithRandomness)]
#[allow(clippy::too_many_arguments)]
pub fn qr_sign_in_seal_with_randomness(
    session: Vec<String>,
    served_challenge: &str,
    recipient_public_key: Option<Vec<u8>>,
    member_private_key: Option<Vec<u8>>,
    member_key_version: f64,
    member_key_suite_id: Option<String>,
    account_secret: Option<Vec<u8>>,
    randomness: &[u8],
) -> Result<Vec<String>, JsError> {
    let randomness = fixed::<64>(randomness, "X-Wing encapsulation randomness")?;
    let member_private_key = member_private_key.map(Zeroizing::new);
    let account_secret = account_secret.map(Zeroizing::new);
    let material = qr_sign_in::QrSignInMaterial {
        member_private_key: member_private_key.as_deref().map(Vec::as_slice),
        member_key_version,
        member_key_suite_id: member_key_suite_id.as_deref(),
        account_secret: account_secret.as_deref().map(Vec::as_slice),
    };
    qr_sign_in::seal_with_randomness(
        &qr_session(&session),
        served_challenge,
        recipient_public_key.as_deref(),
        &material,
        &randomness,
    )
    .map(|(kem, ciphertext)| vec![kem, ciphertext])
    .map_err(core_error)
}

/// Vault XChaCha20-Poly1305 suite payload (`nonce || ciphertext`) under an explicit nonce.
#[wasm_bindgen(js_name = vaultXchachaSealWithNonce)]
pub fn vault_xchacha_seal_with_nonce(
    key: &[u8],
    plaintext: &[u8],
    canonical_aad: &[u8],
    nonce: &[u8],
) -> Result<Vec<u8>, JsError> {
    let nonce: [u8; 24] = nonce
        .try_into()
        .map_err(|_| error("RangeError", "Invalid XChaCha20-Poly1305 nonce length"))?;
    vault_entry::vault_xchacha_seal_with_nonce(key, plaintext, canonical_aad, &nonce)
        .map_err(core_error)
}

/// Shared unlock MK envelope (`nonce || ciphertext`) under an explicit nonce.
#[wasm_bindgen(js_name = sharedUnlockSealWithNonce)]
pub fn shared_unlock_seal_with_nonce(
    shared_secret: &[u8],
    transcript: &[u8],
    direction: &str,
    master_key: &[u8],
    nonce: &[u8],
) -> Result<Vec<u8>, JsError> {
    let nonce: [u8; 24] = nonce
        .try_into()
        .map_err(|_| error("RangeError", "Invalid XChaCha20-Poly1305 nonce length"))?;
    palladin_crypto::shared_unlock::seal_with_nonce(
        shared_secret,
        transcript,
        direction,
        master_key,
        &nonce,
    )
    .map_err(|code| error("SharedUnlockError", code))
}

/// NFC of each string of a JSON array, for the differential check against V8's ICU.
#[wasm_bindgen(js_name = nfcNormalizeAll)]
#[must_use]
pub fn nfc_normalize_all(strings_json: &str) -> String {
    let strings: Vec<String> = serde_json::from_str(strings_json).unwrap_or_default();
    let output: Vec<(bool, String)> = strings
        .iter()
        .map(|text| {
            (
                palladin_crypto::unicode::is_nfc(text),
                palladin_crypto::unicode::to_nfc(text).into_owned(),
            )
        })
        .collect();
    serde_json::to_string(&output).unwrap_or_default()
}

/// libsodium `crypto_box_seed_keypair`: `privateKey = SHA-512(seed)[..32] || publicKey`.
#[wasm_bindgen(js_name = x25519SeedKeyPair)]
pub fn x25519_seed_key_pair(seed: &[u8]) -> Result<Vec<u8>, JsError> {
    let seed = fixed::<32>(seed, "X25519 seed")?;
    let digest = Zeroizing::new(palladin_crypto_primitives::hash::sha512(seed.as_slice()));
    let private_key = Zeroizing::new(digest[..32].to_vec());
    let public_key =
        palladin_crypto_primitives::x25519::public_key(&private_key).map_err(primitive_error)?;
    let mut pair = private_key.to_vec();
    pair.extend_from_slice(&public_key);
    Ok(pair)
}

/// The AgentDiscovery plaintext under the Vault Discovery key, as the agent opens it.
#[wasm_bindgen(js_name = openAgentDiscoveryEnvelope)]
pub fn open_agent_discovery_envelope(
    envelope_json: &str,
    vault_discovery_key: &[u8],
) -> Result<Vec<u8>, JsError> {
    vault_entry::open_agent_discovery_envelope(&json(envelope_json), vault_discovery_key)
        .map(|plaintext| plaintext.to_vec())
        .map_err(core_error)
}

/// The Entry key, MemberIndex, MemberSecret and, when given, AgentDiscovery envelopes of
/// caller-chosen plaintext bytes.
#[wasm_bindgen(js_name = sealEntryPlaintexts)]
pub fn seal_entry_plaintexts(
    coordinates_json: &str,
    member_index: &[u8],
    member_secret: &[u8],
    vault_key: &[u8],
    agent_discovery: Option<Vec<u8>>,
    vault_discovery_key: Option<Vec<u8>>,
) -> Result<String, JsError> {
    vault_entry::seal_entry_plaintexts_for_tests(
        &json(coordinates_json),
        member_index,
        member_secret,
        vault_key,
        agent_discovery
            .as_deref()
            .zip(vault_discovery_key.as_deref()),
    )
    .map(|envelopes| envelopes.to_string())
    .map_err(core_error)
}

/// `{ submission, agentSigningKey, agentSigningSecret }` of an Agent submission for tests; any
/// content is sealed, without the contract rules.
#[wasm_bindgen(js_name = buildTestAgentSubmission)]
pub fn build_test_agent_submission(
    identity_json: &str,
    approver_manifest_json: &str,
    content_json: &str,
    label: Option<String>,
    agent_access_epoch: f64,
) -> Result<String, JsError> {
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let epoch = agent_access_epoch as u64;
    let built = palladin_crypto::submission_test_vectors::build(
        &json(identity_json),
        &json(approver_manifest_json),
        &json(content_json),
        label.as_deref(),
        epoch,
    )
    .map_err(|code| error("AgentSubmissionCryptoError", code.code()))?;
    Ok(serde_json::json!({
        "submission": built.submission,
        "agentSigningKey": built.agent_signing_key,
        "agentSigningSecret": palladin_crypto::encoding::to_base64_url(&built.agent_signing_secret),
    })
    .to_string())
}

#[wasm_bindgen(js_name = resignTestAgentSubmission)]
pub fn resign_test_agent_submission(
    submission_json: &str,
    agent_signing_secret: &[u8],
) -> Result<String, JsError> {
    palladin_crypto::submission_test_vectors::resign(&json(submission_json), agent_signing_secret)
        .map(|submission| submission.to_string())
        .map_err(|code| error("AgentSubmissionCryptoError", code.code()))
}

fn connect_error(code: palladin_crypto::extension_connect::Code) -> JsError {
    error("ExtensionConnectError", code)
}

/// Identity's `[grantKemCiphertext, grantCiphertext]` with explicit randomness, for fixtures.
#[wasm_bindgen(js_name = extensionConnectSealGrantWithRandomness)]
pub fn extension_connect_seal_grant_with_randomness(
    context_json: &str,
    recipient_public_key: &str,
    grant_secret: &[u8],
    randomness: &[u8],
) -> Result<Vec<String>, JsError> {
    let randomness = fixed::<64>(randomness, "X-Wing encapsulation randomness")?;
    palladin_crypto::extension_connect::seal_grant_with_randomness(
        &json(context_json),
        recipient_public_key,
        grant_secret,
        &randomness,
    )
    .map(|(kem, ciphertext)| vec![kem, ciphertext])
    .map_err(connect_error)
}

/// The panel's `offer.envelope` JSON with explicit randomness and byte keys, for fixtures.
#[wasm_bindgen(js_name = extensionConnectSealMaterialWithRandomness)]
pub fn extension_connect_seal_material_with_randomness(
    authority_json: &str,
    request_json: &str,
    issued_json: &str,
    master_key: &[u8],
    account_secret: &[u8],
    randomness: &[u8],
) -> Result<String, JsError> {
    let randomness = fixed::<64>(randomness, "X-Wing encapsulation randomness")?;
    palladin_crypto::extension_connect::seal_material_with_randomness(
        &json(authority_json),
        &json(request_json),
        &json(issued_json),
        master_key,
        account_secret,
        &randomness,
    )
    .map(|envelope| envelope.to_string())
    .map_err(connect_error)
}

#[wasm_bindgen(js_name = mcpTunnelHostCommitmentWithNonce)]
pub fn mcp_tunnel_host_commitment_with_nonce(host: &str, nonce: &str) -> Result<String, JsError> {
    let nonce = palladin_mcp_tunnel::host::decode_nonce(nonce)
        .ok_or_else(|| error("RangeError", "Invalid MCP tunnel nonce length"))?;
    palladin_mcp_tunnel::host::commitment(host, &nonce)
        .map_err(|_| error("McpTunnelError", "host-rejected"))
}
