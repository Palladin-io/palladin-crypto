//! Vault protocol 2 envelopes and the canonical Entry envelope set.

use palladin_crypto::canonical_aad::JsError as CoreError;
use palladin_crypto::{vault_entry, vault_plaintext};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::error;
use crate::handle::{SecretKeyHandle, recipient_key};
use crate::protocol::json;
use palladin_crypto::key_handle::KeyKind;

pub(crate) fn core_error(error_value: CoreError) -> JsError {
    error(error_value.kind, error_value.message)
}

fn checked_secret(secret_json: &str) -> Result<vault_plaintext::MemberSecret, JsError> {
    let secret_text = Zeroizing::new(secret_json.to_owned());
    vault_plaintext::checked_member_secret(&json(&secret_text)).map_err(|error_value| {
        error(
            if matches!(error_value, vault_plaintext::PlaintextError::Schema) {
                "PlaintextSchemaError"
            } else {
                "Error"
            },
            error_value,
        )
    })
}

#[cfg(feature = "test-vectors")]
fn optional(extension_json: Option<String>) -> Option<serde_json::Value> {
    extension_json.map(|text| json(&text))
}

#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = deriveVaultSubkey)]
pub fn derive_vault_subkey(root: &[u8], context_json: &str) -> Result<Vec<u8>, JsError> {
    vault_entry::derive_vault_subkey(root, &json(context_json))
        .map(|key| key.to_vec())
        .map_err(core_error)
}

#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = sealVaultEnvelope)]
pub fn seal_vault_envelope(
    contract_json: &str,
    plaintext: &[u8],
    key: &[u8],
    extension_json: Option<String>,
) -> Result<String, JsError> {
    vault_entry::seal_vault_envelope(
        &json(contract_json),
        plaintext,
        key,
        optional(extension_json).as_ref(),
    )
    .map(|envelope| envelope.to_string())
    .map_err(core_error)
}

#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = openVaultEnvelope)]
pub fn open_vault_envelope(
    envelope_json: &str,
    key: &[u8],
    extension_json: Option<String>,
) -> Result<Vec<u8>, JsError> {
    vault_entry::open_vault_envelope(&json(envelope_json), key, optional(extension_json).as_ref())
        .map(|plaintext| plaintext.to_vec())
        .map_err(core_error)
}

#[wasm_bindgen(js_name = sealCurrentCanonicalEntry)]
pub fn seal_current_canonical_entry(
    coordinates_json: &str,
    secret_json: &str,
    vault_key: &SecretKeyHandle,
    vault_discovery_key: &SecretKeyHandle,
    operation_json: &str,
) -> Result<String, JsError> {
    let vault_key = vault_key.bytes(&[KeyKind::VaultKey])?;
    let vault_discovery_key = vault_discovery_key.bytes(&[KeyKind::VaultDiscoveryKey])?;
    let secret = checked_secret(secret_json)?;
    vault_entry::seal_current_canonical_entry(
        &json(coordinates_json),
        &secret,
        vault_key,
        vault_discovery_key,
        &json(operation_json),
    )
    .map(|envelopes| envelopes.to_string())
    .map_err(core_error)
}

#[wasm_bindgen(js_name = resealCurrentCanonicalEntry)]
pub fn reseal_current_canonical_entry(
    coordinates_json: &str,
    secret_json: &str,
    entry_key: &SecretKeyHandle,
    vault_key: &SecretKeyHandle,
    vault_discovery_key: &SecretKeyHandle,
    operation_json: &str,
) -> Result<String, JsError> {
    let entry_key = entry_key.bytes(&[KeyKind::EntryKey])?;
    let vault_key = vault_key.bytes(&[KeyKind::VaultKey])?;
    let vault_discovery_key = vault_discovery_key.bytes(&[KeyKind::VaultDiscoveryKey])?;
    let secret = checked_secret(secret_json)?;
    vault_entry::reseal_current_canonical_entry(
        &json(coordinates_json),
        &secret,
        entry_key,
        vault_key,
        vault_discovery_key,
        &json(operation_json),
    )
    .map(|envelopes| envelopes.to_string())
    .map_err(core_error)
}

#[wasm_bindgen(js_name = resealUnsupportedEntryForDeletion)]
pub fn reseal_unsupported_entry_for_deletion(
    coordinates_json: &str,
    current_json: &str,
    vault_key: &SecretKeyHandle,
) -> Result<String, JsError> {
    vault_entry::reseal_unsupported_entry_for_deletion(
        &json(coordinates_json),
        &json(current_json),
        vault_key.bytes(&[KeyKind::VaultKey])?,
    )
    .map(|envelopes| envelopes.to_string())
    .map_err(core_error)
}

#[wasm_bindgen(js_name = resealUnsupportedEntryForRotation)]
pub fn reseal_unsupported_entry_for_rotation(
    coordinates_json: &str,
    current_json: &str,
    current_vault_key: &SecretKeyHandle,
    current_vault_discovery_key: &SecretKeyHandle,
    target_vault_key: &SecretKeyHandle,
    target_vault_discovery_key: &SecretKeyHandle,
) -> Result<String, JsError> {
    vault_entry::reseal_unsupported_entry_for_rotation(
        &json(coordinates_json),
        &json(current_json),
        (
            current_vault_key.bytes(&[KeyKind::VaultKey])?,
            current_vault_discovery_key.bytes(&[KeyKind::VaultDiscoveryKey])?,
        ),
        (
            target_vault_key.bytes(&[KeyKind::VaultKey])?,
            target_vault_discovery_key.bytes(&[KeyKind::VaultDiscoveryKey])?,
        ),
    )
    .map(|envelopes| envelopes.to_string())
    .map_err(core_error)
}

#[wasm_bindgen(js_name = openHistoricalMemberSecret)]
pub fn open_historical_member_secret(
    entry_key_json: &str,
    envelope_json: &str,
    vault_key: &SecretKeyHandle,
    expected_json: &str,
) -> Result<String, JsError> {
    let vault_key = vault_key.bytes(&[KeyKind::VaultKey])?;
    vault_entry::open_historical_member_secret(
        &json(entry_key_json),
        &json(envelope_json),
        vault_key,
        &json(expected_json),
    )
    .map(|secret| secret.as_value().to_string())
    .map_err(core_error)
}

#[wasm_bindgen(js_name = openCurrentMemberSecret)]
pub fn open_current_member_secret(
    entry_key_json: &str,
    envelope_json: &str,
    vault_key: &SecretKeyHandle,
    expected_json: &str,
) -> Result<String, JsError> {
    let vault_key = vault_key.bytes(&[KeyKind::VaultKey])?;
    vault_entry::open_current_member_secret(
        &json(entry_key_json),
        &json(envelope_json),
        vault_key,
        &json(expected_json),
    )
    .map(|secret| secret.as_value().to_string())
    .map_err(core_error)
}

#[wasm_bindgen(js_name = buildGrantEnvelope)]
pub fn build_grant_envelope(
    input_json: &str,
    secret_json: &str,
    version: u8,
    now_ms: f64,
) -> Result<String, JsError> {
    let secret = checked_secret(secret_json)?;
    palladin_crypto::grant_producer::build_grant_envelope(
        &json(input_json),
        &secret,
        version,
        now_ms,
    )
    .map(|envelope| envelope.to_string())
    .map_err(core_error)
}

use palladin_crypto::device_pairing::{self, PairingSession};

/// Session fields as `[accountId, transferId, challenge]`.
pub(crate) fn pairing_session(fields: &[String]) -> PairingSession<'_> {
    let field = |index: usize| fields.get(index).map_or("", String::as_str);
    PairingSession {
        account_id: field(0),
        transfer_id: field(1),
        challenge: field(2),
    }
}

#[wasm_bindgen(js_name = pairingOffer)]
pub fn pairing_offer(
    session: Vec<String>,
    recipient_public_key: &[u8],
) -> Result<Vec<u8>, JsError> {
    device_pairing::encode_offer(&pairing_session(&session), recipient_public_key)
        .map_err(core_error)
}

#[wasm_bindgen(js_name = pairingSas)]
#[must_use]
pub fn pairing_sas(offer: &[u8]) -> String {
    device_pairing::short_authentication_string(offer)
}

/// `[kemCiphertext, ciphertext]` (base64url).
#[wasm_bindgen(js_name = pairingSeal)]
pub fn pairing_seal(
    session: Vec<String>,
    recipient_public_key: &[u8],
    account_secret: &[u8],
) -> Result<Vec<String>, JsError> {
    device_pairing::seal_account_secret(
        &pairing_session(&session),
        recipient_public_key,
        account_secret,
    )
    .map(|(kem, ciphertext)| vec![kem, ciphertext])
    .map_err(core_error)
}

#[wasm_bindgen(js_name = pairingOpen)]
pub fn pairing_open(
    session: Vec<String>,
    seed: &[u8],
    kem_ciphertext: &str,
    ciphertext: &str,
) -> Result<Vec<u8>, JsError> {
    device_pairing::open_envelope(&pairing_session(&session), seed, kem_ciphertext, ciphertext)
        .map(|secret| secret.to_vec())
        .map_err(core_error)
}

use palladin_crypto::qr_sign_in::{self, QrSignInMaterial, QrSignInSession};

/// `[accountId, signInId, challenge, recipientPublicKeyDigest]`.
pub(crate) fn qr_session(fields: &[String]) -> QrSignInSession<'_> {
    let field = |index: usize| fields.get(index).map_or("", String::as_str);
    QrSignInSession {
        account_id: field(0),
        sign_in_id: field(1),
        challenge: field(2),
        recipient_public_key_digest: field(3),
    }
}

#[wasm_bindgen(js_name = qrSignInOffer)]
pub fn qr_sign_in_offer(session: Vec<String>) -> Result<Vec<u8>, JsError> {
    qr_sign_in::encode_offer(&qr_session(&session)).map_err(core_error)
}

/// `[kemCiphertext, ciphertext]`.
fn qr_seal(
    session: &[String],
    served_challenge: &str,
    recipient_public_key: Option<&[u8]>,
    member_private_key: Option<&[u8]>,
    member_key_version: f64,
    member_key_suite_id: Option<&str>,
    account_secret: Option<Vec<u8>>,
) -> Result<Vec<String>, JsError> {
    let account_secret = account_secret.map(Zeroizing::new);
    let material = QrSignInMaterial {
        member_private_key,
        member_key_version,
        member_key_suite_id,
        account_secret: account_secret.as_deref().map(Vec::as_slice),
    };
    qr_sign_in::seal(
        &qr_session(session),
        served_challenge,
        recipient_public_key,
        &material,
    )
    .map(|(kem, ciphertext)| vec![kem, ciphertext])
    .map_err(core_error)
}

/// Seals the Member private key (a handle) and the Secret Key to the browser's one-time key.
#[wasm_bindgen(js_name = qrSignInSeal)]
#[allow(clippy::too_many_arguments, clippy::needless_pass_by_value)]
pub fn qr_sign_in_seal(
    session: Vec<String>,
    served_challenge: &str,
    recipient_public_key: Option<Vec<u8>>,
    member_private_key: &SecretKeyHandle,
    member_key_version: f64,
    member_key_suite_id: Option<String>,
    account_secret: Option<Vec<u8>>,
) -> Result<Vec<String>, JsError> {
    qr_seal(
        &session,
        served_challenge,
        recipient_public_key.as_deref(),
        Some(member_private_key.bytes(&[KeyKind::MemberPrivateKey])?),
        member_key_version,
        member_key_suite_id.as_deref(),
        account_secret,
    )
}

/// The same seal when the caller has no Member private key; the core rejects what needs one.
#[wasm_bindgen(js_name = qrSignInSealWithoutMemberKey)]
#[allow(clippy::needless_pass_by_value)]
pub fn qr_sign_in_seal_without_member_key(
    session: Vec<String>,
    served_challenge: &str,
    recipient_public_key: Option<Vec<u8>>,
    member_key_version: f64,
    member_key_suite_id: Option<String>,
    account_secret: Option<Vec<u8>>,
) -> Result<Vec<String>, JsError> {
    qr_seal(
        &session,
        served_challenge,
        recipient_public_key.as_deref(),
        None,
        member_key_version,
        member_key_suite_id.as_deref(),
        account_secret,
    )
}

#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = qrSignInOpen)]
pub fn qr_sign_in_open(
    session: Vec<String>,
    seed: &[u8],
    kem_ciphertext: &str,
    ciphertext: &str,
) -> Result<Vec<u8>, JsError> {
    qr_sign_in::open(&qr_session(&session), seed, kem_ciphertext, ciphertext)
        .map(|plaintext| plaintext.to_vec())
        .map_err(core_error)
}

/// `[signInId, challenge, recipientPublicKeyDigest]` of a scanned QR code.
#[wasm_bindgen(js_name = qrSignInParseQr)]
pub fn qr_sign_in_parse_qr(payload: &str) -> Result<Vec<String>, JsError> {
    qr_sign_in::parse_qr(payload)
        .map(|qr| vec![qr.sign_in_id, qr.challenge, qr.recipient_public_key_digest])
        .map_err(core_error)
}

#[wasm_bindgen(js_name = qrSignInEncodeQr)]
pub fn qr_sign_in_encode_qr(
    sign_in_id: &str,
    challenge: &str,
    recipient_public_key: &[u8],
) -> Result<String, JsError> {
    qr_sign_in::encode_qr(sign_in_id, challenge, recipient_public_key).map_err(core_error)
}

#[wasm_bindgen(js_name = qrSignInRecipientKeyDigest)]
pub fn qr_sign_in_recipient_key_digest(recipient_public_key: &[u8]) -> Result<String, JsError> {
    qr_sign_in::recipient_key_digest(recipient_public_key).map_err(core_error)
}

#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = qrSignInAssertMemberKey)]
pub fn qr_sign_in_assert_member_key(
    seed: &[u8],
    member_key_version: f64,
    member_key_suite_id: &str,
    account_public_key: &[u8],
    account_key_version: f64,
    account_suite_id: &str,
) -> Result<(), JsError> {
    qr_sign_in::assert_member_key(
        seed,
        member_key_version,
        member_key_suite_id,
        &qr_sign_in::AccountMemberKey {
            public_key: account_public_key,
            key_version: account_key_version,
            suite_id: account_suite_id,
        },
    )
    .map_err(core_error)
}

/// Opened QR sign-in material whose Member private key is a handle, taken once.
#[wasm_bindgen]
pub struct QrSignInOpenedMaterial {
    member_private_key: Option<SecretKeyHandle>,
    member_key_version: u32,
    member_key_suite_id: String,
    account_secret: Zeroizing<Vec<u8>>,
}

#[wasm_bindgen]
impl QrSignInOpenedMaterial {
    #[wasm_bindgen(getter, js_name = memberKeyVersion)]
    #[must_use]
    pub fn member_key_version(&self) -> u32 {
        self.member_key_version
    }

    #[wasm_bindgen(getter, js_name = memberKeySuiteId)]
    #[must_use]
    pub fn member_key_suite_id(&self) -> String {
        self.member_key_suite_id.clone()
    }

    /// The Account Secret; the caller wipes its copy.
    #[wasm_bindgen(getter, js_name = accountSecret)]
    #[must_use]
    pub fn account_secret(&self) -> Vec<u8> {
        self.account_secret.to_vec()
    }

    #[wasm_bindgen(js_name = takeMemberPrivateKey)]
    pub fn take_member_private_key(&mut self) -> Result<SecretKeyHandle, JsError> {
        self.member_private_key.take().ok_or_else(|| {
            crate::handle::handle_error(palladin_crypto::key_handle::KeyHandleError::WrongKind)
        })
    }
}

/// Opens an approved claim and checks the Member key against the account's current key.
#[wasm_bindgen(js_name = qrSignInOpenMaterial)]
#[allow(clippy::too_many_arguments, clippy::needless_pass_by_value)]
pub fn qr_sign_in_open_material(
    session: Vec<String>,
    seed: &[u8],
    kem_ciphertext: &str,
    ciphertext: &str,
    account_public_key: &[u8],
    account_key_version: f64,
    account_suite_id: &str,
) -> Result<QrSignInOpenedMaterial, JsError> {
    let opened = qr_sign_in::open_material(
        &qr_session(&session),
        seed,
        kem_ciphertext,
        ciphertext,
        &qr_sign_in::AccountMemberKey {
            public_key: account_public_key,
            key_version: account_key_version,
            suite_id: account_suite_id,
        },
    )
    .map_err(core_error)?;
    Ok(QrSignInOpenedMaterial {
        member_private_key: Some(SecretKeyHandle::from_key(opened.member_private_key)),
        member_key_version: opened.member_key_version,
        member_key_suite_id: opened.member_key_suite_id,
        account_secret: opened.account_secret,
    })
}

/// `[flow, transferId, digest or challenge]` of a scanned pairing QR code.
#[wasm_bindgen(js_name = pairingParseQr)]
pub fn pairing_parse_qr(payload: &str) -> Result<Vec<String>, JsError> {
    device_pairing::parse_qr(payload)
        .map(|(flow, transfer_id, value)| vec![flow.name().to_owned(), transfer_id, value])
        .map_err(core_error)
}

#[wasm_bindgen(js_name = pairingEncodeQr)]
pub fn pairing_encode_qr(flow: &str, transfer_id: &str, value: &str) -> Result<String, JsError> {
    let flow = device_pairing::QrFlow::from_name(flow)
        .ok_or_else(|| crate::error("PairingError", "malformed-qr"))?;
    device_pairing::encode_qr(flow, transfer_id, value).map_err(core_error)
}

#[wasm_bindgen(js_name = pairingRecipientKeyDigest)]
pub fn pairing_recipient_key_digest(recipient_public_key: &[u8]) -> Result<String, JsError> {
    device_pairing::recipient_key_digest(recipient_public_key).map_err(core_error)
}

#[wasm_bindgen(js_name = pairingAssertScannedRecipient)]
pub fn pairing_assert_scanned_recipient(
    scanned_digest: &str,
    recipient_public_key: &[u8],
) -> Result<(), JsError> {
    device_pairing::assert_scanned_recipient(scanned_digest, recipient_public_key)
        .map_err(core_error)
}

use palladin_crypto::inject_session::{self, ReadyInput};

/// The extension's one-time X-Wing key for one inject session; the seed stays in the core and
/// is consumed by `acceptReady` (or zeroed by `free()`).
#[wasm_bindgen]
pub struct InjectClientKeys {
    seed: Option<Zeroizing<Vec<u8>>>,
    public_key: Vec<u8>,
}

impl InjectClientKeys {
    fn from_seed_bytes(seed: Zeroizing<Vec<u8>>) -> Result<Self, JsError> {
        let public_key = palladin_crypto_primitives::xwing::XWingKeyPair::from_seed(&seed)
            .map_err(|_| error("InjectChannelError", "binding"))?
            .public_key()
            .to_vec();
        Ok(Self {
            seed: Some(seed),
            public_key,
        })
    }
}

#[wasm_bindgen]
impl InjectClientKeys {
    pub fn generate() -> Result<InjectClientKeys, JsError> {
        let seed = palladin_crypto_primitives::rng::array::<32>()
            .map_err(|_| error("Error", "randomness unavailable"))?;
        Self::from_seed_bytes(Zeroizing::new(seed.to_vec()))
    }

    /// Only to reproduce the shared protocol vectors.
    #[cfg(feature = "test-vectors")]
    #[wasm_bindgen(js_name = fromSeed)]
    pub fn from_seed(seed: Vec<u8>) -> Result<InjectClientKeys, JsError> {
        Self::from_seed_bytes(Zeroizing::new(seed))
    }

    #[wasm_bindgen(getter, js_name = publicKey)]
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        self.public_key.clone()
    }

    /// The session keys after the host signature and session id verify; the seed is consumed
    /// whether or not the ready frame is accepted.
    #[wasm_bindgen(js_name = acceptReady)]
    #[allow(clippy::too_many_arguments)]
    pub fn accept_ready(
        &mut self,
        extension_origin: &str,
        extension_nonce: &[u8],
        host_nonce: &[u8],
        kem_ciphertext: &[u8],
        host_signing_public_key: &[u8],
        signature: &[u8],
        session_id: &str,
    ) -> Result<InjectChannelKeys, JsError> {
        let seed = self
            .seed
            .take()
            .ok_or_else(|| error("InjectChannelError", "disposed"))?;
        let input = ReadyInput {
            extension_origin,
            extension_nonce,
            extension_kem_seed: &seed,
            host_nonce,
            kem_ciphertext,
            host_signing_public_key,
            signature,
            session_id,
        };
        let (session_id, material) = inject_session::accept_ready(&input).map_err(core_error)?;
        Ok(InjectChannelKeys {
            material,
            session_id,
        })
    }
}

/// The directional keys and nonce bases of one accepted inject session; `free()` zeroes them.
#[wasm_bindgen]
pub struct InjectChannelKeys {
    material: Zeroizing<Vec<u8>>,
    session_id: String,
}

fn sequence(value: &str) -> Result<u64, JsError> {
    value
        .parse()
        .map_err(|_| error("InjectChannelError", "frame"))
}

#[wasm_bindgen]
impl InjectChannelKeys {
    #[wasm_bindgen(getter, js_name = sessionId)]
    #[must_use]
    pub fn session_id(&self) -> String {
        self.session_id.clone()
    }

    /// An extension-to-host frame.
    #[wasm_bindgen(js_name = sealFrame)]
    pub fn seal_frame(&self, sequence_text: &str, plaintext: &[u8]) -> Result<Vec<u8>, JsError> {
        inject_session::seal_frame(
            &self.material[32..64],
            &self.material[88..112],
            &self.session_id,
            "extension-to-host",
            sequence(sequence_text)?,
            plaintext,
        )
        .map_err(core_error)
    }

    /// A host-to-extension frame.
    #[wasm_bindgen(js_name = openFrame)]
    pub fn open_frame(&self, sequence_text: &str, ciphertext: &[u8]) -> Result<Vec<u8>, JsError> {
        inject_session::open_frame(
            &self.material[..32],
            &self.material[64..88],
            &self.session_id,
            "host-to-extension",
            sequence(sequence_text)?,
            ciphertext,
        )
        .map(|plaintext| plaintext.to_vec())
        .map_err(core_error)
    }
}

use palladin_crypto::key_wrapper_api::RecipientPublication;

fn member_publication(
    recipient_json: &str,
    public_key: Option<Vec<u8>>,
    private_key: Option<Vec<u8>>,
) -> Option<RecipientPublication> {
    let meta = json(recipient_json);
    // Without a public key the recipient is the caller's own Member key: its public key comes
    // from the private key and its version from the authenticated account state.
    let public_key = public_key.or_else(|| {
        let suite = meta["keySuiteId"].as_str()?;
        palladin_crypto::key_wrapper_api::derive_recipient_public_key(
            suite,
            private_key.as_deref()?,
        )
        .ok()
    });
    meta.is_object().then(|| RecipientPublication {
        key_suite_id: meta["keySuiteId"].clone(),
        key_kind: meta["keyKind"].clone(),
        key_version: meta["keyVersion"].clone(),
        public_key,
        private_key: private_key.map(Zeroizing::new),
    })
}

#[wasm_bindgen(js_name = sealMemberVaultMetadata)]
pub fn seal_member_vault_metadata(
    outer_json: &str,
    current_json: &str,
    metadata_json: &str,
    vault_key: &SecretKeyHandle,
) -> Result<String, JsError> {
    let vault_key = vault_key.bytes(&[KeyKind::VaultKey])?;
    vault_entry::seal_member_vault_metadata(
        &json(outer_json),
        &json(current_json),
        &json(metadata_json),
        vault_key,
    )
    .map(|envelope| envelope.to_string())
    .map_err(core_error)
}

#[wasm_bindgen(js_name = openMemberVaultKey)]
pub fn open_member_vault_key(
    envelope_json: &str,
    recipient_json: &str,
    public_key: Option<Vec<u8>>,
    private_key: &SecretKeyHandle,
) -> Result<SecretKeyHandle, JsError> {
    let recipient = member_publication(
        recipient_json,
        public_key,
        Some(recipient_key(private_key)?),
    );
    let key = vault_entry::open_member_vault_key(&json(envelope_json), recipient.as_ref())
        .map_err(core_error)?;
    SecretKeyHandle::wrap(KeyKind::VaultKey, Zeroizing::new(key.to_vec()))
}

#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = openVaultDerivedEnvelope)]
pub fn open_vault_derived_envelope(
    envelope_json: &str,
    vault_key: &SecretKeyHandle,
) -> Result<Vec<u8>, JsError> {
    let vault_key = vault_key.bytes(&[KeyKind::VaultKey])?;
    vault_entry::open_vault_derived_envelope(&json(envelope_json), vault_key)
        .map(|plaintext| plaintext.to_vec())
        .map_err(core_error)
}

#[wasm_bindgen(js_name = openMemberVaultMetadata)]
pub fn open_member_vault_metadata(
    vault_json: &str,
    vault_key: &SecretKeyHandle,
) -> Result<String, JsError> {
    let vault_key = vault_key.bytes(&[KeyKind::VaultKey])?;
    vault_entry::open_member_vault_metadata(&json(vault_json), vault_key)
        .map(|metadata| metadata.to_string())
        .map_err(core_error)
}

/// An opened Vault projection: its metadata JSON and the Vault key handle, taken once.
#[wasm_bindgen]
pub struct OpenedVaultProjection {
    metadata: String,
    vault_key: Option<SecretKeyHandle>,
}

#[wasm_bindgen]
impl OpenedVaultProjection {
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn metadata(&self) -> String {
        self.metadata.clone()
    }

    #[wasm_bindgen(js_name = takeVaultKey)]
    pub fn take_vault_key(&mut self) -> Result<SecretKeyHandle, JsError> {
        self.vault_key.take().ok_or_else(|| {
            crate::handle::handle_error(palladin_crypto::key_handle::KeyHandleError::WrongKind)
        })
    }
}

#[wasm_bindgen(js_name = openVaultProjection)]
pub fn open_vault_projection(
    vault_json: &str,
    recipient_json: &str,
    public_key: Option<Vec<u8>>,
    private_key: &SecretKeyHandle,
    member_id_json: &str,
) -> Result<OpenedVaultProjection, JsError> {
    let recipient = member_publication(
        recipient_json,
        public_key,
        Some(recipient_key(private_key)?),
    );
    let (metadata, vault_key) = vault_entry::open_vault_projection(
        &json(vault_json),
        recipient.as_ref(),
        &json(member_id_json),
    )
    .map_err(core_error)?;
    Ok(OpenedVaultProjection {
        metadata: metadata.to_string(),
        vault_key: Some(SecretKeyHandle::wrap(
            KeyKind::VaultKey,
            Zeroizing::new(vault_key.to_vec()),
        )?),
    })
}

#[wasm_bindgen(js_name = openMemberIndex)]
pub fn open_member_index(
    entry_key_json: &str,
    envelope_json: &str,
    vault_key: &SecretKeyHandle,
    expected_json: &str,
) -> Result<String, JsError> {
    let vault_key = vault_key.bytes(&[KeyKind::VaultKey])?;
    vault_entry::open_member_index(
        &json(entry_key_json),
        &json(envelope_json),
        vault_key,
        &json(expected_json),
    )
    .map(|index| index.to_string())
    .map_err(core_error)
}

use palladin_crypto::reason_open;

#[wasm_bindgen(js_name = encryptedReasonTranscript)]
pub fn encrypted_reason_transcript(
    descriptor_bytes: &[u8],
    encoded_payload: &[u8],
    wrapper_suite_id: &str,
    encoded_wrapper: &[u8],
    signing_suite_id: Option<String>,
    signing_key_version: Option<u32>,
) -> Vec<u8> {
    let signing = signing_suite_id.as_deref().zip(signing_key_version);
    reason_open::transcript(
        descriptor_bytes,
        encoded_payload,
        wrapper_suite_id,
        encoded_wrapper,
        signing,
    )
}

#[wasm_bindgen(js_name = verifyEncryptedReasonSignature)]
pub fn verify_encrypted_reason_signature(
    descriptor_bytes: &[u8],
    encoded_suite_payload: &str,
    wrapper_suite_id: &str,
    encoded_sealed_key_package: &str,
    signature_json: &str,
    agent_signing_json: &str,
    signing_key_json: Option<String>,
) -> Result<(), JsError> {
    let signing_key = signing_key_json.map(|text| json(&text));
    reason_open::verify_signature(
        descriptor_bytes,
        encoded_suite_payload,
        wrapper_suite_id,
        encoded_sealed_key_package,
        &json(signature_json),
        &json(agent_signing_json),
        signing_key.as_ref(),
    )
    .map_err(core_error)
}

#[wasm_bindgen(js_name = openEncryptedReason)]
pub fn open_encrypted_reason(
    envelope_json: &str,
    private_keys_json: &str,
    vault_key: &SecretKeyHandle,
    agent_signing_json: &str,
    expected_json: &str,
) -> Result<String, JsError> {
    let vault_key = vault_key.bytes(&[KeyKind::VaultKey])?;
    let keys = json(private_keys_json);
    let keys = keys.as_array().map(Vec::as_slice).unwrap_or_default();
    reason_open::open(
        &json(envelope_json),
        keys,
        vault_key,
        &json(agent_signing_json),
        &json(expected_json),
    )
    .map(|reason| reason.to_string())
    .map_err(core_error)
}

use palladin_crypto::shared_unlock;

fn shared_unlock_error(code: shared_unlock::Code) -> JsError {
    crate::error("SharedUnlockError", code)
}

#[wasm_bindgen(js_name = sharedUnlockContext)]
pub fn shared_unlock_context(
    context_json: &str,
    allow_http_origins_json: &str,
) -> Result<(), JsError> {
    let origins: Vec<String> = serde_json::from_str(allow_http_origins_json).unwrap_or_default();
    shared_unlock::validate_context(&json(context_json), &origins).map_err(shared_unlock_error)
}

/// Validates the context, then encodes the transcript; with `authorized_hash_json` it must match.
#[wasm_bindgen(js_name = sharedUnlockTranscript)]
pub fn shared_unlock_transcript(
    context_json: &str,
    allow_http_origins_json: &str,
    recipient_public_key_json: &str,
    kem_ciphertext_json: &str,
    authorized_hash_json: Option<String>,
) -> Result<Vec<u8>, JsError> {
    shared_unlock_context(context_json, allow_http_origins_json)?;
    let (context, public_key, kem) = (
        json(context_json),
        json(recipient_public_key_json),
        json(kem_ciphertext_json),
    );
    match authorized_hash_json {
        Some(hash) => {
            shared_unlock::authorized_transcript(&context, &public_key, &kem, &json(&hash))
        }
        None => shared_unlock::transcript(&context, &public_key, &kem),
    }
    .map_err(shared_unlock_error)
}

/// `nonce(24) || ciphertext(48)` under a fresh nonce.
#[wasm_bindgen(js_name = sharedUnlockCheckEnvelope)]
pub fn shared_unlock_check_envelope(
    envelope_json: &str,
    expected_json: &str,
    recipient_public_key: &str,
    authorized_hash_json: &str,
) -> Result<(), JsError> {
    shared_unlock::check_envelope(
        &json(envelope_json),
        &json(expected_json),
        recipient_public_key,
        &json(authorized_hash_json),
    )
    .map(drop)
    .map_err(shared_unlock_error)
}

/// The recipient's one-time X-Wing key for one shared unlock; the seed stays in the core and is
/// consumed by `open` (or zeroed by `free()`).
#[wasm_bindgen]
pub struct SharedUnlockRecipientKeys {
    device: Option<shared_unlock::DeviceTransfer>,
    seed: Option<Zeroizing<Vec<u8>>>,
    public_key: String,
}

impl SharedUnlockRecipientKeys {
    fn from_seed_bytes(seed: Zeroizing<Vec<u8>>) -> Result<Self, JsError> {
        let public_key = palladin_crypto_primitives::xwing::XWingKeyPair::from_seed(&seed)
            .map_err(|_| shared_unlock_error("shape"))?
            .public_key()
            .to_vec();
        Ok(Self {
            seed: Some(seed),
            device: None,
            public_key: palladin_crypto::encoding::to_base64_url(&public_key),
        })
    }
}

#[wasm_bindgen]
impl SharedUnlockRecipientKeys {
    pub fn generate() -> Result<SharedUnlockRecipientKeys, JsError> {
        let seed = palladin_crypto_primitives::rng::array::<32>()
            .map_err(|_| error("Error", "randomness unavailable"))?;
        Self::from_seed_bytes(Zeroizing::new(seed.to_vec()))
    }

    /// Only to reproduce the shared protocol vectors.
    #[cfg(feature = "test-vectors")]
    #[wasm_bindgen(js_name = fromSeed)]
    pub fn from_seed(seed: Vec<u8>) -> Result<SharedUnlockRecipientKeys, JsError> {
        Self::from_seed_bytes(Zeroizing::new(seed))
    }

    /// Base64url X-Wing public key.
    #[wasm_bindgen(getter, js_name = publicKey)]
    #[must_use]
    pub fn public_key(&self) -> String {
        self.public_key.clone()
    }

    pub fn receipt(&self) -> Result<Vec<u8>, JsError> {
        Ok(self
            .device
            .as_ref()
            .ok_or_else(|| shared_unlock_error("state"))?
            .receipt()
            .to_vec())
    }

    #[wasm_bindgen(js_name = openDevice)]
    pub fn open_device(&mut self, packet: &[u8]) -> Result<Vec<u8>, JsError> {
        self.device
            .take()
            .ok_or_else(|| shared_unlock_error("state"))?
            .open(packet)
            .map_err(shared_unlock_error)
    }

    /// The Master Key of a checked envelope; the seed is consumed whether or not it opens.
    pub fn open(
        &mut self,
        envelope_json: &str,
        expected_json: &str,
        authorized_hash_json: &str,
    ) -> Result<SecretKeyHandle, JsError> {
        let seed = self
            .seed
            .take()
            .ok_or_else(|| shared_unlock_error("state"))?;
        shared_unlock::open_with_device(
            &seed,
            &json(envelope_json),
            &json(expected_json),
            &self.public_key,
            &json(authorized_hash_json),
            &mut self.device,
        )
        .map_err(shared_unlock_error)
        .and_then(|plaintext| SecretKeyHandle::wrap(KeyKind::MasterKey, plaintext))
    }
}

/// The source's encapsulation to one recipient key; the shared secret stays in the core and is
/// consumed by `seal` (or zeroed by `free()`).
#[wasm_bindgen]
pub struct SharedUnlockSourceKeys {
    device: Option<shared_unlock::DeviceTransfer>,
    shared_secret: Option<Zeroizing<[u8; 32]>>,
    kem_ciphertext: String,
}

impl SharedUnlockSourceKeys {
    fn from_encapsulation(
        encapsulated: Result<
            (
                [u8; palladin_crypto_primitives::xwing::CIPHERTEXT_BYTES],
                Zeroizing<[u8; 32]>,
            ),
            palladin_crypto_primitives::PrimitiveError,
        >,
    ) -> Result<Self, JsError> {
        let (ciphertext, shared) = encapsulated.map_err(|_| shared_unlock_error("public-key"))?;
        Ok(Self {
            shared_secret: Some(shared),
            device: None,
            kem_ciphertext: palladin_crypto::encoding::to_base64_url(&ciphertext),
        })
    }
}

#[wasm_bindgen]
impl SharedUnlockSourceKeys {
    /// Rejects a recipient key with another length or failing the FIPS 203 modulus check.
    pub fn encapsulate(recipient_public_key: &[u8]) -> Result<SharedUnlockSourceKeys, JsError> {
        Self::from_encapsulation(palladin_crypto_primitives::xwing::encapsulate(
            recipient_public_key,
        ))
    }

    /// Only to reproduce the shared protocol vectors.
    #[cfg(feature = "test-vectors")]
    #[wasm_bindgen(js_name = encapsulateWithRandomness)]
    pub fn encapsulate_with_randomness(
        recipient_public_key: &[u8],
        randomness: &[u8],
    ) -> Result<SharedUnlockSourceKeys, JsError> {
        let randomness: [u8; palladin_crypto_primitives::xwing::ENCAPSULATION_RANDOMNESS_BYTES] =
            randomness
                .try_into()
                .map_err(|_| shared_unlock_error("shape"))?;
        Self::from_encapsulation(
            palladin_crypto_primitives::xwing::encapsulate_deterministic(
                recipient_public_key,
                &randomness,
            ),
        )
    }

    /// Base64url X-Wing ciphertext.
    #[wasm_bindgen(getter, js_name = kemCiphertext)]
    #[must_use]
    pub fn kem_ciphertext(&self) -> String {
        self.kem_ciphertext.clone()
    }

    #[wasm_bindgen(js_name = sealDevice)]
    pub fn seal_device(&mut self, receipt: &[u8], secret: Vec<u8>) -> Result<Vec<u8>, JsError> {
        let secret = Zeroizing::new(secret);
        self.device
            .take()
            .ok_or_else(|| shared_unlock_error("state"))?
            .seal(receipt, &secret)
            .map_err(shared_unlock_error)
    }

    /// `nonce || ciphertext` of the Master Key; the shared secret is consumed.
    pub fn seal(
        &mut self,
        transcript: &[u8],
        direction: &str,
        master_key: &SecretKeyHandle,
    ) -> Result<Vec<u8>, JsError> {
        let shared = self
            .shared_secret
            .take()
            .ok_or_else(|| shared_unlock_error("state"))?;
        self.device = shared_unlock::DeviceTransfer::derive(
            shared.as_slice(),
            master_key.bytes(&[KeyKind::MasterKey])?,
            transcript,
            direction,
        );
        shared_unlock::seal(
            shared.as_slice(),
            transcript,
            direction,
            master_key.bytes(&[KeyKind::MasterKey])?,
        )
        .map_err(shared_unlock_error)
    }
}

use palladin_crypto::entry_share;

#[wasm_bindgen(js_name = entryShareSnapshot)]
pub fn entry_share_snapshot(snapshot_json: &str) -> Result<String, JsError> {
    entry_share::snapshot_json(&json(snapshot_json))
        .map(|text| text.to_string())
        .map_err(core_error)
}

#[wasm_bindgen(js_name = entryShareAad)]
pub fn entry_share_aad(scope_json: &str) -> Result<Vec<u8>, JsError> {
    entry_share::aad(&json(scope_json)).map_err(core_error)
}

/// `key(32) || accessToken(32) || nonce(24) || ciphertext`.
#[wasm_bindgen(js_name = entrySharePrepare)]
pub fn entry_share_prepare(scope_json: &str, snapshot_json: &str) -> Result<Vec<u8>, JsError> {
    let prepared =
        entry_share::prepare(&json(scope_json), &json(snapshot_json)).map_err(core_error)?;
    Ok([
        prepared.key.as_slice(),
        prepared.access_token.as_slice(),
        &prepared.nonce,
        &prepared.ciphertext,
    ]
    .concat())
}

#[wasm_bindgen(js_name = entryShareOpen)]
pub fn entry_share_open(
    packet_json: &str,
    authority_json: &str,
    requested_share_id_json: &str,
    key: &[u8],
) -> Result<String, JsError> {
    entry_share::open(
        &json(packet_json),
        &json(authority_json),
        &json(requested_share_id_json),
        key,
    )
    .map(|text| text.to_string())
    .map_err(core_error)
}

use palladin_crypto::account_recovery;

#[wasm_bindgen(js_name = openAccountRecoveryChallenge)]
pub fn open_account_recovery_challenge(
    version: u8,
    challenge: &str,
    user_id: &str,
    private_key: &SecretKeyHandle,
) -> Result<Vec<u8>, JsError> {
    let private_key = Zeroizing::new(recipient_key(private_key)?);
    let private_key = private_key.as_slice();
    let opened = if version == 1 {
        account_recovery::open_v1(challenge, user_id, private_key)
    } else {
        account_recovery::open_v2(challenge, user_id, private_key)
    };
    opened
        .map(|proof| proof.to_vec())
        .map_err(|error| crate::error("AccountRecoveryChallengeError", error.code()))
}

use palladin_crypto::vault_object;

#[wasm_bindgen(js_name = canonicalVaultJson)]
pub fn canonical_vault_json(value_json: &str) -> Result<String, JsError> {
    vault_object::canonical_json(&json(value_json)).map_err(core_error)
}

#[wasm_bindgen(js_name = vaultSignatureInput)]
pub fn vault_signature_input(
    domain_prefix_json: &str,
    unsigned_object_json: &str,
) -> Result<Vec<u8>, JsError> {
    vault_object::signature_input(&json(domain_prefix_json), &json(unsigned_object_json))
        .map_err(core_error)
}

#[wasm_bindgen(js_name = vaultSigningKeyContinuityTranscript)]
pub fn vault_signing_key_continuity_transcript(
    scope_json: &str,
    previous_json: &str,
    next_json: &str,
) -> Result<Vec<u8>, JsError> {
    vault_object::continuity_transcript(&json(scope_json), &json(previous_json), &json(next_json))
        .map_err(core_error)
}

/// The hybrid approver signing key derived from the 32-byte approver signing secret.
#[wasm_bindgen(js_name = deriveApproverHybridSigningKey)]
pub fn derive_approver_hybrid_signing_key(
    root: &SecretKeyHandle,
    organization_id_json: &str,
    key_version_json: &str,
) -> Result<SecretKeyHandle, JsError> {
    let key = vault_object::derive_approver_hybrid_signing_key(
        root.bytes(&[KeyKind::SigningPrivateKey])?,
        &json(organization_id_json),
        &json(key_version_json),
    )
    .map_err(core_error)?;
    SecretKeyHandle::wrap(KeyKind::SigningPrivateKey, key)
}

#[wasm_bindgen(js_name = sharedUnlockIdentityProofContext)]
pub fn shared_unlock_identity_proof_context(context_json: &str) -> bool {
    shared_unlock::validate_identity_proof_context(&json(context_json)).is_ok()
}

#[wasm_bindgen(js_name = sharedUnlockIdentityProof)]
pub fn shared_unlock_identity_proof(
    context_json: &str,
    recipient_public_key_json: &str,
    purpose_json: &str,
) -> Option<Vec<u8>> {
    shared_unlock::identity_proof(
        &json(context_json),
        &json(recipient_public_key_json),
        &json(purpose_json),
    )
    .ok()
}

use palladin_crypto::browser_session;

fn allowed_urls(allow_json: &str) -> Vec<String> {
    serde_json::from_str(allow_json).unwrap_or_default()
}

#[wasm_bindgen(js_name = browserSessionValidateEnvelope)]
pub fn browser_session_validate_envelope(
    envelope_json: &str,
    allow_json: &str,
) -> Result<(), JsError> {
    browser_session::validate_envelope(&json(envelope_json), &allowed_urls(allow_json))
        .map(drop)
        .map_err(core_error)
}

#[wasm_bindgen(js_name = browserSessionSeal)]
pub fn browser_session_seal(
    plaintext: &[u8],
    master_key: &SecretKeyHandle,
    context_json: &str,
    allow_json: &str,
) -> Result<Vec<u8>, JsError> {
    browser_session::seal(
        plaintext,
        master_key.bytes(&[KeyKind::MasterKey])?,
        &json(context_json),
        &allowed_urls(allow_json),
    )
    .map_err(core_error)
}

#[wasm_bindgen(js_name = browserSessionOpen)]
pub fn browser_session_open(
    envelope_json: &str,
    master_key: &SecretKeyHandle,
    allow_json: &str,
    now_json: &str,
) -> Result<Vec<u8>, JsError> {
    browser_session::open(
        &json(envelope_json),
        master_key.bytes(&[KeyKind::MasterKey])?,
        &allowed_urls(allow_json),
        &json(now_json),
    )
    .map(|plaintext| plaintext.to_vec())
    .map_err(core_error)
}

#[wasm_bindgen(js_name = entryShareFields)]
#[must_use]
pub fn entry_share_fields(secret_json: &str) -> String {
    entry_share::share_fields(&json(secret_json)).to_string()
}

#[wasm_bindgen(js_name = passkeyFromEntryShare)]
pub fn passkey_from_entry_share(snapshot_json: &str) -> Result<String, JsError> {
    entry_share::passkey_from_share(&json(snapshot_json))
        .map(|value| value.to_string())
        .map_err(core_error)
}

#[wasm_bindgen(js_name = createEntryShareSnapshot)]
pub fn create_entry_share_snapshot(secret_json: &str) -> Result<String, JsError> {
    entry_share::create_snapshot(&json(secret_json))
        .map(|value| value.to_string())
        .map_err(core_error)
}
