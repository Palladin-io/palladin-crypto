//! Account Secret transfers between devices: device pairing v2, QR sign-in v1 and the account
//! recovery challenge. Session identifiers and challenges are base64url text as on the wire.

use flutter_rust_bridge::frb;
use palladin_crypto::account_recovery;
use palladin_crypto::canonical_aad::JsError;
use palladin_crypto::device_pairing::{self, PairingSession};
use palladin_crypto::qr_sign_in::{self, QrSignInMaterial, QrSignInSession};
use zeroize::Zeroizing;

use super::error::{CryptoResult, PalladinCryptoException};
use super::handle::SecretKeyHandle;

pub(crate) fn core_error(error_value: JsError) -> PalladinCryptoException {
    PalladinCryptoException::new(error_value.kind, error_value.message)
}

/// `(kemCiphertext, ciphertext)` as base64url.
pub struct TransferEnvelope {
    pub kem_ciphertext: String,
    pub ciphertext: String,
}

/// `PLDNID3DO` offer bytes; `transfer_id` and `challenge` are base64url.
#[frb(sync)]
pub fn pairing_offer(
    account_id: String,
    transfer_id: String,
    challenge: String,
    recipient_public_key: Vec<u8>,
) -> CryptoResult<Vec<u8>> {
    let session = PairingSession {
        account_id: &account_id,
        transfer_id: &transfer_id,
        challenge: &challenge,
    };
    device_pairing::encode_offer(&session, &recipient_public_key).map_err(core_error)
}

/// Short authentication string (`xxxxx-xxxxx`) over offer bytes.
#[frb(sync)]
pub fn pairing_sas(offer: Vec<u8>) -> String {
    device_pairing::short_authentication_string(&offer)
}

/// Seals the Account Secret with fresh encapsulation randomness.
#[frb(sync)]
pub fn pairing_seal(
    account_id: String,
    transfer_id: String,
    challenge: String,
    recipient_public_key: Vec<u8>,
    account_secret: Vec<u8>,
) -> CryptoResult<TransferEnvelope> {
    let account_secret = Zeroizing::new(account_secret);
    let session = PairingSession {
        account_id: &account_id,
        transfer_id: &transfer_id,
        challenge: &challenge,
    };
    device_pairing::seal_account_secret(&session, &recipient_public_key, &account_secret)
        .map(|(kem_ciphertext, ciphertext)| TransferEnvelope {
            kem_ciphertext,
            ciphertext,
        })
        .map_err(core_error)
}

#[frb(sync)]
pub fn pairing_open(
    account_id: String,
    transfer_id: String,
    challenge: String,
    seed: Vec<u8>,
    kem_ciphertext: String,
    ciphertext: String,
) -> CryptoResult<Vec<u8>> {
    let seed = Zeroizing::new(seed);
    let session = PairingSession {
        account_id: &account_id,
        transfer_id: &transfer_id,
        challenge: &challenge,
    };
    device_pairing::open_envelope(&session, &seed, &kem_ciphertext, &ciphertext)
        .map(|secret| secret.to_vec())
        .map_err(core_error)
}

/// QR sign-in v1 offer bytes over the scanned session (base64url fields).
#[frb(sync)]
pub fn qr_sign_in_offer(
    account_id: String,
    sign_in_id: String,
    challenge: String,
    recipient_public_key_digest: String,
) -> CryptoResult<Vec<u8>> {
    let session = QrSignInSession {
        account_id: &account_id,
        sign_in_id: &sign_in_id,
        challenge: &challenge,
        recipient_public_key_digest: &recipient_public_key_digest,
    };
    qr_sign_in::encode_offer(&session).map_err(core_error)
}

/// Seals sign-in material after the served challenge and recipient key match the scan.
#[frb(sync)]
#[allow(clippy::too_many_arguments)]
pub fn qr_sign_in_seal(
    account_id: String,
    sign_in_id: String,
    challenge: String,
    recipient_public_key_digest: String,
    served_challenge: String,
    recipient_public_key: Option<Vec<u8>>,
    member_private_key: &SecretKeyHandle,
    member_key_version: f64,
    member_key_suite_id: Option<String>,
    account_secret: Option<Vec<u8>>,
) -> CryptoResult<TransferEnvelope> {
    let member_private_key = member_private_key.recipient_bytes()?;
    let account_secret = account_secret.map(Zeroizing::new);
    let session = QrSignInSession {
        account_id: &account_id,
        sign_in_id: &sign_in_id,
        challenge: &challenge,
        recipient_public_key_digest: &recipient_public_key_digest,
    };
    let material = QrSignInMaterial {
        member_private_key: Some(&member_private_key),
        member_key_version,
        member_key_suite_id: member_key_suite_id.as_deref(),
        account_secret: account_secret.as_deref().map(Vec::as_slice),
    };
    qr_sign_in::seal(
        &session,
        &served_challenge,
        recipient_public_key.as_deref(),
        &material,
    )
    .map(|(kem_ciphertext, ciphertext)| TransferEnvelope {
        kem_ciphertext,
        ciphertext,
    })
    .map_err(core_error)
}

/// Opens a one-time recovery challenge (version 1 sealed box, version 2 X-Wing) and returns
/// the proof.
#[frb(sync)]
pub fn open_account_recovery_challenge(
    version: u8,
    challenge: String,
    user_id: String,
    private_key: &SecretKeyHandle,
) -> CryptoResult<Vec<u8>> {
    let private_key = private_key.recipient_bytes()?;
    let opened = if version == 1 {
        account_recovery::open_v1(&challenge, &user_id, &private_key)
    } else {
        account_recovery::open_v2(&challenge, &user_id, &private_key)
    };
    opened.map(|proof| proof.to_vec()).map_err(|error_value| {
        PalladinCryptoException::new("AccountRecoveryChallengeError", error_value.code())
    })
}

/// A fresh one-time X-Wing transfer key pair (device pairing recipient). The seed is a
/// single-use transfer secret, kept as bytes by design (see README, byte exceptions).
#[frb(sync)]
pub fn generate_transfer_key_pair() -> CryptoResult<super::primitives::KeyPairBytes> {
    let seed = Zeroizing::new(
        palladin_crypto_primitives::rng::array::<32>()
            .map_err(|_| PalladinCryptoException::new("Error", "randomness unavailable"))?,
    );
    let pair = palladin_crypto_primitives::xwing::XWingKeyPair::from_seed(seed.as_slice())
        .map_err(super::primitives::primitive_error)?;
    Ok(super::primitives::KeyPairBytes {
        public_key: pair.public_key().to_vec(),
        private_key: seed.to_vec(),
    })
}

/// A scanned QR sign-in code: each field is canonical base64url of its exact length.
pub struct ScannedQrSignIn {
    pub sign_in_id: String,
    pub challenge: String,
    pub recipient_public_key_digest: String,
}

/// Parses a QR sign-in code; device-pairing codes and malformed payloads fail closed.
#[frb(sync)]
pub fn qr_sign_in_parse_qr(payload: String) -> CryptoResult<ScannedQrSignIn> {
    qr_sign_in::parse_qr(&payload)
        .map(|scanned| ScannedQrSignIn {
            sign_in_id: scanned.sign_in_id,
            challenge: scanned.challenge,
            recipient_public_key_digest: scanned.recipient_public_key_digest,
        })
        .map_err(core_error)
}

/// Canonical base64url SHA-256 of a one-time QR sign-in recipient public key.
#[frb(sync)]
pub fn qr_sign_in_recipient_key_digest(recipient_public_key: Vec<u8>) -> CryptoResult<String> {
    qr_sign_in::recipient_key_digest(&recipient_public_key).map_err(core_error)
}

/// A scanned device-pairing code: `recipient-shows-qr` carries the recipient key digest,
/// `sender-shows-qr` the challenge; the transfer id is base64url of its 16 bytes.
pub struct ScannedPairingQr {
    pub flow: String,
    pub transfer_id: String,
    pub value: String,
}

#[frb(sync)]
pub fn pairing_parse_qr(payload: String) -> CryptoResult<ScannedPairingQr> {
    device_pairing::parse_qr(&payload)
        .map(|(flow, transfer_id, value)| ScannedPairingQr {
            flow: flow.name().to_owned(),
            transfer_id,
            value,
        })
        .map_err(core_error)
}

#[frb(sync)]
pub fn pairing_encode_qr(flow: String, transfer_id: String, value: String) -> CryptoResult<String> {
    let flow = device_pairing::QrFlow::from_name(&flow)
        .ok_or_else(|| PalladinCryptoException::new("PairingError", "malformed-qr"))?;
    device_pairing::encode_qr(flow, &transfer_id, &value).map_err(core_error)
}

/// Canonical base64url SHA-256 of a pairing recipient public key, as carried in its QR code.
#[frb(sync)]
pub fn pairing_recipient_key_digest(recipient_public_key: Vec<u8>) -> CryptoResult<String> {
    device_pairing::recipient_key_digest(&recipient_public_key).map_err(core_error)
}

/// The digest scanned from the recipient's QR must name the key the backend relays.
#[frb(sync)]
pub fn pairing_assert_scanned_recipient(
    scanned_digest: String,
    recipient_public_key: Vec<u8>,
) -> CryptoResult<()> {
    device_pairing::assert_scanned_recipient(&scanned_digest, &recipient_public_key)
        .map_err(core_error)
}
