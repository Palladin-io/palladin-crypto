//! Account Secret transfers between devices: device pairing v2, QR sign-in v1 and the account
//! recovery challenge. Session identifiers and challenges are base64url text as on the wire.

use flutter_rust_bridge::frb;
use palladin_crypto::account_recovery;
use palladin_crypto::canonical_aad::JsError;
use palladin_crypto::device_pairing::{self, PairingSession};
use palladin_crypto::qr_sign_in::{self, QrSignInMaterial, QrSignInSession};
use palladin_crypto_primitives::xwing;
use zeroize::Zeroizing;

use super::error::{CryptoResult, PalladinCryptoException};

fn core_error(error_value: JsError) -> PalladinCryptoException {
    PalladinCryptoException::new(error_value.kind, error_value.message)
}

/// `(kemCiphertext, ciphertext)` as base64url.
pub struct TransferEnvelope {
    pub kem_ciphertext: String,
    pub ciphertext: String,
}

fn randomness(
    bytes: Option<Vec<u8>>,
) -> CryptoResult<Option<Zeroizing<[u8; xwing::ENCAPSULATION_RANDOMNESS_BYTES]>>> {
    bytes
        .map(|bytes| {
            let bytes = Zeroizing::new(bytes);
            <[u8; xwing::ENCAPSULATION_RANDOMNESS_BYTES]>::try_from(bytes.as_slice())
                .map(Zeroizing::new)
                .map_err(|_| {
                    PalladinCryptoException::new(
                        "RangeError",
                        "Invalid X-Wing encapsulation randomness length",
                    )
                })
        })
        .transpose()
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

/// Seals the Account Secret; `encapsulation_randomness` (64 bytes) only reproduces vectors.
#[frb(sync)]
pub fn pairing_seal(
    account_id: String,
    transfer_id: String,
    challenge: String,
    recipient_public_key: Vec<u8>,
    account_secret: Vec<u8>,
    encapsulation_randomness: Option<Vec<u8>>,
) -> CryptoResult<TransferEnvelope> {
    let account_secret = Zeroizing::new(account_secret);
    let randomness = randomness(encapsulation_randomness)?;
    let session = PairingSession {
        account_id: &account_id,
        transfer_id: &transfer_id,
        challenge: &challenge,
    };
    device_pairing::seal_account_secret(
        &session,
        &recipient_public_key,
        &account_secret,
        randomness.as_deref(),
    )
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
    member_private_key: Option<Vec<u8>>,
    member_key_version: f64,
    member_key_suite_id: Option<String>,
    account_secret: Option<Vec<u8>>,
) -> CryptoResult<TransferEnvelope> {
    let member_private_key = member_private_key.map(Zeroizing::new);
    let account_secret = account_secret.map(Zeroizing::new);
    let session = QrSignInSession {
        account_id: &account_id,
        sign_in_id: &sign_in_id,
        challenge: &challenge,
        recipient_public_key_digest: &recipient_public_key_digest,
    };
    let material = QrSignInMaterial {
        member_private_key: member_private_key.as_deref().map(Vec::as_slice),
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

#[frb(sync)]
pub fn qr_sign_in_open(
    account_id: String,
    sign_in_id: String,
    challenge: String,
    seed: Vec<u8>,
    kem_ciphertext: String,
    ciphertext: String,
) -> CryptoResult<Vec<u8>> {
    let seed = Zeroizing::new(seed);
    let session = QrSignInSession {
        account_id: &account_id,
        sign_in_id: &sign_in_id,
        challenge: &challenge,
        recipient_public_key_digest: "",
    };
    qr_sign_in::open(&session, &seed, &kem_ciphertext, &ciphertext)
        .map(|plaintext| plaintext.to_vec())
        .map_err(core_error)
}

/// Opens a one-time recovery challenge (version 1 sealed box, version 2 X-Wing) and returns
/// the proof.
#[frb(sync)]
pub fn open_account_recovery_challenge(
    version: u8,
    challenge: String,
    user_id: String,
    private_key: Vec<u8>,
) -> CryptoResult<Vec<u8>> {
    let private_key = Zeroizing::new(private_key);
    let opened = if version == 1 {
        account_recovery::open_v1(&challenge, &user_id, &private_key)
    } else {
        account_recovery::open_v2(&challenge, &user_id, &private_key)
    };
    opened.map(|proof| proof.to_vec()).map_err(|error_value| {
        PalladinCryptoException::new("AccountRecoveryChallengeError", error_value.code())
    })
}
