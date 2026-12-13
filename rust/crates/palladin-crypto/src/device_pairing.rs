//! Device pairing v2: transfers the 32-byte Account Secret to a new device over X-Wing,
//! bound to the account, the transfer, a challenge and the recipient key by a transcript
//! the user confirms with a short authentication string.

use palladin_crypto_primitives::{aead, hash, kdf, xwing};
use zeroize::Zeroizing;

use crate::account_kdf::{ACCOUNT_SECRET_BYTES, canonical_uuid_bytes, encode_crockford_bits};
use crate::canonical_aad::JsError;
use crate::encoding::{from_base64_url, to_base64_url};

const VERSION: [u8; 2] = 2_u16.to_be_bytes();
const OFFER_MAGIC: &[u8] = b"PLDNID3DO";
const TRANSCRIPT_MAGIC: &[u8] = b"PLDNID3DT";
const AAD_MAGIC: &[u8] = b"PLDNID3DA";
const KEK_INFO: &[u8] = b"palladin:identity:v3:device-pairing-account-secret";
const TRANSFER_ID_BYTES: usize = 16;
const CHALLENGE_BYTES: usize = 32;
const CIPHERTEXT_BYTES: usize = ACCOUNT_SECRET_BYTES + 16;

/// The session as both devices hold it; `recipient_public_key` is absent on the recipient.
#[derive(Debug)]
pub struct PairingSession<'a> {
    pub account_id: &'a str,
    pub transfer_id: &'a str,
    pub challenge: &'a str,
}

fn pairing(code: &str) -> JsError {
    JsError {
        kind: "PairingError",
        message: code.to_owned(),
    }
}

fn exact(value: &str, length: usize, code: &str) -> Result<Vec<u8>, JsError> {
    from_base64_url(value, Some(length))
        .ok()
        .filter(|bytes| bytes.len() == length)
        .ok_or_else(|| pairing(code))
}

struct SessionBytes {
    account_id: [u8; 16],
    transfer_id: Vec<u8>,
    challenge: Vec<u8>,
    recipient_digest: [u8; 32],
}

fn session_bytes(
    session: &PairingSession<'_>,
    recipient_public_key: &[u8],
) -> Result<SessionBytes, JsError> {
    if recipient_public_key.len() != xwing::PUBLIC_KEY_BYTES {
        return Err(pairing("recipient-key-digest-mismatch"));
    }
    let account_id = canonical_uuid_bytes(session.account_id).map_err(|_| JsError {
        kind: "Error",
        message: "UUID must be canonical lowercase RFC 4122 text".into(),
    })?;
    Ok(SessionBytes {
        account_id,
        transfer_id: exact(session.transfer_id, TRANSFER_ID_BYTES, "malformed-envelope")?,
        challenge: exact(session.challenge, CHALLENGE_BYTES, "malformed-envelope")?,
        recipient_digest: hash::sha256(recipient_public_key),
    })
}

fn transcript_hash(
    session: &PairingSession<'_>,
    recipient_public_key: &[u8],
    kem_ciphertext: &[u8],
) -> Result<[u8; 32], JsError> {
    let bytes = session_bytes(session, recipient_public_key)?;
    let mut input = Vec::with_capacity(160);
    input.extend_from_slice(TRANSCRIPT_MAGIC);
    input.extend_from_slice(&VERSION);
    input.extend_from_slice(&bytes.account_id);
    input.extend_from_slice(&bytes.transfer_id);
    input.extend_from_slice(&bytes.challenge);
    input.extend_from_slice(&bytes.recipient_digest);
    input.extend_from_slice(&hash::sha256(kem_ciphertext));
    Ok(hash::sha256(&input))
}

const QR_RECIPIENT_PREFIX: &str = "palladin-pair:v2:r:";
const QR_SENDER_PREFIX: &str = "palladin-pair:v2:s:";
const QR_MAXIMUM_LENGTH: usize = 128;
const DIGEST_BYTES: usize = 32;

/// Which device shows the pairing QR code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QrFlow {
    /// The QR carries the recipient public key digest.
    RecipientShowsQr,
    /// The QR carries the challenge.
    SenderShowsQr,
}

impl QrFlow {
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "recipient-shows-qr" => Some(Self::RecipientShowsQr),
            "sender-shows-qr" => Some(Self::SenderShowsQr),
            _ => None,
        }
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RecipientShowsQr => "recipient-shows-qr",
            Self::SenderShowsQr => "sender-shows-qr",
        }
    }

    const fn prefix(self) -> &'static str {
        match self {
            Self::RecipientShowsQr => QR_RECIPIENT_PREFIX,
            Self::SenderShowsQr => QR_SENDER_PREFIX,
        }
    }

    const fn value_bytes(self) -> usize {
        match self {
            Self::RecipientShowsQr => DIGEST_BYTES,
            Self::SenderShowsQr => CHALLENGE_BYTES,
        }
    }
}

/// `{flow}{transferId}.{digest or challenge}`.
pub fn encode_qr(flow: QrFlow, transfer_id: &str, value: &str) -> Result<String, JsError> {
    exact(transfer_id, TRANSFER_ID_BYTES, "malformed-qr")?;
    exact(value, flow.value_bytes(), "malformed-qr")?;
    Ok(format!("{}{transfer_id}.{value}", flow.prefix()))
}

/// The flow, transfer id and digest or challenge of a scanned pairing QR code.
pub fn parse_qr(payload: &str) -> Result<(QrFlow, String, String), JsError> {
    if payload.encode_utf16().count() > QR_MAXIMUM_LENGTH {
        return Err(pairing("malformed-qr"));
    }
    for flow in [QrFlow::RecipientShowsQr, QrFlow::SenderShowsQr] {
        let Some(body) = payload.strip_prefix(flow.prefix()) else {
            continue;
        };
        let parts: Vec<&str> = body.split('.').collect();
        let [transfer_id, value] = parts.as_slice() else {
            break;
        };
        exact(transfer_id, TRANSFER_ID_BYTES, "malformed-qr")?;
        exact(value, flow.value_bytes(), "malformed-qr")?;
        return Ok((flow, (*transfer_id).to_owned(), (*value).to_owned()));
    }
    Err(pairing("malformed-qr"))
}

/// Canonical base64url SHA-256 of a recipient public key, as carried in the recipient QR.
pub fn recipient_key_digest(recipient_public_key: &[u8]) -> Result<String, JsError> {
    if recipient_public_key.len() != xwing::PUBLIC_KEY_BYTES {
        return Err(pairing("recipient-key-digest-mismatch"));
    }
    Ok(to_base64_url(&hash::sha256(recipient_public_key)))
}

/// The digest scanned from the recipient's QR must name the key the backend relays.
pub fn assert_scanned_recipient(
    scanned_digest: &str,
    recipient_public_key: &[u8],
) -> Result<(), JsError> {
    let scanned = exact(
        scanned_digest,
        DIGEST_BYTES,
        "recipient-key-digest-mismatch",
    )?;
    if bool::from(subtle::ConstantTimeEq::ct_eq(
        scanned.as_slice(),
        hash::sha256(recipient_public_key).as_slice(),
    )) {
        Ok(())
    } else {
        Err(pairing("recipient-key-digest-mismatch"))
    }
}

/// `PLDNID3DO || u16 2 || accountId || transferId || challenge || SHA-256(recipient key)`.
pub fn encode_offer(
    session: &PairingSession<'_>,
    recipient_public_key: &[u8],
) -> Result<Vec<u8>, JsError> {
    let bytes = session_bytes(session, recipient_public_key)?;
    let mut offer = Vec::with_capacity(OFFER_MAGIC.len() + 2 + 16 + 16 + 32 + 32);
    offer.extend_from_slice(OFFER_MAGIC);
    offer.extend_from_slice(&VERSION);
    offer.extend_from_slice(&bytes.account_id);
    offer.extend_from_slice(&bytes.transfer_id);
    offer.extend_from_slice(&bytes.challenge);
    offer.extend_from_slice(&bytes.recipient_digest);
    Ok(offer)
}

/// Ten lower-case Crockford symbols (50 bits of SHA-256) as `xxxxx-xxxxx`.
#[must_use]
pub fn short_authentication_string(offer: &[u8]) -> String {
    let symbols = encode_crockford_bits(&hash::sha256(offer), 50).to_lowercase();
    format!("{}-{}", &symbols[..5], &symbols[5..])
}

fn key_encryption_key(shared: &[u8], transcript: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, JsError> {
    kdf::hkdf_sha256(shared, transcript, KEK_INFO, 32).map_err(|_| pairing("aead-failure"))
}

fn aad(transcript: &[u8; 32]) -> Vec<u8> {
    [AAD_MAGIC, transcript.as_slice()].concat()
}

/// Seals the Account Secret to the recipient key: `(kemCiphertext, ciphertext)` as base64url.
/// The caller has already confirmed the SAS and the scanned recipient key digest.
pub fn seal_account_secret(
    session: &PairingSession<'_>,
    recipient_public_key: &[u8],
    account_secret: &[u8],
) -> Result<(String, String), JsError> {
    seal_account_secret_inner(session, recipient_public_key, account_secret, None)
}

/// `seal_account_secret` with explicit encapsulation randomness, only to reproduce vectors.
#[cfg(feature = "test-vectors")]
pub fn seal_account_secret_with_randomness(
    session: &PairingSession<'_>,
    recipient_public_key: &[u8],
    account_secret: &[u8],
    randomness: &[u8; xwing::ENCAPSULATION_RANDOMNESS_BYTES],
) -> Result<(String, String), JsError> {
    seal_account_secret_inner(
        session,
        recipient_public_key,
        account_secret,
        Some(crate::Fixed(randomness)),
    )
}

fn seal_account_secret_inner(
    session: &PairingSession<'_>,
    recipient_public_key: &[u8],
    account_secret: &[u8],
    randomness: Option<crate::Fixed<'_, { xwing::ENCAPSULATION_RANDOMNESS_BYTES }>>,
) -> Result<(String, String), JsError> {
    if account_secret.len() != ACCOUNT_SECRET_BYTES {
        return Err(JsError {
            kind: "TypeError",
            message: "Invalid Account Secret length".into(),
        });
    }
    session_bytes(session, recipient_public_key)?;
    let (kem_ciphertext, shared) = crate::xwing::encapsulate(recipient_public_key, randomness)
        .map_err(|_| JsError {
            kind: "Error",
            message: "cryptographic key is invalid".into(),
        })?;
    let transcript = transcript_hash(session, recipient_public_key, &kem_ciphertext)?;
    let kek = key_encryption_key(shared.as_slice(), &transcript)?;
    let ciphertext =
        aead::xchacha20poly1305_seal(&kek, &[0; 24], account_secret, &aad(&transcript))
            .map_err(|_| pairing("aead-failure"))?;
    Ok((to_base64_url(&kem_ciphertext), to_base64_url(&ciphertext)))
}

/// Opens an envelope with the recipient's X-Wing seed; any failure is `aead-failure`.
pub fn open_envelope(
    session: &PairingSession<'_>,
    seed: &[u8],
    kem_ciphertext: &str,
    ciphertext: &str,
) -> Result<Zeroizing<Vec<u8>>, JsError> {
    if seed.len() != xwing::SEED_BYTES {
        return Err(pairing("aead-failure"));
    }
    let kem_ciphertext = exact(
        kem_ciphertext,
        xwing::CIPHERTEXT_BYTES,
        "malformed-envelope",
    )?;
    let ciphertext = exact(ciphertext, CIPHERTEXT_BYTES, "malformed-envelope")?;
    let pair = xwing::XWingKeyPair::from_seed(seed).map_err(|_| pairing("aead-failure"))?;
    let transcript = transcript_hash(session, pair.public_key(), &kem_ciphertext)?;
    let shared = pair
        .decapsulate(&kem_ciphertext)
        .map_err(|_| pairing("aead-failure"))?;
    let kek = key_encryption_key(shared.as_slice(), &transcript)?;
    aead::xchacha20poly1305_open(&kek, &[0; 24], &ciphertext, &aad(&transcript))
        .map(Zeroizing::new)
        .map_err(|_| pairing("aead-failure"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_secret_opens_only_for_the_same_session() {
        let pair = xwing::XWingKeyPair::from_seed(&[4; 32]).unwrap();
        let session = PairingSession {
            account_id: "11111111-1111-4111-8111-111111111111",
            transfer_id: &to_base64_url(&[1; 16]),
            challenge: &to_base64_url(&[2; 32]),
        };
        let (kem, ciphertext) = seal_account_secret(&session, pair.public_key(), &[9; 32]).unwrap();
        assert_eq!(
            open_envelope(&session, &[4; 32], &kem, &ciphertext)
                .unwrap()
                .as_slice(),
            &[9; 32]
        );
        let other = PairingSession {
            challenge: &to_base64_url(&[3; 32]),
            ..session
        };
        assert_eq!(
            open_envelope(&other, &[4; 32], &kem, &ciphertext)
                .unwrap_err()
                .message,
            "aead-failure"
        );
        let sas = short_authentication_string(&encode_offer(&session, pair.public_key()).unwrap());
        assert_eq!(sas.len(), 11);
    }

    #[test]
    fn qr_payloads_and_the_scanned_digest_bind_the_recipient_key() {
        let pair = xwing::XWingKeyPair::from_seed(&[4; 32]).unwrap();
        let other = xwing::XWingKeyPair::from_seed(&[5; 32]).unwrap();
        let transfer = to_base64_url(&[1; 16]);
        let digest = recipient_key_digest(pair.public_key()).unwrap();
        let qr = encode_qr(QrFlow::RecipientShowsQr, &transfer, &digest).unwrap();
        assert_eq!(
            parse_qr(&qr).unwrap(),
            (QrFlow::RecipientShowsQr, transfer.clone(), digest.clone())
        );
        let challenge = to_base64_url(&[2; 32]);
        let sender = encode_qr(QrFlow::SenderShowsQr, &transfer, &challenge).unwrap();
        assert_eq!(parse_qr(&sender).unwrap().0, QrFlow::SenderShowsQr);
        assert_eq!(
            parse_qr("palladin-qr-sign-in:v1:a.b.c")
                .unwrap_err()
                .message,
            "malformed-qr"
        );
        assert!(assert_scanned_recipient(&digest, pair.public_key()).is_ok());
        assert_eq!(
            assert_scanned_recipient(&digest, other.public_key())
                .unwrap_err()
                .message,
            "recipient-key-digest-mismatch"
        );
    }
}
