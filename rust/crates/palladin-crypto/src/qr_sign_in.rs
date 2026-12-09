//! Passwordless QR sign-in v1: the signed-in device seals the Member private key seed, its key
//! version and suite, and the Account Secret to the browser's X-Wing key, bound by a transcript
//! over the account, sign-in, challenge and recipient key digest.

use palladin_crypto_primitives::{aead, hash, kdf, xwing};
use zeroize::Zeroizing;

use crate::account_kdf::{ACCOUNT_SECRET_BYTES, canonical_uuid_bytes};
use crate::canonical_aad::JsError;
use crate::encoding::{from_base64_url, to_base64_url};

const VERSION: [u8; 2] = 1_u16.to_be_bytes();
const OFFER_MAGIC: &[u8] = b"PLDNQS1O";
const TRANSCRIPT_MAGIC: &[u8] = b"PLDNQS1T";
const AAD_MAGIC: &[u8] = b"PLDNQS1A";
const KEK_INFO: &[u8] = b"palladin:qr-sign-in:v1:sign-in-material";
const ENVELOPE_SUITE: &[u8] = b"palladin-qr-sign-in-xwing-v1";
const ALLOWED_MEMBER_KEY_SUITES: [&str; 1] = ["palladin-xwing-v1"];
const SIGN_IN_ID_BYTES: usize = 16;
const CHALLENGE_BYTES: usize = 32;
const DIGEST_BYTES: usize = 32;
const MAXIMUM_SUITE_BYTES: usize = 64;
const SUITE_LENGTH_OFFSET: usize = xwing::SEED_BYTES + 4;
const FIXED_PLAINTEXT_BYTES: usize = SUITE_LENGTH_OFFSET + 1 + ACCOUNT_SECRET_BYTES;
const MINIMUM_CIPHERTEXT_BYTES: usize = FIXED_PLAINTEXT_BYTES + 1 + 16;
const MAXIMUM_CIPHERTEXT_BYTES: usize = FIXED_PLAINTEXT_BYTES + MAXIMUM_SUITE_BYTES + 16;

/// `{ accountId, signInId, challenge, recipientPublicKeyDigest }` as the parties hold it.
#[derive(Debug)]
pub struct QrSignInSession<'a> {
    pub account_id: &'a str,
    pub sign_in_id: &'a str,
    pub challenge: &'a str,
    pub recipient_public_key_digest: &'a str,
}

/// The sign-in material; `member_key_version` keeps the caller's JavaScript number.
#[derive(Debug)]
pub struct QrSignInMaterial<'a> {
    pub member_private_key: Option<&'a [u8]>,
    pub member_key_version: f64,
    pub member_key_suite_id: Option<&'a str>,
    pub account_secret: Option<&'a [u8]>,
}

fn qr(code: &str) -> JsError {
    JsError {
        kind: "QrSignInError",
        message: code.to_owned(),
    }
}

fn exact(value: &str, length: usize, code: &str) -> Result<Vec<u8>, JsError> {
    from_base64_url(value, Some(length))
        .ok()
        .filter(|bytes| bytes.len() == length)
        .ok_or_else(|| qr(code))
}

struct SessionBytes {
    account_id: [u8; 16],
    sign_in_id: Vec<u8>,
    challenge: Vec<u8>,
    recipient_digest: Vec<u8>,
}

fn session_bytes(session: &QrSignInSession<'_>) -> Result<SessionBytes, JsError> {
    let account_id = canonical_uuid_bytes(session.account_id).map_err(|_| JsError {
        kind: "Error",
        message: "UUID must be canonical lowercase RFC 4122 text".into(),
    })?;
    Ok(SessionBytes {
        account_id,
        sign_in_id: exact(session.sign_in_id, SIGN_IN_ID_BYTES, "malformed-qr")?,
        challenge: exact(session.challenge, CHALLENGE_BYTES, "malformed-qr")?,
        recipient_digest: exact(
            session.recipient_public_key_digest,
            DIGEST_BYTES,
            "malformed-qr",
        )?,
    })
}

fn transcript_hash(
    session: &QrSignInSession<'_>,
    kem_ciphertext: &[u8],
) -> Result<[u8; 32], JsError> {
    let bytes = session_bytes(session)?;
    let suite_length = u16::try_from(ENVELOPE_SUITE.len())
        .unwrap_or(u16::MAX)
        .to_be_bytes();
    let input = [
        TRANSCRIPT_MAGIC,
        &VERSION,
        &suite_length,
        ENVELOPE_SUITE,
        &bytes.account_id,
        &bytes.sign_in_id,
        &bytes.challenge,
        &bytes.recipient_digest,
        &hash::sha256(kem_ciphertext),
    ]
    .concat();
    Ok(hash::sha256(&input))
}

pub fn encode_offer(session: &QrSignInSession<'_>) -> Result<Vec<u8>, JsError> {
    let bytes = session_bytes(session)?;
    Ok([
        OFFER_MAGIC,
        &VERSION,
        &bytes.account_id,
        &bytes.sign_in_id,
        &bytes.challenge,
        &bytes.recipient_digest,
    ]
    .concat())
}

fn is_printable_ascii(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
}

fn encode_material(material: &QrSignInMaterial<'_>) -> Result<Zeroizing<Vec<u8>>, JsError> {
    let version = material.member_key_version;
    let (Some(private_key), Some(secret), Some(suite)) = (
        material.member_private_key,
        material.account_secret,
        material.member_key_suite_id,
    ) else {
        return Err(qr("malformed-material"));
    };
    if private_key.len() != xwing::SEED_BYTES
        || secret.len() != ACCOUNT_SECRET_BYTES
        || version.fract() != 0.0
        || !(1.0..=f64::from(u32::MAX)).contains(&version)
        || suite.encode_utf16().count() > MAXIMUM_SUITE_BYTES
        || !is_printable_ascii(suite)
    {
        return Err(qr("malformed-material"));
    }
    if !ALLOWED_MEMBER_KEY_SUITES.contains(&suite) {
        return Err(qr("unsupported-member-key-suite"));
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let version = (version as u32).to_be_bytes();
    let suite_length = [u8::try_from(suite.len()).unwrap_or(u8::MAX)];
    Ok(Zeroizing::new(
        [
            private_key,
            &version,
            &suite_length,
            suite.as_bytes(),
            secret,
        ]
        .concat(),
    ))
}

/// Validates decrypted material; returns the plaintext (`seed || u32 version || u8 n || suite || secret`).
fn validate_material(plaintext: &[u8]) -> Result<(), JsError> {
    let suite_length = usize::from(*plaintext.get(SUITE_LENGTH_OFFSET).unwrap_or(&0));
    if !(1..=MAXIMUM_SUITE_BYTES).contains(&suite_length)
        || plaintext.len() != FIXED_PLAINTEXT_BYTES + suite_length
    {
        return Err(qr("malformed-material"));
    }
    let version = u32::from_be_bytes(
        plaintext[xwing::SEED_BYTES..SUITE_LENGTH_OFFSET]
            .try_into()
            .unwrap_or_default(),
    );
    let suite = &plaintext[SUITE_LENGTH_OFFSET + 1..SUITE_LENGTH_OFFSET + 1 + suite_length];
    let suite_text = std::str::from_utf8(suite).unwrap_or_default();
    if version == 0 || !is_printable_ascii(suite_text) {
        return Err(qr("malformed-material"));
    }
    if !ALLOWED_MEMBER_KEY_SUITES.contains(&suite_text) {
        return Err(qr("unsupported-member-key-suite"));
    }
    Ok(())
}

fn key_encryption_key(shared: &[u8], transcript: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, JsError> {
    kdf::hkdf_sha256(shared, transcript, KEK_INFO, 32).map_err(|_| qr("aead-failure"))
}

/// `sealQrSignInEnvelope` after the SAS confirmation: checks the served challenge and recipient
/// key against the scanned QR, then seals the material. Returns `(kemCiphertext, ciphertext)`.
pub fn seal(
    session: &QrSignInSession<'_>,
    served_challenge: &str,
    recipient_public_key: Option<&[u8]>,
    material: &QrSignInMaterial<'_>,
) -> Result<(String, String), JsError> {
    seal_inner(
        session,
        served_challenge,
        recipient_public_key,
        material,
        None,
    )
}

/// `seal` with explicit X-Wing encapsulation randomness, only to reproduce protocol vectors.
#[cfg(feature = "test-vectors")]
pub fn seal_with_randomness(
    session: &QrSignInSession<'_>,
    served_challenge: &str,
    recipient_public_key: Option<&[u8]>,
    material: &QrSignInMaterial<'_>,
    randomness: &[u8; xwing::ENCAPSULATION_RANDOMNESS_BYTES],
) -> Result<(String, String), JsError> {
    seal_inner(
        session,
        served_challenge,
        recipient_public_key,
        material,
        Some(crate::Fixed(randomness)),
    )
}

fn seal_inner(
    session: &QrSignInSession<'_>,
    served_challenge: &str,
    recipient_public_key: Option<&[u8]>,
    material: &QrSignInMaterial<'_>,
    randomness: Option<crate::Fixed<'_, { xwing::ENCAPSULATION_RANDOMNESS_BYTES }>>,
) -> Result<(String, String), JsError> {
    let scanned = session_bytes(session)?;
    let served = exact(served_challenge, CHALLENGE_BYTES, "challenge-mismatch")?;
    if served != scanned.challenge {
        return Err(qr("challenge-mismatch"));
    }
    let recipient_public_key = recipient_public_key
        .filter(|key| {
            key.len() == xwing::PUBLIC_KEY_BYTES
                && hash::sha256(key).as_slice() == scanned.recipient_digest.as_slice()
        })
        .ok_or_else(|| qr("recipient-key-digest-mismatch"))?;
    let plaintext = encode_material(material)?;
    let (kem_ciphertext, shared) = crate::xwing::encapsulate(recipient_public_key, randomness)
        .map_err(|_| JsError {
            kind: "Error",
            message: "cryptographic key is invalid".into(),
        })?;
    let transcript = transcript_hash(session, &kem_ciphertext)?;
    let kek = key_encryption_key(shared.as_slice(), &transcript)?;
    let ciphertext = aead::xchacha20poly1305_seal(
        &kek,
        &[0; 24],
        &plaintext,
        &[AAD_MAGIC, transcript.as_slice()].concat(),
    )
    .map_err(|_| qr("aead-failure"))?;
    Ok((to_base64_url(&kem_ciphertext), to_base64_url(&ciphertext)))
}

/// Opens an approved claim with the browser's X-Wing seed; returns the validated plaintext.
pub fn open(
    session_without_digest: &QrSignInSession<'_>,
    seed: &[u8],
    kem_ciphertext: &str,
    ciphertext: &str,
) -> Result<Zeroizing<Vec<u8>>, JsError> {
    let kem_ciphertext = exact(
        kem_ciphertext,
        xwing::CIPHERTEXT_BYTES,
        "malformed-envelope",
    )?;
    let ciphertext = from_base64_url(ciphertext, Some(MAXIMUM_CIPHERTEXT_BYTES))
        .ok()
        .filter(|bytes| bytes.len() >= MINIMUM_CIPHERTEXT_BYTES)
        .ok_or_else(|| qr("malformed-envelope"))?;
    let pair = xwing::XWingKeyPair::from_seed(seed).map_err(|_| qr("aead-failure"))?;
    let digest = to_base64_url(&hash::sha256(pair.public_key()));
    let session = QrSignInSession {
        recipient_public_key_digest: &digest,
        ..*session_without_digest
    };
    let transcript = transcript_hash(&session, &kem_ciphertext)?;
    let plaintext = (|| {
        let shared = pair.decapsulate(&kem_ciphertext).ok()?;
        let kek = key_encryption_key(shared.as_slice(), &transcript).ok()?;
        aead::xchacha20poly1305_open(
            &kek,
            &[0; 24],
            &ciphertext,
            &[AAD_MAGIC, transcript.as_slice()].concat(),
        )
        .ok()
    })()
    .map(Zeroizing::new)
    .ok_or_else(|| qr("aead-failure"))?;
    validate_material(&plaintext)?;
    Ok(plaintext)
}

impl Clone for QrSignInSession<'_> {
    fn clone(&self) -> Self {
        *self
    }
}

impl Copy for QrSignInSession<'_> {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn material_round_trips_and_rejects_another_challenge() {
        let pair = xwing::XWingKeyPair::from_seed(&[8; 32]).unwrap();
        let digest = to_base64_url(&hash::sha256(pair.public_key()));
        let sign_in = to_base64_url(&[1; 16]);
        let challenge = to_base64_url(&[2; 32]);
        let session = QrSignInSession {
            account_id: "11111111-1111-4111-8111-111111111111",
            sign_in_id: &sign_in,
            challenge: &challenge,
            recipient_public_key_digest: &digest,
        };
        let material = QrSignInMaterial {
            member_private_key: Some(&[3; 32]),
            member_key_version: 4.0,
            member_key_suite_id: Some("palladin-xwing-v1"),
            account_secret: Some(&[5; 32]),
        };
        let (kem, ciphertext) =
            seal(&session, &challenge, Some(pair.public_key()), &material).unwrap();
        let opened = open(&session, &[8; 32], &kem, &ciphertext).unwrap();
        assert_eq!(&opened[..32], &[3; 32]);
        assert_eq!(&opened[opened.len() - 32..], &[5; 32]);
        let other = to_base64_url(&[9; 32]);
        assert_eq!(
            seal(&session, &other, Some(pair.public_key()), &material)
                .unwrap_err()
                .message,
            "challenge-mismatch"
        );
    }
}
