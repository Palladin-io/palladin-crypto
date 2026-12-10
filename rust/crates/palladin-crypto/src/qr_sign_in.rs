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

const QR_PREFIX: &str = "palladin-qr-sign-in:v1:";
const QR_MAXIMUM_LENGTH: usize = 160;

/// The fields of a scanned QR code; each decodes to its exact length.
#[derive(Debug, PartialEq, Eq)]
pub struct ScannedQr {
    pub sign_in_id: String,
    pub challenge: String,
    pub recipient_public_key_digest: String,
}

/// Canonical base64url SHA-256 of a one-time recipient public key, as carried in the QR code.
pub fn recipient_key_digest(recipient_public_key: &[u8]) -> Result<String, JsError> {
    if recipient_public_key.len() != xwing::PUBLIC_KEY_BYTES {
        return Err(qr("recipient-key-digest-mismatch"));
    }
    Ok(to_base64_url(&hash::sha256(recipient_public_key)))
}

/// The browser's QR payload; the key digest comes from its own one-time public key.
pub fn encode_qr(
    sign_in_id: &str,
    challenge: &str,
    recipient_public_key: &[u8],
) -> Result<String, JsError> {
    let digest = recipient_key_digest(recipient_public_key)?;
    exact(sign_in_id, SIGN_IN_ID_BYTES, "malformed-qr")?;
    exact(challenge, CHALLENGE_BYTES, "malformed-qr")?;
    Ok(format!("{QR_PREFIX}{sign_in_id}.{challenge}.{digest}"))
}

/// Parses a scanned QR code; device-pairing codes and any malformed payload fail closed.
pub fn parse_qr(payload: &str) -> Result<ScannedQr, JsError> {
    let body = (payload.encode_utf16().count() <= QR_MAXIMUM_LENGTH)
        .then(|| payload.strip_prefix(QR_PREFIX))
        .flatten()
        .ok_or_else(|| qr("malformed-qr"))?;
    let parts: Vec<&str> = body.split('.').collect();
    let [sign_in_id, challenge, digest] = parts.as_slice() else {
        return Err(qr("malformed-qr"));
    };
    exact(sign_in_id, SIGN_IN_ID_BYTES, "malformed-qr")?;
    exact(challenge, CHALLENGE_BYTES, "malformed-qr")?;
    exact(digest, DIGEST_BYTES, "malformed-qr")?;
    Ok(ScannedQr {
        sign_in_id: (*sign_in_id).to_owned(),
        challenge: (*challenge).to_owned(),
        recipient_public_key_digest: (*digest).to_owned(),
    })
}

/// The account's current Member key from authenticated account state, never from the claim.
#[derive(Debug, Clone, Copy)]
pub struct AccountMemberKey<'a> {
    pub public_key: &'a [u8],
    pub key_version: f64,
    pub suite_id: &'a str,
}

/// `assertQrSignInMemberKey`: the opened seed, version and suite must be the account's current
/// Member key.
pub fn assert_member_key(
    seed: &[u8],
    key_version: f64,
    suite_id: &str,
    account: &AccountMemberKey<'_>,
) -> Result<(), JsError> {
    #[allow(clippy::float_cmp)]
    let matches = account.public_key.len() == xwing::PUBLIC_KEY_BYTES
        && key_version == account.key_version
        && suite_id == account.suite_id
        && ALLOWED_MEMBER_KEY_SUITES.contains(&account.suite_id)
        && xwing::XWingKeyPair::from_seed(seed).is_ok_and(|pair| {
            bool::from(subtle::ConstantTimeEq::ct_eq(
                pair.public_key().as_slice(),
                account.public_key,
            ))
        });
    if matches {
        Ok(())
    } else {
        Err(qr("member-key-mismatch"))
    }
}

/// The opened sign-in material with the Member private key as a handle.
pub struct OpenedMaterial {
    pub member_private_key: crate::key_handle::SecretKey,
    pub member_key_version: u32,
    pub member_key_suite_id: String,
    pub account_secret: Zeroizing<Vec<u8>>,
}

/// Opens an approved claim and checks the Member key against the account's current key.
pub fn open_material(
    session_without_digest: &QrSignInSession<'_>,
    seed: &[u8],
    kem_ciphertext: &str,
    ciphertext: &str,
    account: &AccountMemberKey<'_>,
) -> Result<OpenedMaterial, JsError> {
    let plaintext = open(session_without_digest, seed, kem_ciphertext, ciphertext)?;
    let version = u32::from_be_bytes(
        plaintext[xwing::SEED_BYTES..SUITE_LENGTH_OFFSET]
            .try_into()
            .unwrap_or_default(),
    );
    let suite_length = usize::from(plaintext[SUITE_LENGTH_OFFSET]);
    let suite_end = SUITE_LENGTH_OFFSET + 1 + suite_length;
    let suite = std::str::from_utf8(&plaintext[SUITE_LENGTH_OFFSET + 1..suite_end])
        .unwrap_or_default()
        .to_owned();
    let member_seed = &plaintext[..xwing::SEED_BYTES];
    assert_member_key(member_seed, f64::from(version), &suite, account)?;
    let member_private_key = crate::key_handle::SecretKey::new(
        crate::key_handle::KeyKind::MemberPrivateKey,
        Zeroizing::new(member_seed.to_vec()),
    )
    .map_err(|_| qr("malformed-material"))?;
    Ok(OpenedMaterial {
        member_private_key,
        member_key_version: version,
        member_key_suite_id: suite,
        account_secret: Zeroizing::new(plaintext[suite_end..].to_vec()),
    })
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

    #[test]
    fn opened_material_is_a_member_key_handle_only_for_the_account_key() {
        let pair = xwing::XWingKeyPair::from_seed(&[8; 32]).unwrap();
        let sign_in = to_base64_url(&[1; 16]);
        let challenge = to_base64_url(&[2; 32]);
        let qr = encode_qr(&sign_in, &challenge, pair.public_key()).unwrap();
        let scanned = parse_qr(&qr).unwrap();
        assert_eq!(
            scanned.recipient_public_key_digest,
            recipient_key_digest(pair.public_key()).unwrap()
        );
        assert_eq!(
            parse_qr(&format!("{qr}.x")).unwrap_err().message,
            "malformed-qr"
        );
        assert_eq!(
            parse_qr(&qr.replace("palladin-qr-sign-in:v1:", "palladin-pair:v2:r:"))
                .unwrap_err()
                .message,
            "malformed-qr"
        );
        let session = QrSignInSession {
            account_id: "11111111-1111-4111-8111-111111111111",
            sign_in_id: &scanned.sign_in_id,
            challenge: &scanned.challenge,
            recipient_public_key_digest: &scanned.recipient_public_key_digest,
        };
        let member = xwing::XWingKeyPair::from_seed(&[3; 32]).unwrap();
        let material = QrSignInMaterial {
            member_private_key: Some(&[3; 32]),
            member_key_version: 4.0,
            member_key_suite_id: Some("palladin-xwing-v1"),
            account_secret: Some(&[5; 32]),
        };
        let (kem, ciphertext) =
            seal(&session, &challenge, Some(pair.public_key()), &material).unwrap();
        let browser = QrSignInSession {
            recipient_public_key_digest: "",
            ..session
        };
        let account = AccountMemberKey {
            public_key: member.public_key(),
            key_version: 4.0,
            suite_id: "palladin-xwing-v1",
        };
        let opened = open_material(&browser, &[8; 32], &kem, &ciphertext, &account).unwrap();
        assert_eq!(
            opened.member_private_key.kind(),
            crate::key_handle::KeyKind::MemberPrivateKey
        );
        assert_eq!(opened.member_key_version, 4);
        assert_eq!(opened.member_key_suite_id, "palladin-xwing-v1");
        assert_eq!(opened.account_secret.as_slice(), &[5; 32]);
        let other = xwing::XWingKeyPair::from_seed(&[6; 32]).unwrap();
        for account in [
            AccountMemberKey {
                public_key: other.public_key(),
                ..account
            },
            AccountMemberKey {
                key_version: 5.0,
                ..account
            },
        ] {
            assert_eq!(
                open_material(&browser, &[8; 32], &kem, &ciphertext, &account)
                    .err()
                    .unwrap()
                    .message,
                "member-key-mismatch"
            );
        }
    }
}
