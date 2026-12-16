//! JSON-level signature-suite v1 API with the TypeScript contract's exact validation order.
//! The verifier takes the algorithm from the publication matched against the pinned anchor.

use serde_json::Value;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::encoding::{from_base64_url, to_base64_url};
use crate::signature_suite::{
    SIGNING_KEY_KINDS, SignatureSuite, SignatureSuiteError, composite_public_key,
    composite_sign_inner, ed25519_sign, ed25519_signing_key,
};
use crate::vault_plaintext::js::safe_integer;

const PUBLICATION_FIELDS: [&str; 4] = ["keyKind", "keyVersion", "publicKey", "signatureSuiteId"];

/// Both registered suites are `active`, so every operation is permitted once the id resolves.
fn suite_for(id: &Value) -> Result<SignatureSuite, SignatureSuiteError> {
    id.as_str()
        .ok_or(SignatureSuiteError::UnsupportedSuite)
        .and_then(SignatureSuite::from_id)
}

fn decode_exact(
    value: &Value,
    length: usize,
    error: SignatureSuiteError,
) -> Result<Vec<u8>, SignatureSuiteError> {
    value
        .as_str()
        .and_then(|text| from_base64_url(text, Some(length)).ok())
        .filter(|bytes| bytes.len() == length)
        .ok_or(error)
}

fn context_bytes<'a>(context: &'a Value, message: &[u8]) -> Result<&'a [u8], SignatureSuiteError> {
    let bytes = context
        .as_str()
        .ok_or(SignatureSuiteError::InvalidContext)?
        .as_bytes();
    if bytes.is_empty()
        || bytes.len() > 255
        || !bytes.iter().all(|byte| (0x21..=0x7e).contains(byte))
        || !message.starts_with(bytes)
    {
        return Err(SignatureSuiteError::InvalidContext);
    }
    Ok(bytes)
}

struct Publication {
    suite: SignatureSuite,
    key_kind: u16,
    public_key: Vec<u8>,
}

fn parse_publication(publication: &Value) -> Result<Publication, SignatureSuiteError> {
    let object = publication
        .as_object()
        .ok_or(SignatureSuiteError::MalformedPublication)?;
    if object.len() != PUBLICATION_FIELDS.len()
        || PUBLICATION_FIELDS
            .iter()
            .any(|field| !object.contains_key(*field))
    {
        return Err(SignatureSuiteError::MalformedPublication);
    }
    let suite = suite_for(&object["signatureSuiteId"])?;
    let key_kind = safe_integer(&object["keyKind"])
        .and_then(|kind| u16::try_from(kind).ok())
        .filter(|kind| SIGNING_KEY_KINDS.contains(kind))
        .ok_or(SignatureSuiteError::MalformedPublication)?;
    safe_integer(&object["keyVersion"])
        .filter(|version| (1..=i64::from(u32::MAX)).contains(version))
        .ok_or(SignatureSuiteError::MalformedPublication)?;
    let public_key = decode_exact(
        &object["publicKey"],
        suite.public_key_bytes(),
        SignatureSuiteError::MalformedPublication,
    )?;
    Ok(Publication {
        suite,
        key_kind,
        public_key,
    })
}

pub fn signing_key_fingerprint(publication: &Value) -> Result<[u8; 32], SignatureSuiteError> {
    let parsed = parse_publication(publication)?;
    Ok(parsed
        .suite
        .fingerprint(&parsed.public_key, parsed.key_kind))
}

fn public_key_of(
    suite: SignatureSuite,
    private_key: &[u8],
) -> Result<Vec<u8>, SignatureSuiteError> {
    Ok(match suite {
        SignatureSuite::Ed25519V1 => ed25519_signing_key(private_key)
            .verifying_key()
            .to_bytes()
            .to_vec(),
        SignatureSuite::Ed25519MlDsa65V1 => composite_public_key(private_key)?,
    })
}

/// `[publicKey || privateKey]` of a fresh key pair.
pub fn generate_signing_key_pair(
    suite_id: &Value,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), SignatureSuiteError> {
    let suite = suite_for(suite_id)?;
    let mut private_key = Zeroizing::new(vec![0_u8; suite.private_key_bytes()]);
    getrandom::fill(&mut private_key).map_err(|_| SignatureSuiteError::MalformedPublication)?;
    Ok((public_key_of(suite, &private_key)?, private_key))
}

pub fn derive_signing_public_key(
    suite_id: &Value,
    private_key: &[u8],
) -> Result<Vec<u8>, SignatureSuiteError> {
    let suite = suite_for(suite_id)?;
    if private_key.len() != suite.private_key_bytes() {
        return Err(SignatureSuiteError::MalformedPublication);
    }
    public_key_of(suite, private_key)
}

/// Hedged signature with the suite's private key.
pub fn sign_with_suite(
    suite_id: &Value,
    private_key: &[u8],
    context: &Value,
    message: &[u8],
) -> Result<String, SignatureSuiteError> {
    sign_with_suite_inner(suite_id, private_key, context, message, None)
}

/// `sign_with_suite` with explicit ML-DSA randomness, only to reproduce shared vectors.
#[cfg(feature = "test-vectors")]
pub fn sign_with_suite_with_randomness(
    suite_id: &Value,
    private_key: &[u8],
    context: &Value,
    message: &[u8],
    mldsa_randomness: &[u8; 32],
) -> Result<String, SignatureSuiteError> {
    sign_with_suite_inner(
        suite_id,
        private_key,
        context,
        message,
        Some(crate::Fixed(mldsa_randomness)),
    )
}

pub(crate) fn sign_with_suite_inner(
    suite_id: &Value,
    private_key: &[u8],
    context: &Value,
    message: &[u8],
    mldsa_randomness: Option<crate::Fixed<'_, 32>>,
) -> Result<String, SignatureSuiteError> {
    let suite = suite_for(suite_id)?;
    if private_key.len() != suite.private_key_bytes() {
        return Err(SignatureSuiteError::MalformedPublication);
    }
    let context = context_bytes(context, message)?;
    let signature = match suite {
        SignatureSuite::Ed25519V1 => ed25519_sign(private_key, message).to_vec(),
        SignatureSuite::Ed25519MlDsa65V1 => {
            composite_sign_inner(private_key, message, context, mldsa_randomness)?
        }
    };
    Ok(to_base64_url(&signature))
}

/// signature-suite v1 `envelope.exactFields`: exactly `signatureSuiteId` and `signature`; a
/// missing or unknown field is `malformed-signature` before the suite is resolved.
pub fn assert_envelope_shape(envelope: &Value) -> Result<(), SignatureSuiteError> {
    match envelope.as_object() {
        Some(fields)
            if fields.len() == 2
                && fields.contains_key("signatureSuiteId")
                && fields.contains_key("signature") =>
        {
            Ok(())
        }
        _ => Err(SignatureSuiteError::MalformedSignature),
    }
}

pub fn verify_with_suite(
    pinned: &Value,
    publication: &Value,
    envelope: &Value,
    context: &Value,
    message: &[u8],
) -> Result<(), SignatureSuiteError> {
    assert_envelope_shape(envelope)?;
    suite_for(&envelope["signatureSuiteId"])?;
    suite_for(&pinned["signatureSuiteId"])?;
    let parsed = parse_publication(publication)?;
    let pinned_fingerprint = pinned["fingerprint"]
        .as_str()
        .and_then(|text| from_base64_url(text, Some(32)).ok())
        .unwrap_or_default();
    let fingerprint = parsed
        .suite
        .fingerprint(&parsed.public_key, parsed.key_kind);
    let same = |field: &str| match (&pinned[field], &publication[field]) {
        (Value::Number(left), Value::Number(right)) => left.as_f64() == right.as_f64(),
        (left, right) => left == right && !left.is_null(),
    };
    if !same("signatureSuiteId")
        || !same("keyKind")
        || !same("keyVersion")
        || pinned_fingerprint.len() != fingerprint.len()
        || pinned_fingerprint.ct_eq(&fingerprint).unwrap_u8() != 1
    {
        return Err(SignatureSuiteError::SignerMismatch);
    }
    if envelope["signatureSuiteId"] != publication["signatureSuiteId"] {
        return Err(SignatureSuiteError::SuiteMismatch);
    }
    let context = context_bytes(context, message)?;
    let signature = decode_exact(
        &envelope["signature"],
        parsed.suite.signature_bytes(),
        SignatureSuiteError::MalformedSignature,
    )?;
    if !parsed
        .suite
        .verify(&parsed.public_key, context, message, &signature)
    {
        return Err(SignatureSuiteError::VerificationFailed);
    }
    Ok(())
}

/// RFC 10073 message representative `M'` (exposed for vectors).
pub fn composite_message_representative(
    message: &[u8],
    context: &[u8],
) -> Result<Vec<u8>, SignatureSuiteError> {
    if context.len() > 255 {
        return Err(SignatureSuiteError::InvalidContext);
    }
    Ok(crate::signature_suite::composite_message_representative(
        message, context,
    ))
}

pub fn composite_public_key_of(private_key: &[u8]) -> Result<Vec<u8>, SignatureSuiteError> {
    if private_key.len() != 64 {
        return Err(SignatureSuiteError::MalformedPublication);
    }
    composite_public_key(private_key)
}

pub fn composite_sign(
    private_key: &[u8],
    message: &[u8],
    context: &[u8],
) -> Result<Vec<u8>, SignatureSuiteError> {
    composite_sign_checked(private_key, message, context, None)
}

/// `composite_sign` with explicit ML-DSA randomness, only to reproduce shared vectors.
#[cfg(feature = "test-vectors")]
pub fn composite_sign_with_randomness(
    private_key: &[u8],
    message: &[u8],
    context: &[u8],
    mldsa_randomness: &[u8; 32],
) -> Result<Vec<u8>, SignatureSuiteError> {
    composite_sign_checked(
        private_key,
        message,
        context,
        Some(crate::Fixed(mldsa_randomness)),
    )
}

fn composite_sign_checked(
    private_key: &[u8],
    message: &[u8],
    context: &[u8],
    mldsa_randomness: Option<crate::Fixed<'_, 32>>,
) -> Result<Vec<u8>, SignatureSuiteError> {
    if private_key.len() != 64 {
        return Err(SignatureSuiteError::MalformedPublication);
    }
    composite_sign_inner(private_key, message, context, mldsa_randomness)
}

#[must_use]
pub fn composite_verify(
    public_key: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    crate::signature_suite::composite_verify(public_key, message, context, signature)
}
