//! Descriptor-level key-wrapper v1 API shared by every client: validates a wire descriptor
//! (`KeyWrapperDescriptor`) built from authenticated state, binds the recipient publication,
//! and seals or opens a 32-byte key. The descriptor and the recipient publication are the
//! independent authorities; nothing is taken from the package being opened.

use secrecy::{ExposeSecret, SecretBox};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::encoding::{from_base64_url, to_base64_url};
use crate::key_wrapper::{
    EncryptionIdentity, PROTOCOL_VERSION, RecipientKeyKind, RecipientPublicKey, WrapperContext,
    WrapperError, WrapperPurpose, WrapperSuite,
};
use crate::suite::EnvelopeScope;
use crate::vault_plaintext::js::safe_integer;
use crate::vault_plaintext::schema::is_canonical_uuid;
use crate::xwing;

const FINGERPRINT_DOMAIN: &[u8] = b"PLDNV2FP";
const DESCRIPTOR_FIELDS: [&str; 11] = [
    "protocolVersion",
    "wrapperSuiteId",
    "purpose",
    "scope",
    "resourceRevision",
    "wrappedKeyVersion",
    "memberKeyGeneration",
    "recipientKeyKind",
    "recipientKeyVersion",
    "recipientFingerprint",
    "parentDescriptorHash",
];
const SCOPE_FIELDS: [(&str, u16); 6] = [
    ("organizationId", 1),
    ("vaultId", 2),
    ("entryId", 4),
    ("grantOrRequestId", 8),
    ("agentId", 16),
    ("memberId", 32),
];

/// The nine key-wrapper v1 contract error codes.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum KeyWrapperCode {
    #[error("unsupported-suite")]
    UnsupportedSuite,
    #[error("suite-not-allowed-for-purpose")]
    SuiteNotAllowedForPurpose,
    #[error("suite-not-writable")]
    SuiteNotWritable,
    #[error("unsupported-purpose")]
    UnsupportedPurpose,
    #[error("malformed-descriptor")]
    MalformedDescriptor,
    #[error("malformed-package")]
    MalformedPackage,
    #[error("recipient-mismatch")]
    RecipientMismatch,
    #[error("open-failed")]
    OpenFailed,
    #[error("key-migration-pending")]
    KeyMigrationPending,
    /// `encodeU16` of a key kind outside 0..=65535 (a programming error, not a contract code).
    #[error("u16 out of range")]
    U16OutOfRange,
}

impl From<WrapperError> for KeyWrapperCode {
    fn from(error: WrapperError) -> Self {
        match error {
            WrapperError::UnsupportedSuite => Self::UnsupportedSuite,
            WrapperError::SuiteNotAllowedForPurpose => Self::SuiteNotAllowedForPurpose,
            WrapperError::SuiteNotWritable => Self::SuiteNotWritable,
            WrapperError::UnsupportedPurpose => Self::UnsupportedPurpose,
            WrapperError::MalformedDescriptor => Self::MalformedDescriptor,
            WrapperError::MalformedPackage => Self::MalformedPackage,
            WrapperError::RecipientMismatch => Self::RecipientMismatch,
            WrapperError::OpenFailed => Self::OpenFailed,
        }
    }
}

/// A recipient key publication as the caller holds it. Values keep their JSON types so that
/// a mistyped publication fails the strict equality checks of the contract.
#[derive(Debug)]
pub struct RecipientPublication {
    pub key_suite_id: Value,
    pub key_kind: Value,
    pub key_version: Value,
    pub public_key: Option<Vec<u8>>,
    pub private_key: Option<Zeroizing<Vec<u8>>>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Operation {
    Seal,
    Open,
}

fn malformed<T>() -> Result<T, KeyWrapperCode> {
    Err(KeyWrapperCode::MalformedDescriptor)
}

fn suite_of(id: &Value) -> Option<WrapperSuite> {
    id.as_str().and_then(|id| WrapperSuite::from_id(id).ok())
}

fn suite_allows(suite: WrapperSuite, purpose: u16) -> bool {
    match suite {
        WrapperSuite::XWingV1 => (1..=11).contains(&purpose),
        WrapperSuite::X25519SealedBoxV1 => (1..=9).contains(&purpose),
    }
}

fn positive_u32(value: Option<&Value>) -> Option<u32> {
    value
        .and_then(safe_integer)
        .filter(|number| *number > 0)
        .and_then(|number| u32::try_from(number).ok())
}

fn purpose_rule(purpose: u16) -> (u16, &'static [u16], &'static str, bool) {
    // (scope bitmap, recipient key kinds, member key generation, parent hash required)
    match purpose {
        1 => (35, &[5], "required", false),
        2 => (19, &[1], "optional", false),
        3 => (31, &[4], "optional", true),
        4 => (31, &[1], "optional", true),
        5 => (27, &[1], "forbidden", false),
        6 | 11 => (31, &[1], "forbidden", true),
        7 => (25, &[1, 6], "forbidden", true),
        _ => (33, &[5], "forbidden", false),
    }
}

fn resolve(
    descriptor: &Value,
    operation: Operation,
) -> Result<(WrapperSuite, u16), KeyWrapperCode> {
    let object = descriptor
        .as_object()
        .ok_or(KeyWrapperCode::MalformedDescriptor)?;
    // Presence and JSON type come before the discriminator values; an explicit null is present.
    let (Some(Value::String(_)), Some(purpose_value)) =
        (object.get("wrapperSuiteId"), object.get("purpose"))
    else {
        return malformed();
    };
    let purpose_value = safe_integer(purpose_value).ok_or(KeyWrapperCode::MalformedDescriptor)?;
    let suite = object
        .get("wrapperSuiteId")
        .and_then(suite_of)
        .ok_or(KeyWrapperCode::UnsupportedSuite)?;
    if operation == Operation::Seal && !suite.can_seal() {
        return Err(KeyWrapperCode::SuiteNotWritable);
    }
    let purpose = u16::try_from(purpose_value)
        .ok()
        .filter(|purpose| (1..=11).contains(purpose))
        .ok_or(KeyWrapperCode::UnsupportedPurpose)?;
    if !suite_allows(suite, purpose) {
        return Err(KeyWrapperCode::SuiteNotAllowedForPurpose);
    }
    Ok((suite, purpose))
}

fn decode_hash(value: Option<&Value>) -> Result<[u8; 32], KeyWrapperCode> {
    let text = value
        .and_then(Value::as_str)
        .ok_or(KeyWrapperCode::MalformedDescriptor)?;
    from_base64_url(text, Some(32))
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes.as_slice()).ok())
        .ok_or(KeyWrapperCode::MalformedDescriptor)
}

fn uuid_bytes(text: &str) -> [u8; 16] {
    let mut bytes = [0_u8; 16];
    let hex: String = text.chars().filter(|c| *c != '-').collect();
    // Callers check `is_canonical_uuid` first, so the hex is always well formed.
    let _ = hex::decode_to_slice(hex, &mut bytes);
    bytes
}

fn validate(
    descriptor: &Map<String, Value>,
    suite: WrapperSuite,
    purpose: u16,
) -> Result<WrapperContext, KeyWrapperCode> {
    if descriptor
        .keys()
        .any(|field| !DESCRIPTOR_FIELDS.contains(&field.as_str()))
    {
        return malformed();
    }
    if safe_integer(descriptor.get("protocolVersion").unwrap_or(&Value::Null))
        != Some(i64::from(PROTOCOL_VERSION))
    {
        return malformed();
    }
    let (bitmap, kinds, generation_rule, parent_required) = purpose_rule(purpose);
    let scope = descriptor
        .get("scope")
        .and_then(Value::as_object)
        .ok_or(KeyWrapperCode::MalformedDescriptor)?;
    if scope
        .keys()
        .any(|field| !SCOPE_FIELDS.iter().any(|(name, _)| name == field))
    {
        return malformed();
    }
    let mut ids: [Option<[u8; 16]>; 6] = [None; 6];
    for (index, (field, bit)) in SCOPE_FIELDS.iter().enumerate() {
        let value = scope.get(*field);
        let required = bitmap & bit != 0;
        if required != value.is_some() {
            return malformed();
        }
        if let Some(value) = value {
            let text = value
                .as_str()
                .filter(|text| is_canonical_uuid(text))
                .ok_or(KeyWrapperCode::MalformedDescriptor)?;
            ids[index] = Some(uuid_bytes(text));
        }
    }
    let revision = descriptor
        .get("resourceRevision")
        .and_then(Value::as_str)
        .filter(|text| {
            let bytes = text.as_bytes();
            !bytes.is_empty()
                && bytes.len() <= 20
                && (b'1'..=b'9').contains(&bytes[0])
                && bytes.iter().all(u8::is_ascii_digit)
        })
        .and_then(|text| text.parse::<u64>().ok())
        .ok_or(KeyWrapperCode::MalformedDescriptor)?;
    let wrapped_key_version = positive_u32(descriptor.get("wrappedKeyVersion"));
    let recipient_key_version = positive_u32(descriptor.get("recipientKeyVersion"));
    let (Some(wrapped_key_version), Some(recipient_key_version)) =
        (wrapped_key_version, recipient_key_version)
    else {
        return malformed();
    };
    let generation = descriptor.get("memberKeyGeneration");
    let member_key_generation = match generation {
        None => None,
        Some(value) => Some(positive_u32(Some(value)).ok_or(KeyWrapperCode::MalformedDescriptor)?),
    };
    if (generation_rule == "required" && generation.is_none())
        || (generation_rule == "forbidden" && generation.is_some())
    {
        return malformed();
    }
    let parent = descriptor.get("parentDescriptorHash");
    if parent_required != parent.is_some() {
        return malformed();
    }
    let kind = descriptor
        .get("recipientKeyKind")
        .and_then(safe_integer)
        .and_then(|kind| u16::try_from(kind).ok())
        .filter(|kind| kinds.contains(kind))
        .ok_or(KeyWrapperCode::MalformedDescriptor)?;
    let recipient_fingerprint = decode_hash(descriptor.get("recipientFingerprint"))?;
    let parent_descriptor_hash = match parent {
        Some(value) => Some(decode_hash(Some(value))?),
        None => None,
    };
    let [organization, vault, entry, grant, agent, member] = ids;
    Ok(WrapperContext {
        protocol_version: PROTOCOL_VERSION,
        wrapper_suite_id: suite.id().to_owned(),
        purpose: WrapperPurpose::from_code(purpose)?,
        scope: EnvelopeScope {
            organization_id: organization.ok_or(KeyWrapperCode::MalformedDescriptor)?,
            vault_id: vault.unwrap_or([0; 16]),
            entry_id: entry,
            grant_or_request_id: grant,
            agent_id: agent,
            member_id: member,
        },
        resource_revision: revision,
        wrapped_key_version,
        member_key_generation,
        recipient_key_kind: RecipientKeyKind::from_code(kind)?,
        recipient_key_version,
        recipient_fingerprint,
        parent_descriptor_hash,
    })
}

/// Suite fingerprint over a raw public key, for any u16 key kind.
pub fn compute_recipient_fingerprint(
    suite_id: &str,
    key_kind: f64,
    public_key: &[u8],
) -> Result<[u8; 32], KeyWrapperCode> {
    let suite = WrapperSuite::from_id(suite_id).map_err(|_| KeyWrapperCode::UnsupportedSuite)?;
    if public_key.len() != suite.public_key_bytes() {
        return Err(KeyWrapperCode::RecipientMismatch);
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let kind = if key_kind.fract() == 0.0 && (0.0..=65_535.0).contains(&key_kind) {
        key_kind as u16
    } else {
        return Err(KeyWrapperCode::U16OutOfRange);
    };
    let mut hasher = Sha256::new();
    hasher.update(FINGERPRINT_DOMAIN);
    hasher.update(PROTOCOL_VERSION.to_be_bytes());
    hasher.update(kind.to_be_bytes());
    if suite != WrapperSuite::X25519SealedBoxV1 {
        let id = suite.id().as_bytes();
        hasher.update(u16::try_from(id.len()).unwrap_or(u16::MAX).to_be_bytes());
        hasher.update(id);
    }
    hasher.update(public_key);
    Ok(hasher.finalize().into())
}

/// The suite a sender must use for a recipient key publication; a read-only suite reports
/// `key-migration-pending`.
pub fn sealing_suite_for_recipient_key(
    key_suite_id: &Value,
) -> Result<&'static str, KeyWrapperCode> {
    let suite = suite_of(key_suite_id).ok_or(KeyWrapperCode::UnsupportedSuite)?;
    if !suite.can_seal() {
        return Err(KeyWrapperCode::KeyMigrationPending);
    }
    Ok(suite.id())
}

fn bind_recipient(
    context: &WrapperContext,
    recipient: &RecipientPublication,
) -> Result<Vec<u8>, KeyWrapperCode> {
    let matches = recipient.key_suite_id.as_str() == Some(context.wrapper_suite_id.as_str())
        && recipient.key_kind.as_f64() == Some(f64::from(context.recipient_key_kind as u16))
        && recipient.key_version.as_f64() == Some(f64::from(context.recipient_key_version));
    let public_key = recipient
        .public_key
        .clone()
        .filter(|_| matches)
        .ok_or(KeyWrapperCode::RecipientMismatch)?;
    let fingerprint = compute_recipient_fingerprint(
        &context.wrapper_suite_id,
        f64::from(context.recipient_key_kind as u16),
        &public_key,
    )?;
    if fingerprint
        .ct_eq(&context.recipient_fingerprint)
        .unwrap_u8()
        != 1
    {
        return Err(KeyWrapperCode::RecipientMismatch);
    }
    Ok(public_key)
}

/// `recipient` is `None` when the caller did not supply a publication object at all.
fn prepare(
    descriptor: &Value,
    recipient: Option<&RecipientPublication>,
    operation: Operation,
) -> Result<(WrapperContext, Vec<u8>), KeyWrapperCode> {
    let (suite, purpose) = resolve(descriptor, operation)?;
    if operation == Operation::Seal
        && let Some(recipient) = recipient
    {
        sealing_suite_for_recipient_key(&recipient.key_suite_id)?;
    }
    let context = validate(
        descriptor
            .as_object()
            .ok_or(KeyWrapperCode::MalformedDescriptor)?,
        suite,
        purpose,
    )?;
    let public_key = bind_recipient(
        &context,
        recipient.ok_or(KeyWrapperCode::RecipientMismatch)?,
    )?;
    Ok((context, public_key))
}

/// Seals a 32-byte key and returns the canonical base64url package.
pub fn seal_key(
    descriptor: &Value,
    wrapped_key: &[u8],
    recipient: Option<&RecipientPublication>,
) -> Result<String, KeyWrapperCode> {
    seal_key_inner(descriptor, wrapped_key, recipient, None)
}

/// `seal_key` with explicit encapsulation randomness, only to reproduce shared vectors.
#[cfg(feature = "test-vectors")]
pub fn seal_key_with_randomness(
    descriptor: &Value,
    wrapped_key: &[u8],
    recipient: Option<&RecipientPublication>,
    randomness: &[u8; xwing::ENCAPSULATION_RANDOMNESS_BYTES],
) -> Result<String, KeyWrapperCode> {
    seal_key_inner(
        descriptor,
        wrapped_key,
        recipient,
        Some(crate::Fixed(randomness)),
    )
}

fn seal_key_inner(
    descriptor: &Value,
    wrapped_key: &[u8],
    recipient: Option<&RecipientPublication>,
    randomness: Option<crate::Fixed<'_, { xwing::ENCAPSULATION_RANDOMNESS_BYTES }>>,
) -> Result<String, KeyWrapperCode> {
    let (context, public_key) = prepare(descriptor, recipient, Operation::Seal)?;
    let key: [u8; 32] = wrapped_key
        .try_into()
        .map_err(|_| KeyWrapperCode::MalformedDescriptor)?;
    let key = SecretBox::new(Box::new(key));
    let recipient_key = RecipientPublicKey::new(&context.wrapper_suite_id, public_key)?;
    let sealed = context.seal_inner(&key, &recipient_key, randomness)?;
    Ok(to_base64_url(sealed.as_bytes()))
}

/// Opens a package and returns the 32-byte key. A private key that does not belong to the
/// authenticated public key cannot open anything (`open-failed`).
pub fn open_key(
    descriptor: &Value,
    encoded_package: &Value,
    recipient: Option<&RecipientPublication>,
) -> Result<Zeroizing<[u8; 32]>, KeyWrapperCode> {
    let (context, public_key) = prepare(descriptor, recipient, Operation::Open)?;
    let recipient = recipient.ok_or(KeyWrapperCode::RecipientMismatch)?;
    let suite = WrapperSuite::from_id(&context.wrapper_suite_id)?;
    let package = encoded_package
        .as_str()
        .and_then(|text| from_base64_url(text, Some(suite.package_bytes())).ok())
        .filter(|bytes| bytes.len() == suite.package_bytes())
        .ok_or(KeyWrapperCode::MalformedPackage)?;
    let private_key = recipient
        .private_key
        .as_ref()
        .filter(|key| key.len() == 32)
        .ok_or(KeyWrapperCode::RecipientMismatch)?;
    let identity = EncryptionIdentity::from_suite_private_key(suite, private_key.to_vec())
        .map_err(|_| KeyWrapperCode::RecipientMismatch)?;
    if identity.public_key().ct_eq(&public_key).unwrap_u8() != 1 {
        return Err(KeyWrapperCode::OpenFailed);
    }
    let key = context.open(&package, &identity)?;
    Ok(Zeroizing::new(*key.expose_secret()))
}

/// Canonical encoded context (`PLDNX2W1…`) of a descriptor that is valid to open.
pub fn encode_context(descriptor: &Value) -> Result<Vec<u8>, KeyWrapperCode> {
    let (suite, purpose) = resolve(descriptor, Operation::Open)?;
    let context = validate(
        descriptor
            .as_object()
            .ok_or(KeyWrapperCode::MalformedDescriptor)?,
        suite,
        purpose,
    )?;
    context
        .canonical_bytes()
        .map_err(|_| KeyWrapperCode::MalformedDescriptor)
}

/// Recomputes the public key of a stored private key.
/// A new Member recipient key pair of `suite_id`: the public key and the private key handle.
pub fn generate_recipient_key_pair(
    suite_id: &str,
) -> Result<(Vec<u8>, crate::key_handle::SecretKey), KeyWrapperCode> {
    let private_key = palladin_crypto_primitives::rng::array::<32>()
        .map_err(|_| KeyWrapperCode::RecipientMismatch)?;
    let public_key = derive_recipient_public_key(suite_id, private_key.as_slice())?;
    let handle = crate::key_handle::SecretKey::new(
        crate::key_handle::KeyKind::MemberPrivateKey,
        Zeroizing::new(private_key.to_vec()),
    )
    .map_err(|_| KeyWrapperCode::RecipientMismatch)?;
    Ok((public_key, handle))
}

pub fn derive_recipient_public_key(
    suite_id: &str,
    private_key: &[u8],
) -> Result<Vec<u8>, KeyWrapperCode> {
    let suite = WrapperSuite::from_id(suite_id).map_err(|_| KeyWrapperCode::UnsupportedSuite)?;
    if private_key.len() != 32 {
        return Err(KeyWrapperCode::RecipientMismatch);
    }
    EncryptionIdentity::from_suite_private_key(suite, private_key.to_vec())
        .map(|identity| identity.public_key().to_vec())
        .map_err(|_| KeyWrapperCode::RecipientMismatch)
}

const X25519_PACKAGE_MAGIC: &[u8; 8] = b"PLDNX2K1";

/// Suite-level seal with an already computed context hash.
pub fn suite_seal(
    suite_id: &str,
    wrapped_key: &[u8],
    public_key: &[u8],
    context_hash: &[u8],
) -> Result<Vec<u8>, KeyWrapperCode> {
    suite_seal_inner(suite_id, wrapped_key, public_key, context_hash, None)
}

/// `suite_seal` with explicit encapsulation randomness, only to reproduce shared vectors.
#[cfg(feature = "test-vectors")]
pub fn suite_seal_with_randomness(
    suite_id: &str,
    wrapped_key: &[u8],
    public_key: &[u8],
    context_hash: &[u8],
    randomness: &[u8; xwing::ENCAPSULATION_RANDOMNESS_BYTES],
) -> Result<Vec<u8>, KeyWrapperCode> {
    suite_seal_inner(
        suite_id,
        wrapped_key,
        public_key,
        context_hash,
        Some(crate::Fixed(randomness)),
    )
}

fn suite_seal_inner(
    suite_id: &str,
    wrapped_key: &[u8],
    public_key: &[u8],
    context_hash: &[u8],
    randomness: Option<crate::Fixed<'_, { xwing::ENCAPSULATION_RANDOMNESS_BYTES }>>,
) -> Result<Vec<u8>, KeyWrapperCode> {
    let suite = WrapperSuite::from_id(suite_id).map_err(|_| KeyWrapperCode::UnsupportedSuite)?;
    let context_hash: [u8; 32] = context_hash
        .try_into()
        .map_err(|_| KeyWrapperCode::MalformedDescriptor)?;
    match suite {
        WrapperSuite::X25519SealedBoxV1 => {
            let mut plaintext = Zeroizing::new(Vec::with_capacity(72));
            plaintext.extend_from_slice(X25519_PACKAGE_MAGIC);
            plaintext.extend_from_slice(wrapped_key);
            plaintext.extend_from_slice(&context_hash);
            palladin_crypto_primitives::sealed_box::seal(&plaintext, public_key)
                .map_err(|_| KeyWrapperCode::RecipientMismatch)
        }
        WrapperSuite::XWingV1 => {
            let key: [u8; 32] = wrapped_key
                .try_into()
                .map_err(|_| KeyWrapperCode::MalformedDescriptor)?;
            let key = SecretBox::new(Box::new(key));
            crate::key_wrapper::seal_xwing(&key, public_key, &context_hash, randomness)
                .map_err(Into::into)
        }
    }
}

/// Suite-level open with the caller's public key; every failure is `open-failed`.
pub fn suite_open(
    suite_id: &str,
    package: &[u8],
    public_key: &[u8],
    private_key: &[u8],
    context_hash: &[u8],
) -> Result<Zeroizing<Vec<u8>>, KeyWrapperCode> {
    let suite = WrapperSuite::from_id(suite_id).map_err(|_| KeyWrapperCode::UnsupportedSuite)?;
    let opened = match suite {
        WrapperSuite::X25519SealedBoxV1 => {
            let plaintext =
                palladin_crypto_primitives::sealed_box::open(package, public_key, private_key)
                    .map_err(|_| KeyWrapperCode::OpenFailed)?;
            let valid = plaintext.len() == 72
                && plaintext[..8].ct_eq(X25519_PACKAGE_MAGIC).unwrap_u8() == 1
                && plaintext[40..].ct_eq(context_hash).unwrap_u8() == 1;
            valid.then(|| Zeroizing::new(plaintext[8..40].to_vec()))
        }
        WrapperSuite::XWingV1 => (|| {
            let context_hash: [u8; 32] = context_hash.try_into().ok()?;
            let (kem_ciphertext, sealed) = package.split_at_checked(xwing::CIPHERTEXT_BYTES)?;
            let shared = palladin_crypto_primitives::xwing::XWingKeyPair::from_seed(private_key)
                .ok()?
                .decapsulate(kem_ciphertext)
                .ok()?;
            let key = crate::key_wrapper::xwing_aead_key(
                &shared,
                &context_hash,
                public_key,
                kem_ciphertext,
            );
            palladin_crypto_primitives::aead::xchacha20poly1305_open(
                key.as_slice(),
                &[0_u8; 24],
                sealed,
                &crate::key_wrapper::xwing_aad(&context_hash),
            )
            .ok()
            .map(Zeroizing::new)
        })(),
    };
    opened.ok_or(KeyWrapperCode::OpenFailed)
}
