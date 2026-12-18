//! The Member side of `contracts/mcp-access/v1`: sealing an McpAccess package for one Agent,
//! and refreshing it to the next revision.

use palladin_crypto_primitives::rng;
use secrecy::SecretBox;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::encoding::to_base64_url;
use crate::key_wrapper::{RecipientKeyKind, RecipientPublicKey};
use crate::mcp_access::{
    CONTAINER_SCHEMA, CONTRACT_VERSION, CiphertextContainer, MAX_CONTAINER_BYTES, McpAccessPackage,
    McpAccessScope, PACKAGE_SIGNATURE_DOMAIN, PAYLOAD_SCHEMA, dek_context, validate_payload,
};
use crate::mcp_objects::{McpDocument, McpEntryScope, canonical, seal_payload};
use crate::vault_plaintext::{self, MemberSecret};
use crate::{
    CryptoError, Fixed, SIGNATURE_SUITE_ED25519_MLDSA65_V1, SIGNATURE_SUITE_ED25519_V1,
    SignatureProfile, SigningKeyPublication, VAULT_SIGNING_KEY_KIND, pin_signing_key,
    signature_suite_api,
};

/// The Key Entry that holds the API key of an `auth.kind: "header"` server.
pub struct McpKeyEntry {
    pub entry_id: Uuid,
    pub entry_revision: u64,
    /// Its exact opened MemberSecret.
    pub encoded_member_secret: Zeroizing<Vec<u8>>,
}

/// One grant and its recipient, from authenticated state.
pub struct McpAccessGrant {
    pub entry: McpEntryScope,
    pub mcp_revision: u64,
    pub grant_id: Uuid,
    pub agent_id: Uuid,
    pub agent_access_epoch: u32,
    pub recipient_key_version: u32,
    /// The Agent's published encryption key and its suite.
    pub recipient_public_key: RecipientPublicKey,
}

pub struct SealMcpAccessInput<'a> {
    pub grant: &'a McpAccessGrant,
    /// The exact opened MemberSecret of the MCP Entry at `mcp_revision`.
    pub encoded_member_secret: &'a [u8],
    pub key_entry: Option<&'a McpKeyEntry>,
    /// `{ kind, tools? }`.
    pub scope: &'a Value,
    pub basis: SealBasis<'a>,
}

/// Why a package is sealed. A grant has one recipient for its whole life, which only a member's
/// decision sets; every later seal takes it from the opened scope copy.
#[derive(Clone, Copy)]
pub enum SealBasis<'a> {
    /// A member creates the access: a new grant, an approved request or submission.
    NewDecision,
    /// Any later seal. `copy` is the opened `McpGrantScope`, `now` the device clock as an instant.
    OpenedScope { copy: &'a Value, now: &'a str },
    /// A seal in a state key rotation. `previous` is the client's verified current MemberSecret,
    /// which the sealed one replaces by exactly one rotation; `copy` was made under it.
    RotatedScope {
        copy: &'a Value,
        previous: &'a [u8],
        now: &'a str,
    },
}

/// The Vault signing key and its authoritative publication.
pub struct VaultSigner<'a> {
    pub publication: &'a SigningKeyPublication,
    pub private_key: &'a [u8],
}

/// Caller-chosen randomness; constructible only in the `test-vectors` build.
#[derive(Clone, Copy, Default)]
struct Randomness<'a> {
    package_dek: Option<Fixed<'a, 32>>,
    nonce: Option<Fixed<'a, 24>>,
    encapsulation: Option<Fixed<'a, 64>>,
    mldsa: Option<Fixed<'a, 32>>,
}

/// The randomness of one deterministic package, only to reproduce shared vectors.
#[cfg(feature = "test-vectors")]
pub struct McpAccessVectorRandomness {
    pub package_dek: [u8; 32],
    pub nonce: [u8; 24],
    pub encapsulation: [u8; 64],
    pub mldsa: [u8; 32],
}

#[cfg(feature = "test-vectors")]
impl McpAccessVectorRandomness {
    fn fixed(&self) -> Randomness<'_> {
        Randomness {
            package_dek: Some(Fixed(&self.package_dek)),
            nonce: Some(Fixed(&self.nonce)),
            encapsulation: Some(Fixed(&self.encapsulation)),
            mldsa: Some(Fixed(&self.mldsa)),
        }
    }
}

/// Seals a package from the current Entry at `package_revision`: 1 for a new grant, the current
/// one + 1 after that. The previous package is never read or signed again: a leaked Vault key
/// could have produced it.
pub fn seal_package(
    input: &SealMcpAccessInput<'_>,
    signer: &VaultSigner<'_>,
    package_revision: u64,
) -> Result<McpAccessPackage, CryptoError> {
    seal_revision(input, signer, package_revision, Randomness::default())
}

#[cfg(feature = "test-vectors")]
pub fn seal_package_with_randomness(
    input: &SealMcpAccessInput<'_>,
    signer: &VaultSigner<'_>,
    package_revision: u64,
    randomness: &McpAccessVectorRandomness,
) -> Result<McpAccessPackage, CryptoError> {
    seal_revision(input, signer, package_revision, randomness.fixed())
}

fn member_secret(encoded: &[u8], entry_type: &str) -> Result<MemberSecret, CryptoError> {
    vault_plaintext::parse_member_secret(encoded)
        .ok()
        .filter(|secret| secret.as_value()["entryType"] == entry_type)
        .ok_or(CryptoError::InvalidProfile)
}

/// The copy must belong to this MemberSecret, name the Agent and key the package is sealed to and
/// not have expired.
/// The state key version of `previous`, when `next` replaces it by exactly one rotation; unchanged
/// keys are not a rotation.
fn rotated_from(previous: &[u8], next: &[u8]) -> Result<Value, CryptoError> {
    crate::mcp_objects::check_member_secret_successor(previous, next)?;
    let version = |bytes| {
        member_secret(bytes, "mcp")
            .map(|secret| secret.as_value()["content"]["stateKey"]["version"].clone())
    };
    let (before, after) = (version(previous)?, version(next)?);
    if before.as_u64().and_then(|value| value.checked_add(1)) == after.as_u64() {
        Ok(before)
    } else {
        Err(CryptoError::McpKeysChanged)
    }
}

fn check_basis(input: &SealMcpAccessInput<'_>, content: &Value) -> Result<(), CryptoError> {
    let (copy, now, version) = match input.basis {
        SealBasis::NewDecision => return Ok(()),
        SealBasis::OpenedScope { copy, now } => (copy, now, content["stateKey"]["version"].clone()),
        SealBasis::RotatedScope {
            copy,
            previous,
            now,
        } => (
            copy,
            now,
            rotated_from(previous, input.encoded_member_secret)?,
        ),
    };
    vault_plaintext::schema::mcp::grant_scope(copy).map_err(|_| CryptoError::InvalidProfile)?;
    if copy["stateKeyVersion"] != version {
        return Err(CryptoError::InvalidDescriptor);
    }
    let grant = input.grant;
    let fingerprint = grant
        .recipient_public_key
        .fingerprint(RecipientKeyKind::AgentEncryption);
    let recipient = &copy["recipient"];
    if recipient["agentId"] != grant.agent_id.to_string()
        || recipient["agentAccessEpoch"] != grant.agent_access_epoch
        || recipient["agentKeyVersion"] != grant.recipient_key_version
        || recipient["agentKeyFingerprint"] != to_base64_url(&fingerprint)
    {
        return Err(CryptoError::McpRecipientChanged);
    }
    let instant = |text: &str| {
        OffsetDateTime::parse(text, &Rfc3339)
            .ok()
            .filter(|_| crate::submission::is_instant(text))
            .ok_or(CryptoError::InvalidProfile)
    };
    let now = instant(now)?;
    match copy["expiresAt"].as_str() {
        Some(expires_at) if instant(expires_at)? <= now => Err(CryptoError::McpGrantExpired),
        _ => Ok(()),
    }
}

fn seal_revision(
    input: &SealMcpAccessInput<'_>,
    signer: &VaultSigner<'_>,
    package_revision: u64,
    randomness: Randomness<'_>,
) -> Result<McpAccessPackage, CryptoError> {
    let grant = input.grant;
    if !grant.recipient_public_key.can_seal() {
        return Err(CryptoError::KeyMigrationPending);
    }
    let secret = member_secret(input.encoded_member_secret, "mcp")?;
    let content = &secret.as_value()["content"];
    check_basis(input, content)?;
    let mut scopes = vec![McpAccessScope {
        entry_id: grant.entry.entry_id.to_string(),
        entry_revision: grant.mcp_revision.to_string(),
        is_mcp: true,
    }];
    if let Some(key) = input.key_entry {
        scopes.push(McpAccessScope {
            entry_id: key.entry_id.to_string(),
            entry_revision: key.entry_revision.to_string(),
            is_mcp: false,
        });
    }
    scopes.sort_by(|left, right| left.entry_id.cmp(&right.entry_id));

    let recipient_fingerprint = grant
        .recipient_public_key
        .fingerprint(RecipientKeyKind::AgentEncryption);
    let mut package = McpAccessPackage {
        contract_version: CONTRACT_VERSION,
        organization_id: grant.entry.organization_id.to_string(),
        vault_id: grant.entry.vault_id.to_string(),
        mcp_entry_id: grant.entry.entry_id.to_string(),
        grant_id: grant.grant_id.to_string(),
        agent_id: grant.agent_id.to_string(),
        agent_access_epoch: grant.agent_access_epoch,
        mcp_revision: grant.mcp_revision.to_string(),
        package_revision: package_revision.to_string(),
        scope_kind: input.scope["kind"].as_str().unwrap_or_default().to_owned(),
        scopes,
        recipient_agent_key_version: grant.recipient_key_version,
        recipient_agent_key_fingerprint: to_base64_url(&recipient_fingerprint),
        wrapper_suite_id: grant.recipient_public_key.suite_id().to_owned(),
        encoded_package_ciphertext: String::new(),
        vault_signing_key_version: 0,
        vault_signing_key_fingerprint: String::new(),
        signature_suite_id: String::new(),
        producer_signature: String::new(),
    };

    // Parsed first: nothing may fail while `payload` holds keys outside an `McpDocument`.
    let key_secret = input
        .key_entry
        .map(|key| member_secret(&key.encoded_member_secret, "key"))
        .transpose()?;
    let mut payload = json!({
        "schema": PAYLOAD_SCHEMA,
        "binding": package.binding(),
        "scope": input.scope,
        "server": content["server"],
        "auth": content["auth"],
        "extraHeaders": content["extraHeaders"],
        "stateKey": content["stateKey"],
        "catalogKey": content["catalogKey"],
        "policyKey": content["policyKey"],
        "signInEntryId": content["signInEntryId"],
    });
    if let Some(key_secret) = key_secret {
        payload["auth"]["secret"] = key_secret.as_value()["content"]["value"].clone();
    }
    let payload = McpDocument::new(payload, validate_payload)?;
    package.check_payload(payload.as_value())?;

    let aad = package.transport_aad()?;
    let package_dek = match randomness.package_dek {
        None => SecretBox::new(Box::new(
            *rng::array::<32>().map_err(|_| CryptoError::RandomGenerationFailed)?,
        )),
        #[cfg(feature = "test-vectors")]
        Some(Fixed(dek)) => SecretBox::new(Box::new(*dek)),
        #[cfg(not(feature = "test-vectors"))]
        Some(fixed) => fixed.never(),
    };
    let suite_payload = seal_payload(
        &package_dek,
        &payload.canonical_bytes()?,
        &aad,
        randomness.nonce,
    )?;
    let sealed_dek = dek_context(&package, recipient_fingerprint, &aad)?.seal_inner(
        &package_dek,
        &grant.recipient_public_key,
        randomness.encapsulation,
    )?;
    let container = serde_json::to_value(CiphertextContainer {
        schema: CONTAINER_SCHEMA.to_owned(),
        contract_version: CONTRACT_VERSION,
        package_revision: package.package_revision.clone(),
        encoded_sealed_package_dek: to_base64_url(sealed_dek.as_bytes()),
        encoded_suite_payload: to_base64_url(suite_payload.as_bytes()),
    })
    .map_err(|_| CryptoError::InvalidEncoding)?;
    let container = canonical(&container)?;
    if container.len() > MAX_CONTAINER_BYTES {
        return Err(CryptoError::InvalidLength);
    }
    package.encoded_package_ciphertext = to_base64_url(&container);
    sign(&mut package, signer, randomness.mldsa)?;
    package.validate_shape()?;
    Ok(package)
}

fn sign(
    package: &mut McpAccessPackage,
    signer: &VaultSigner<'_>,
    mldsa_randomness: Option<Fixed<'_, 32>>,
) -> Result<(), CryptoError> {
    let publication = signer.publication;
    match publication.signature_suite_id.as_str() {
        SIGNATURE_SUITE_ED25519_MLDSA65_V1 => {}
        SIGNATURE_SUITE_ED25519_V1 => return Err(CryptoError::VaultSigningKeyMigrationRequired),
        _ => return Err(CryptoError::UnsupportedSuite),
    }
    let suite = json!(publication.signature_suite_id);
    let public_key = signature_suite_api::derive_signing_public_key(&suite, signer.private_key)
        .map_err(|_| CryptoError::InvalidLength)?;
    if publication.key_kind != VAULT_SIGNING_KEY_KIND
        || publication.public_key != to_base64_url(&public_key)
    {
        return Err(CryptoError::InvalidProfile);
    }
    package.vault_signing_key_version = publication.key_version;
    package.vault_signing_key_fingerprint = pin_signing_key(publication)
        .map_err(|_| CryptoError::InvalidProfile)?
        .fingerprint;
    package.signature_suite_id = publication.signature_suite_id.clone();
    package.producer_signature = signature_suite_api::sign_with_suite_inner(
        &suite,
        signer.private_key,
        &json!(PACKAGE_SIGNATURE_DOMAIN),
        &SignatureProfile::McpAccessPackage.transcript(&package.producer_canonical()?),
        mldsa_randomness,
    )
    .map_err(|_| CryptoError::InvalidSigningInput)?;
    Ok(())
}
