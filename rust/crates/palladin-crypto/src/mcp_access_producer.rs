//! The Member side of `contracts/mcp-access/v1`: sealing an McpAccess package for one Agent,
//! refreshing it to the next revision, and signing it again after a Vault signing key rotation.

use palladin_crypto_primitives::rng;
use secrecy::SecretBox;
use serde_json::{Value, json};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::encoding::to_base64_url;
use crate::key_wrapper::{RecipientKeyKind, RecipientPublicKey};
use crate::mcp_access::{
    CONTAINER_SCHEMA, CONTRACT_VERSION, CiphertextContainer, MAX_CONTAINER_BYTES, McpAccessPackage,
    McpAccessScope, PACKAGE_SIGNATURE_DOMAIN, PAYLOAD_SCHEMA, dek_context, revision,
    validate_payload,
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

/// The first package of a grant (`packageRevision` 1).
pub fn seal_package(
    input: &SealMcpAccessInput<'_>,
    signer: &VaultSigner<'_>,
) -> Result<McpAccessPackage, CryptoError> {
    seal_revision(input, signer, 1, Randomness::default())
}

#[cfg(feature = "test-vectors")]
pub fn seal_package_with_randomness(
    input: &SealMcpAccessInput<'_>,
    signer: &VaultSigner<'_>,
    randomness: &McpAccessVectorRandomness,
) -> Result<McpAccessPackage, CryptoError> {
    seal_revision(input, signer, 1, randomness.fixed())
}

/// The next revision of the same grant: changed scope, Entry revision, API key or Agent key.
pub fn refresh_package(
    previous: &McpAccessPackage,
    input: &SealMcpAccessInput<'_>,
    signer: &VaultSigner<'_>,
) -> Result<McpAccessPackage, CryptoError> {
    let revision = next_revision(previous, input.grant)?;
    seal_revision(input, signer, revision, Randomness::default())
}

#[cfg(feature = "test-vectors")]
pub fn refresh_package_with_randomness(
    previous: &McpAccessPackage,
    input: &SealMcpAccessInput<'_>,
    signer: &VaultSigner<'_>,
    randomness: &McpAccessVectorRandomness,
) -> Result<McpAccessPackage, CryptoError> {
    let revision = next_revision(previous, input.grant)?;
    seal_revision(input, signer, revision, randomness.fixed())
}

/// Replaces only the signing key fields and the signature. The old signature must verify with
/// the previously pinned key, so a rotation never signs a package no Member produced.
pub fn resign_package(
    package: &McpAccessPackage,
    previous_signing_key: &SigningKeyPublication,
    signer: &VaultSigner<'_>,
) -> Result<McpAccessPackage, CryptoError> {
    resign(package, previous_signing_key, signer, None)
}

#[cfg(feature = "test-vectors")]
pub fn resign_package_with_randomness(
    package: &McpAccessPackage,
    previous_signing_key: &SigningKeyPublication,
    signer: &VaultSigner<'_>,
    mldsa_randomness: &[u8; 32],
) -> Result<McpAccessPackage, CryptoError> {
    resign(
        package,
        previous_signing_key,
        signer,
        Some(Fixed(mldsa_randomness)),
    )
}

fn resign(
    package: &McpAccessPackage,
    previous_signing_key: &SigningKeyPublication,
    signer: &VaultSigner<'_>,
    mldsa_randomness: Option<Fixed<'_, 32>>,
) -> Result<McpAccessPackage, CryptoError> {
    package.validate_shape()?;
    package.verify_producer(previous_signing_key)?;
    let mut package = package.clone();
    sign(&mut package, signer, mldsa_randomness)?;
    Ok(package)
}

fn next_revision(previous: &McpAccessPackage, grant: &McpAccessGrant) -> Result<u64, CryptoError> {
    previous.validate_shape()?;
    if previous.organization_id != grant.entry.organization_id.to_string()
        || previous.vault_id != grant.entry.vault_id.to_string()
        || previous.mcp_entry_id != grant.entry.entry_id.to_string()
        || previous.grant_id != grant.grant_id.to_string()
        || previous.agent_id != grant.agent_id.to_string()
        || previous.agent_access_epoch != grant.agent_access_epoch
    {
        return Err(CryptoError::InvalidDescriptor);
    }
    if revision(&previous.mcp_revision)? > grant.mcp_revision {
        return Err(CryptoError::StaleInput);
    }
    revision(&previous.package_revision)?
        .checked_add(1)
        .ok_or(CryptoError::InvalidDescriptor)
}

fn member_secret(encoded: &[u8], entry_type: &str) -> Result<MemberSecret, CryptoError> {
    vault_plaintext::parse_member_secret(encoded)
        .ok()
        .filter(|secret| secret.as_value()["entryType"] == entry_type)
        .ok_or(CryptoError::InvalidProfile)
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
