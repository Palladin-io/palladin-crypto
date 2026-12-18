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
use crate::mcp_objects::{
    GrantScopeRecipient, McpDocument, McpEntryScope, McpObjectContext, McpObjectEnvelope,
    canonical, open_grant_scope, seal_next_grant_scope, seal_payload,
};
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
    pub basis: SealBasis<'a>,
}

/// Why a package is sealed. A grant has one recipient for its whole life, which only a member's
/// decision sets; every later seal takes it from the scope copy, which the core opens itself.
/// Only a member's decision names a tool scope (`{ kind, tools? }`): a new grant or a scope
/// change. Every other seal keeps the scope of the copy, so a repair, an Entry update or a
/// rotation cannot change it.
#[derive(Clone, Copy)]
pub enum SealBasis<'a> {
    /// A member creates the access: a new grant, an approved request or submission.
    NewDecision { scope: &'a Value },
    /// Any later seal with the scope of the members' copy at the current package revision.
    OpenedScope { copy: SealedCopy<'a>, now: &'a str },
    /// A seal in a state key rotation. `previous` is the client's verified current MemberSecret,
    /// which the sealed one replaces by exactly one rotation; `copy` was made under it.
    RotatedScope {
        copy: SealedCopy<'a>,
        previous: &'a [u8],
        now: &'a str,
    },
    /// A member changes the scope of an existing grant; recipient and expiry stay the copy's.
    ScopeChange {
        copy: SealedCopy<'a>,
        scope: &'a Value,
        now: &'a str,
    },
}

/// The encrypted members' copy at the current package revision, never a plaintext a client could
/// edit or forge. `vault_key_version` comes from the member's own opened Vault key envelope.
#[derive(Clone, Copy)]
pub struct SealedCopy<'a> {
    pub envelope: &'a McpObjectEnvelope,
    pub vault_key: &'a [u8],
    pub vault_key_version: u32,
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

/// Seals the package of a member's new decision at `package_revision` 1. Every later revision is
/// sealed by [`reseal_package`]. The previous package is never read or signed again: a leaked
/// Vault key could have produced it.
pub fn seal_package(
    input: &SealMcpAccessInput<'_>,
    signer: &VaultSigner<'_>,
    package_revision: u64,
) -> Result<McpAccessPackage, CryptoError> {
    // A new grant starts at 1; every later revision needs the copy that names its recipient.
    let SealBasis::NewDecision { scope } = input.basis else {
        return Err(CryptoError::InvalidDescriptor);
    };
    if package_revision != 1 {
        return Err(CryptoError::InvalidDescriptor);
    }
    seal_revision(
        input,
        scope,
        signer,
        package_revision,
        Randomness::default(),
    )
}

/// Seals the next package from the members' copy at the current revision, and the copy for the
/// new revision: same recipient and expiry, the copy's scope or a [`SealBasis::ScopeChange`],
/// the sealed MemberSecret's state key version and the same Vault key version.
pub fn reseal_package(
    input: &SealMcpAccessInput<'_>,
    signer: &VaultSigner<'_>,
    package_revision: u64,
) -> Result<(McpAccessPackage, McpObjectEnvelope), CryptoError> {
    let (SealBasis::OpenedScope { copy, .. }
    | SealBasis::RotatedScope { copy, .. }
    | SealBasis::ScopeChange { copy, .. }) = input.basis
    else {
        return Err(CryptoError::InvalidDescriptor);
    };
    let opened = checked_copy(input, copy, package_revision)?;
    let scope = match input.basis {
        SealBasis::ScopeChange { scope, .. } => scope.clone(),
        _ => scope_of(&opened),
    };
    let package = seal_revision(
        input,
        &scope,
        signer,
        package_revision,
        Randomness::default(),
    )?;
    let grant = input.grant;
    let recipient = GrantScopeRecipient {
        agent_id: grant.agent_id,
        agent_access_epoch: grant.agent_access_epoch,
        key_version: grant.recipient_key_version,
        public_key: &grant.recipient_public_key,
    };
    let next = member_secret(input.encoded_member_secret, "mcp")?;
    let state_key_version = next.as_value()["content"]["stateKey"]["version"]
        .as_u64()
        .and_then(|version| u32::try_from(version).ok())
        .ok_or(CryptoError::InvalidProfile)?;
    let context = McpObjectContext::grant_scope(
        grant.entry,
        grant.grant_id,
        package_revision,
        copy.vault_key_version,
    );
    let member_scope = seal_next_grant_scope(
        copy.vault_key,
        &context,
        &scope,
        &recipient,
        opened.as_value()["expiresAt"].as_str(),
        state_key_version,
    )?;
    Ok((package, member_scope))
}

#[cfg(feature = "test-vectors")]
pub fn seal_package_with_randomness(
    input: &SealMcpAccessInput<'_>,
    signer: &VaultSigner<'_>,
    package_revision: u64,
    randomness: &McpAccessVectorRandomness,
) -> Result<McpAccessPackage, CryptoError> {
    let SealBasis::NewDecision { scope } = input.basis else {
        return Err(CryptoError::InvalidDescriptor);
    };
    seal_revision(input, scope, signer, package_revision, randomness.fixed())
}

/// The tool scope `{ kind, tools? }` of an opened copy.
fn scope_of(copy: &McpDocument) -> Value {
    let copy = copy.as_value();
    let mut scope = json!({ "kind": copy["kind"] });
    if let Some(tools) = copy.get("tools") {
        scope["tools"] = tools.clone();
    }
    scope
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

/// Opens the copy at the package revision before `package_revision`, under the state key version
/// the basis expects: the sealed MemberSecret's, or in a rotation the replaced one's.
fn open_copy(
    input: &SealMcpAccessInput<'_>,
    copy: SealedCopy<'_>,
    package_revision: u64,
) -> Result<McpDocument, CryptoError> {
    let version = match input.basis {
        SealBasis::NewDecision { .. } => return Err(CryptoError::InvalidDescriptor),
        SealBasis::OpenedScope { .. } | SealBasis::ScopeChange { .. } => member_secret(
            input.encoded_member_secret,
            "mcp",
        )?
        .as_value()["content"]["stateKey"]["version"]
            .clone(),
        SealBasis::RotatedScope { previous, .. } => {
            rotated_from(previous, input.encoded_member_secret)?
        }
    };
    let version = version
        .as_u64()
        .and_then(|version| u32::try_from(version).ok())
        .ok_or(CryptoError::InvalidProfile)?;
    let current = package_revision
        .checked_sub(1)
        .filter(|revision| *revision > 0)
        .ok_or(CryptoError::InvalidDescriptor)?;
    let context = McpObjectContext::grant_scope(
        input.grant.entry,
        input.grant.grant_id,
        current,
        copy.vault_key_version,
    );
    open_grant_scope(copy.vault_key, &context, copy.envelope, version)
}

/// The opened copy, after the recipient and expiry checks.
fn checked_copy(
    input: &SealMcpAccessInput<'_>,
    sealed: SealedCopy<'_>,
    package_revision: u64,
) -> Result<McpDocument, CryptoError> {
    let now = match input.basis {
        SealBasis::NewDecision { .. } => return Err(CryptoError::InvalidDescriptor),
        SealBasis::OpenedScope { now, .. }
        | SealBasis::RotatedScope { now, .. }
        | SealBasis::ScopeChange { now, .. } => now,
    };
    let opened = open_copy(input, sealed, package_revision)?;
    let copy = opened.as_value();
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
        _ => Ok(opened),
    }
}

fn seal_revision(
    input: &SealMcpAccessInput<'_>,
    scope: &Value,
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
        scope_kind: scope["kind"].as_str().unwrap_or_default().to_owned(),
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
        "scope": scope,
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
