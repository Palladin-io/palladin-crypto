//! palladin-protocol `contracts/mcp-access/v1`: the McpAccess package, as the Agent runtime
//! opens it. The order is fixed: shape, producer signature, request context, package DEK,
//! payload, then the payload's own binding. Nothing is decrypted before the signature verifies.

use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::encoding::from_base64_url;
use crate::key_handle::{KeyKind, SecretKey};
use crate::mcp_objects::{McpDocument, canonical, decode_key};
use crate::vault_plaintext::PlaintextError;
use crate::vault_plaintext::schema::{is_canonical_uuid, mcp as schema};
use crate::{
    AgentEncryptionKeys, CryptoError, EncodedSuitePayload, EnvelopeScope, PROTOCOL_VERSION,
    RecipientKeyKind, SIGNATURE_SUITE_ED25519_MLDSA65_V1, SignatureProfile, SigningKeyPublication,
    WrapperContext, WrapperPurpose, WrapperSuite, XChaChaVaultSuite,
    verify_vault_producer_signature,
};

pub(crate) const CONTRACT_VERSION: u16 = 1;
pub(crate) const PACKAGE_SIGNATURE_DOMAIN: &str = SignatureProfile::McpAccessPackage.context();
pub(crate) const PACKAGE_AAD_DOMAIN: &[u8] = b"PLDNMCPAAD1";
pub(crate) const CONTAINER_SCHEMA: &str = "palladin.mcp-access-ciphertext.v1";
pub(crate) const PAYLOAD_SCHEMA: &str = "palladin.mcp-access-payload.v1";
pub(crate) const MAX_CONTAINER_BYTES: usize = 1_048_576;
const SIGNATURE_BYTES: usize = 3373;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpAccessScope {
    pub entry_id: String,
    pub entry_revision: String,
    pub is_mcp: bool,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpAccessPackage {
    pub contract_version: u16,
    pub organization_id: String,
    pub vault_id: String,
    pub mcp_entry_id: String,
    pub grant_id: String,
    pub agent_id: String,
    pub agent_access_epoch: u32,
    pub mcp_revision: String,
    pub package_revision: String,
    pub scope_kind: String,
    pub scopes: Vec<McpAccessScope>,
    pub recipient_agent_key_version: u32,
    pub recipient_agent_key_fingerprint: String,
    pub wrapper_suite_id: String,
    pub encoded_package_ciphertext: String,
    pub vault_signing_key_version: u32,
    pub vault_signing_key_fingerprint: String,
    pub signature_suite_id: String,
    pub producer_signature: String,
}

impl std::fmt::Debug for McpAccessPackage {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("McpAccessPackage")
            .field("mcp_entry_id", &self.mcp_entry_id)
            .field("grant_id", &self.grant_id)
            .field("package_revision", &self.package_revision)
            .finish_non_exhaustive()
    }
}

/// Coordinates of the access the Agent asked for: its own authenticated identity, the route and
/// the fields of the access response outside the package.
#[derive(Clone, Debug)]
pub struct ExpectedMcpAccessContext {
    pub organization_id: Uuid,
    pub vault_id: Uuid,
    pub mcp_entry_id: Uuid,
    pub grant_id: Uuid,
    pub agent_id: Uuid,
    pub agent_access_epoch: u32,
    pub mcp_revision: u64,
    /// The field next to the package. The caller also refuses one lower than it has accepted.
    pub package_revision: u64,
    pub recipient_agent_key_version: u32,
    /// The pinned Vault signing key.
    pub vault_signing_key: SigningKeyPublication,
}

/// The connection material of one MCP server. `Debug` shows no secret.
#[derive(Debug)]
pub struct OpenedMcpAccessPackage {
    payload: McpDocument,
    pub state_key: SecretKey,
    pub state_key_version: u32,
    pub catalog_key: SecretKey,
    /// Shares `state_key_version`.
    pub policy_key: SecretKey,
}

impl OpenedMcpAccessPackage {
    /// The `palladin.mcp-access-payload.v1` object.
    #[must_use]
    pub fn payload(&self) -> &Value {
        self.payload.as_value()
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CiphertextContainer {
    pub(crate) schema: String,
    pub(crate) contract_version: u16,
    pub(crate) package_revision: String,
    pub(crate) encoded_sealed_package_dek: String,
    pub(crate) encoded_suite_payload: String,
}

impl McpAccessPackage {
    /// Encodings, limits and internal consistency; every comparison with authenticated state
    /// happens elsewhere.
    pub(crate) fn validate_shape(&self) -> Result<(), CryptoError> {
        let ids = [
            &self.organization_id,
            &self.vault_id,
            &self.mcp_entry_id,
            &self.grant_id,
            &self.agent_id,
        ];
        let valid = self.contract_version == CONTRACT_VERSION
            && ids.into_iter().all(|id| is_canonical_uuid(id))
            && self.agent_access_epoch > 0
            && self.recipient_agent_key_version > 0
            && self.vault_signing_key_version > 0
            && revision(&self.mcp_revision).is_ok()
            && revision(&self.package_revision).is_ok()
            && matches!(
                self.scope_kind.as_str(),
                "all" | "readOnly" | "readWrite" | "selected"
            )
            && exact_bytes(&self.recipient_agent_key_fingerprint, 32)
            && exact_bytes(&self.vault_signing_key_fingerprint, 32)
            && exact_bytes(&self.producer_signature, SIGNATURE_BYTES)
            && self.valid_scopes();
        if !valid {
            return Err(CryptoError::InvalidProfile);
        }
        if self.wrapper_suite_id != WrapperSuite::XWingV1.id()
            || self.signature_suite_id != SIGNATURE_SUITE_ED25519_MLDSA65_V1
        {
            return Err(CryptoError::UnsupportedSuite);
        }
        Ok(())
    }

    fn valid_scopes(&self) -> bool {
        let mut mcp = self.scopes.iter().filter(|scope| scope.is_mcp);
        (1..=2).contains(&self.scopes.len())
            && self
                .scopes
                .is_sorted_by(|left, right| left.entry_id < right.entry_id)
            && self.scopes.iter().all(|scope| {
                is_canonical_uuid(&scope.entry_id) && revision(&scope.entry_revision).is_ok()
            })
            && mcp.next().is_some_and(|scope| {
                scope.entry_id == self.mcp_entry_id && scope.entry_revision == self.mcp_revision
            })
            && mcp.next().is_none()
    }

    /// The transport without the ciphertext and the signing key fields. Those are signed but
    /// stay outside the AAD, so a Vault signing key rotation can sign again without opening.
    pub(crate) fn transport_aad(&self) -> Result<Vec<u8>, CryptoError> {
        canonical(&json!({
            "contractVersion": self.contract_version,
            "organizationId": self.organization_id,
            "vaultId": self.vault_id,
            "mcpEntryId": self.mcp_entry_id,
            "grantId": self.grant_id,
            "agentId": self.agent_id,
            "agentAccessEpoch": self.agent_access_epoch,
            "mcpRevision": self.mcp_revision,
            "packageRevision": self.package_revision,
            "scopeKind": self.scope_kind,
            "scopes": self.scopes,
            "recipientAgentKeyVersion": self.recipient_agent_key_version,
            "recipientAgentKeyFingerprint": self.recipient_agent_key_fingerprint,
            "wrapperSuiteId": self.wrapper_suite_id,
        }))
        .map(|bytes| bytes.to_vec())
    }

    /// RFC 8785 bytes of every field except `producerSignature`.
    pub(crate) fn producer_canonical(&self) -> Result<Vec<u8>, CryptoError> {
        let mut unsigned = serde_json::to_value(self).map_err(|_| CryptoError::InvalidEncoding)?;
        if let Some(object) = unsigned.as_object_mut() {
            object.remove("producerSignature");
        }
        canonical(&unsigned).map(|bytes| bytes.to_vec())
    }

    pub(crate) fn verify_producer(
        &self,
        vault_signing_key: &SigningKeyPublication,
    ) -> Result<(), CryptoError> {
        verify_vault_producer_signature(
            vault_signing_key,
            SignatureProfile::McpAccessPackage,
            Some(&self.signature_suite_id),
            self.vault_signing_key_version,
            &self.vault_signing_key_fingerprint,
            &self.producer_signature,
            &self.producer_canonical()?,
        )
        .map_err(|_| CryptoError::AuthenticationFailed)
    }

    pub(crate) fn binding(&self) -> Value {
        json!({
            "organizationId": self.organization_id,
            "vaultId": self.vault_id,
            "mcpEntryId": self.mcp_entry_id,
            "mcpRevision": self.mcp_revision,
            "grantId": self.grant_id,
            "agentId": self.agent_id,
            "agentAccessEpoch": self.agent_access_epoch,
            "packageRevision": self.package_revision,
            "scopes": self.scopes,
        })
    }

    /// The Key Entry in the package scopes must be exactly the one the payload reads its API
    /// key from, and an OAuth server has none.
    pub(crate) fn check_payload(&self, payload: &Value) -> Result<(), CryptoError> {
        let key_entry = self
            .scopes
            .iter()
            .find(|scope| !scope.is_mcp)
            .map(|scope| scope.entry_id.as_str());
        if payload["binding"] == self.binding()
            && payload["scope"]["kind"] == self.scope_kind.as_str()
            && payload["auth"].get("keyEntryId").and_then(Value::as_str) == key_entry
        {
            Ok(())
        } else {
            Err(CryptoError::InvalidProfile)
        }
    }
}

pub(crate) fn validate_payload(payload: &Value) -> Result<(), PlaintextError> {
    const FIELDS: [&str; 10] = [
        "schema",
        "binding",
        "scope",
        "server",
        "auth",
        "extraHeaders",
        "stateKey",
        "catalogKey",
        "policyKey",
        "signInEntryId",
    ];
    let object = payload
        .as_object()
        .filter(|object| {
            object.len() == FIELDS.len() && FIELDS.iter().all(|field| object.contains_key(*field))
        })
        .filter(|object| object["schema"] == PAYLOAD_SCHEMA)
        .ok_or(PlaintextError::Schema)?;
    schema::scope(&object["scope"])?;
    schema::server(&object["server"])?;
    schema::auth_and_headers(
        &object["auth"],
        &object["extraHeaders"],
        schema::HeaderSecret::KeyEntryAndValue,
    )?;
    schema::state_key(&object["stateKey"])?;
    schema::unversioned_key(&object["catalogKey"])?;
    schema::unversioned_key(&object["policyKey"])?;
    schema::sign_in_entry_id(&object["signInEntryId"])
}

/// Opens the package of one `McpAccess` grant. The caller reports any error as
/// `invalid-package`.
pub fn open(
    package: &McpAccessPackage,
    keys: &AgentEncryptionKeys,
    expected: &ExpectedMcpAccessContext,
) -> Result<OpenedMcpAccessPackage, CryptoError> {
    package.validate_shape()?;
    package.verify_producer(&expected.vault_signing_key)?;
    if package.organization_id != expected.organization_id.to_string()
        || package.vault_id != expected.vault_id.to_string()
        || package.mcp_entry_id != expected.mcp_entry_id.to_string()
        || package.grant_id != expected.grant_id.to_string()
        || package.agent_id != expected.agent_id.to_string()
        || package.agent_access_epoch != expected.agent_access_epoch
        || package.mcp_revision != expected.mcp_revision.to_string()
        || package.package_revision != expected.package_revision.to_string()
        || package.recipient_agent_key_version != expected.recipient_agent_key_version
    {
        return Err(CryptoError::InvalidDescriptor);
    }
    let recipient_fingerprint = decode_fingerprint(&package.recipient_agent_key_fingerprint)?;
    let recipient = keys
        .select(
            &package.wrapper_suite_id,
            RecipientKeyKind::AgentEncryption,
            &recipient_fingerprint,
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    let aad = package.transport_aad()?;

    let container_bytes = from_base64_url(
        &package.encoded_package_ciphertext,
        Some(MAX_CONTAINER_BYTES),
    )
    .map_err(|_| CryptoError::InvalidLength)?;
    let container: CiphertextContainer =
        serde_json::from_slice(&container_bytes).map_err(|_| CryptoError::InvalidEncoding)?;
    let reencoded = serde_json::to_value(&container).map_err(|_| CryptoError::InvalidEncoding)?;
    if canonical(&reencoded)?.as_slice() != container_bytes
        || container.schema != CONTAINER_SCHEMA
        || container.contract_version != CONTRACT_VERSION
        || container.package_revision != package.package_revision
    {
        return Err(CryptoError::InvalidProfile);
    }
    let sealed_dek = from_base64_url(&container.encoded_sealed_package_dek, None)
        .map_err(|_| CryptoError::InvalidEncoding)?;
    let package_dek =
        dek_context(package, recipient_fingerprint, &aad)?.open(&sealed_dek, recipient)?;
    let suite_payload = EncodedSuitePayload::from_bytes(
        from_base64_url(&container.encoded_suite_payload, None)
            .map_err(|_| CryptoError::InvalidEncoding)?,
    )?;
    let plaintext = XChaChaVaultSuite::open(&package_dek, &suite_payload, &aad)?;
    let payload = McpDocument::parse(plaintext.expose_secret(), validate_payload)?;
    package.check_payload(payload.as_value())?;

    let value = payload.as_value();
    let key = |kind: KeyKind, field: &str| {
        let bytes = decode_key(value[field]["value"].as_str().unwrap_or_default())?;
        SecretKey::new(kind, bytes).map_err(|_| CryptoError::InvalidLength)
    };
    Ok(OpenedMcpAccessPackage {
        state_key: key(KeyKind::McpStateKey, "stateKey")?,
        state_key_version: value["stateKey"]["version"]
            .as_u64()
            .and_then(|version| u32::try_from(version).ok())
            .ok_or(CryptoError::InvalidProfile)?,
        catalog_key: key(KeyKind::McpCatalogKey, "catalogKey")?,
        policy_key: key(KeyKind::McpPolicyKey, "policyKey")?,
        payload,
    })
}

/// The wrapper context of the package DEK: purpose 11, bound to the transport AAD.
pub(crate) fn dek_context(
    package: &McpAccessPackage,
    recipient_fingerprint: [u8; 32],
    aad: &[u8],
) -> Result<WrapperContext, CryptoError> {
    let id = |text: &str| {
        Uuid::parse_str(text)
            .map(Uuid::into_bytes)
            .map_err(|_| CryptoError::InvalidProfile)
    };
    Ok(WrapperContext {
        protocol_version: PROTOCOL_VERSION,
        wrapper_suite_id: package.wrapper_suite_id.clone(),
        purpose: WrapperPurpose::McpAccessDek,
        scope: EnvelopeScope {
            organization_id: id(&package.organization_id)?,
            vault_id: id(&package.vault_id)?,
            entry_id: Some(id(&package.mcp_entry_id)?),
            grant_or_request_id: Some(id(&package.grant_id)?),
            agent_id: Some(id(&package.agent_id)?),
            member_id: None,
        },
        resource_revision: revision(&package.package_revision)?,
        wrapped_key_version: 1,
        member_key_generation: None,
        recipient_key_kind: RecipientKeyKind::AgentEncryption,
        recipient_key_version: package.recipient_agent_key_version,
        recipient_fingerprint,
        parent_descriptor_hash: Some(palladin_crypto_primitives::hash::sha256(
            &[PACKAGE_AAD_DOMAIN, aad].concat(),
        )),
    })
}

fn exact_bytes(value: &str, length: usize) -> bool {
    from_base64_url(value, Some(length)).is_ok_and(|bytes| bytes.len() == length)
}

pub(crate) fn decode_fingerprint(value: &str) -> Result<[u8; 32], CryptoError> {
    from_base64_url(value, Some(32))
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(CryptoError::InvalidEncoding)
}

/// A positive canonical decimal u64.
pub(crate) fn revision(value: &str) -> Result<u64, CryptoError> {
    value
        .parse::<u64>()
        .ok()
        .filter(|revision| *revision > 0 && revision.to_string() == value)
        .ok_or(CryptoError::InvalidProfile)
}
