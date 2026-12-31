//! JSON forms of the MCP operations, shared by the wasm and Dart facades. Context fields carry
//! the name of the value the caller must supply (`stateRevision`, `baseCatalogRevision`, …).

use serde_json::Value;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::canonical_aad::JsError;
use crate::key_handle::{KeyHandleError, KeyKind, SecretKey};
use crate::mcp_access::revision;
use crate::mcp_access_producer::{
    McpAccessGrant, McpKeyEntry, SealBasis, SealMcpAccessInput, SealedCopy, VaultSigner,
    reseal_package, seal_package,
};
use crate::mcp_objects::{
    self, ApprovedCatalog, ExpectedTokenState, GrantScopeRecipient, McpDocument, McpEntryScope,
    McpObjectContext, McpObjectEnvelope, McpReferences, McpToolAccess, decode_key,
    open_approved_catalog, open_grant_scope, open_object, open_token_state, reduce_catalog,
    scope_includes, seal_grant_scope, seal_object, tool_access,
};
use crate::vault_plaintext::js::zeroize_json;
use crate::vault_plaintext::schema::is_canonical_uuid;
use crate::{CryptoError, RecipientPublicKey, SigningKeyPublication, mcp_tool_list};

fn core_error(code: CryptoError) -> JsError {
    JsError {
        kind: if code == CryptoError::KeyMigrationPending {
            "KeyWrapperError"
        } else {
            "Error"
        },
        message: code.to_string(),
    }
}

fn handle_error(code: KeyHandleError) -> JsError {
    JsError {
        kind: "KeyHandleError",
        message: code.to_string(),
    }
}

fn input_error(field: &str) -> JsError {
    JsError {
        kind: "TypeError",
        message: format!("Invalid MCP input {field}"),
    }
}

fn id(value: &Value, field: &str) -> Result<Uuid, JsError> {
    value[field]
        .as_str()
        .filter(|text| is_canonical_uuid(text))
        .and_then(|text| Uuid::parse_str(text).ok())
        .ok_or_else(|| input_error(field))
}

fn text_field<'a>(value: &'a Value, field: &str) -> Result<&'a str, JsError> {
    value[field].as_str().ok_or_else(|| input_error(field))
}

fn u64_field(value: &Value, field: &str) -> Result<u64, JsError> {
    value[field]
        .as_str()
        .and_then(|text| revision(text).ok())
        .ok_or_else(|| input_error(field))
}

fn u32_field(value: &Value, field: &str) -> Result<u32, JsError> {
    value[field]
        .as_u64()
        .and_then(|number| u32::try_from(number).ok())
        .filter(|number| *number > 0)
        .ok_or_else(|| input_error(field))
}

fn typed<T: serde::de::DeserializeOwned>(value: &Value, field: &str) -> Result<T, JsError> {
    serde_json::from_value(value.clone()).map_err(|_| input_error(field))
}

fn to_json<T: serde::Serialize>(value: &T) -> Result<String, JsError> {
    serde_json::to_string(value).map_err(|_| core_error(CryptoError::InvalidEncoding))
}

fn entry_scope(value: &Value) -> Result<McpEntryScope, JsError> {
    Ok(McpEntryScope {
        organization_id: id(value, "organizationId")?,
        vault_id: id(value, "vaultId")?,
        entry_id: id(value, "entryId")?,
    })
}

/// `kind` is the HTTP purpose name.
fn object_context(kind: &str, value: &Value) -> Result<(McpObjectContext, KeyKind), JsError> {
    let scope = entry_scope(value)?;
    let context = match kind {
        "mcpTokenState" => {
            let revision = u64_field(value, "stateRevision")?;
            let context = McpObjectContext::token_state(
                scope,
                revision,
                u32_field(value, "stateKeyVersion")?,
            );
            return Ok((context, KeyKind::McpStateKey));
        }
        "mcpCatalog" => McpObjectContext::catalog(scope, u64_field(value, "catalogRevision")?),
        "mcpToolPolicy" => {
            let context = McpObjectContext::tool_policy(
                scope,
                u64_field(value, "policyRevision")?,
                u32_field(value, "stateKeyVersion")?,
            );
            return Ok((context, KeyKind::McpPolicyKey));
        }
        "mcpCatalogProposal" => {
            McpObjectContext::catalog_proposal(scope, u64_field(value, "baseCatalogRevision")?)
                .map_err(core_error)?
        }
        "mcpGrantScope" => {
            let context = McpObjectContext::grant_scope(
                scope,
                id(value, "grantId")?,
                u64_field(value, "packageRevision")?,
                u32_field(value, "vaultKeyVersion")?,
            );
            return Ok((context, KeyKind::VaultKey));
        }
        _ => return Err(input_error("kind")),
    };
    Ok((context, KeyKind::McpCatalogKey))
}

/// A document to seal, from binding text that may carry tokens or keys. The text is checked
/// before parsing, so a refused text leaves no parsed secret unwiped; it then reads as `null`,
/// like every other unreadable binding input.
#[must_use]
pub fn secret_document(text: &str) -> Value {
    if crate::mcp_objects::json_text::check(text.as_bytes()).is_err() {
        return Value::Null;
    }
    serde_json::from_str(text).unwrap_or(Value::Null)
}

pub fn seal(
    kind: &str,
    key: &SecretKey,
    context: &Value,
    mut document: Value,
) -> Result<String, JsError> {
    let (context, key) = object_context(kind, context)
        .and_then(|(context, key_kind)| {
            let key = key.require(&[key_kind]).map_err(handle_error)?;
            Ok((context, key))
        })
        .inspect_err(|_| zeroize_json(&mut document))?;
    if kind == "mcpGrantScope" {
        return seal_scope_copy(key, &context, &document);
    }
    to_json(&seal_object(key, &context, document).map_err(core_error)?)
}

/// `input` is `{ scope, recipient: { agentId, agentAccessEpoch, agentKeyVersion, keySuiteId,
/// publicKey }, expiresAt, stateKeyVersion }`; the core computes the fingerprint.
fn seal_scope_copy(
    key: &[u8],
    context: &McpObjectContext,
    input: &Value,
) -> Result<String, JsError> {
    let recipient = &input["recipient"];
    let public_key = RecipientPublicKey::new(
        text_field(recipient, "keySuiteId")?,
        crate::decode_base64url(text_field(recipient, "publicKey")?)
            .map_err(|_| input_error("publicKey"))?,
    )
    .map_err(|code| core_error(code.into()))?;
    let recipient = GrantScopeRecipient {
        agent_id: id(recipient, "agentId")?,
        agent_access_epoch: u32_field(recipient, "agentAccessEpoch")?,
        key_version: u32_field(recipient, "agentKeyVersion")?,
        public_key: &public_key,
    };
    let expires_at = match &input["expiresAt"] {
        Value::Null => None,
        Value::String(text) => Some(text.as_str()),
        _ => return Err(input_error("expiresAt")),
    };
    let envelope = seal_grant_scope(
        key,
        context,
        &input["scope"],
        &recipient,
        expires_at,
        u32_field(input, "stateKeyVersion")?,
    );
    to_json(&envelope.map_err(core_error)?)
}

/// A token state also needs `context.issuer` and `context.serverOrigin` of the opened MemberSecret.
pub fn open(
    kind: &str,
    key: &SecretKey,
    context: &Value,
    envelope: &Value,
) -> Result<McpDocument, JsError> {
    let (expected, key_kind) = object_context(kind, context)?;
    let key = key.require(&[key_kind]).map_err(handle_error)?;
    let envelope = typed(envelope, "envelope")?;
    if key_kind == KeyKind::McpStateKey {
        let source = ExpectedTokenState {
            issuer: text_field(context, "issuer")?,
            server_origin: text_field(context, "serverOrigin")?,
        };
        open_token_state(key, &expected, &envelope, source)
    } else if kind == "mcpGrantScope" {
        open_grant_scope(
            key,
            &expected,
            &envelope,
            u32_field(context, "stateKeyVersion")?,
        )
    } else {
        open_object(key, &expected, &envelope)
    }
    .map_err(core_error)
}

/// The catalog of a server in approval mode. `context` also holds `approvedCatalogRef` and
/// `approvedToolsDigest` of the opened policy; a missing one is an error, never a skipped check.
pub fn open_approved(
    key: &SecretKey,
    context: &Value,
    envelope: &Value,
) -> Result<McpDocument, JsError> {
    let (expected, key_kind) = object_context("mcpCatalog", context)?;
    let approved = ApprovedCatalog {
        catalog_ref: text_field(context, "approvedCatalogRef")?,
        tools_digest: text_field(context, "approvedToolsDigest")?,
    };
    let key = key.require(&[key_kind]).map_err(handle_error)?;
    open_approved_catalog(key, &expected, &typed(envelope, "envelope")?, approved)
        .map_err(core_error)
}

pub fn generate_keys() -> Result<McpDocument, JsError> {
    mcp_objects::generate_keys().map_err(core_error)
}

/// The handle of a `stateKey`, `catalogKey` or `policyKey` value from an opened MemberSecret.
pub fn key_from_value(kind: &str, value: &str) -> Result<SecretKey, JsError> {
    let kind = KeyKind::from_name(kind)
        .filter(|kind| {
            matches!(
                kind,
                KeyKind::McpStateKey | KeyKind::McpCatalogKey | KeyKind::McpPolicyKey
            )
        })
        .ok_or_else(|| handle_error(KeyHandleError::WrongKind))?;
    SecretKey::new(kind, decode_key(value).map_err(core_error)?).map_err(handle_error)
}

fn references(catalog_key: &SecretKey, scope: &Value) -> Result<McpReferences, JsError> {
    let key = catalog_key
        .require(&[KeyKind::McpCatalogKey])
        .map_err(handle_error)?;
    McpReferences::new(key, &entry_scope(scope)?).map_err(core_error)
}

pub fn tool_ref(catalog_key: &SecretKey, scope: &Value, name: &str) -> Result<String, JsError> {
    references(catalog_key, scope)?
        .tool_ref(name)
        .map_err(core_error)
}

pub fn tool_digest(
    catalog_key: &SecretKey,
    scope: &Value,
    tool: &Value,
) -> Result<String, JsError> {
    references(catalog_key, scope)?
        .tool_digest(tool)
        .map_err(core_error)
}

pub fn catalog_ref(
    catalog_key: &SecretKey,
    scope: &Value,
    tools: &Value,
) -> Result<String, JsError> {
    references(catalog_key, scope)?
        .catalog_ref(tools)
        .map_err(core_error)
}

pub fn approved_tools_digest(tools: &Value) -> Result<String, JsError> {
    mcp_objects::approved_tools_digest(tools).map_err(core_error)
}

pub fn tool_changed(stored: &Value, listed: &Value) -> Result<bool, JsError> {
    mcp_objects::tool_changed(stored, listed).map_err(core_error)
}

pub fn origin_of_server(url: &str) -> Result<String, JsError> {
    mcp_objects::server_origin(url).map_err(core_error)
}

/// `{ tools, skippedToolCount }` from the raw JSON texts of the `tools/list` responses.
pub fn list_tools(messages: &[String]) -> Result<String, JsError> {
    mcp_tool_list::list_tools(messages)
        .map(|listed| listed.to_string())
        .map_err(core_error)
}

/// `max_bytes` is signed, so a caller whose other fields already exceed the limit gets an error.
pub fn reduce(listed: &Value, max_bytes: i64) -> Result<String, JsError> {
    let maximum = usize::try_from(max_bytes).map_err(|_| input_error("maxBytes"))?;
    reduce_catalog(listed, maximum)
        .map(|tools| tools.to_string())
        .map_err(core_error)
}

fn access(name: &str) -> Result<McpToolAccess, JsError> {
    McpToolAccess::from_name(name).ok_or_else(|| input_error("access"))
}

/// Takes the JSON text, because a facade would turn text that does not parse into null.
pub fn access_of_tool(
    annotations: &str,
    classification: Option<&str>,
) -> Result<&'static str, JsError> {
    let annotations: Value =
        serde_json::from_str(annotations).map_err(|_| input_error("annotations"))?;
    let classification = classification.map(access).transpose()?;
    tool_access(&annotations, classification)
        .map(McpToolAccess::name)
        .map_err(core_error)
}

/// `{ kind: "newDecision" }`, or `{ kind: "openedScope" | "rotatedScope", copy, vaultKeyVersion,
/// now }` where `copy` is the encrypted members' copy; the Vault key and, in a rotation, the
/// previous MemberSecret cross as a handle and bytes. There is no default.
fn seal_basis<'a>(
    value: &'a Value,
    envelope: Option<&'a McpObjectEnvelope>,
    vault_key: Option<&'a [u8]>,
    previous: Option<&'a [u8]>,
) -> Result<SealBasis<'a>, JsError> {
    let copy = || {
        Ok::<_, JsError>(SealedCopy {
            envelope: envelope.ok_or_else(|| input_error("copy"))?,
            vault_key: vault_key.ok_or_else(|| input_error("vaultKey"))?,
            vault_key_version: u32_field(value, "vaultKeyVersion")?,
        })
    };
    // Only a member's decision names a scope; every other seal keeps the copy's.
    let kind = value["kind"].as_str();
    let scope = match (kind, value.get("scope")) {
        (Some("newDecision" | "scopeChange"), Some(scope)) => Some(scope),
        (Some("openedScope" | "rotatedScope"), None) => None,
        (Some("newDecision" | "scopeChange" | "openedScope" | "rotatedScope"), _) => {
            return Err(input_error("scope"));
        }
        _ => return Err(input_error("basis")),
    };
    match (kind, scope, previous) {
        (Some("newDecision"), Some(scope), None) => Ok(SealBasis::NewDecision { scope }),
        (Some("openedScope"), None, None) => Ok(SealBasis::OpenedScope {
            copy: copy()?,
            now: text_field(value, "now")?,
        }),
        (Some("rotatedScope"), None, Some(previous)) => Ok(SealBasis::RotatedScope {
            copy: copy()?,
            previous,
            now: text_field(value, "now")?,
        }),
        (Some("rotatedScope"), None, None) => Err(input_error("previousMemberSecret")),
        (Some("scopeChange"), Some(scope), None) => Ok(SealBasis::ScopeChange {
            copy: copy()?,
            scope,
            now: text_field(value, "now")?,
        }),
        _ => Err(input_error("basis")),
    }
}

/// [`mcp_objects::check_member_secret_successor`] for the facades.
pub fn check_member_secret_successor(previous: &[u8], next: &[u8]) -> Result<(), JsError> {
    mcp_objects::check_member_secret_successor(previous, next).map_err(core_error)
}

/// Whether the OAuth `resource` names the server `{ url, host }`, as every reader checks it. A
/// server that no reader accepts, such as a host that is not the URL's, never matches.
pub fn resource_matches(server: &Value, resource: &str) -> Result<bool, JsError> {
    let (url, host) = (text_field(server, "url")?, text_field(server, "host")?);
    Ok(crate::vault_plaintext::schema::mcp::server(server).is_ok()
        && crate::vault_plaintext::schema::mcp::resource_matches(url, host, resource))
}

pub fn scope_covers(scope: &Value, tool: &str, access_name: &str) -> Result<bool, JsError> {
    Ok(scope_includes(scope, tool, access(access_name)?))
}

/// Plaintext and keys of a package, which cross a facade only as bytes and handles.
pub struct PackageSecrets<'a> {
    pub member_secret: &'a [u8],
    /// Present exactly when `input.keyEntry` is.
    pub key_member_secret: Option<Zeroizing<Vec<u8>>>,
    pub recipient_public_key: &'a [u8],
    pub vault_signing_key: &'a SecretKey,
    /// The MemberSecret a `rotatedScope` basis replaces; absent otherwise.
    pub previous_member_secret: Option<Zeroizing<Vec<u8>>>,
    /// The Vault key that opens and seals the members' copy; needed except for a new decision.
    pub vault_key: Option<&'a SecretKey>,
}

/// Seals a package at `input.packageRevision`: `{ package, memberScope }`, where `memberScope` is
/// the copy for the new revision, or null for a new decision, whose copy the member seals with
/// `seal` of `mcpGrantScope`.
pub fn seal_access_package(input: &Value, secrets: PackageSecrets<'_>) -> Result<String, JsError> {
    let revision = u64_field(input, "packageRevision")?;
    let grant = McpAccessGrant {
        entry: entry_scope(input)?,
        mcp_revision: u64_field(input, "mcpRevision")?,
        grant_id: id(input, "grantId")?,
        agent_id: id(input, "agentId")?,
        agent_access_epoch: u32_field(input, "agentAccessEpoch")?,
        recipient_key_version: u32_field(input, "recipientAgentKeyVersion")?,
        recipient_public_key: RecipientPublicKey::new(
            input["recipientKeySuiteId"].as_str().unwrap_or_default(),
            secrets.recipient_public_key.to_vec(),
        )
        .map_err(|code| core_error(code.into()))?,
    };
    let key_entry = match (
        input.get("keyEntry").filter(|value| !value.is_null()),
        secrets.key_member_secret,
    ) {
        (Some(entry), Some(encoded_member_secret)) => Some(McpKeyEntry {
            entry_id: id(entry, "entryId")?,
            entry_revision: u64_field(entry, "entryRevision")?,
            encoded_member_secret,
        }),
        (None, None) => None,
        _ => return Err(input_error("keyEntry")),
    };
    let copy = &input["basis"]["copy"];
    let envelope: Option<McpObjectEnvelope> =
        (!copy.is_null()).then(|| typed(copy, "copy")).transpose()?;
    let vault_key = secrets
        .vault_key
        .map(|key| key.require(&[KeyKind::VaultKey]).map_err(handle_error))
        .transpose()?;
    // The scope travels only inside the basis that may name one.
    if input.get("scope").is_some() {
        return Err(input_error("scope"));
    }
    let seal_input = SealMcpAccessInput {
        grant: &grant,
        encoded_member_secret: secrets.member_secret,
        key_entry: key_entry.as_ref(),
        basis: seal_basis(
            &input["basis"],
            envelope.as_ref(),
            vault_key,
            secrets.previous_member_secret.as_deref().map(Vec::as_slice),
        )?,
    };
    let publication = typed(&input["vaultSigningPublication"], "vaultSigningPublication")?;
    let signer = signer(&publication, secrets.vault_signing_key)?;
    let (package, member_scope) = if matches!(seal_input.basis, SealBasis::NewDecision { .. }) {
        (seal_package(&seal_input, &signer, revision), None)
    } else {
        match reseal_package(&seal_input, &signer, revision) {
            Ok((package, copy)) => (Ok(package), Some(copy)),
            Err(error) => (Err(error), None),
        }
    };
    let package = package.map_err(core_error)?;
    to_json(&serde_json::json!({ "package": package, "memberScope": member_scope }))
}

fn signer<'a>(
    publication: &'a SigningKeyPublication,
    key: &'a SecretKey,
) -> Result<VaultSigner<'a>, JsError> {
    Ok(VaultSigner {
        publication,
        private_key: key
            .require(&[KeyKind::SigningPrivateKey])
            .map_err(handle_error)?,
    })
}

/// The `{ arguments, tool, truncated }` of one audited MCP call as RFC 8785 text. The envelope is
/// the wire form the runtime sealed; `expected` holds the audit row's `organizationId`, `vaultId`,
/// `entryId`, `grantId`, `agentId`, `eventId`, `toolRef` and the verified Vault manifest's
/// `vaultAgentMessageKeySuiteId`; `agent_signing_key` is the Agent's current publication.
pub fn open_call_details(
    envelope: &Value,
    private_keys: &Value,
    vault_key: &[u8],
    agent_signing_key: &Value,
    expected: &Value,
) -> Result<String, JsError> {
    let agent_signing_key: SigningKeyPublication = typed(agent_signing_key, "agentSigningKey")?;
    let expected: crate::mcp_call_details::ExpectedMcpCallDetails = typed(expected, "expected")?;
    let private_keys = private_keys
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    crate::mcp_call_details::open_mcp_call_details(
        envelope,
        private_keys,
        vault_key,
        &agent_signing_key,
        &expected,
    )
    .map(|document| document.as_value().to_string())
    .map_err(core_error)
}

/// The Agent's side of a package and of an access reason, for consumers' tests.
#[cfg(feature = "test-vectors")]
pub mod test_vectors {
    use super::*;
    use crate::mcp_access::{ExpectedMcpAccessContext, OpenedMcpAccessPackage};
    use crate::{
        AgentEncryptionKeys, AgentSigningIdentity, Ed25519Identity, EncryptedReasonContext,
        EncryptionIdentity, HybridSigningIdentity, RecipientKeyKind, WrapperSuite,
    };

    pub fn open_access_package(
        package: &Value,
        agent_private_key: &[u8],
        expected: &Value,
    ) -> Result<OpenedMcpAccessPackage, JsError> {
        let identity = EncryptionIdentity::from_suite_private_key(
            WrapperSuite::XWingV1,
            agent_private_key.to_vec(),
        )
        .map_err(core_error)?;
        let keys = AgentEncryptionKeys::new(identity, None).map_err(core_error)?;
        let context = ExpectedMcpAccessContext {
            organization_id: id(expected, "organizationId")?,
            vault_id: id(expected, "vaultId")?,
            mcp_entry_id: id(expected, "mcpEntryId")?,
            grant_id: id(expected, "grantId")?,
            agent_id: id(expected, "agentId")?,
            agent_access_epoch: u32_field(expected, "agentAccessEpoch")?,
            mcp_revision: u64_field(expected, "mcpRevision")?,
            package_revision: u64_field(expected, "packageRevision")?,
            recipient_agent_key_version: u32_field(expected, "recipientAgentKeyVersion")?,
            vault_signing_key: typed(
                &expected["vaultSigningPublication"],
                "vaultSigningPublication",
            )?,
        };
        crate::mcp_access::open(&typed(package, "package")?, &keys, &context).map_err(core_error)
    }

    /// `{ envelope, agentSigningKey }` from a fresh hybrid Agent key. `context` holds the scope,
    /// `grantId`, `agentId`, `memberKeyGeneration` and `agentMessageKeyVersion`. Purposes and key
    /// kinds are registry numbers, as clients map them before opening.
    pub fn seal_access_reason(
        reason: &str,
        mcp_scope: &Value,
        context: &Value,
        vault_message_public_key: &[u8],
    ) -> Result<Value, JsError> {
        let recipient = RecipientPublicKey::new(
            WrapperSuite::XWingV1.id(),
            vault_message_public_key.to_vec(),
        )
        .map_err(|code| core_error(code.into()))?;
        let scope = entry_scope(context)?;
        let hybrid = HybridSigningIdentity::generate().map_err(core_error)?;
        let publication = hybrid.publication();
        let ed25519 = Ed25519Identity::generate().map_err(core_error)?;
        let envelope = crate::seal_mcp_access_reason(
            reason,
            mcp_scope,
            EncryptedReasonContext {
                organization_id: scope.organization_id,
                vault_id: scope.vault_id,
                entry_id: scope.entry_id,
                grant_request_id: id(context, "grantId")?,
                agent_id: id(context, "agentId")?,
                request_revision: 1,
                reason_key_version: 1,
                agent_message_key_version: u32_field(context, "agentMessageKeyVersion")?,
                member_key_generation: u32_field(context, "memberKeyGeneration")?,
                requested_methods: crate::reason::MCP_CALL_METHOD,
                recipient_agent_message_key_fingerprint: recipient
                    .fingerprint(RecipientKeyKind::VaultAgentMessage),
                recipient_agent_message_public_key: recipient,
            },
            &AgentSigningIdentity::new(ed25519, Some(hybrid)),
        )
        .map_err(core_error)?;
        let mut sealed =
            serde_json::json!({ "envelope": envelope, "agentSigningKey": publication });
        sealed["envelope"]["descriptor"]["purpose"] = 9.into();
        let wrapper = &mut sealed["envelope"]["wrappedReasonDek"]["descriptor"];
        wrapper["purpose"] = 3.into();
        wrapper["recipientKeyKind"] = 4.into();
        Ok(sealed)
    }

    /// `{ envelope, agentSigningKey }`: the details of one MCP call in the runtime's wire form,
    /// from a fresh hybrid Agent key. `context` holds the scope, `grantId`, `agentId`, `eventId`,
    /// `toolRef`, `memberKeyGeneration` and `agentMessageKeyVersion`.
    pub fn seal_call_details(
        tool: &str,
        arguments: &Value,
        context: &Value,
        vault_message_public_key: &[u8],
    ) -> Result<Value, JsError> {
        let recipient = RecipientPublicKey::new(
            WrapperSuite::XWingV1.id(),
            vault_message_public_key.to_vec(),
        )
        .map_err(|code| core_error(code.into()))?;
        let scope = entry_scope(context)?;
        let hybrid = HybridSigningIdentity::generate().map_err(core_error)?;
        let publication = hybrid.publication();
        let ed25519 = Ed25519Identity::generate().map_err(core_error)?;
        let envelope = crate::mcp_call_details::seal_mcp_call_details(
            tool,
            arguments,
            crate::mcp_call_details::McpCallDetailsContext {
                organization_id: scope.organization_id,
                vault_id: scope.vault_id,
                entry_id: scope.entry_id,
                grant_id: id(context, "grantId")?,
                agent_id: id(context, "agentId")?,
                event_id: id(context, "eventId")?,
                tool_ref: text_field(context, "toolRef")?.to_owned(),
                agent_message_key_version: u32_field(context, "agentMessageKeyVersion")?,
                member_key_generation: u32_field(context, "memberKeyGeneration")?,
                recipient_agent_message_key_fingerprint: recipient
                    .fingerprint(RecipientKeyKind::VaultAgentMessage),
                recipient_agent_message_public_key: recipient,
            },
            &AgentSigningIdentity::new(ed25519, Some(hybrid)),
        )
        .map_err(core_error)?;
        Ok(serde_json::json!({ "envelope": envelope, "agentSigningKey": publication }))
    }
}
