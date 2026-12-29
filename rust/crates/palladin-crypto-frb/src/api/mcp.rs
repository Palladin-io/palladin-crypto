//! mcp-access v1 for Member clients, as in `palladin-crypto-wasm`. Documents and contexts cross
//! as JSON text; keys cross only as handles and MemberSecret plaintext only as bytes.

use flutter_rust_bridge::frb;
use palladin_crypto::key_handle::KeyKind;
use palladin_crypto::mcp_json::{self, PackageSecrets};
use zeroize::Zeroizing;

use super::error::{CryptoResult, PalladinCryptoException};
use super::handle::SecretKeyHandle;
use super::protocol::json;
use super::transfer::core_error;

/// Seals a token state, catalog, tool policy, catalog proposal or member grant scope. `kind` is
/// the envelope purpose name (`mcpTokenState`, `mcpCatalog`, …).
#[frb(sync)]
pub fn mcp_seal_object(
    kind: String,
    key: &SecretKeyHandle,
    context_json: String,
    document_json: String,
) -> CryptoResult<String> {
    let document = Zeroizing::new(document_json);
    let document = mcp_json::secret_document(&document);
    mcp_json::seal(&kind, key.key(), &json(&context_json), document).map_err(core_error)
}

/// Opens an object for exactly the coordinates in `context_json`, which come from authenticated
/// state and never from the envelope. A token state also needs `issuer` and
/// `serverOrigin` (`mcp_server_origin` of the opened `server.url`).
#[frb(sync)]
pub fn mcp_open_object(
    kind: String,
    key: &SecretKeyHandle,
    context_json: String,
    envelope_json: String,
) -> CryptoResult<String> {
    mcp_json::open(
        &kind,
        key.key(),
        &json(&context_json),
        &json(&envelope_json),
    )
    .map(|document| document.as_value().to_string())
    .map_err(core_error)
}

/// Opens the catalog of a server in approval mode. `context_json` also holds `approvedCatalogRef`
/// and `approvedToolsDigest` of the opened policy; a missing one is an error.
#[frb(sync)]
pub fn mcp_open_approved_catalog(
    key: &SecretKeyHandle,
    context_json: String,
    envelope_json: String,
) -> CryptoResult<String> {
    mcp_json::open_approved(key.key(), &json(&context_json), &json(&envelope_json))
        .map(|document| document.as_value().to_string())
        .map_err(core_error)
}

/// [`mcp_open_object`] on a Rust worker thread, for a catalog or proposal that would block the UI
/// isolate; other kinds are small and stay synchronous. The key stays a handle inside the core.
pub fn mcp_open_object_async(
    kind: String,
    key: &SecretKeyHandle,
    context_json: String,
    envelope_json: String,
) -> CryptoResult<String> {
    if !matches!(kind.as_str(), "mcpCatalog" | "mcpCatalogProposal") {
        return Err(PalladinCryptoException::new(
            "TypeError",
            "Invalid MCP input kind",
        ));
    }
    mcp_open_object(kind, key, context_json, envelope_json)
}

/// [`mcp_open_approved_catalog`] on a Rust worker thread.
pub fn mcp_open_approved_catalog_async(
    key: &SecretKeyHandle,
    context_json: String,
    envelope_json: String,
) -> CryptoResult<String> {
    mcp_open_approved_catalog(key, context_json, envelope_json)
}

/// The `serverOrigin` of a token state for a `server.url`.
#[frb(sync)]
pub fn mcp_server_origin(url: String) -> CryptoResult<String> {
    mcp_json::origin_of_server(&url).map_err(core_error)
}

/// Fresh `{ stateKey, catalogKey, policyKey }` values for the content of a new MCP Entry.
#[frb(sync)]
pub fn mcp_generate_keys() -> CryptoResult<String> {
    mcp_json::generate_keys()
        .map(|keys| keys.as_value().to_string())
        .map_err(core_error)
}

/// The handle of a key value of an opened MemberSecret; `kind` is `mcp-state-key`,
/// `mcp-catalog-key` or `mcp-policy-key`.
#[frb(sync)]
pub fn mcp_key_from_value(kind: String, value: String) -> CryptoResult<SecretKeyHandle> {
    let value = Zeroizing::new(value);
    mcp_json::key_from_value(&kind, &value)
        .map(SecretKeyHandle::from_key)
        .map_err(core_error)
}

#[frb(sync)]
pub fn mcp_tool_ref(
    catalog_key: &SecretKeyHandle,
    scope_json: String,
    name: String,
) -> CryptoResult<String> {
    mcp_json::tool_ref(catalog_key.key(), &json(&scope_json), &name).map_err(core_error)
}

/// `tool_json` is a tool that `mcp_reduce_catalog` returned or an opened submission holds.
#[frb(sync)]
pub fn mcp_tool_digest(
    catalog_key: &SecretKeyHandle,
    scope_json: String,
    tool_json: String,
) -> CryptoResult<String> {
    mcp_json::tool_digest(catalog_key.key(), &json(&scope_json), &json(&tool_json))
        .map_err(core_error)
}

/// `approvedToolsDigest` of a tool policy, from the catalog tools the member sees.
#[frb(sync)]
pub fn mcp_approved_tools_digest(tools_json: String) -> CryptoResult<String> {
    mcp_json::approved_tools_digest(&json(&tools_json)).map_err(core_error)
}

/// Whether a stored tool differs from the listed one, or showed a shortened text the reduction
/// never makes from it.
#[frb(sync)]
pub fn mcp_tool_changed(stored_json: String, listed_json: String) -> CryptoResult<bool> {
    mcp_json::tool_changed(&json(&stored_json), &json(&listed_json)).map_err(core_error)
}

/// `{ tools, skippedToolCount }`: the tools every client may offer. `messages` are the raw JSON
/// texts of the `tools/list` responses, one per page; never pass parsed and encoded values.
#[frb(sync)]
pub fn mcp_list_tools(messages: Vec<String>) -> CryptoResult<String> {
    mcp_json::list_tools(&messages).map_err(core_error)
}

/// The catalog reduction every producer uses: the tools of an `mcp_list_tools` result in at most `max_bytes` of canonical JSON, or
/// `mcp-catalog-too-large`.
#[frb(sync)]
pub fn mcp_reduce_catalog(listed_json: String, max_bytes: i64) -> CryptoResult<String> {
    mcp_json::reduce(&json(&listed_json), max_bytes).map_err(core_error)
}

#[frb(sync)]
pub fn mcp_catalog_ref(
    catalog_key: &SecretKeyHandle,
    scope_json: String,
    tools_json: String,
) -> CryptoResult<String> {
    mcp_json::catalog_ref(catalog_key.key(), &json(&scope_json), &json(&tools_json))
        .map_err(core_error)
}

/// `read`, `write`, `destructive` or `unknown`. Annotations that do not parse and `unknown` as
/// the member's classification are errors.
#[frb(sync)]
pub fn mcp_tool_access(
    annotations_json: String,
    classification: Option<String>,
) -> CryptoResult<String> {
    mcp_json::access_of_tool(&annotations_json, classification.as_deref())
        .map(str::to_owned)
        .map_err(core_error)
}

/// Fails with `mcp-keys-changed` unless `next` may follow `previous` as a revision of one MCP
/// Entry. Call it before sealing every new revision.
#[frb(sync)]
pub fn mcp_check_member_secret_successor(previous: Vec<u8>, next: Vec<u8>) -> CryptoResult<()> {
    let (previous, next) = (Zeroizing::new(previous), Zeroizing::new(next));
    mcp_json::check_member_secret_successor(&previous, &next).map_err(core_error)
}

/// Whether the OAuth `resource` names the server `{ url, host }`, as every reader checks it.
#[frb(sync)]
pub fn mcp_resource_matches(server_json: String, resource: String) -> CryptoResult<bool> {
    mcp_json::resource_matches(&json(&server_json), &resource).map_err(core_error)
}

#[frb(sync)]
pub fn mcp_scope_includes(scope_json: String, tool: String, access: String) -> CryptoResult<bool> {
    mcp_json::scope_covers(&json(&scope_json), &tool, &access).map_err(core_error)
}

/// A member's new decision: `{ package, memberScope: null }`; the member seals the copy with
/// `mcp_seal_object` of `mcpGrantScope`.
#[frb(sync)]
pub fn mcp_seal_access_package(
    input_json: String,
    member_secret: Vec<u8>,
    key_member_secret: Option<Vec<u8>>,
    recipient_public_key: Vec<u8>,
    vault_signing_private_key: &SecretKeyHandle,
) -> CryptoResult<String> {
    let member_secret = Zeroizing::new(member_secret);
    let secrets = PackageSecrets {
        member_secret: &member_secret,
        key_member_secret: key_member_secret.map(Zeroizing::new),
        recipient_public_key: &recipient_public_key,
        vault_signing_key: vault_signing_private_key.key(),
        previous_member_secret: None,
        vault_key: None,
    };
    mcp_json::seal_access_package(&json(&input_json), secrets).map_err(core_error)
}

/// A later seal from the encrypted members' copy, which the core opens with `vault_key`:
/// `{ package, memberScope }` with the copy for the new revision. `previous_member_secret` is
/// required exactly for `rotatedScope`.
#[frb(sync)]
pub fn mcp_reseal_access_package(
    input_json: String,
    member_secret: Vec<u8>,
    key_member_secret: Option<Vec<u8>>,
    recipient_public_key: Vec<u8>,
    vault_signing_private_key: &SecretKeyHandle,
    vault_key: &SecretKeyHandle,
    previous_member_secret: Option<Vec<u8>>,
) -> CryptoResult<String> {
    let member_secret = Zeroizing::new(member_secret);
    let secrets = PackageSecrets {
        member_secret: &member_secret,
        key_member_secret: key_member_secret.map(Zeroizing::new),
        recipient_public_key: &recipient_public_key,
        vault_signing_key: vault_signing_private_key.key(),
        previous_member_secret: previous_member_secret.map(Zeroizing::new),
        vault_key: Some(vault_key.key()),
    };
    mcp_json::seal_access_package(&json(&input_json), secrets).map_err(core_error)
}

/// The `{ reason, mcpScope }` of an MCP access request, with every check of the reason contract.
/// The envelopes use the registry numbers for purposes and key kinds, as in `protocol`.
#[frb(sync)]
pub fn mcp_open_access_reason(
    envelope_json: String,
    private_keys_json: String,
    vault_key: &SecretKeyHandle,
    agent_signing_json: String,
    expected_json: String,
) -> CryptoResult<String> {
    let keys = json(&private_keys_json);
    palladin_crypto::reason_open::open_mcp_access(
        &json(&envelope_json),
        keys.as_array().map(Vec::as_slice).unwrap_or_default(),
        vault_key.bytes(&[KeyKind::VaultKey])?,
        &json(&agent_signing_json),
        &json(&expected_json),
    )
    .map(|reason| reason.as_value().to_string())
    .map_err(core_error)
}

/// The `{ arguments, tool, truncated }` of one audited MCP call. The envelope is the runtime's
/// wire form as Palladin returns it; `expected_json` holds the audit row's `organizationId`,
/// `vaultId`, `entryId`, `grantId`, `agentId`, `eventId`, `toolRef` and the verified Vault
/// manifest's `vaultAgentMessageKeySuiteId`; `agent_signing_key_json` is the Agent's current
/// signing key publication.
#[frb(sync)]
pub fn mcp_open_call_details(
    envelope_json: String,
    private_keys_json: String,
    vault_key: &SecretKeyHandle,
    agent_signing_key_json: String,
    expected_json: String,
) -> CryptoResult<String> {
    palladin_crypto::mcp_json::open_call_details(
        &json(&envelope_json),
        &json(&private_keys_json),
        vault_key.bytes(&[KeyKind::VaultKey])?,
        &json(&agent_signing_key_json),
        &json(&expected_json),
    )
    .map_err(core_error)
}
