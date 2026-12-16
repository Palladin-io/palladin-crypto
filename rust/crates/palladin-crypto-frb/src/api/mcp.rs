//! mcp-access v1 for Member clients, as in `palladin-crypto-wasm`. Documents and contexts cross
//! as JSON text; keys cross only as handles and MemberSecret plaintext only as bytes.

use flutter_rust_bridge::frb;
use palladin_crypto::key_handle::KeyKind;
use palladin_crypto::mcp_json::{self, PackageSecrets};
use zeroize::Zeroizing;

use super::error::CryptoResult;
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
    mcp_json::seal(&kind, key.key(), &json(&context_json), json(&document)).map_err(core_error)
}

/// Opens an object for exactly the coordinates in `context_json`, which come from authenticated
/// state and never from the envelope. A token state also needs `issuer`, and a catalog in
/// approval mode `approved: { catalogRef, toolsDigest }` from the opened policy.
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

/// Whether a stored tool differs from the full definition the server sends now, or showed a
/// shortened text the server never sent.
#[frb(sync)]
pub fn mcp_tool_changed(stored_json: String, definition_json: String) -> CryptoResult<bool> {
    mcp_json::tool_changed(&json(&stored_json), &json(&definition_json)).map_err(core_error)
}

/// The catalog reduction every producer uses: the tools of `definitions_json` (the full
/// definitions an MCP server sent) in at most `max_bytes` of canonical JSON, or
/// `mcp-catalog-too-large`.
#[frb(sync)]
pub fn mcp_reduce_catalog(definitions_json: String, max_bytes: i64) -> CryptoResult<String> {
    mcp_json::reduce(&definitions_json, max_bytes).map_err(core_error)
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

#[frb(sync)]
pub fn mcp_scope_includes(scope_json: String, tool: String, access: String) -> CryptoResult<bool> {
    mcp_json::scope_covers(&json(&scope_json), &tool, &access).map_err(core_error)
}

/// Seals an McpAccess package at `packageRevision`: 1 for a new grant, the current one + 1 after
/// a Vault signing key rotation. With `previous_json` it verifies that package with
/// `vaultSigningPublication` and seals the revision after it.
#[frb(sync)]
pub fn mcp_seal_access_package(
    input_json: String,
    member_secret: Vec<u8>,
    key_member_secret: Option<Vec<u8>>,
    recipient_public_key: Vec<u8>,
    vault_signing_private_key: &SecretKeyHandle,
    previous_json: Option<String>,
) -> CryptoResult<String> {
    let member_secret = Zeroizing::new(member_secret);
    let previous = previous_json.map(|text| json(&text));
    mcp_json::seal_access_package(
        &json(&input_json),
        PackageSecrets {
            member_secret: &member_secret,
            key_member_secret: key_member_secret.map(Zeroizing::new),
            recipient_public_key: &recipient_public_key,
            vault_signing_key: vault_signing_private_key.key(),
        },
        previous.as_ref(),
    )
    .map_err(core_error)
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
