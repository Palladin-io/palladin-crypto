//! mcp-access v1 for Member clients. Documents and contexts cross as JSON text; keys cross only
//! as handles and MemberSecret plaintext only as bytes.

use palladin_crypto::key_handle::KeyKind;
use palladin_crypto::mcp_json::{self, PackageSecrets};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::entry::core_error;
use crate::handle::SecretKeyHandle;
use crate::protocol::json;

#[wasm_bindgen(js_name = mcpSealObject)]
pub fn mcp_seal_object(
    kind: &str,
    key: &SecretKeyHandle,
    context_json: &str,
    document_json: &str,
) -> Result<String, JsError> {
    let document = mcp_json::secret_document(document_json);
    mcp_json::seal(kind, key.key(), &json(context_json), document).map_err(core_error)
}

#[wasm_bindgen(js_name = mcpOpenObject)]
pub fn mcp_open_object(
    kind: &str,
    key: &SecretKeyHandle,
    context_json: &str,
    envelope_json: &str,
) -> Result<String, JsError> {
    mcp_json::open(kind, key.key(), &json(context_json), &json(envelope_json))
        .map(|document| document.as_value().to_string())
        .map_err(core_error)
}

#[wasm_bindgen(js_name = mcpOpenApprovedCatalog)]
pub fn mcp_open_approved_catalog(
    key: &SecretKeyHandle,
    context_json: &str,
    envelope_json: &str,
) -> Result<String, JsError> {
    mcp_json::open_approved(key.key(), &json(context_json), &json(envelope_json))
        .map(|document| document.as_value().to_string())
        .map_err(core_error)
}

#[wasm_bindgen(js_name = mcpServerOrigin)]
pub fn mcp_server_origin(url: &str) -> Result<String, JsError> {
    mcp_json::origin_of_server(url).map_err(core_error)
}

/// A fresh nonce and the blind tunnel commitment to `host` (contract §14.1), as JSON
/// `{ hostCommitment, nonce }`. The panel sends only the commitment to the backend.
#[wasm_bindgen(js_name = mcpTunnelHostCommitment)]
pub fn mcp_tunnel_host_commitment(host: &str) -> Result<String, JsError> {
    let (host_commitment, nonce) = palladin_mcp_tunnel::host::new_commitment(host)
        .map_err(|_| crate::error("McpTunnelError", "host-rejected"))?;
    Ok(serde_json::json!({ "hostCommitment": host_commitment, "nonce": nonce }).to_string())
}

#[wasm_bindgen(js_name = mcpGenerateKeys)]
pub fn mcp_generate_keys() -> Result<String, JsError> {
    mcp_json::generate_keys()
        .map(|keys| keys.as_value().to_string())
        .map_err(core_error)
}

#[wasm_bindgen(js_name = mcpKeyFromValue)]
pub fn mcp_key_from_value(kind: &str, value: &str) -> Result<SecretKeyHandle, JsError> {
    mcp_json::key_from_value(kind, value)
        .map(SecretKeyHandle::from_key)
        .map_err(core_error)
}

#[wasm_bindgen(js_name = mcpToolRef)]
pub fn mcp_tool_ref(
    catalog_key: &SecretKeyHandle,
    scope_json: &str,
    name: &str,
) -> Result<String, JsError> {
    mcp_json::tool_ref(catalog_key.key(), &json(scope_json), name).map_err(core_error)
}

#[wasm_bindgen(js_name = mcpToolDigest)]
pub fn mcp_tool_digest(
    catalog_key: &SecretKeyHandle,
    scope_json: &str,
    tool_json: &str,
) -> Result<String, JsError> {
    mcp_json::tool_digest(catalog_key.key(), &json(scope_json), &json(tool_json))
        .map_err(core_error)
}

#[wasm_bindgen(js_name = mcpApprovedToolsDigest)]
pub fn mcp_approved_tools_digest(tools_json: &str) -> Result<String, JsError> {
    mcp_json::approved_tools_digest(&json(tools_json)).map_err(core_error)
}

#[wasm_bindgen(js_name = mcpToolChanged)]
pub fn mcp_tool_changed(stored_json: &str, listed_json: &str) -> Result<bool, JsError> {
    mcp_json::tool_changed(&json(stored_json), &json(listed_json)).map_err(core_error)
}

/// The raw response texts; nothing parses them before the core.
#[wasm_bindgen(js_name = mcpListTools)]
pub fn mcp_list_tools(messages: Vec<String>) -> Result<String, JsError> {
    mcp_json::list_tools(&messages).map_err(core_error)
}

/// `max_bytes` is a number and not `u32`, because wasm-bindgen would wrap a negative budget.
#[wasm_bindgen(js_name = mcpReduceCatalog)]
#[allow(clippy::cast_possible_truncation)]
pub fn mcp_reduce_catalog(listed_json: &str, max_bytes: f64) -> Result<String, JsError> {
    mcp_json::reduce(&json(listed_json), max_bytes as i64).map_err(core_error)
}

#[wasm_bindgen(js_name = mcpCatalogRef)]
pub fn mcp_catalog_ref(
    catalog_key: &SecretKeyHandle,
    scope_json: &str,
    tools_json: &str,
) -> Result<String, JsError> {
    mcp_json::catalog_ref(catalog_key.key(), &json(scope_json), &json(tools_json))
        .map_err(core_error)
}

#[wasm_bindgen(js_name = mcpToolAccess)]
pub fn mcp_tool_access(
    annotations_json: &str,
    classification: Option<String>,
) -> Result<String, JsError> {
    mcp_json::access_of_tool(annotations_json, classification.as_deref())
        .map(str::to_owned)
        .map_err(core_error)
}

/// Throws `mcp-keys-changed` unless `next` may follow `previous` as a revision of one MCP Entry.
#[wasm_bindgen(js_name = mcpCheckMemberSecretSuccessor)]
pub fn mcp_check_member_secret_successor(previous: Vec<u8>, next: Vec<u8>) -> Result<(), JsError> {
    let (previous, next) = (Zeroizing::new(previous), Zeroizing::new(next));
    mcp_json::check_member_secret_successor(&previous, &next).map_err(core_error)
}

#[wasm_bindgen(js_name = mcpResourceMatches)]
pub fn mcp_resource_matches(server_json: &str, resource: &str) -> Result<bool, JsError> {
    mcp_json::resource_matches(&json(server_json), resource).map_err(core_error)
}

#[wasm_bindgen(js_name = mcpScopeIncludes)]
pub fn mcp_scope_includes(scope_json: &str, tool: &str, access: &str) -> Result<bool, JsError> {
    mcp_json::scope_covers(&json(scope_json), tool, access).map_err(core_error)
}

/// A member's new decision; no Vault key is needed.
#[wasm_bindgen(js_name = mcpSealAccessPackage)]
pub fn mcp_seal_access_package(
    input_json: &str,
    member_secret: Vec<u8>,
    key_member_secret: Option<Vec<u8>>,
    recipient_public_key: &[u8],
    vault_signing_private_key: &SecretKeyHandle,
) -> Result<String, JsError> {
    let member_secret = Zeroizing::new(member_secret);
    let secrets = PackageSecrets {
        member_secret: &member_secret,
        key_member_secret: key_member_secret.map(Zeroizing::new),
        recipient_public_key,
        vault_signing_key: vault_signing_private_key.key(),
        previous_member_secret: None,
        vault_key: None,
    };
    mcp_json::seal_access_package(&json(input_json), secrets).map_err(core_error)
}

/// A later seal from the encrypted members' copy, which the core opens with `vault_key`.
#[wasm_bindgen(js_name = mcpResealAccessPackage)]
pub fn mcp_reseal_access_package(
    input_json: &str,
    member_secret: Vec<u8>,
    key_member_secret: Option<Vec<u8>>,
    recipient_public_key: &[u8],
    vault_signing_private_key: &SecretKeyHandle,
    vault_key: &SecretKeyHandle,
    previous_member_secret: Option<Vec<u8>>,
) -> Result<String, JsError> {
    let member_secret = Zeroizing::new(member_secret);
    let secrets = PackageSecrets {
        member_secret: &member_secret,
        key_member_secret: key_member_secret.map(Zeroizing::new),
        recipient_public_key,
        vault_signing_key: vault_signing_private_key.key(),
        previous_member_secret: previous_member_secret.map(Zeroizing::new),
        vault_key: Some(vault_key.key()),
    };
    mcp_json::seal_access_package(&json(input_json), secrets).map_err(core_error)
}

#[wasm_bindgen(js_name = mcpOpenAccessReason)]
pub fn mcp_open_access_reason(
    envelope_json: &str,
    private_keys_json: &str,
    vault_key: &SecretKeyHandle,
    agent_signing_json: &str,
    expected_json: &str,
) -> Result<String, JsError> {
    let vault_key = vault_key.bytes(&[KeyKind::VaultKey])?;
    let keys = json(private_keys_json);
    palladin_crypto::reason_open::open_mcp_access(
        &json(envelope_json),
        keys.as_array().map(Vec::as_slice).unwrap_or_default(),
        vault_key,
        &json(agent_signing_json),
        &json(expected_json),
    )
    .map(|reason| reason.as_value().to_string())
    .map_err(core_error)
}

#[wasm_bindgen(js_name = mcpOpenCallDetails)]
pub fn mcp_open_call_details(
    envelope_json: &str,
    private_keys_json: &str,
    vault_key: &SecretKeyHandle,
    agent_signing_key_json: &str,
    expected_json: &str,
) -> Result<String, JsError> {
    let vault_key = vault_key.bytes(&[KeyKind::VaultKey])?;
    mcp_json::open_call_details(
        &json(envelope_json),
        &json(private_keys_json),
        vault_key,
        &json(agent_signing_key_json),
        &json(expected_json),
    )
    .map_err(core_error)
}

#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = mcpSealCallDetails)]
pub fn mcp_seal_call_details(
    tool: &str,
    arguments_json: &str,
    context_json: &str,
    vault_message_public_key: &[u8],
) -> Result<String, JsError> {
    mcp_json::test_vectors::seal_call_details(
        tool,
        &json(arguments_json),
        &json(context_json),
        vault_message_public_key,
    )
    .map(|sealed| sealed.to_string())
    .map_err(core_error)
}

#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = mcpOpenAccessPackage)]
pub fn mcp_open_access_package(
    package_json: &str,
    agent_private_key: &[u8],
    expected_json: &str,
) -> Result<String, JsError> {
    mcp_json::test_vectors::open_access_package(
        &json(package_json),
        agent_private_key,
        &json(expected_json),
    )
    .map(|opened| opened.payload().to_string())
    .map_err(core_error)
}

#[cfg(feature = "test-vectors")]
#[wasm_bindgen(js_name = mcpSealAccessReason)]
pub fn mcp_seal_access_reason(
    reason: &str,
    scope_json: &str,
    context_json: &str,
    vault_message_public_key: &[u8],
) -> Result<String, JsError> {
    mcp_json::test_vectors::seal_access_reason(
        reason,
        &json(scope_json),
        &json(context_json),
        vault_message_public_key,
    )
    .map(|sealed| sealed.to_string())
    .map_err(core_error)
}
