//! palladin-protocol `contracts/mcp-access/v1`: the content of an `mcp` Entry and the documents
//! encrypted under its state, catalog and policy keys.

use url::{Host, Url};

use super::{
    Checked, Map, PlaintextError, Value, array, boolean, custom_fields, ensure, fail,
    is_canonical_uuid, is_nfc, js_length, literal, nfc, nullable, one_of, safe_integer, strict,
    string, value_any, value_text,
};
use crate::encoding::to_base64_url;
use crate::mcp_objects::{canonical, field_digest};
use crate::submission::is_instant;

const MAX_URL_BYTES: usize = 2048;
const MAX_HOST_BYTES: usize = 253;
const MAX_EXTRA_HEADERS: usize = 16;
pub(crate) const MAX_TOOLS: usize = 1000;
const MAX_REMOVED_TOOLS: usize = 500;
pub(crate) const MAX_TITLE_BYTES: usize = 256;
pub(crate) const MAX_DESCRIPTION_BYTES: usize = 8192;
const MAX_ANNOTATIONS_BYTES: usize = 4096;
pub(crate) const MAX_DEPTH: usize = 64;
/// The parser stops at 128 levels of a document. A listed tool crosses a facade inside three, so
/// a deeper member counts as unreadable for every client.
pub(crate) const READABLE_DEPTH: usize = 124;
/// Ends every shortened text.
pub(crate) const ELLIPSIS: char = '…';
/// Agent runtimes up to 0.0.24 refuse a longer discovery value.
const MAX_DISCOVERY_DESCRIPTION_BYTES: usize = 2048;
const FORBIDDEN_HEADERS: [&str; 6] = [
    "host",
    "accept",
    "cookie",
    "connection",
    "transfer-encoding",
    "origin",
];
const FORBIDDEN_HEADER_PREFIXES: [&str; 2] = ["content-", "mcp-"];
pub(crate) const DEFINITION_FIELDS: [&str; 6] = [
    "name",
    "title",
    "description",
    "inputSchema",
    "outputSchema",
    "annotations",
];
pub(crate) const REDUCIBLE_FIELDS: [&str; 4] =
    ["title", "description", "inputSchema", "outputSchema"];
pub(super) const DISCOVERY_FIELDS: [&str; 3] = ["mcp.authKind", "mcp.catalogKey", "mcp.host"];

/// The error a reader reports when the OAuth `resource` does not name the server.
pub(crate) const RESOURCE_MISMATCH: &str = "mcp-resource-mismatch";

/// The authority of an address in the one form every parser reads alike: exactly `https://`,
/// then up to the first `/` or `?`, not empty and without `@` or `%`.
fn authority(text: &str) -> Option<&str> {
    let rest = text
        .get(..8)
        .filter(|scheme| scheme.eq_ignore_ascii_case("https://"))
        .and(text.get(8..))?;
    let authority = &rest[..rest.find(['/', '?']).unwrap_or(rest.len())];
    (!authority.is_empty() && !authority.contains(['@', '%'])).then_some(authority)
}

/// The ASCII hostname of a public HTTPS URL without userinfo or fragment.
fn public_https_host(text: &str) -> Option<String> {
    if authority(text).is_none()
        || text.len() > MAX_URL_BYTES
        || !is_nfc(text)
        || text.contains('#')
        || text
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '\u{feff}' | '\\'))
    {
        return None;
    }
    let url = Url::parse(text).ok()?;
    if !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    let Some(Host::Domain(host)) = url.host() else {
        return None;
    };
    let name = host.trim_end_matches('.');
    let local = name == "localhost"
        || [".localhost", ".local", ".internal"]
            .iter()
            .any(|suffix| name.ends_with(suffix));
    (!local && host.len() <= MAX_HOST_BYTES).then(|| host.to_owned())
}

/// `https://host[:port]` of a public HTTPS URL: lowercase ASCII host, no default port, no slash.
pub(crate) fn server_origin(text: &str) -> Option<String> {
    public_https_host(text)?;
    Some(Url::parse(text).ok()?.origin().ascii_serialization())
}

/// A stored host must already be what the URL standard gives for it, so it is ASCII.
fn stored_host(value: &Value) -> Checked {
    let host = string(value)?;
    ensure(public_https_host(&format!("https://{host}")).as_deref() == Some(host))
}

fn https_url(value: &Value) -> Checked {
    ensure(public_https_host(string(value)?).is_some())
}

/// An issuer comes from metadata and has no stored host, so its authority is plain ASCII.
fn issuer_url(value: &Value) -> Checked {
    let text = string(value)?;
    ensure(public_https_host(text).is_some() && authority(text).is_some_and(|part| part.is_ascii()))
}

/// Whether `resource` names the server: its URL with the stored host, or its origin. Compared as
/// text after lowering the scheme and the ASCII letters of the host; a path of only `/` counts as
/// empty. Nothing else is normalized.
pub(crate) fn resource_matches(url: &str, host: &str, resource: &str) -> bool {
    let (Some(server), Some(named)) = (authority(url), authority(resource)) else {
        return false;
    };
    let bare = |rest: &'_ str| if rest == "/" { "" } else { rest }.to_owned();
    let port = server.rfind(':').map_or("", |index| &server[index..]);
    let expected = format!("https://{host}{port}{}", bare(&url[8 + server.len()..]));
    let named = format!(
        "https://{}{}",
        named.to_ascii_lowercase(),
        bare(&resource[8 + named.len()..])
    );
    named == expected || server_origin(url).is_some_and(|origin| origin == named)
}

/// Spec §1.5: a token for another service must never reach this server.
pub(crate) fn oauth_resource(server: &Value, auth: &Value) -> Checked {
    if auth["kind"] != "oauth" {
        return Ok(());
    }
    let (url, host, resource) = (
        string(&server["url"])?,
        string(&server["host"])?,
        string(&auth["resource"])?,
    );
    if resource_matches(url, host, resource) {
        Ok(())
    } else {
        Err(PlaintextError::Rule(RESOURCE_MISMATCH))
    }
}

pub(crate) fn server(value: &Value) -> Checked {
    let object = strict(value, &["url", "host"], &[])?;
    // Both sides are required: a refused URL must not equal a host that is not a text.
    let host = string(&object["host"])?;
    ensure(public_https_host(string(&object["url"])?).as_deref() == Some(host))
}

fn is_token(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

fn header_name(value: &Value) -> Checked {
    let name = string(value)?.to_ascii_lowercase();
    ensure(
        is_token(&name)
            && !FORBIDDEN_HEADERS.contains(&name.as_str())
            && !FORBIDDEN_HEADER_PREFIXES
                .iter()
                .any(|prefix| name.starts_with(prefix)),
    )
}

/// A header value may hold any text except the control characters that could end the header.
fn header_value(value: &Value) -> Checked {
    ensure(string(value)?.chars().all(|c| c == '\t' || !c.is_control()))
}

/// Sorted, unique RFC 6749 scope tokens.
fn scopes(value: &Value) -> Checked {
    let scopes = array(value)?
        .iter()
        .map(string)
        .collect::<Result<Vec<_>, _>>()?;
    let valid = scopes.iter().all(|scope| {
        !scope.is_empty()
            && scope
                .bytes()
                .all(|byte| byte.is_ascii_graphic() && byte != b'"' && byte != b'\\')
    });
    ensure(valid && strictly_ascending(&scopes))
}

fn strictly_ascending(values: &[&str]) -> bool {
    values
        .windows(2)
        .all(|pair| pair[0].as_bytes() < pair[1].as_bytes())
}

fn positive_u32(value: &Value) -> Checked {
    ensure(
        value
            .as_u64()
            .is_some_and(|number| (1..=u64::from(u32::MAX)).contains(&number)),
    )
}

fn non_empty(value: &Value) -> Checked {
    value_text(value, 1, usize::MAX)
}

fn canonical_uuid(value: &Value) -> Checked {
    ensure(string(value).is_ok_and(is_canonical_uuid))
}

fn key_bytes(value: &Value) -> Checked {
    ensure(
        crate::encoding::from_base64_url(string(value)?, Some(32))
            .is_ok_and(|bytes| zeroize::Zeroizing::new(bytes).len() == 32),
    )
}

fn instant(value: &Value) -> Checked {
    let text = string(value)?;
    // One instant has exactly one form: no trailing zero in the fraction and no leap second.
    let one_form = !(text.contains('.') && text.ends_with("0Z")) && text.get(17..19) != Some("60");
    ensure(is_instant(text) && one_form)
}

/// Where the API key of an `auth.kind: "header"` server is.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeaderSecret {
    /// `keyEntryId` names the Key Entry (MemberSecret).
    KeyEntry,
    /// `keyEntryId` and the key itself as `secret` (McpAccess package).
    KeyEntryAndValue,
    /// Neither: the submission carries the key as `apiKey`.
    Separate,
}

/// `auth` and the `extraHeaders` allowed next to it.
pub(crate) fn auth_and_headers(
    auth: &Value,
    extra_headers: &Value,
    secret: HeaderSecret,
) -> Checked {
    let reserved = match auth.get("kind").and_then(Value::as_str) {
        Some("oauth") => {
            let object = strict(
                auth,
                &[
                    "kind",
                    "issuer",
                    "resource",
                    "scopes",
                    "preRegisteredClient",
                    "subject",
                    "accountLabel",
                ],
                &[],
            )?;
            issuer_url(&object["issuer"])?;
            https_url(&object["resource"])?;
            scopes(&object["scopes"])?;
            nullable(&object["preRegisteredClient"], |client| {
                let client = strict(
                    client,
                    &["clientId", "clientSecret", "tokenEndpointAuthMethod"],
                    &[],
                )?;
                non_empty(&client["clientId"])?;
                nullable(&client["clientSecret"], non_empty)?;
                nfc(&client["tokenEndpointAuthMethod"], 1, 64)
            })?;
            nullable(&object["subject"], non_empty)?;
            nullable(&object["accountLabel"], |label| nfc(label, 1, 256))?;
            "authorization".to_owned()
        }
        Some("header") => {
            let mut required = vec!["kind", "headerName", "prefix"];
            match secret {
                HeaderSecret::KeyEntry => required.push("keyEntryId"),
                HeaderSecret::KeyEntryAndValue => required.extend(["keyEntryId", "secret"]),
                HeaderSecret::Separate => {}
            }
            let object = strict(auth, &required, &[])?;
            header_name(&object["headerName"])?;
            header_value(&object["prefix"])?;
            object.get("keyEntryId").map_or(Ok(()), canonical_uuid)?;
            if let Some(secret) = object.get("secret") {
                api_key(secret)?;
            }
            string(&object["headerName"])?.to_ascii_lowercase()
        }
        _ => return fail(),
    };
    let headers = array(extra_headers)?;
    ensure(headers.len() <= MAX_EXTRA_HEADERS)?;
    let mut names = std::collections::BTreeSet::from([reserved]);
    headers.iter().try_for_each(|header| {
        let header = strict(header, &["name", "value"], &[])?;
        header_name(&header["name"])?;
        header_value(&header["value"])?;
        ensure(names.insert(string(&header["name"])?.to_ascii_lowercase()))
    })
}

/// An API key that can be sent as a header value.
pub(crate) fn api_key(value: &Value) -> Checked {
    non_empty(value)?;
    header_value(value)
}

pub(crate) fn state_key(value: &Value) -> Checked {
    let object = strict(value, &["version", "value"], &[])?;
    ensure(
        safe_integer(&object["version"])
            .is_some_and(|version| version > 0 && u32::try_from(version).is_ok()),
    )?;
    key_bytes(&object["value"])
}

/// `catalogKey` and `policyKey`.
pub(crate) fn unversioned_key(value: &Value) -> Checked {
    key_bytes(&strict(value, &["value"], &[])?["value"])
}

pub(crate) fn sign_in_entry_id(value: &Value) -> Checked {
    nullable(value, canonical_uuid)
}

pub(super) fn content(value: &Value) -> Checked {
    let object = strict(
        value,
        &[
            "server",
            "auth",
            "extraHeaders",
            "stateKey",
            "catalogKey",
            "policyKey",
            "signInEntryId",
            "notes",
            "customFields",
        ],
        &[],
    )?;
    server(&object["server"])?;
    auth_and_headers(
        &object["auth"],
        &object["extraHeaders"],
        HeaderSecret::KeyEntry,
    )?;
    oauth_resource(&object["server"], &object["auth"])?;
    state_key(&object["stateKey"])?;
    unversioned_key(&object["catalogKey"])?;
    unversioned_key(&object["policyKey"])?;
    sign_in_entry_id(&object["signInEntryId"])?;
    nullable(&object["notes"], value_any)?;
    custom_fields(&object["customFields"])
}

/// The catalog key and host reach Agents exactly when the Entry is discoverable. The description
/// follows the member's choice, as for every other type.
pub(super) fn field_access(secret: &Value) -> Checked {
    let discovery = if secret["discoverable"] == true {
        "discovery"
    } else {
        "never"
    };
    let access = secret["agentFieldAccess"]
        .as_object()
        .ok_or(PlaintextError::Schema)?;
    for (field, mode) in access {
        let allowed = match field.as_str() {
            field if DISCOVERY_FIELDS.contains(&field) => mode == discovery,
            "agentLabel" | "description" | "entryType" | "mcp.connection" => true,
            _ => mode == "never",
        };
        if !allowed {
            return Err(PlaintextError::UnsafeAccess(field.clone()));
        }
    }
    Ok(())
}

pub(super) fn member_index(index: &Map<String, Value>) -> Checked {
    if index["entryType"] != "mcp" {
        return Ok(());
    }
    ensure(index["username"].is_null())?;
    stored_host(&index["urlDomain"])
}

pub(super) fn agent_discovery(discovery: &Map<String, Value>) -> Checked {
    if discovery["entryType"] != "mcp" {
        return Ok(());
    }
    let mut fields = array(&discovery["fields"])?.as_slice();
    if let Some((description, others)) = fields.split_first()
        && description["id"] == "description"
    {
        nfc(&description["value"], 1, MAX_DISCOVERY_DESCRIPTION_BYTES)?;
        ensure(string(&description["value"])?.len() <= MAX_DISCOVERY_DESCRIPTION_BYTES)?;
        fields = others;
    }
    ensure(
        array(&discovery["capabilities"])?.is_empty()
            && !discovery.contains_key("execution")
            && fields
                .iter()
                .map(|field| field["id"].as_str())
                .eq(DISCOVERY_FIELDS.map(Some)),
    )?;
    one_of(&fields[0]["value"], &["header", "oauth"])?;
    key_bytes(&fields[1]["value"])?;
    stored_host(&fields[2]["value"])
}

pub(crate) fn token_state(value: &Value) -> Checked {
    let object = strict(
        value,
        &[
            "schema",
            "issuer",
            "serverOrigin",
            "clientId",
            "clientSecret",
            "accessToken",
            "accessTokenExpiresAt",
            "refreshToken",
            "refreshTokenExpiresAt",
            "obtainedAt",
            "scopes",
            "subject",
        ],
        &[],
    )?;
    literal(&object["schema"], "palladin.mcp-token-state.v1")?;
    issuer_url(&object["issuer"])?;
    let origin = string(&object["serverOrigin"])?;
    ensure(server_origin(origin).as_deref() == Some(origin))?;
    non_empty(&object["clientId"])?;
    nullable(&object["clientSecret"], non_empty)?;
    api_key(&object["accessToken"])?;
    nullable(&object["accessTokenExpiresAt"], instant)?;
    nullable(&object["refreshToken"], non_empty)?;
    nullable(&object["refreshTokenExpiresAt"], instant)?;
    instant(&object["obtainedAt"])?;
    scopes(&object["scopes"])?;
    nullable(&object["subject"], non_empty)
}

pub(crate) fn tool_name(value: &Value) -> Result<&str, PlaintextError> {
    let name = string(value)?;
    ensure(
        (1..=128).contains(&name.len())
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte)),
    )?;
    Ok(name)
}

fn object_or_null(value: &Value) -> Checked {
    ensure(value.is_null() || value.is_object())
}

/// How many objects and arrays are nested; a schema is its own first level. The parser's limit
/// applies to the whole document, so the server's JSON needs a lower one.
pub(crate) fn within_depth(value: &Value, levels: usize) -> bool {
    match value {
        Value::Array(items) => {
            levels > 0 && items.iter().all(|item| within_depth(item, levels - 1))
        }
        Value::Object(map) => levels > 0 && map.values().all(|item| within_depth(item, levels - 1)),
        _ => true,
    }
}

fn annotations(value: &Value) -> Checked {
    object_or_null(value)?;
    ensure(within_depth(value, MAX_DEPTH))?;
    let size = canonical(value).map_err(|_| PlaintextError::Schema)?.len();
    ensure(size <= MAX_ANNOTATIONS_BYTES)
}

/// A tool as `list_tools` returns it: the full definition with every member present.
pub(crate) fn listed_tool(value: &Value) -> Result<&str, PlaintextError> {
    let object = strict(value, &DEFINITION_FIELDS, &[])?;
    nullable(&object["title"], value_any)?;
    string(&object["description"])?;
    for field in ["inputSchema", "outputSchema"] {
        object_or_null(&object[field])?;
        ensure(within_depth(&object[field], READABLE_DEPTH))?;
    }
    annotations(&object["annotations"])?;
    tool_name(&object["name"])
}

/// The result of `list_tools`.
pub(crate) fn listed_tools(value: &Value) -> Result<&Vec<Value>, PlaintextError> {
    let object = strict(value, &["tools", "skippedToolCount"], &[])?;
    skipped_tool_count(&object["skippedToolCount"])?;
    let tools = array(&object["tools"])?;
    tools
        .iter()
        .try_for_each(|tool| listed_tool(tool).map(drop))?;
    Ok(tools)
}

fn skipped_tool_count(value: &Value) -> Checked {
    ensure(safe_integer(value).is_some_and(|count| u32::try_from(count).is_ok()))
}

/// A stored tool. Titles, descriptions, schemas and annotations are the MCP server's own text,
/// kept byte for byte: normalizing them would change `toolDigest`. `reduced` lists the digest of
/// every field the size reduction removed or shortened.
fn definition<'a>(value: &'a Value, additional: &[&str]) -> Result<&'a str, PlaintextError> {
    let required = [&DEFINITION_FIELDS[..], &["reduced"], additional].concat();
    let object = strict(value, &required, &[])?;
    nullable(&object["title"], |title| {
        ensure(string(title)?.len() <= MAX_TITLE_BYTES)
    })?;
    ensure(string(&object["description"])?.len() <= MAX_DESCRIPTION_BYTES)?;
    for field in ["inputSchema", "outputSchema"] {
        object_or_null(&object[field])?;
        ensure(within_depth(&object[field], MAX_DEPTH))?;
    }
    annotations(&object["annotations"])?;
    nullable(&object["reduced"], |reduced| {
        let reduced = strict(reduced, &[], &REDUCIBLE_FIELDS)?;
        ensure(!reduced.is_empty())?;
        reduced.iter().try_for_each(|(field, digest)| {
            key_bytes(digest)?;
            let of_null = field_digest(field, &Value::Null).map_err(|_| PlaintextError::Schema)?;
            ensure(*digest != to_base64_url(&of_null))?;
            match &object[field] {
                Value::Null => ensure(field.ends_with("Schema")),
                Value::String(text) => ensure(text.ends_with(ELLIPSIS)),
                _ => fail(),
            }
        })
    })?;
    tool_name(&object["name"])
}

/// A tool of a submission, as the catalog reduction returns it.
pub(crate) fn submission_tool(value: &Value) -> Result<&str, PlaintextError> {
    definition(value, &[])
}

pub(crate) fn catalog_tool(value: &Value) -> Result<&str, PlaintextError> {
    let name = definition(value, &["toolDigest", "change"])?;
    key_bytes(&value["toolDigest"])?;
    nullable(&value["change"], |change| {
        let change = strict(change, &["kind", "at"], &[])?;
        one_of(&change["kind"], &["added", "changed"])?;
        instant(&change["at"])
    })?;
    Ok(name)
}

pub(crate) fn catalog_tools(value: &Value) -> Checked {
    tools(value, catalog_tool)
}

pub(crate) fn submission_tools(value: &Value) -> Checked {
    tools(value, submission_tool)
}

fn tools(value: &Value, check: fn(&Value) -> Result<&str, PlaintextError>) -> Checked {
    let tools = array(value)?
        .iter()
        .map(check)
        .collect::<Result<Vec<_>, _>>()?;
    ensure(tools.len() <= MAX_TOOLS && strictly_ascending(&tools))
}

/// The catalog and its proposal; the caller, which holds the key, recomputes the references.
pub(crate) fn catalog(value: &Value) -> Checked {
    let object = strict(
        value,
        &[
            "schema",
            "catalogRef",
            "protocolVersion",
            "tools",
            "skippedToolCount",
            "removedTools",
        ],
        &[],
    )?;
    literal(&object["schema"], "palladin.mcp-catalog.v1")?;
    key_bytes(&object["catalogRef"])?;
    nfc(&object["protocolVersion"], 1, 64)?;
    catalog_tools(&object["tools"])?;
    skipped_tool_count(&object["skippedToolCount"])?;
    let removed = array(&object["removedTools"])?;
    ensure(removed.len() <= MAX_REMOVED_TOOLS)?;
    removed.iter().try_for_each(|removed| {
        let removed = strict(removed, &["name", "at"], &[])?;
        tool_name(&removed["name"])?;
        instant(&removed["at"])
    })
}

pub(crate) fn tool_policy(value: &Value) -> Checked {
    let object = strict(
        value,
        &[
            "schema",
            "autoApproveToolChanges",
            "agentsCanReconnect",
            "approvedCatalogRef",
            "approvedToolsDigest",
            "classifications",
        ],
        &[],
    )?;
    literal(&object["schema"], "palladin.mcp-tool-policy.v1")?;
    boolean(&object["autoApproveToolChanges"])?;
    boolean(&object["agentsCanReconnect"])?;
    for field in ["approvedCatalogRef", "approvedToolsDigest"] {
        if object["autoApproveToolChanges"] == true {
            ensure(object[field].is_null())?;
        } else {
            key_bytes(&object[field])?;
        }
    }
    let tools = array(&object["classifications"])?
        .iter()
        .map(|item| {
            let item = strict(item, &["tool", "access"], &[])?;
            one_of(&item["access"], &["read", "write", "destructive"])?;
            tool_name(&item["tool"])
        })
        .collect::<Result<Vec<_>, _>>()?;
    ensure(strictly_ascending(&tools))
}

/// A member's copy of the scope, with the Agent and key the member granted.
pub(crate) fn grant_scope(value: &Value) -> Checked {
    let object = strict(
        value,
        &[
            "schema",
            "kind",
            "recipient",
            "expiresAt",
            "stateKeyVersion",
        ],
        &["tools"],
    )?;
    literal(&object["schema"], "palladin.mcp-grant-scope.v1")?;
    scope_tools(object)?;
    let recipient = strict(
        &object["recipient"],
        &[
            "agentId",
            "agentAccessEpoch",
            "agentKeyVersion",
            "agentKeyFingerprint",
        ],
        &[],
    )?;
    canonical_uuid(&recipient["agentId"])?;
    positive_u32(&recipient["agentAccessEpoch"])?;
    positive_u32(&recipient["agentKeyVersion"])?;
    key_bytes(&recipient["agentKeyFingerprint"])?;
    nullable(&object["expiresAt"], instant)?;
    positive_u32(&object["stateKeyVersion"])
}

/// `{ kind, tools? }`, as a package payload and an access reason carry it.
pub(crate) fn scope(value: &Value) -> Checked {
    scope_tools(strict(value, &["kind"], &["tools"])?)
}

fn scope_tools(object: &Map<String, Value>) -> Checked {
    one_of(
        &object["kind"],
        &["all", "readOnly", "readWrite", "selected"],
    )?;
    let Some(tools) = object.get("tools") else {
        return ensure(object["kind"] != "selected");
    };
    let tools = array(tools)?
        .iter()
        .map(tool_name)
        .collect::<Result<Vec<_>, _>>()?;
    ensure(
        object["kind"] == "selected"
            && (1..=MAX_TOOLS).contains(&tools.len())
            && strictly_ascending(&tools),
    )
}

/// `content` of `palladin.agent-submission-payload.v3`. The approver creates every key of the
/// Entry, so the proposed catalog carries plain definitions without keyed references.
pub(crate) fn submission_content(value: &Value) -> Checked {
    let object = strict(
        value,
        &["server", "auth", "extraHeaders", "signInEntryId", "catalog"],
        &["apiKey", "tokenState"],
    )?;
    server(&object["server"])?;
    auth_and_headers(
        &object["auth"],
        &object["extraHeaders"],
        HeaderSecret::Separate,
    )?;
    oauth_resource(&object["server"], &object["auth"])?;
    ensure(object["signInEntryId"].is_null())?;
    let header = object["auth"]["kind"] == "header";
    ensure(object.contains_key("apiKey") == header)?;
    if let Some(key) = object.get("apiKey") {
        api_key(&strict(key, &["value"], &[])?["value"])?;
    }
    if let Some(state) = object.get("tokenState") {
        ensure(!header)?;
        token_state(state)?;
        ensure(state["issuer"] == object["auth"]["issuer"])?;
        let origin = server_origin(string(&object["server"]["url"])?);
        ensure(state["serverOrigin"].as_str() == origin.as_deref())?;
    }
    let catalog = strict(
        &object["catalog"],
        &["protocolVersion", "tools", "skippedToolCount"],
        &[],
    )?;
    skipped_tool_count(&catalog["skippedToolCount"])?;
    nfc(&catalog["protocolVersion"], 1, 64)?;
    submission_tools(&catalog["tools"])
}

/// The reason text of an access request, with the limit of the existing reason contract.
pub(crate) fn access_reason(value: &Value) -> Checked {
    let object = strict(value, &["reason", "mcpScope"], &[])?;
    let length = js_length(string(&object["reason"])?);
    ensure((1..=4096).contains(&length))?;
    scope(&object["mcpScope"])
}

/// palladin-protocol `contracts/mcp-call-details/v1`: the tool and its arguments, or a prefix of
/// their RFC 8785 text when they did not fit.
pub(crate) fn call_details(value: &Value) -> Checked {
    let object = strict(value, &["arguments", "tool", "truncated"], &[])?;
    tool_name(&object["tool"])?;
    match object["truncated"].as_bool() {
        Some(false) => ensure(object["arguments"].is_object()),
        Some(true) => string(&object["arguments"]).map(|_| ()),
        None => fail(),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// The instant rule of released objects, such as approver manifests, must not change with MCP.
    #[test]
    fn a_leap_second_is_refused_in_mcp_documents_only() {
        let leap_second = "2016-12-31T23:59:60Z";
        assert!(is_instant(leap_second));
        assert!(instant(&json!(leap_second)).is_err());
        assert!(instant(&json!("2016-12-31T23:59:59Z")).is_ok());
    }
}
