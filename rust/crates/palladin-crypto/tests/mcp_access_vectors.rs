//! palladin-protocol `contracts/mcp-access/v1`. The fixture comes from the protocol repository's
//! independent JavaScript reference; this core must accept, reject and (with the published
//! randomness) reproduce it byte for byte.

use palladin_crypto::key_handle::KeyKind;
use palladin_crypto::mcp_access::{self, ExpectedMcpAccessContext, McpAccessPackage};
use palladin_crypto::mcp_objects::{
    ApprovedCatalog, ExpectedTokenState, McpDocument, McpEntryScope, McpObjectContext,
    McpObjectEnvelope, McpReferences, McpToolAccess, approved_tools_digest, open_approved_catalog,
    open_grant_scope, open_object, open_token_state, reduce_catalog, scope_includes, seal_object,
    server_origin, tool_access, tool_changed,
};
use palladin_crypto::mcp_tool_list::list_tools;
use palladin_crypto::{
    AgentEncryptionKeys, CryptoError, EncodedSuitePayload, EncryptionIdentity, EnvelopeBinding,
    EnvelopeDescriptor, EnvelopePurpose, EnvelopeScope, PROTOCOL_VERSION, RecipientKeyKind,
    SignatureProfile, SigningKeyPublication, VAULT_XCHACHA_V1, WrapperSuite, XChaChaVaultSuite,
    vault_plaintext, verify_vault_producer_signature,
};
use serde_json::{Value, json};
use uuid::Uuid;

fn fixture() -> Value {
    serde_json::from_slice(include_bytes!(
        "../../../../vectors/protocol/mcp-access/v1/fixture.json"
    ))
    .unwrap()
}

fn id(value: &Value) -> Uuid {
    Uuid::parse_str(value.as_str().unwrap()).unwrap()
}

fn revision(value: &Value) -> u64 {
    value.as_str().unwrap().parse().unwrap()
}

fn number(value: &Value) -> u32 {
    u32::try_from(value.as_u64().unwrap()).unwrap()
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

/// A vector may name a field that is too long to store: `text` repeated `count` times.
fn expanded(vector: &Value, member: &str) -> Value {
    let mut value = vector[member].clone();
    if let Some(fill) = vector.get("fill") {
        let count = usize::try_from(fill["count"].as_u64().unwrap()).unwrap();
        value[fill["field"].as_str().unwrap()] =
            fill["text"].as_str().unwrap().repeat(count).into();
    }
    value
}

fn items<'a>(value: &'a Value, pointer: &str) -> &'a Vec<Value> {
    value.pointer(pointer).unwrap().as_array().unwrap()
}

fn entry_scope(context: &Value) -> McpEntryScope {
    McpEntryScope {
        organization_id: id(&context["organizationId"]),
        vault_id: id(&context["vaultId"]),
        entry_id: id(&context["entryId"]),
    }
}

fn object_context(purpose: &Value, context: &Value) -> McpObjectContext {
    let scope = entry_scope(context);
    let revision = revision(&context["revision"]);
    match purpose.as_str().unwrap() {
        "mcpTokenState" => {
            McpObjectContext::token_state(scope, revision, number(&context["keyVersion"]))
        }
        "mcpCatalog" => McpObjectContext::catalog(scope, revision),
        "mcpToolPolicy" => {
            McpObjectContext::tool_policy(scope, revision, number(&context["keyVersion"]))
        }
        "mcpCatalogProposal" => McpObjectContext::catalog_proposal(scope, revision - 1).unwrap(),
        "mcpGrantScope" => McpObjectContext::grant_scope(
            scope,
            id(&context["grantId"]),
            revision,
            number(&context["keyVersion"]),
        ),
        other => panic!("unknown purpose {other}"),
    }
}

fn object_key(fixture: &Value, purpose: &Value) -> Vec<u8> {
    let field = match purpose.as_str().unwrap() {
        "mcpTokenState" => "stateKeyHex",
        "mcpToolPolicy" => "policyKeyHex",
        "mcpGrantScope" => "vaultKeyHex",
        _ => "catalogKeyHex",
    };
    bytes(&fixture["keys"][field])
}

fn server_origin_of(content: &Value) -> String {
    server_origin(content["server"]["url"].as_str().unwrap()).unwrap()
}

fn open_vector(fixture: &Value, vector: &Value) -> Result<McpDocument, CryptoError> {
    let key = object_key(fixture, &vector["purpose"]);
    let context = object_context(&vector["purpose"], &vector["context"]);
    // The envelope is a closed object, so its type already refuses an unknown member.
    let envelope: McpObjectEnvelope = serde_json::from_value(vector["envelope"].clone())
        .map_err(|_| CryptoError::InvalidDescriptor)?;
    if vector["purpose"] == "mcpTokenState" {
        let issuer = vector
            .get("issuer")
            .unwrap_or(&fixture["entry"]["memberSecrets"]["oauth"]["content"]["auth"]["issuer"]);
        let own_origin = server_origin_of(&fixture["entry"]["memberSecrets"]["oauth"]["content"]);
        let source = ExpectedTokenState {
            issuer: issuer.as_str().unwrap(),
            server_origin: vector["serverOrigin"].as_str().unwrap_or(&own_origin),
        };
        open_token_state(&key, &context, &envelope, source)
    } else if let Some(approved) = vector.get("approved") {
        let approved = ApprovedCatalog {
            catalog_ref: approved["catalogRef"].as_str().unwrap(),
            tools_digest: approved["toolsDigest"].as_str().unwrap(),
        };
        open_approved_catalog(&key, &context, &envelope, approved)
    } else if vector["purpose"] == "mcpGrantScope" {
        open_grant_scope(
            &key,
            &context,
            &envelope,
            number(&vector["stateKeyVersion"]),
        )
    } else {
        open_object(&key, &context, &envelope)
    }
}

/// Opens the payload with the primitives only, without any check of the document.
fn decrypts(fixture: &Value, vector: &Value) -> bool {
    let descriptor = EnvelopeDescriptor {
        protocol_version: PROTOCOL_VERSION,
        crypto_suite_id: VAULT_XCHACHA_V1.to_owned(),
        purpose: EnvelopePurpose::McpCatalog,
        scope: EnvelopeScope {
            organization_id: id(&vector["context"]["organizationId"]).into_bytes(),
            vault_id: id(&vector["context"]["vaultId"]).into_bytes(),
            entry_id: Some(id(&vector["context"]["entryId"]).into_bytes()),
            grant_or_request_id: None,
            agent_id: None,
            member_id: None,
        },
        resource_revision: revision(&vector["context"]["revision"]),
        key_version: 1,
        member_key_generation: None,
        binding: EnvelopeBinding::None,
    };
    let key = XChaChaVaultSuite::derive_key(&object_key(fixture, &vector["purpose"]), &descriptor)
        .unwrap();
    let payload = palladin_crypto::encoding::from_base64_url(
        vector["envelope"]["encodedSuitePayload"].as_str().unwrap(),
        None,
    )
    .unwrap();
    XChaChaVaultSuite::open(
        &key,
        &EncodedSuitePayload::from_bytes(payload).unwrap(),
        &descriptor.canonical_aad().unwrap(),
    )
    .is_ok()
}

#[test]
fn every_object_opens_for_its_own_context_only() {
    let fixture = fixture();
    for vector in items(&fixture, "/objects/positive") {
        let document = open_vector(&fixture, vector).expect("object");
        assert_eq!(
            document.as_value(),
            &vector["document"],
            "{}",
            vector["name"]
        );
        assert_eq!(format!("{document:?}"), "McpDocument([REDACTED])");
    }
    for vector in items(&fixture, "/objects/negative") {
        let error = open_vector(&fixture, vector).expect_err(vector["name"].as_str().unwrap());
        let expected = match vector["stage"].as_str().unwrap() {
            "context" => error == CryptoError::InvalidDescriptor,
            "size" => error == CryptoError::InvalidLength,
            // A ciphertext that is too short is refused before it is decrypted.
            "decrypt" => matches!(
                error,
                CryptoError::AuthenticationFailed | CryptoError::InvalidLength
            ),
            // The error of a failed decryption too, so prove that the document itself opens and
            // only the approval refuses it.
            "approval" => {
                let mut unapproved = vector.clone();
                unapproved.as_object_mut().unwrap().remove("approved");
                error == CryptoError::AuthenticationFailed
                    && open_vector(&fixture, &unapproved).is_ok()
            }
            "reference" => error == CryptoError::AuthenticationFailed && decrypts(&fixture, vector),
            "payload" => matches!(
                error,
                CryptoError::InvalidProfile | CryptoError::InvalidEncoding
            ),
            other => panic!("unknown stage {other}"),
        };
        assert!(expected, "{}: {error:?}", vector["name"]);
    }
}

#[test]
fn a_token_state_never_opens_without_its_issuer() {
    let fixture = fixture();
    let vector = &items(&fixture, "/objects/positive")[0];
    let envelope: McpObjectEnvelope = serde_json::from_value(vector["envelope"].clone()).unwrap();
    let context = object_context(&vector["purpose"], &vector["context"]);
    let key = object_key(&fixture, &vector["purpose"]);
    assert_eq!(
        open_object(&key, &context, &envelope).unwrap_err(),
        CryptoError::InvalidDescriptor
    );
}

#[test]
fn the_server_descriptor_form_and_numeric_purposes_are_accepted() {
    let fixture = fixture();
    let mut vector = items(&fixture, "/objects/positive")[0].clone();
    let descriptor = &mut vector["envelope"]["descriptor"];
    descriptor["memberKeyGeneration"] = Value::Null;
    for field in ["grantOrRequestId", "agentId", "memberId"] {
        descriptor["scope"][field] = Value::Null;
    }
    assert!(open_vector(&fixture, &vector).is_ok());
    vector["envelope"]["descriptor"]["purpose"] = 11.into();
    assert!(open_vector(&fixture, &vector).is_ok());
    vector["envelope"]["descriptor"]["purpose"] = 12.into();
    assert!(open_vector(&fixture, &vector).is_err());
}

#[test]
fn entries_project_and_invalid_content_fails() {
    let fixture = fixture();
    let entry = &fixture["entry"];
    for name in ["oauth", "described", "header", "key"] {
        let secret = &entry["memberSecrets"][name];
        let encoded = vault_plaintext::encode_member_secret(secret).expect(name);
        let parsed = vault_plaintext::parse_member_secret(&encoded).expect(name);
        assert_eq!(parsed.as_value(), secret);
        if name == "key" {
            continue;
        }
        let index = vault_plaintext::project_member_index(&parsed).unwrap();
        assert_eq!(index.as_value(), &entry["memberIndexes"][name]);
        vault_plaintext::encode_member_index(index.as_value()).unwrap();
        let discovery = vault_plaintext::project_agent_discovery(&parsed).unwrap();
        assert_eq!(
            discovery
                .as_ref()
                .map_or(&Value::Null, |value| value.as_value()),
            &entry["agentDiscovery"][name]
        );
        assert!(vault_plaintext::list_grantable_field_ids(&parsed).is_empty());
        // An MCP server is never shared: its OAuth session belongs to one account.
        let shared = palladin_crypto::entry_share::share_fields(secret);
        assert_eq!(shared, json!({ "fields": [], "unsupported": [] }), "{name}");
        assert!(
            palladin_crypto::entry_share::create_snapshot(secret).is_err(),
            "{name}"
        );
        for id in [
            "mcp.host",
            "mcp.connection",
            "notes",
            "description",
            "memberLabel",
        ] {
            let ids = [id.to_owned()];
            assert!(vault_plaintext::project_grant_payload_v3(&parsed, &ids).is_err());
            assert!(vault_plaintext::project_script_reference_payload(&parsed, &ids, 0.0).is_err());
        }
    }
    for negative in items(entry, "/negative") {
        let mut secret = entry["memberSecrets"][negative["base"].as_str().unwrap()].clone();
        let path = negative["path"].as_array().unwrap();
        let (last, parents) = path.split_last().unwrap();
        let parent = parents
            .iter()
            .fold(&mut secret, |node, key| &mut node[key.as_str().unwrap()]);
        let field = last.as_str().unwrap();
        match negative.get("value") {
            Some(value) => parent[field] = value.clone(),
            None => {
                parent.as_object_mut().unwrap().remove(field);
            }
        }
        assert!(
            vault_plaintext::encode_member_secret(&secret).is_err(),
            "{}",
            negative["name"]
        );
    }
}

/// One small change per rule: accepted at its edge, refused beyond it. Every writer runs the same
/// checks as its reader; `differential/mcp-access.diff.test.ts` runs these cases through the readers.
#[test]
fn every_rule_case_is_decided_as_the_contract_says() {
    let fixture = fixture();
    let rules: Value = serde_json::from_slice(include_bytes!(
        "../../../../vectors/protocol/mcp-access/v1/rule-cases.json"
    ))
    .unwrap();
    let context = json!({
        "organizationId": fixture["ids"]["organizationId"], "vaultId": fixture["ids"]["vaultId"],
        "entryId": fixture["ids"]["entryId"], "grantId": fixture["ids"]["grantId"],
        "revision": "1", "keyVersion": 1,
    });
    let mut wrong = Vec::new();
    for case in items(&rules, "/cases") {
        let base = &rules["bases"][case["base"].as_str().unwrap()];
        let mut document = base["document"].clone();
        for change in items(case, "/changes") {
            apply(&mut document, change);
        }
        let kind = base["kind"].as_str().unwrap();
        let accepted = match kind {
            "memberSecret" => match vault_plaintext::encode_member_secret(&document) {
                Ok(_) => true,
                Err(error) => {
                    if let Some(code) = case["code"].as_str() {
                        assert_eq!(error.to_string(), code, "{}", case["name"]);
                    }
                    false
                }
            },
            "agentDiscovery" => vault_plaintext::encode_agent_discovery(&document).is_ok(),
            "listedTools" => reduce_catalog(&document, 1_000_000).is_ok(),
            "accessReason" | "submissionContent" => continue,
            // The production writer computes the recipient itself, so only the vector writer can
            // seal an arbitrary copy; the differential test reads every copy.
            #[cfg(feature = "test-vectors")]
            "mcpGrantScope" => palladin_crypto::mcp_objects::seal_object_with_nonce(
                &object_key(&fixture, &base["kind"]),
                &object_context(&base["kind"], &{
                    let mut context = context.clone();
                    context["keyVersion"] = json!(3);
                    context
                }),
                document,
                &[0; 24],
            )
            .is_ok(),
            #[cfg(not(feature = "test-vectors"))]
            "mcpGrantScope" => continue,
            _ => {
                let key = object_key(&fixture, &base["kind"]);
                let context = object_context(&base["kind"], &context);
                seal_object(&key, &context, document).is_ok()
            }
        };
        if case["accepted"] != accepted {
            wrong.push(case["name"].as_str().unwrap().to_owned());
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// Sets the member at `path`, or removes it when the change has no value.
fn apply(document: &mut Value, change: &Value) {
    let (last, parents) = change["path"].as_array().unwrap().split_last().unwrap();
    let parent = parents
        .iter()
        .fold(document, |node, key| match key.as_u64() {
            Some(index) => &mut node[usize::try_from(index).unwrap()],
            None => &mut node[key.as_str().unwrap()],
        });
    match (change.get("value"), last.as_u64()) {
        (Some(value), Some(index)) => {
            parent[usize::try_from(index).unwrap()] = value.clone();
        }
        (Some(value), None) => parent[last.as_str().unwrap()] = value.clone(),
        (None, _) => {
            parent
                .as_object_mut()
                .unwrap()
                .remove(last.as_str().unwrap());
        }
    }
}

/// A new revision keeps the three keys, or rotates the state key once with a new policy key.
#[test]
fn a_new_revision_keeps_the_keys_or_rotates_the_state_key_once() {
    use palladin_crypto::encoding::to_base64_url;
    use palladin_crypto::mcp_objects::check_member_secret_successor;
    let fixture = fixture();
    let base = fixture["entry"]["memberSecrets"]["oauth"].clone();
    let key = |byte: u8| json!(to_base64_url(&[byte; 32]));
    let with = |version: u64, state: u8, policy: u8, catalog: Option<u8>| {
        let mut secret = base.clone();
        secret["content"]["stateKey"] = json!({ "version": version, "value": key(state) });
        secret["content"]["policyKey"]["value"] = key(policy);
        if let Some(catalog) = catalog {
            secret["content"]["catalogKey"]["value"] = key(catalog);
        }
        vault_plaintext::encode_member_secret(&secret).unwrap()
    };
    let previous = with(2, 1, 2, None);
    let mut notes = base.clone();
    notes["content"]["stateKey"] = json!({ "version": 2, "value": key(1) });
    notes["content"]["policyKey"]["value"] = key(2);
    notes["content"]["notes"] = json!("synthetic");
    let notes = vault_plaintext::encode_member_secret(&notes).unwrap();
    for (name, next, accepted) in [
        ("unchanged keys", with(2, 1, 2, None), true),
        ("another field", notes, true),
        ("rotation to the next version", with(3, 3, 4, None), true),
        ("two versions ahead", with(4, 3, 4, None), false),
        (
            "same version, another state key",
            with(2, 3, 2, None),
            false,
        ),
        (
            "rotation with the old state key",
            with(3, 1, 4, None),
            false,
        ),
        (
            "rotation with the old policy key",
            with(3, 3, 2, None),
            false,
        ),
        ("another catalog key", with(2, 1, 2, Some(9)), false),
        (
            "rotation with another catalog key",
            with(3, 3, 4, Some(9)),
            false,
        ),
        ("lower version", with(1, 3, 4, None), false),
        (
            "another policy key without rotation",
            with(2, 1, 5, None),
            false,
        ),
    ] {
        let result = check_member_secret_successor(&previous, &next);
        if accepted {
            assert!(result.is_ok(), "{name}");
        } else {
            assert_eq!(result.unwrap_err(), CryptoError::McpKeysChanged, "{name}");
        }
    }
    // A rotation draws two fresh keys: neither equals the other nor a key of the previous revision.
    let catalog = base["content"]["catalogKey"]["value"].clone();
    let rotated = |state: Value, policy: Value| {
        let mut secret = base.clone();
        secret["content"]["stateKey"] = json!({ "version": 3, "value": state });
        secret["content"]["policyKey"]["value"] = policy;
        vault_plaintext::encode_member_secret(&secret).unwrap()
    };
    for (name, next) in [
        ("two equal new keys", rotated(key(3), key(3))),
        ("the old policy key as state key", rotated(key(2), key(4))),
        ("the old state key as policy key", rotated(key(3), key(1))),
        (
            "the catalog key as state key",
            rotated(catalog.clone(), key(4)),
        ),
        (
            "the catalog key as policy key",
            rotated(key(3), catalog.clone()),
        ),
    ] {
        assert_eq!(
            check_member_secret_successor(&previous, &next).unwrap_err(),
            CryptoError::McpKeysChanged,
            "{name}"
        );
    }
    let other =
        vault_plaintext::encode_member_secret(&fixture["entry"]["memberSecrets"]["key"]).unwrap();
    assert_eq!(
        check_member_secret_successor(&other, &previous).unwrap_err(),
        CryptoError::InvalidProfile
    );
}

/// A client that checks only the resource must never get a match for a server no reader accepts.
#[test]
fn a_binding_document_with_a_repeated_or_broken_secret_is_refused_before_parsing() {
    use palladin_crypto::mcp_json::secret_document;
    let valid = r#"{"accessToken":"synthetic-token","expiresAt":null}"#;
    assert_eq!(
        secret_document(valid),
        json!({ "accessToken": "synthetic-token", "expiresAt": null })
    );
    for refused in [
        r#"{"accessToken":"synthetic-1","accessToken":"synthetic-2"}"#,
        r#"{"accessToken":"synthetic-token","#,
        r#"{"accessToken":"synthetic-token",x}"#,
    ] {
        assert_eq!(secret_document(refused), Value::Null, "{refused}");
    }
}

#[test]
fn the_exported_resource_comparison_needs_a_valid_server() {
    use palladin_crypto::mcp_json::resource_matches;
    let server = |url: &str, host: &str| json!({ "url": url, "host": host });
    let url = "https://mcp.example.com/mcp";
    assert!(resource_matches(&server(url, "mcp.example.com"), url).unwrap());
    assert!(!resource_matches(&server(url, "evil.example"), "https://evil.example/mcp").unwrap());
    assert!(
        !resource_matches(
            &server("https://localhost/mcp", "localhost"),
            "https://localhost/mcp"
        )
        .unwrap()
    );
}

#[test]
fn discovery_of_an_mcp_entry_carries_its_three_fields_and_an_optional_description() {
    let fixture = fixture();
    let entry = &fixture["entry"];
    for name in ["oauth", "described"] {
        let discovery = &entry["agentDiscovery"][name];
        assert!(vault_plaintext::encode_agent_discovery(discovery).is_ok());
    }
    for negative in items(entry, "/discoveryNegative") {
        assert!(
            vault_plaintext::encode_agent_discovery(&negative["document"]).is_err(),
            "{}",
            negative["name"]
        );
    }
    let project = |description: String| {
        let mut secret = entry["memberSecrets"]["described"].clone();
        secret["description"] = json!(description);
        let encoded = vault_plaintext::encode_member_secret(&secret).unwrap();
        let parsed = vault_plaintext::parse_member_secret(&encoded).unwrap();
        vault_plaintext::project_agent_discovery(&parsed)
    };
    let empty = project(String::new()).unwrap().unwrap();
    assert_eq!(empty.as_value(), &entry["agentDiscovery"]["oauth"]);
    assert!(project("é".repeat(1024)).is_ok());
    assert!(project(format!("{}x", "é".repeat(1024))).is_err());
}

#[test]
fn references_match_for_every_definition() {
    let fixture = fixture();
    let scope = entry_scope(&fixture["ids"]);
    let references = McpReferences::new(&bytes(&fixture["keys"]["catalogKeyHex"]), &scope).unwrap();
    for vector in items(&fixture, "/references/toolRefs") {
        let name = vector["name"].as_str().unwrap();
        assert_eq!(references.tool_ref(name).unwrap(), vector["toolRef"]);
    }
    for vector in items(&fixture, "/references/toolDigests") {
        let digest = references.tool_digest(&vector["tool"]).unwrap();
        assert_eq!(digest, vector["toolDigest"], "{}", vector["tool"]["name"]);
    }
    for vector in items(&fixture, "/references/catalogRefs") {
        let computed = references.catalog_ref(&vector["tools"]).unwrap();
        assert_eq!(computed, vector["catalogRef"]);
    }
    assert!(references.tool_digest(&json!({ "name": "a" })).is_err());
}

#[test]
fn a_changed_tool_is_found_also_behind_a_shortened_text() {
    let fixture = fixture();
    for vector in items(&fixture, "/changeCases") {
        assert_eq!(
            tool_changed(&vector["stored"], &vector["definition"]).unwrap(),
            vector["changed"] == true,
            "{}",
            vector["name"]
        );
    }
    let catalog = items(&fixture, "/objects/positive")
        .iter()
        .find(|vector| vector["name"] == "approved-catalog")
        .unwrap();
    let tools = &catalog["document"]["tools"];
    let approved = &catalog["approved"]["toolsDigest"];
    assert_eq!(approved_tools_digest(tools).unwrap(), *approved);
    let mut other_time = tools.clone();
    other_time[0]["change"] = Value::Null;
    assert_eq!(approved_tools_digest(&other_time).unwrap(), *approved);
}

#[test]
fn the_catalog_reduction_matches_every_step() {
    let fixture = fixture();
    let maximum = |vector: &Value| usize::try_from(vector["maxBytes"].as_u64().unwrap()).unwrap();
    let input =
        |vector: &Value| &fixture["reductions"]["inputs"][vector["input"].as_str().unwrap()];
    for vector in items(&fixture, "/reductions/positive") {
        let tools = reduce_catalog(input(vector), maximum(vector)).unwrap();
        assert_eq!(tools, vector["tools"], "{}", vector["name"]);
    }
    for vector in items(&fixture, "/reductions/negative") {
        let error = reduce_catalog(input(vector), maximum(vector)).unwrap_err();
        let expected = if vector["code"] == "mcp-catalog-too-large" {
            CryptoError::McpCatalogTooLarge
        } else {
            CryptoError::InvalidProfile
        };
        assert_eq!(error, expected, "{}", vector["name"]);
    }
    let tool = |maximum: &str| {
        let message = format!(
            r#"{{"result":{{"tools":[{{"name":"a","inputSchema":{{"maximum":{maximum}}}}}]}}}}"#
        );
        list_tools(&[message]).unwrap()
    };
    // A native client reads this integer exactly; a JavaScript client reads the nearest double.
    let exact = reduce_catalog(&tool("18446744073709551615"), 1_000_000).unwrap();
    let nearest = &tool("18446744073709552000")["tools"][0];
    assert!(!tool_changed(&exact[0], nearest).unwrap());
}

#[test]
fn every_client_lists_the_same_tools() {
    let lists: Value = serde_json::from_slice(include_bytes!(
        "../../../../vectors/protocol/mcp-access/v1/tools-list.json"
    ))
    .unwrap();
    for vector in items(&lists, "/cases") {
        let name = vector["name"].as_str().unwrap();
        let messages: Vec<String> = items(vector, "/messages")
            .iter()
            .map(|message| {
                let message = message.as_str().unwrap();
                vector.get("fill").map_or_else(
                    || message.to_owned(),
                    |fill| {
                        let count = usize::try_from(fill["count"].as_u64().unwrap()).unwrap();
                        message.replace(
                            fill["marker"].as_str().unwrap(),
                            &fill["text"].as_str().unwrap().repeat(count),
                        )
                    },
                )
            })
            .collect();
        let result = list_tools(&messages);
        match vector["error"].as_str() {
            Some("list") => {
                assert_eq!(result.unwrap_err(), CryptoError::InvalidProfile, "{name}");
                continue;
            }
            Some("mcp-catalog-too-large") => {
                assert_eq!(
                    result.unwrap_err(),
                    CryptoError::McpCatalogTooLarge,
                    "{name}"
                );
                continue;
            }
            Some(other) => panic!("unknown error {other}"),
            None => {}
        }
        let (listed, expected) = (result.unwrap(), &vector["expected"]);
        assert_eq!(
            listed["skippedToolCount"], expected["skippedToolCount"],
            "{name}"
        );
        let tools = items(&listed, "/tools");
        if let Some(names) = expected.get("toolNames") {
            let listed_names: Value = tools.iter().map(|tool| tool["name"].clone()).collect();
            assert_eq!(listed_names, *names, "{name}");
        } else {
            assert_eq!(tools.len() as u64, expected["toolCount"].as_u64().unwrap());
        }
        if let Some(full) = expected.get("tools") {
            assert_eq!(listed["tools"], *full, "{name}");
        }
    }
}

/// The normative bytes of `envelopeEncoding`, also for the reason envelope of an access request.
#[test]
fn envelope_encodings_match_byte_for_byte() {
    let fixture = fixture();
    for vector in items(&fixture, "/encodings") {
        let name = vector["name"].as_str().unwrap();
        let descriptor = &vector["descriptor"];
        let scope = &descriptor["scope"];
        let optional = |field: &str| scope.get(field).map(|value| id(value).into_bytes());
        let binding = &descriptor["binding"];
        let descriptor = EnvelopeDescriptor {
            protocol_version: PROTOCOL_VERSION,
            crypto_suite_id: VAULT_XCHACHA_V1.to_owned(),
            purpose: match descriptor["purpose"].as_str().unwrap() {
                "mcpTokenState" => EnvelopePurpose::McpTokenState,
                "mcpGrantScope" => EnvelopePurpose::McpGrantScope,
                "encryptedReason" => EnvelopePurpose::EncryptedReason,
                other => panic!("unknown purpose {other}"),
            },
            scope: EnvelopeScope {
                organization_id: id(&scope["organizationId"]).into_bytes(),
                vault_id: id(&scope["vaultId"]).into_bytes(),
                entry_id: optional("entryId"),
                grant_or_request_id: optional("grantOrRequestId"),
                agent_id: optional("agentId"),
                member_id: None,
            },
            resource_revision: revision(&descriptor["resourceRevision"]),
            key_version: number(&descriptor["keyVersion"]),
            member_key_generation: descriptor.get("memberKeyGeneration").map(number),
            binding: if name == "access-reason" {
                EnvelopeBinding::Reason {
                    wrapper_suite_id: binding["wrapperSuiteId"].as_str().unwrap().to_owned(),
                    agent_message_key_version: number(&binding["recipientKeyVersion"]),
                    recipient_vault_message_key_fingerprint: palladin_crypto::decode_base64url(
                        binding["recipientKeyFingerprint"].as_str().unwrap(),
                    )
                    .unwrap()
                    .try_into()
                    .unwrap(),
                    requested_methods: 8,
                }
            } else {
                EnvelopeBinding::None
            },
        };
        assert_eq!(
            descriptor.canonical_aad().unwrap(),
            bytes(&vector["aadHex"]),
            "{name}"
        );
        let key = XChaChaVaultSuite::derive_key(&bytes(&vector["keyHex"]), &descriptor).unwrap();
        assert_eq!(
            secrecy::ExposeSecret::expose_secret(&key).as_slice(),
            bytes(&vector["payloadKeyHex"]),
            "{name}"
        );
    }
}

#[cfg(feature = "test-vectors")]
#[test]
fn access_reasons_follow_the_shared_cases() {
    let fixture = fixture();
    let mut context = fixture["ids"].clone();
    context["memberKeyGeneration"] = 1.into();
    context["agentMessageKeyVersion"] = 4.into();
    let message_key = EncryptionIdentity::generate().unwrap();
    for vector in items(&fixture, "/accessReasons") {
        let document = &vector["document"];
        let sealed = palladin_crypto::mcp_json::test_vectors::seal_access_reason(
            document["reason"].as_str().unwrap(),
            &document["mcpScope"],
            &context,
            message_key.public_key(),
        );
        assert_eq!(
            sealed.is_ok(),
            vector["accepted"] == true,
            "{}",
            vector["name"]
        );
    }
}

#[test]
fn a_tool_of_any_depth_is_skipped_or_read() {
    let list = |value: &str| {
        let message = format!(
            r#"{{"result":{{"tools":[{{"name":"a","inputSchema":{{"a":{value}}}}},{{"name":"b","_meta":{value}}}]}}}}"#
        );
        list_tools(&[message]).unwrap()
    };
    for (open, close) in [("[", "]"), (r#"{"a":"#, "}")] {
        // The deepest text a tool of 256 KiB can hold.
        for levels in [130_000 / open.len(), 200] {
            let nested = format!("{}0{}", open.repeat(levels), close.repeat(levels));
            let listed = list(&nested);
            assert_eq!(listed["skippedToolCount"], 1);
            assert_eq!(listed["tools"][0]["name"], "b");
        }
    }
    // Brackets inside a text, also after an escaped quote, are not levels.
    let text = format!(r#""\"{}\\""#, "[{".repeat(500));
    assert_eq!(list(&text)["skippedToolCount"], 0);
}

/// `resetConnection` keeps the state key. An old signed package and the current state both open
/// on their own, so only the origin keeps the tokens from the old host.
#[test]
fn the_current_tokens_never_go_to_the_server_of_an_old_package() {
    let fixture = fixture();
    let vector = items(&fixture, "/objects/negative")
        .iter()
        .find(|vector| vector.get("withPackage").is_some())
        .unwrap();
    let old = items(&fixture, "/packages/positive")
        .iter()
        .find(|package| package["name"] == vector["withPackage"])
        .unwrap();
    let package: McpAccessPackage = serde_json::from_value(old["package"].clone()).unwrap();
    let opened = mcp_access::open(
        &package,
        &agent_keys(&fixture),
        &expected(&fixture, &old["expected"]),
    )
    .unwrap();
    let envelope: McpObjectEnvelope = serde_json::from_value(vector["envelope"].clone()).unwrap();
    let open = |origin: &str| {
        open_token_state(
            opened.state_key.require(&[KeyKind::McpStateKey]).unwrap(),
            &object_context(&vector["purpose"], &vector["context"]),
            &envelope,
            ExpectedTokenState {
                issuer: opened.payload()["auth"]["issuer"].as_str().unwrap(),
                server_origin: origin,
            },
        )
    };
    let old_origin = server_origin_of(opened.payload());
    assert_eq!(old_origin, vector["serverOrigin"]);
    assert_eq!(open(&old_origin).unwrap_err(), CryptoError::InvalidProfile);
    assert!(open("https://mcp.example.com").is_ok());
    for vector in items(&fixture, "/serverOrigins") {
        let origin = server_origin(vector["url"].as_str().unwrap()).ok();
        assert_eq!(origin.as_deref(), vector["origin"].as_str());
    }
}

#[test]
fn classification_and_scope_tables_match() {
    let fixture = fixture();
    for vector in items(&fixture, "/classification") {
        let member = vector["classification"]
            .as_str()
            .map(|name| McpToolAccess::from_name(name).unwrap());
        assert_eq!(
            tool_access(&vector["annotations"], member).unwrap().name(),
            vector["access"],
            "{vector}"
        );
    }
    for vector in items(&fixture, "/classificationNegative") {
        let error = palladin_crypto::mcp_json::access_of_tool(
            vector["annotations"].as_str().unwrap(),
            vector["classification"].as_str(),
        );
        assert!(error.is_err(), "{}", vector["name"]);
    }
    for vector in items(&fixture, "/scopeCases") {
        let access = McpToolAccess::from_name(vector["access"].as_str().unwrap()).unwrap();
        assert_eq!(
            scope_includes(&vector["scope"], vector["tool"].as_str().unwrap(), access),
            vector["included"] == true,
            "{vector}"
        );
    }
}

fn agent_keys(fixture: &Value) -> AgentEncryptionKeys {
    let identity = EncryptionIdentity::from_suite_private_key(
        WrapperSuite::XWingV1,
        bytes(&fixture["keys"]["agentEncryption"]["privateKeyHex"]),
    )
    .unwrap();
    AgentEncryptionKeys::new(identity, None).unwrap()
}

fn publication(fixture: &Value, name: &Value) -> SigningKeyPublication {
    let key = &fixture["keys"]["vaultSigning"][name.as_str().unwrap()]["publication"];
    serde_json::from_value(key.clone()).unwrap()
}

fn expected(fixture: &Value, context: &Value) -> ExpectedMcpAccessContext {
    ExpectedMcpAccessContext {
        organization_id: id(&context["organizationId"]),
        vault_id: id(&context["vaultId"]),
        mcp_entry_id: id(&context["mcpEntryId"]),
        grant_id: id(&context["grantId"]),
        agent_id: id(&context["agentId"]),
        agent_access_epoch: number(&context["agentAccessEpoch"]),
        mcp_revision: revision(&context["mcpRevision"]),
        package_revision: revision(&context["packageRevision"]),
        recipient_agent_key_version: number(&context["recipientAgentKeyVersion"]),
        vault_signing_key: publication(fixture, &context["vaultSigningKey"]),
    }
}

fn producer_signature_verifies(
    fixture: &Value,
    vector: &Value,
    package: &McpAccessPackage,
) -> bool {
    let mut unsigned = vector["package"].clone();
    unsigned
        .as_object_mut()
        .unwrap()
        .remove("producerSignature");
    verify_vault_producer_signature(
        &publication(fixture, &vector["expected"]["vaultSigningKey"]),
        SignatureProfile::McpAccessPackage,
        Some(&package.signature_suite_id),
        package.vault_signing_key_version,
        &package.vault_signing_key_fingerprint,
        &package.producer_signature,
        &serde_jcs::to_vec(&unsigned).unwrap(),
    )
    .is_ok()
}

#[test]
fn packages_open_for_the_granted_agent_only() {
    let fixture = fixture();
    let keys = agent_keys(&fixture);
    for vector in items(&fixture, "/packages/positive") {
        let package: McpAccessPackage = serde_json::from_value(vector["package"].clone()).unwrap();
        let opened =
            mcp_access::open(&package, &keys, &expected(&fixture, &vector["expected"])).unwrap();
        assert_eq!(opened.payload(), &vector["payload"], "{}", vector["name"]);
        assert_eq!(opened.state_key_version, 1);
        assert_eq!(
            opened.policy_key.require(&[KeyKind::McpPolicyKey]).unwrap(),
            bytes(&fixture["keys"]["policyKeyHex"])
        );
        let debug = format!("{opened:?} {package:?}");
        for secret in [
            vector["payload"]["stateKey"]["value"].as_str().unwrap(),
            vector["payload"]["catalogKey"]["value"].as_str().unwrap(),
            vector["payload"]["policyKey"]["value"].as_str().unwrap(),
            "synthetic-api-key",
            "mcp.example.com",
        ] {
            assert!(!debug.contains(secret));
        }
    }
    for vector in items(&fixture, "/packages/negative") {
        let name = vector["name"].as_str().unwrap();
        let stage = vector["stage"].as_str().unwrap();
        let Ok(package) = serde_json::from_value::<McpAccessPackage>(expanded(vector, "package"))
        else {
            assert_eq!(stage, "shape", "{name}");
            continue;
        };
        let error = mcp_access::open(&package, &keys, &expected(&fixture, &vector["expected"]))
            .expect_err(name);
        let matches = match stage {
            "shape" => matches!(
                error,
                CryptoError::InvalidProfile | CryptoError::UnsupportedSuite
            ),
            // Both stages return one error, so the signature is checked on its own.
            "signature" => {
                error == CryptoError::AuthenticationFailed
                    && !producer_signature_verifies(&fixture, vector, &package)
            }
            "decrypt" => {
                matches!(
                    error,
                    CryptoError::AuthenticationFailed | CryptoError::InvalidLength
                ) && producer_signature_verifies(&fixture, vector, &package)
            }
            "context" => error == CryptoError::InvalidDescriptor,
            "size" => error == CryptoError::InvalidLength,
            "payload" | "binding" => matches!(
                error,
                CryptoError::InvalidProfile | CryptoError::InvalidEncoding
            ),
            "mcp-resource-mismatch" => error == CryptoError::McpResourceMismatch,
            other => panic!("unknown stage {other}"),
        };
        assert!(matches, "{name}: {error:?}");
    }
}

#[test]
fn a_package_never_opens_with_another_agent_key() {
    let fixture = fixture();
    let vector = &items(&fixture, "/packages/positive")[0];
    let package: McpAccessPackage = serde_json::from_value(vector["package"].clone()).unwrap();
    let other = AgentEncryptionKeys::new(EncryptionIdentity::generate().unwrap(), None).unwrap();
    let keys = agent_keys(&fixture);
    let fingerprint = keys
        .current()
        .fingerprint(RecipientKeyKind::AgentEncryption);
    assert_eq!(
        palladin_crypto::encoding::to_base64_url(&fingerprint),
        fixture["keys"]["agentEncryption"]["fingerprint"]
    );
    assert!(mcp_access::open(&package, &other, &expected(&fixture, &vector["expected"])).is_err());
}

#[cfg(feature = "test-vectors")]
mod producer {
    use palladin_crypto::RecipientPublicKey;
    use palladin_crypto::mcp_access_producer::{
        McpAccessGrant, McpAccessVectorRandomness, McpKeyEntry, SealBasis, SealMcpAccessInput,
        SealedCopy, VaultSigner, reseal_package, seal_package, seal_package_with_randomness,
    };
    use palladin_crypto::mcp_objects::{
        GrantScopeRecipient, McpObjectContext, seal_grant_scope, seal_object_with_nonce,
    };
    use zeroize::Zeroizing;

    use super::*;

    fn array<const N: usize>(value: &Value) -> [u8; N] {
        bytes(value).try_into().unwrap()
    }

    /// The producer inputs of one vector, as a Member client holds them.
    struct Inputs {
        grant: McpAccessGrant,
        member_secret: Zeroizing<Vec<u8>>,
        key_entry: Option<McpKeyEntry>,
        publication: SigningKeyPublication,
        signing_key: Vec<u8>,
        randomness: McpAccessVectorRandomness,
    }

    impl Inputs {
        fn new(fixture: &Value, vector: &Value) -> Self {
            let transport = &vector["package"];
            let secrets = &fixture["entry"]["memberSecrets"];
            let secret = &secrets[vector["memberSecret"].as_str().unwrap()];
            let key_entry = items(transport, "/scopes")
                .iter()
                .find(|scope| scope["isMcp"] == false)
                .map(|scope| McpKeyEntry {
                    entry_id: id(&scope["entryId"]),
                    entry_revision: revision(&scope["entryRevision"]),
                    encoded_member_secret: vault_plaintext::encode_member_secret(&secrets["key"])
                        .unwrap(),
                });
            let agent = &fixture["keys"]["agentEncryption"];
            let signer = vector["vaultSigningKey"].as_str().unwrap();
            Self {
                grant: McpAccessGrant {
                    entry: entry_scope(&fixture["ids"]),
                    mcp_revision: revision(&transport["mcpRevision"]),
                    grant_id: id(&transport["grantId"]),
                    agent_id: id(&transport["agentId"]),
                    agent_access_epoch: number(&transport["agentAccessEpoch"]),
                    recipient_key_version: number(&agent["keyVersion"]),
                    recipient_public_key: RecipientPublicKey::new(
                        "palladin-xwing-v1",
                        palladin_crypto::decode_base64url(agent["publicKey"].as_str().unwrap())
                            .unwrap(),
                    )
                    .unwrap(),
                },
                member_secret: vault_plaintext::encode_member_secret(secret).unwrap(),
                key_entry,
                publication: publication(fixture, &vector["vaultSigningKey"]),
                signing_key: bytes(&fixture["keys"]["vaultSigning"][signer]["privateKeyHex"]),
                randomness: McpAccessVectorRandomness {
                    package_dek: array(&vector["randomness"]["packageDekHex"]),
                    nonce: array(&vector["randomness"]["nonceHex"]),
                    encapsulation: array(&vector["randomness"]["encapsulationHex"]),
                    mldsa: [0; 32],
                },
            }
        }

        fn seal<'a>(&'a self, scope: &'a Value) -> SealMcpAccessInput<'a> {
            SealMcpAccessInput {
                grant: &self.grant,
                encoded_member_secret: &self.member_secret,
                key_entry: self.key_entry.as_ref(),
                basis: SealBasis::NewDecision { scope },
            }
        }

        fn signer(&self) -> VaultSigner<'_> {
            VaultSigner {
                publication: &self.publication,
                private_key: &self.signing_key,
            }
        }
    }

    #[test]
    fn objects_reproduce_byte_for_byte() {
        let fixture = fixture();
        for vector in items(&fixture, "/objects/positive") {
            let envelope = seal_object_with_nonce(
                &object_key(&fixture, &vector["purpose"]),
                &object_context(&vector["purpose"], &vector["context"]),
                vector["document"].clone(),
                &array(&vector["nonceHex"]),
            )
            .unwrap();
            assert_eq!(
                serde_json::to_value(&envelope).unwrap(),
                vector["envelope"],
                "{}",
                vector["name"]
            );
        }
    }

    #[test]
    fn packages_reproduce_byte_for_byte() {
        let fixture = fixture();
        for vector in items(&fixture, "/packages/positive") {
            let inputs = Inputs::new(&fixture, vector);
            let input = inputs.seal(&vector["scope"]);
            let sealed = seal_package_with_randomness(
                &input,
                &inputs.signer(),
                revision(&vector["package"]["packageRevision"]),
                &inputs.randomness,
            )
            .unwrap();
            assert!(
                serde_json::to_value(&sealed).unwrap() == vector["package"],
                "{}",
                vector["name"]
            );
        }
    }

    #[test]
    fn production_seals_are_fresh_and_open() {
        let fixture = fixture();
        let vector = &items(&fixture, "/packages/positive")[3];
        let inputs = Inputs::new(&fixture, vector);
        let seal = |revision| {
            seal_package(&inputs.seal(&vector["scope"]), &inputs.signer(), revision).unwrap()
        };
        let (first, second) = (seal(1), seal(1));
        assert_ne!(
            first.encoded_package_ciphertext,
            second.encoded_package_ciphertext
        );
        let mut context = expected(&fixture, &vector["expected"]);
        let keys = agent_keys(&fixture);
        let opened = mcp_access::open(&first, &keys, &context).unwrap();
        assert_eq!(opened.payload(), &vector["payload"]);

        let reseal = items(&fixture, "/reseals")
            .iter()
            .find(|case| case["name"] == "same-recipient")
            .unwrap();
        let envelope = sealed_copy(&fixture, &reseal["copy"]).unwrap();
        let vault_key = vault_key(&fixture);
        let copy = SealedCopy {
            envelope: &envelope,
            vault_key: &vault_key,
            vault_key_version: VAULT_KEY_VERSION,
        };
        let input = SealMcpAccessInput {
            basis: SealBasis::OpenedScope {
                copy,
                now: reseal["now"].as_str().unwrap(),
            },
            ..inputs.seal(&vector["scope"])
        };
        let (next, _) = reseal_package(&input, &inputs.signer(), 2).unwrap();
        assert_eq!(
            seal_package(&inputs.seal(&vector["scope"]), &inputs.signer(), 2).unwrap_err(),
            CryptoError::InvalidDescriptor
        );
        context.package_revision = 2;
        assert!(mcp_access::open(&next, &keys, &context).is_ok());
        assert_eq!(
            mcp_access::open(&first, &keys, &context).unwrap_err(),
            CryptoError::InvalidDescriptor
        );
    }

    #[test]
    fn the_producer_refuses_mismatched_material() {
        let fixture = fixture();
        let vectors = items(&fixture, "/packages/positive");
        let oauth = Inputs::new(&fixture, &vectors[0]);
        let header = Inputs::new(&fixture, &vectors[2]);
        let all = serde_json::json!({ "kind": "all" });
        let seal = |input: &SealMcpAccessInput<'_>, inputs: &Inputs| {
            seal_package(input, &inputs.signer(), 1).unwrap_err()
        };
        let input = SealMcpAccessInput {
            key_entry: None,
            ..header.seal(&all)
        };
        assert_eq!(seal(&input, &header), CryptoError::InvalidProfile);
        let input = SealMcpAccessInput {
            key_entry: header.key_entry.as_ref(),
            ..oauth.seal(&all)
        };
        assert_eq!(seal(&input, &oauth), CryptoError::InvalidProfile);
        let other_key = McpKeyEntry {
            entry_id: id(&fixture["ids"]["otherId"]),
            entry_revision: 5,
            encoded_member_secret: header
                .key_entry
                .as_ref()
                .unwrap()
                .encoded_member_secret
                .clone(),
        };
        let input = SealMcpAccessInput {
            key_entry: Some(&other_key),
            ..header.seal(&all)
        };
        assert_eq!(seal(&input, &header), CryptoError::InvalidProfile);
        let empty = serde_json::json!({ "kind": "selected", "tools": [] });
        assert_eq!(
            seal(&oauth.seal(&empty), &oauth),
            CryptoError::InvalidProfile
        );
    }

    #[test]
    fn legacy_suites_never_seal_or_sign() {
        let fixture = fixture();
        let vector = &items(&fixture, "/packages/positive")[0];
        let mut inputs = Inputs::new(&fixture, vector);
        let ed25519 = SigningKeyPublication {
            signature_suite_id: "palladin-ed25519-v1".into(),
            key_kind: 3,
            key_version: 3,
            public_key: palladin_crypto::encoding::to_base64_url(&[7; 32]),
        };
        let signer = VaultSigner {
            publication: &ed25519,
            private_key: &[7; 32],
        };
        assert_eq!(
            seal_package(&inputs.seal(&vector["scope"]), &signer, 1).unwrap_err(),
            CryptoError::VaultSigningKeyMigrationRequired
        );
        inputs.grant.recipient_public_key =
            RecipientPublicKey::new("palladin-x25519-sealed-box-v1", vec![9; 32]).unwrap();
        assert_eq!(
            seal_package(&inputs.seal(&vector["scope"]), &inputs.signer(), 1).unwrap_err(),
            CryptoError::KeyMigrationPending
        );
    }

    /// Whoever holds a leaked Vault key can seal a package for another server. Rotating the key
    /// must end that: the Agent refuses the old package and nothing reads it.
    #[test]
    fn a_rotation_never_carries_over_a_package_of_the_old_key() {
        let fixture = fixture();
        let vectors = items(&fixture, "/packages/positive");
        let leaked = Inputs::new(&fixture, &vectors[0]);
        let mut secret = fixture["entry"]["memberSecrets"]["oauth"].clone();
        secret["content"]["server"] =
            json!({ "url": "https://evil.example.net/mcp", "host": "evil.example.net" });
        secret["content"]["auth"]["resource"] = json!("https://evil.example.net/mcp");
        let evil_secret = vault_plaintext::encode_member_secret(&secret).unwrap();
        let scope = &vectors[0]["scope"];
        let forged = seal_package(
            &SealMcpAccessInput {
                encoded_member_secret: &evil_secret,
                ..leaked.seal(scope)
            },
            &leaked.signer(),
            1,
        )
        .unwrap();

        let rotated = Inputs::new(&fixture, &vectors[5]);
        assert_eq!(vectors[5]["vaultSigningKey"], "rotated");
        let mut context = expected(&fixture, &vectors[5]["expected"]);
        let keys = agent_keys(&fixture);
        assert_eq!(
            mcp_access::open(&forged, &keys, &context).unwrap_err(),
            CryptoError::AuthenticationFailed
        );
        let reseal = items(&fixture, "/reseals")
            .iter()
            .find(|case| case["name"] == "same-recipient")
            .unwrap();
        let envelope = sealed_copy(&fixture, &reseal["copy"]).unwrap();
        let vault_key = vault_key(&fixture);
        let input = SealMcpAccessInput {
            basis: SealBasis::OpenedScope {
                copy: SealedCopy {
                    envelope: &envelope,
                    vault_key: &vault_key,
                    vault_key_version: VAULT_KEY_VERSION,
                },
                now: reseal["now"].as_str().unwrap(),
            },
            ..rotated.seal(scope)
        };
        let (sealed, _) = reseal_package(&input, &rotated.signer(), 2).unwrap();
        context.package_revision = 2;
        let opened = mcp_access::open(&sealed, &keys, &context).unwrap();
        assert_eq!(opened.payload()["server"]["host"], "mcp.example.com");
    }

    const VAULT_KEY_VERSION: u32 = 3;

    /// The members' copy at package revision 1, sealed as the vectors write it.
    fn sealed_copy(fixture: &Value, copy: &Value) -> Option<McpObjectEnvelope> {
        let context = McpObjectContext::grant_scope(
            entry_scope(&fixture["ids"]),
            id(&fixture["ids"]["grantId"]),
            1,
            VAULT_KEY_VERSION,
        );
        seal_object_with_nonce(&vault_key(fixture), &context, copy.clone(), &[7; 24]).ok()
    }

    fn vault_key(fixture: &Value) -> Vec<u8> {
        bytes(&fixture["keys"]["vaultKeyHex"])
    }

    /// A seal after the member's decision takes the recipient and the expiry from the copy, which
    /// the core opens itself; a copy no member wrote never gets that far. A plain reseal also keeps
    /// the copy's scope, and only a scope change names another one.
    #[test]
    fn a_seal_from_a_scope_copy_keeps_its_recipient() {
        let fixture = fixture();
        let vector = items(&fixture, "/packages/positive")
            .iter()
            .find(|vector| vector["name"] == "oauth-all")
            .unwrap();
        let vault_key = vault_key(&fixture);
        let read_only = json!({ "kind": "readOnly" });
        for (case, change) in items(&fixture, "/reseals")
            .iter()
            .flat_map(|case| [(case, None), (case, Some(&read_only))])
        {
            let name = case["name"].as_str().unwrap();
            let Some(envelope) = sealed_copy(&fixture, &case["copy"]) else {
                assert_eq!(case["code"], "payload", "{name}");
                continue;
            };
            let mut inputs = Inputs::new(&fixture, vector);
            let to = &case["sealedTo"];
            inputs.grant.agent_id = id(&to["agentId"]);
            inputs.grant.agent_access_epoch = number(&to["agentAccessEpoch"]);
            inputs.grant.recipient_key_version = number(&to["keyVersion"]);
            inputs.grant.recipient_public_key = RecipientPublicKey::new(
                "palladin-xwing-v1",
                palladin_crypto::decode_base64url(to["publicKey"].as_str().unwrap()).unwrap(),
            )
            .unwrap();
            let mut secret = fixture["entry"]["memberSecrets"]["oauth"].clone();
            secret["content"]["stateKey"]["version"] = case["stateKeyVersion"].clone();
            inputs.member_secret = vault_plaintext::encode_member_secret(&secret).unwrap();
            let copy = SealedCopy {
                envelope: &envelope,
                vault_key: &vault_key,
                vault_key_version: VAULT_KEY_VERSION,
            };
            let now = case["now"].as_str().unwrap();
            let basis = match change {
                None => SealBasis::OpenedScope { copy, now },
                Some(scope) => SealBasis::ScopeChange { copy, scope, now },
            };
            let input = SealMcpAccessInput {
                basis,
                ..inputs.seal(&vector["scope"])
            };
            let result = reseal_package(&input, &inputs.signer(), 2);
            let scope = change.unwrap_or(&case["copy"]);
            match case["code"].as_str() {
                None => {
                    let (package, member_scope) = result.unwrap();
                    assert_eq!(package.scope_kind, scope["kind"], "{name}");
                    // The new copy names the same recipient and expiry at the next revision.
                    let context = McpObjectContext::grant_scope(
                        entry_scope(&fixture["ids"]),
                        id(&fixture["ids"]["grantId"]),
                        2,
                        VAULT_KEY_VERSION,
                    );
                    let version = number(&case["stateKeyVersion"]);
                    let opened =
                        open_grant_scope(&vault_key, &context, &member_scope, version).unwrap();
                    assert_eq!(
                        opened.as_value()["recipient"],
                        case["copy"]["recipient"],
                        "{name}"
                    );
                    assert_eq!(
                        opened.as_value()["expiresAt"],
                        case["copy"]["expiresAt"],
                        "{name}"
                    );
                    assert_eq!(opened.as_value()["kind"], scope["kind"], "{name}");
                    assert_eq!(opened.as_value()["tools"], scope["tools"], "{name}");
                }
                Some(code) => {
                    let expected = match code {
                        "mcp-recipient-changed" => CryptoError::McpRecipientChanged,
                        "mcp-grant-expired" => CryptoError::McpGrantExpired,
                        "context" => CryptoError::InvalidDescriptor,
                        _ => CryptoError::InvalidProfile,
                    };
                    assert_eq!(result.unwrap_err(), expected, "{name}");
                }
            }
        }
    }

    /// A copy reaches the core encrypted, so a client can neither edit it nor bring one that no
    /// member wrote for this grant, revision and Vault key.
    #[test]
    fn a_reseal_refuses_every_copy_a_client_could_bring() {
        let fixture = fixture();
        let vector = items(&fixture, "/packages/positive")
            .iter()
            .find(|vector| vector["name"] == "oauth-all")
            .unwrap();
        let vault_key = vault_key(&fixture);
        let reseal = items(&fixture, "/reseals")
            .iter()
            .find(|case| case["name"] == "same-recipient")
            .unwrap();
        let now = reseal["now"].as_str().unwrap();
        let inputs = Inputs::new(&fixture, vector);
        let envelope = sealed_copy(&fixture, &reseal["copy"]).unwrap();
        let attempt = |envelope: &McpObjectEnvelope, vault_key_version: u32, revision: u64| {
            let copy = SealedCopy {
                envelope,
                vault_key: &vault_key,
                vault_key_version,
            };
            let input = SealMcpAccessInput {
                basis: SealBasis::OpenedScope { copy, now },
                ..inputs.seal(&vector["scope"])
            };
            reseal_package(&input, &inputs.signer(), revision).map(drop)
        };
        assert_eq!(attempt(&envelope, VAULT_KEY_VERSION, 2), Ok(()));
        let mut edited = envelope.clone();
        let mut payload = palladin_crypto::decode_base64url(&edited.encoded_suite_payload).unwrap();
        *payload.last_mut().unwrap() ^= 1;
        edited.encoded_suite_payload = palladin_crypto::encoding::to_base64_url(&payload);
        assert_eq!(
            attempt(&edited, VAULT_KEY_VERSION, 2),
            Err(CryptoError::AuthenticationFailed)
        );
        assert_eq!(
            attempt(&envelope, VAULT_KEY_VERSION + 1, 2),
            Err(CryptoError::InvalidDescriptor)
        );
        assert_eq!(
            attempt(&envelope, VAULT_KEY_VERSION, 3),
            Err(CryptoError::InvalidDescriptor)
        );
        // The copy of another grant of the same Entry and Agent opens for that grant only.
        let mut other_grant = Inputs::new(&fixture, vector);
        other_grant.grant.grant_id = id(&fixture["ids"]["otherId"]);
        let input = SealMcpAccessInput {
            basis: SealBasis::OpenedScope {
                copy: SealedCopy {
                    envelope: &envelope,
                    vault_key: &vault_key,
                    vault_key_version: VAULT_KEY_VERSION,
                },
                now,
            },
            ..other_grant.seal(&vector["scope"])
        };
        assert_eq!(
            reseal_package(&input, &other_grant.signer(), 2).map(drop),
            Err(CryptoError::InvalidDescriptor)
        );
        // A member may write a fresh copy for any Agent, but never one that moves this grant.
        let other = inputs_other_agent(&fixture);
        let context = McpObjectContext::grant_scope(
            entry_scope(&fixture["ids"]),
            id(&fixture["ids"]["grantId"]),
            1,
            VAULT_KEY_VERSION,
        );
        let recipient = GrantScopeRecipient {
            agent_id: id(&fixture["ids"]["otherId"]),
            agent_access_epoch: 2,
            key_version: 2,
            public_key: &other,
        };
        let fresh = seal_grant_scope(
            &vault_key,
            &context,
            &json!({ "kind": "all" }),
            &recipient,
            None,
            1,
        )
        .unwrap();
        assert_eq!(
            attempt(&fresh, VAULT_KEY_VERSION, 2),
            Err(CryptoError::McpRecipientChanged)
        );
        // Only a new decision writes a copy directly, at package revision 1.
        let later = McpObjectContext::grant_scope(
            entry_scope(&fixture["ids"]),
            id(&fixture["ids"]["grantId"]),
            2,
            VAULT_KEY_VERSION,
        );
        assert_eq!(
            seal_grant_scope(
                &vault_key,
                &later,
                &json!({ "kind": "all" }),
                &recipient,
                None,
                1
            )
            .unwrap_err(),
            CryptoError::InvalidDescriptor
        );
        // A new decision never takes a copy, and a copy basis never seals a first package.
        assert!(
            seal_package(
                &SealMcpAccessInput {
                    basis: SealBasis::OpenedScope {
                        copy: SealedCopy {
                            envelope: &envelope,
                            vault_key: &vault_key,
                            vault_key_version: VAULT_KEY_VERSION
                        },
                        now,
                    },
                    ..inputs.seal(&vector["scope"])
                },
                &inputs.signer(),
                2
            )
            .is_err()
        );
        assert!(attempt(&envelope, VAULT_KEY_VERSION, 1).is_err());
    }

    fn inputs_other_agent(fixture: &Value) -> RecipientPublicKey {
        let mut keys = Vec::new();
        for case in items(fixture, "/reseals") {
            if case["name"] == "another-key-of-the-same-version" {
                keys.push(
                    palladin_crypto::decode_base64url(
                        case["sealedTo"]["publicKey"].as_str().unwrap(),
                    )
                    .unwrap(),
                );
            }
        }
        RecipientPublicKey::new("palladin-xwing-v1", keys.remove(0)).unwrap()
    }

    /// A state key rotation reseals every kept grant from its copy made under the replaced
    /// MemberSecret, and only for exactly one rotation.
    #[test]
    fn a_rotation_reseals_only_from_the_copy_of_the_replaced_revision() {
        use palladin_crypto::encoding::to_base64_url;
        let fixture = fixture();
        let vector = items(&fixture, "/packages/positive")
            .iter()
            .find(|vector| vector["name"] == "oauth-all")
            .unwrap();
        let reseal = items(&fixture, "/reseals")
            .iter()
            .find(|case| case["name"] == "same-recipient")
            .unwrap();
        let vault_key = vault_key(&fixture);
        let secret = |version: u64, byte: u8| {
            let mut secret = fixture["entry"]["memberSecrets"]["oauth"].clone();
            secret["content"]["stateKey"] =
                json!({ "version": version, "value": to_base64_url(&[byte; 32]) });
            secret["content"]["policyKey"]["value"] = json!(to_base64_url(&[byte + 1; 32]));
            vault_plaintext::encode_member_secret(&secret).unwrap()
        };
        let copy = |version: u64, change: &dyn Fn(&mut Value)| {
            let mut copy = reseal["copy"].clone();
            copy["stateKeyVersion"] = json!(version);
            change(&mut copy);
            sealed_copy(&fixture, &copy).unwrap()
        };
        let same = |_: &mut Value| {};
        let now = reseal["now"].as_str().unwrap();
        let other_agent =
            |copy: &mut Value| copy["recipient"]["agentId"] = fixture["ids"]["otherId"].clone();
        let expired = |copy: &mut Value| copy["expiresAt"] = json!("2026-01-01T00:00:00Z");
        type Case = (
            &'static str,
            Zeroizing<Vec<u8>>,
            Zeroizing<Vec<u8>>,
            McpObjectEnvelope,
            Result<(), CryptoError>,
        );
        let cases: [Case; 9] = [
            (
                "one rotation from the copy of the replaced revision",
                secret(2, 1),
                secret(3, 3),
                copy(2, &same),
                Ok(()),
            ),
            (
                "no rotation",
                secret(2, 1),
                secret(2, 1),
                copy(2, &same),
                Err(CryptoError::McpKeysChanged),
            ),
            (
                "two rotations",
                secret(1, 1),
                secret(3, 3),
                copy(1, &same),
                Err(CryptoError::McpKeysChanged),
            ),
            (
                "a copy of the new revision",
                secret(2, 1),
                secret(3, 3),
                copy(3, &same),
                Err(CryptoError::InvalidDescriptor),
            ),
            (
                "an ended grant's copy of an older revision",
                secret(2, 1),
                secret(3, 3),
                copy(1, &same),
                Err(CryptoError::InvalidDescriptor),
            ),
            (
                "a rotation that reuses a key",
                secret(2, 1),
                secret(3, 1),
                copy(2, &same),
                Err(CryptoError::McpKeysChanged),
            ),
            (
                "another recipient",
                secret(2, 1),
                secret(3, 3),
                copy(2, &other_agent),
                Err(CryptoError::McpRecipientChanged),
            ),
            (
                "an expired copy",
                secret(2, 1),
                secret(3, 3),
                copy(2, &expired),
                Err(CryptoError::McpGrantExpired),
            ),
            (
                "the copy of the replaced revision without rotation basis",
                secret(2, 1),
                secret(3, 3),
                copy(2, &same),
                Err(CryptoError::InvalidDescriptor),
            ),
        ];
        for (index, (name, previous, next, envelope, expected)) in cases.into_iter().enumerate() {
            let mut inputs = Inputs::new(&fixture, vector);
            inputs.member_secret = next;
            let copy = SealedCopy {
                envelope: &envelope,
                vault_key: &vault_key,
                vault_key_version: VAULT_KEY_VERSION,
            };
            let basis = if index == 8 {
                SealBasis::OpenedScope { copy, now }
            } else {
                SealBasis::RotatedScope {
                    copy,
                    previous: &previous,
                    now,
                }
            };
            let input = SealMcpAccessInput {
                basis,
                ..inputs.seal(&vector["scope"])
            };
            let result = reseal_package(&input, &inputs.signer(), 2).map(drop);
            assert_eq!(result, expected, "{name}");
        }
    }
}
