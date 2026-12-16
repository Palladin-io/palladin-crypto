//! palladin-protocol `contracts/mcp-access/v1`. The fixture comes from the protocol repository's
//! independent JavaScript reference; this core must accept, reject and (with the published
//! randomness) reproduce it byte for byte.

use palladin_crypto::key_handle::KeyKind;
use palladin_crypto::mcp_access::{self, ExpectedMcpAccessContext, McpAccessPackage};
use palladin_crypto::mcp_objects::{
    McpDocument, McpEntryScope, McpObjectContext, McpObjectEnvelope, McpReferences, McpToolAccess,
    open_object, open_token_state, reduce_catalog, scope_includes, tool_access,
};
use palladin_crypto::{
    AgentEncryptionKeys, CryptoError, EncryptionIdentity, RecipientKeyKind, SignatureProfile,
    SigningKeyPublication, WrapperSuite, vault_plaintext, verify_vault_producer_signature,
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
        "mcpToolPolicy" | "mcpGrantScope" => "policyKeyHex",
        _ => "catalogKeyHex",
    };
    bytes(&fixture["keys"][field])
}

fn open_vector(fixture: &Value, vector: &Value) -> Result<McpDocument, CryptoError> {
    let key = object_key(fixture, &vector["purpose"]);
    let context = object_context(&vector["purpose"], &vector["context"]);
    let envelope: McpObjectEnvelope = serde_json::from_value(vector["envelope"].clone()).unwrap();
    if vector["purpose"] == "mcpTokenState" {
        let issuer = vector
            .get("issuer")
            .unwrap_or(&fixture["entry"]["memberSecrets"]["oauth"]["content"]["auth"]["issuer"]);
        open_token_state(&key, &context, &envelope, issuer.as_str().unwrap())
    } else {
        open_object(&key, &context, &envelope)
    }
}

/// Documents of a valid shape whose references do not match. They share the error of a failed
/// decryption, so no other `payload` vector may return it.
const KEYED_REFERENCE_VECTORS: [&str; 3] = [
    "catalog-ref-of-other-tools",
    "digest-of-another-definition",
    "reduction-flag-missing",
];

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
            "decrypt" => error == CryptoError::AuthenticationFailed,
            "payload" if KEYED_REFERENCE_VECTORS.contains(&vector["name"].as_str().unwrap()) => {
                error == CryptoError::AuthenticationFailed
            }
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
        let digest = references
            .tool_digest(vector["definitionDigest"].as_str().unwrap())
            .unwrap();
        assert_eq!(
            digest, vector["toolDigest"],
            "{}",
            vector["definition"]["name"]
        );
    }
    for vector in items(&fixture, "/references/catalogRefs") {
        let computed = references.catalog_ref(&vector["tools"]).unwrap();
        assert_eq!(computed, vector["catalogRef"]);
    }
    assert!(references.tool_digest("AA").is_err());
}

#[test]
fn the_catalog_reduction_matches_every_step() {
    let fixture = fixture();
    let maximum = |vector: &Value| usize::try_from(vector["maxBytes"].as_u64().unwrap()).unwrap();
    for vector in items(&fixture, "/reductions/positive") {
        let tools = reduce_catalog(&vector["definitions"], maximum(vector)).unwrap();
        assert_eq!(tools, vector["tools"], "{}", vector["name"]);
    }
    for vector in items(&fixture, "/reductions/negative") {
        let error = reduce_catalog(&vector["definitions"], maximum(vector)).unwrap_err();
        let expected = if vector["code"] == "mcp-catalog-too-large" {
            CryptoError::McpCatalogTooLarge
        } else {
            CryptoError::InvalidProfile
        };
        assert_eq!(error, expected, "{}", vector["name"]);
    }
    let tools = |count: usize| {
        let names = (0..count).map(|index| json!({ "name": format!("t{index}") }));
        reduce_catalog(&names.collect(), 1_000_000)
    };
    assert!(tools(1000).is_ok());
    assert_eq!(tools(1001).unwrap_err(), CryptoError::McpCatalogTooLarge);

    for vector in items(&fixture, "/references/toolDigests") {
        let reduced = reduce_catalog(&json!([vector["definition"]]), 1_000_000).unwrap();
        // A name outside the contract's pattern has a reference but no place in a catalog.
        if let Some(tool) = reduced.get(0) {
            assert_eq!(tool["definitionDigest"], vector["definitionDigest"]);
        }
    }
    let digest = |text: &str| {
        let definitions = json!([serde_json::from_str::<Value>(text).unwrap()]);
        reduce_catalog(&definitions, 1_000_000).unwrap()[0]["definitionDigest"].clone()
    };
    // A native client reads this integer exactly; a JavaScript client reads the nearest double.
    assert_eq!(
        digest(r#"{"name":"a","inputSchema":{"maximum":18446744073709551615}}"#),
        digest(r#"{"name":"a","inputSchema":{"maximum":18446744073709552000}}"#)
    );
}

#[test]
fn classification_and_scope_tables_match() {
    let fixture = fixture();
    for vector in items(&fixture, "/classification") {
        let member = vector["classification"]
            .as_str()
            .map(|name| McpToolAccess::from_name(name).unwrap());
        assert_eq!(
            tool_access(&vector["annotations"], member).name(),
            vector["access"],
            "{vector}"
        );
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
        let Ok(package) = serde_json::from_value::<McpAccessPackage>(vector["package"].clone())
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
            "signature" | "decrypt" => {
                error == CryptoError::AuthenticationFailed
                    && producer_signature_verifies(&fixture, vector, &package)
                        == (stage == "decrypt")
            }
            "context" => error == CryptoError::InvalidDescriptor,
            "payload" | "binding" => matches!(
                error,
                CryptoError::InvalidProfile | CryptoError::InvalidEncoding
            ),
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
        McpAccessGrant, McpAccessVectorRandomness, McpKeyEntry, SealMcpAccessInput, VaultSigner,
        refresh_package, refresh_package_with_randomness, resign_package,
        resign_package_with_randomness, seal_package, seal_package_with_randomness,
    };
    use palladin_crypto::mcp_objects::seal_object_with_nonce;
    use zeroize::Zeroizing;

    use super::*;

    fn array<const N: usize>(value: &Value) -> [u8; N] {
        bytes(value).try_into().unwrap()
    }

    fn package(fixture: &Value, name: &Value) -> McpAccessPackage {
        let vector = items(fixture, "/packages/positive")
            .iter()
            .find(|vector| &vector["name"] == name)
            .unwrap();
        serde_json::from_value(vector["package"].clone()).unwrap()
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
                scope,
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
            let sealed = if let Some(previous) = vector.get("resignOf") {
                resign_package_with_randomness(
                    &package(&fixture, previous),
                    &publication(&fixture, &"current".into()),
                    &inputs.signer(),
                    &[0; 32],
                )
            } else if let Some(previous) = vector.get("refreshOf") {
                refresh_package_with_randomness(
                    &package(&fixture, previous),
                    &input,
                    &inputs.signer(),
                    &inputs.randomness,
                )
            } else {
                seal_package_with_randomness(&input, &inputs.signer(), &inputs.randomness)
            }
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
        let seal = || seal_package(&inputs.seal(&vector["scope"]), &inputs.signer()).unwrap();
        let (first, second) = (seal(), seal());
        assert_ne!(
            first.encoded_package_ciphertext,
            second.encoded_package_ciphertext
        );
        let mut context = expected(&fixture, &vector["expected"]);
        let keys = agent_keys(&fixture);
        let opened = mcp_access::open(&first, &keys, &context).unwrap();
        assert_eq!(opened.payload(), &vector["payload"]);

        let refreshed =
            refresh_package(&first, &inputs.seal(&vector["scope"]), &inputs.signer()).unwrap();
        context.package_revision = 2;
        assert!(mcp_access::open(&refreshed, &keys, &context).is_ok());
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
            seal_package(input, &inputs.signer()).unwrap_err()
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
            seal_package(&inputs.seal(&vector["scope"]), &signer).unwrap_err(),
            CryptoError::VaultSigningKeyMigrationRequired
        );
        inputs.grant.recipient_public_key =
            RecipientPublicKey::new("palladin-x25519-sealed-box-v1", vec![9; 32]).unwrap();
        assert_eq!(
            seal_package(&inputs.seal(&vector["scope"]), &inputs.signer()).unwrap_err(),
            CryptoError::KeyMigrationPending
        );
    }

    #[test]
    fn a_rotation_signs_only_a_package_the_previous_key_signed() {
        let fixture = fixture();
        let resigned = &items(&fixture, "/packages/positive")[5];
        let inputs = Inputs::new(&fixture, resigned);
        let current = publication(&fixture, &"current".into());
        let mut forged = package(&fixture, &"oauth-all".into());
        forged.package_revision = "9".into();
        assert_eq!(
            resign_package(&forged, &current, &inputs.signer()).unwrap_err(),
            CryptoError::AuthenticationFailed
        );
    }

    #[test]
    fn a_refresh_keeps_the_grant_identity_and_never_goes_back() {
        let fixture = fixture();
        let vectors = items(&fixture, "/packages/positive");
        let previous = package(&fixture, &vectors[4]["name"]);
        let mut inputs = Inputs::new(&fixture, &vectors[0]);
        let refresh = |inputs: &Inputs| {
            refresh_package(
                &previous,
                &inputs.seal(&vectors[0]["scope"]),
                &inputs.signer(),
            )
            .unwrap_err()
        };
        assert_eq!(refresh(&inputs), CryptoError::StaleInput);
        inputs.grant.mcp_revision = 5;
        inputs.grant.agent_access_epoch += 1;
        assert_eq!(refresh(&inputs), CryptoError::InvalidDescriptor);
    }
}
