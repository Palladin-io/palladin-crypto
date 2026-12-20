use super::*;

fn fixture(path: &str) -> Value {
    serde_json::from_str(path).unwrap()
}

fn payload_v5() -> Value {
    fixture(include_str!(
        "../../../../vectors/protocol/grant-payload/v5/vectors.json"
    ))
}

fn payload_v4() -> Value {
    fixture(include_str!(
        "../../../../vectors/protocol/grant-payload/v4/vectors.json"
    ))
}

fn grant_methods_cases() -> Value {
    fixture(include_str!(
        "../../../../vectors/protocol/grant-methods/v1/cases.json"
    ))
}

fn field_ids(plaintext: &Value) -> Vec<String> {
    plaintext["fields"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .map(|field| field["id"].as_str().unwrap().to_owned())
        .collect()
}

fn credential_methods(approved: u16) -> Vec<u16> {
    [1, 2, 4, 16, 32]
        .into_iter()
        .filter(|method| approved & method != 0)
        .collect()
}

fn u16_of(value: &Value) -> u16 {
    u16::try_from(value.as_u64().unwrap()).unwrap()
}

#[test]
fn shared_v5_vectors_deliver_hermes_and_playwright_like_inject() {
    for vector in payload_v5()["vectors"].as_array().unwrap() {
        let bytes = vector["plaintextCanonical"].as_str().unwrap().as_bytes();
        let ids = field_ids(&vector["plaintext"]);
        let approved = u16_of(&vector["approvedMethods"]);
        let inject = normalize_grant_payload(bytes, &ids, grant_methods::INJECT)
            .expect("Inject")
            .plaintext;
        for requested in credential_methods(approved) {
            let delivered = normalize_granular_grant_payload(bytes, &ids, approved, requested)
                .unwrap_or_else(|_| panic!("{} {requested}", vector["id"]));
            if grant_methods::is_origin_bound(requested) {
                assert_eq!(delivered.plaintext, inject, "{}", vector["id"]);
            }
        }
    }
}

#[test]
fn shared_v5_invalid_payloads_fail_closed_for_every_requested_channel() {
    for invalid in payload_v5()["invalidPayloads"].as_array().unwrap() {
        let plaintext = &invalid["plaintext"];
        let bytes = serde_json::to_vec(plaintext).unwrap();
        let approved = u16_of(&invalid["approvedMethods"]);
        let mut requested = credential_methods(approved);
        if requested.is_empty() {
            requested.push(grant_methods::GET);
        }
        for method in requested {
            assert!(
                normalize_granular_grant_payload(&bytes, &field_ids(plaintext), approved, method)
                    .is_err(),
                "{} {method}",
                invalid["id"]
            );
        }
    }
}

#[test]
fn earlier_payload_schemas_refuse_grants_that_approve_new_channels() {
    let v3 = fixture(include_str!(
        "../../../../vectors/protocol/grant-payload/v3/vectors.json"
    ));
    let vector = &v3["vectors"][0];
    let bytes = vector["plaintextCanonical"].as_str().unwrap().as_bytes();
    let ids = field_ids(&vector["plaintext"]);
    normalize_granular_grant_payload(bytes, &ids, 5, grant_methods::INJECT).expect("v3 Inject");
    for approved in [17, 33, 21] {
        assert!(
            normalize_granular_grant_payload(bytes, &ids, approved, grant_methods::GET).is_err()
        );
    }
}

#[test]
fn grant_methods_cases_match_the_delivery_rule() {
    let cases = grant_methods_cases();
    for (group, expected) in [("valid", true), ("invalid", false)] {
        for case in cases[group].as_array().unwrap() {
            let grant_mask = match case["grantType"].as_str().unwrap() {
                "granular" => grant_methods::CREDENTIAL_DELIVERY_MASK,
                "full" => grant_methods::FULL_GRANT_MASK,
                // McpAccess delivers no credential.
                _ => 0,
            };
            let accepted = grant_mask != 0
                && accepts_delivery(
                    grant_mask,
                    u16_of(&case["approvedMethods"]),
                    u16_of(&case["requestedMethod"]),
                    u16_of(&case["deliveryPolicy"]),
                );
            assert_eq!(accepted, expected, "{}", case["id"]);
        }
    }
}

fn delivers_notes(plaintext: &[u8]) -> bool {
    let delivered: Value = serde_json::from_slice(plaintext).unwrap();
    delivered.get("notes").is_some()
}

#[test]
fn v5_payload_carries_notes_but_only_get_delivers_them() {
    let vectors = payload_v5();
    let with_notes: Vec<&Value> = vectors["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|vector| field_ids(&vector["plaintext"]).contains(&"credential.notes".to_owned()))
        .collect();
    assert_eq!(with_notes.len(), 3);
    for vector in with_notes {
        let bytes = vector["plaintextCanonical"].as_str().unwrap().as_bytes();
        let ids = field_ids(&vector["plaintext"]);
        let approved = u16_of(&vector["approvedMethods"]);
        for requested in [
            grant_methods::INJECT,
            grant_methods::HERMES,
            grant_methods::PLAYWRIGHT,
        ] {
            let delivered =
                normalize_granular_grant_payload(bytes, &ids, approved | requested, requested)
                    .unwrap_or_else(|_| panic!("{} {requested}", vector["id"]));
            assert!(!delivers_notes(&delivered.plaintext), "{requested}");
        }
        let get = normalize_granular_grant_payload(bytes, &ids, approved | 1, grant_methods::GET)
            .expect("Get");
        assert!(delivers_notes(&get.plaintext));
    }
}

fn credential_member_secret_with_notes() -> Value {
    serde_json::json!({
        "schema": "palladin.member-secret.v1",
        "memberLabel": "Synthetic account", "agentLabel": null,
        "description": null, "color": null, "icon": null, "discoverable": false,
        "entryType": "credential",
        "agentFieldAccess": {
            "memberLabel": "never", "agentLabel": "never", "description": "never",
            "color": "never", "icon": "never", "entryType": "never",
            "credential.username": "onGrantValue", "credential.password": "onGrantValue",
            "credential.url": "onGrantValue", "credential.urlDomain": "never",
            "credential.totp": "never", "notes": "onGrantValue"
        },
        "content": {
            "username": "synthetic-user", "password": "synthetic-password",
            "url": "https://example.invalid/login", "urlDomain": "example.invalid",
            "totp": null, "notes": "synthetic-notes", "customFields": []
        }
    })
}

#[test]
fn hermes_grant_with_all_fields_seals_and_reseals_without_delivering_notes() {
    let secret =
        crate::vault_plaintext::checked_member_secret(&credential_member_secret_with_notes())
            .unwrap();
    let identity = crate::key_wrapper::EncryptionIdentity::from_suite_private_key(
        crate::key_wrapper::WrapperSuite::XWingV1,
        vec![7; 32],
    )
    .unwrap();
    let approved_field_ids = [
        "credential.password",
        "credential.url",
        "credential.username",
        "notes",
    ];
    let ids: Vec<String> = [
        "credential.notes",
        "credential.password",
        "credential.url",
        "credential.username",
    ]
    .map(str::to_owned)
    .to_vec();
    let mut input = serde_json::json!({
        "organizationId": "11111111-1111-4111-8111-111111111111", "vaultId": "22222222-2222-4222-8222-222222222222",
        "entryId": "33333333-3333-4333-8333-333333333333", "grantId": "44444444-4444-4444-8444-444444444444",
        "agentId": "55555555-5555-4555-8555-555555555555", "entryRevision": "9", "memberKeyGeneration": 2,
        "agentPublicKey": crate::encoding::to_base64(identity.public_key()), "agentKeySuiteId": "palladin-xwing-v1",
        "recipientKeyVersion": 3, "grantEnvelopeRevision": "4", "grantKeyVersion": 1,
        "approvedFieldIds": approved_field_ids, "approvedMethods": 16
    });
    // The re-seal after an Entry edit uses a later Entry and envelope revision.
    for (approved, entry_revision, envelope_revision) in [
        (16, "9", "4"),
        (17, "9", "4"),
        (17, "10", "5"),
        (48, "10", "5"),
    ] {
        input["approvedMethods"] = serde_json::json!(approved);
        input["entryRevision"] = serde_json::json!(entry_revision);
        input["grantEnvelopeRevision"] = serde_json::json!(envelope_revision);
        let envelope = crate::grant_producer::build_grant_envelope(&input, &secret, 5, 0.0)
            .unwrap_or_else(|error| panic!("{approved}: {}", error.message));
        assert_eq!(envelope["fieldIds"], serde_json::json!(ids));
        assert_eq!(
            envelope["descriptor"]["binding"]["approvedMethods"],
            serde_json::json!(approved)
        );
    }

    let policy_ids = approved_field_ids.map(str::to_owned);
    let payload = crate::vault_plaintext::project_grant_payload_v5(&secret, &policy_ids)
        .unwrap()
        .to_canonical_bytes()
        .unwrap();
    for requested in [grant_methods::HERMES, grant_methods::PLAYWRIGHT] {
        let delivered = normalize_granular_grant_payload(&payload, &ids, 49, requested).unwrap();
        assert!(!delivers_notes(&delivered.plaintext), "{requested}");
    }
    let get = normalize_granular_grant_payload(&payload, &ids, 49, grant_methods::GET).unwrap();
    assert!(delivers_notes(&get.plaintext));
}

#[test]
fn full_grant_delivers_notes_only_to_get() {
    let bytes = serde_json::to_vec(&credential_member_secret_with_notes()).unwrap();
    for requested in [
        grant_methods::INJECT,
        grant_methods::HERMES,
        grant_methods::PLAYWRIGHT,
    ] {
        let delivered = normalize_full_member_secret(&bytes, requested, 0).expect("origin-bound");
        assert!(!delivers_notes(&delivered.plaintext), "{requested}");
        let value: Value = serde_json::from_slice(&delivered.plaintext).unwrap();
        assert_eq!(value["password"], "synthetic-password");
    }
    let get = normalize_full_member_secret(&bytes, grant_methods::GET, 0).expect("Get");
    assert!(delivers_notes(&get.plaintext));
}

// The passkey runtime accepts exactly an Inject-only grant whose canonical payload it can sign with.
fn opens_passkey(payload: &[u8], case: &Value) -> bool {
    passkey_grant_payload(payload).is_ok()
        && case["approvedMethods"] == 4
        && case["deliveryPolicy"] == 2
        && case["approvedFieldIds"]
            .as_array()
            .is_none_or(|ids| *ids == crate::vault_plaintext::PASSKEY_GRANT_FIELD_IDS)
}

#[test]
fn shared_v4_and_v5_passkey_vectors_open_for_signing() {
    let v4 = payload_v4();
    let v5 = payload_v5();
    let vectors = v4["vectors"].as_array().unwrap().iter();
    for vector in vectors.chain(v5["passkeyVectors"].as_array().unwrap()) {
        let bytes = vector["plaintextCanonical"].as_str().unwrap().as_bytes();
        assert!(opens_passkey(bytes, vector), "{}", vector["id"]);
        let passkey = passkey_grant_payload(bytes).unwrap();
        assert_eq!(passkey.rp_id(), vector["plaintext"]["passkey"]["rpId"]);
        // The ordinary credential path never opens a passkey payload.
        assert!(normalize_grant_payload(bytes, &[], grant_methods::INJECT).is_err());
        if vector["plaintext"]["schema"] == "palladin.grant-payload.v5" {
            let parsed = crate::vault_plaintext::parse_grant_payload_v5(bytes).unwrap();
            assert_eq!(parsed.as_value(), &vector["plaintext"]);
            assert!(crate::vault_plaintext::parse_grant_payload_v3(bytes).is_err());
        }
    }
}

#[test]
fn shared_v4_and_v5_invalid_passkey_payloads_fail_closed() {
    let v4 = payload_v4();
    let v5 = payload_v5();
    let invalid = v4["invalidPayloads"].as_array().unwrap().iter();
    for case in invalid.chain(v5["invalidPasskeyPayloads"].as_array().unwrap()) {
        let bytes = crate::vault_plaintext::js::canonical(&case["plaintext"]).unwrap();
        assert!(!opens_passkey(bytes.as_bytes(), case), "{}", case["id"]);
        if case["plaintext"]["schema"] == "palladin.grant-payload.v5"
            && case["approvedMethods"] == 4
            && case["deliveryPolicy"] == 2
        {
            assert!(
                crate::vault_plaintext::encode_grant_payload_v5(&case["plaintext"]).is_err(),
                "{}",
                case["id"]
            );
        }
    }
    for case in v4["nonCanonicalPlaintexts"].as_array().unwrap() {
        let text = case["plaintext"].as_str().unwrap();
        assert!(
            passkey_grant_payload(text.as_bytes()).is_err(),
            "{}",
            case["id"]
        );
    }
}
