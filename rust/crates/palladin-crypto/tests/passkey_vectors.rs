//! The `passkey` Entry type and WebAuthn module against independently generated fixtures
//! (`scripts/generate-passkey-vectors.mjs`: @noble keys and signatures, hand-written DER/CBOR).

use palladin_crypto::encoding::{from_base64_url, to_base64_url};
use palladin_crypto::entry_share;
use palladin_crypto::passkey::{self, AAGUID, PasskeyAlgorithm, PasskeyError};
use palladin_crypto::vault_plaintext as plaintext;
use palladin_crypto_primitives::hash::sha256;
use serde_json::{Value, json};

fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../../../vectors/local/passkey-v1/vectors.json"
    ))
    .unwrap()
}

fn cases<'a>(vectors: &'a Value, name: &str) -> &'a [Value] {
    let cases = vectors[name].as_array().unwrap();
    assert!(!cases.is_empty(), "{name}");
    cases
}

fn bytes(value: &Value) -> Vec<u8> {
    from_base64_url(value.as_str().unwrap(), None).unwrap()
}

fn secret_with(vectors: &Value, content: &Value) -> plaintext::MemberSecret {
    let mut secret = vectors["memberSecrets"][0]["memberSecret"].clone();
    secret["content"] = content.clone();
    plaintext::validated_member_secret(&secret).unwrap()
}

#[test]
fn selects_ml_dsa_65_whenever_the_service_accepts_it() {
    for case in cases(&vectors(), "algorithmSelection") {
        let accepted: Vec<i64> = serde_json::from_value(case["algorithms"].clone()).unwrap();
        match PasskeyAlgorithm::select(&accepted) {
            Ok(algorithm) => assert_eq!(json!(algorithm.cose()), case["algorithm"], "{case}"),
            Err(error) => assert_eq!(json!(error.to_string()), case["error"], "{case}"),
        }
    }
}

#[test]
fn imported_keys_are_normalized_or_refused() {
    for case in cases(&vectors(), "keys") {
        match passkey::normalize_private_key(&bytes(&case["pkcs8"])) {
            Ok((algorithm, key)) => {
                assert_eq!(
                    json!(algorithm.cose()),
                    case["algorithm"],
                    "{}",
                    case["name"]
                );
                assert_eq!(
                    json!(to_base64_url(&key)),
                    case["privateKey"],
                    "{}",
                    case["name"]
                );
            }
            Err(error) => assert_eq!(json!(error.to_string()), case["error"], "{}", case["name"]),
        }
    }
    assert_eq!(
        passkey::normalize_private_key(&[0x30; 8193]).err(),
        Some(PasskeyError::InvalidKey)
    );
}

#[test]
fn member_secrets_validate_project_and_store_one_key_encoding() {
    for case in cases(&vectors(), "memberSecrets") {
        let name = &case["name"];
        let read = serde_json::to_vec(&case["memberSecret"]).unwrap();
        let parsed = plaintext::parse_member_secret(&read).unwrap();
        assert_eq!(parsed.as_value(), &case["memberSecret"], "{name}");
        let encoded = plaintext::encode_member_secret(&case["memberSecret"]).unwrap();
        let stored = plaintext::parse_member_secret(&encoded).unwrap();
        assert_eq!(stored.as_value(), &case["stored"], "{name}");
        assert_eq!(
            plaintext::project_member_index(&stored).unwrap().as_value(),
            &case["memberIndex"],
            "{name}"
        );
        let discovery = plaintext::project_agent_discovery(&stored)
            .unwrap()
            .unwrap();
        assert_eq!(discovery.as_value(), &case["agentDiscovery"], "{name}");
        for projection in [&case["memberIndex"], &case["agentDiscovery"]] {
            let bytes = serde_json::to_vec(projection).unwrap();
            let read = if projection["schema"] == "palladin.member-index.v1" {
                plaintext::parse_member_index(&bytes)
            } else {
                plaintext::parse_agent_discovery(&bytes)
            };
            assert_eq!(read.unwrap().as_value()["entryType"], "passkey");
        }
    }
}

#[test]
fn invalid_member_secrets_are_refused_without_their_values() {
    for case in cases(&vectors(), "rejectedMemberSecrets") {
        let secret = &case["memberSecret"];
        let error =
            plaintext::encode_member_secret(secret).expect_err(case["name"].as_str().unwrap());
        let read = plaintext::parse_member_secret(&serde_json::to_vec(secret).unwrap());
        assert_eq!(read.err(), Some(error.clone()), "{}", case["name"]);
        let message = error.to_string();
        for value in secret["content"].as_object().unwrap().values() {
            let leaked = value
                .as_str()
                .is_some_and(|text| text.len() > 3 && message.contains(text));
            assert!(!leaked, "{}", case["name"]);
        }
    }
}

#[test]
fn no_grant_or_script_carries_a_passkey_and_a_share_carries_it_whole() {
    let vectors = vectors();
    let imported = &vectors["memberSecrets"][2]["memberSecret"];
    let secret = plaintext::validated_member_secret(imported).unwrap();
    // Only the v4 signing set is ever offered for a Grant, never a readable passkey field.
    assert!(
        plaintext::list_grantable_field_ids(&secret)
            .iter()
            .all(|id| plaintext::PASSKEY_GRANT_FIELD_IDS.contains(&id.as_str()))
    );
    for (id, _) in imported["agentFieldAccess"].as_object().unwrap() {
        let ids = [id.clone()];
        assert!(
            plaintext::project_grant_payload(&secret, &ids, 0.0).is_err(),
            "{id}"
        );
        assert!(
            plaintext::project_grant_payload_v2(&secret, &ids).is_err(),
            "{id}"
        );
        assert!(
            plaintext::project_grant_payload_v3(&secret, &ids).is_err(),
            "{id}"
        );
        assert!(
            plaintext::project_script_reference_payload(&secret, &ids, 0.0).is_err(),
            "{id}"
        );
    }
    let custom = imported["content"]["customFields"][0]["id"].clone();
    for (id, kind) in [
        (json!("passkey.privateKey"), "concealed"),
        (json!("passkey.notes"), "multiline"),
        (custom, "concealed"),
    ] {
        for mode in ["value", "runtime"] {
            for version in [1, 2, 3] {
                let mut payload = json!({
                    "schema": format!("palladin.grant-payload.v{version}"), "entryType": "passkey",
                    "fields": [{ "id": id, "kind": kind, "mode": mode, "value": "synthetic" }],
                });
                if version == 3 && kind == "concealed" {
                    payload["fields"][0]["label"] = json!("PIN");
                }
                assert!(plaintext::encode_grant_payload(&payload).is_err());
                assert!(plaintext::encode_grant_payload_v2(&payload).is_err());
                assert!(plaintext::encode_grant_payload_v3(&payload).is_err());
                assert!(plaintext::encode_script_reference_payload(&payload).is_err());
            }
        }
    }
    // The share carries the whole passkey; the custom TOTP field without a value stays out.
    let shared = entry_share::share_fields(imported);
    assert_eq!(shared["fields"].as_array().map(Vec::len), Some(9));
    assert_eq!(shared["unsupported"].as_array().map(Vec::len), Some(1));
    assert!(entry_share::create_snapshot(imported).is_err());
    assert!(
        entry_share::snapshot_json(&json!({
            "schema": "palladin.entry-share.v1", "title": "T", "entryType": "passkey",
            "fields": [{ "id": "notes", "label": "", "type": "multiline", "value": "x" }],
        }))
        .is_err()
    );
}

#[test]
fn a_created_credential_signs_in() {
    let vectors = vectors();
    for case in cases(&vectors, "creations") {
        let created = passkey::create_credential(&case["input"]).unwrap();
        let created = created.as_value();
        let content = &created["content"];
        assert_eq!(content["algorithm"], case["expected"]["publicKeyAlgorithm"]);
        assert_eq!(created["publicKeyAlgorithm"], content["algorithm"]);
        assert_ne!(content["credentialId"], case["credentialId"]);
        assert_ne!(content["privateKey"], case["privateKey"]);
        assert_eq!(bytes(&content["credentialId"]).len(), 32);
        let rp_id = content["rpId"].as_str().unwrap();
        let registered = bytes(&created["authenticatorData"]);
        assert_eq!(registered[..32], sha256(rp_id.as_bytes()));
        assert_eq!(registered[32..37], [0x5d, 0, 0, 0, 0]);
        assert_eq!(registered[37..53], AAGUID);
        let assertion =
            passkey::sign_assertion(&secret_with(&vectors, content), rp_id, &[7; 32]).unwrap();
        assert_eq!(assertion["credentialId"], content["credentialId"]);
        assert_eq!(assertion["userHandle"], content["userHandle"]);
    }
    for case in cases(&vectors, "rejectedCreations") {
        let error = passkey::create_credential(&case["input"]).err().unwrap();
        assert_eq!(json!(error.to_string()), case["error"], "{}", case["name"]);
    }
}

#[test]
fn assertions_match_the_independent_signatures() {
    let vectors = vectors();
    for case in cases(&vectors, "assertions") {
        let secret = secret_with(&vectors, &case["content"]);
        let rp_id = case["rpId"].as_str().unwrap();
        let client_data_hash = bytes(&case["clientDataHash"]);
        let signed = passkey::sign_assertion(&secret, rp_id, &client_data_hash).unwrap();
        for field in ["credentialId", "authenticatorData", "userHandle"] {
            assert_eq!(signed[field], case["expected"][field], "{}", case["name"]);
        }
        if case["deterministic"] == false {
            assert_eq!(signed, case["expected"], "{}", case["name"]);
            continue;
        }
        let public_key = &bytes(&case["publicKey"])[22..];
        let message = [
            bytes(&signed["authenticatorData"]),
            client_data_hash.clone(),
        ]
        .concat();
        let again = passkey::sign_assertion(&secret, rp_id, &client_data_hash).unwrap();
        assert_ne!(signed["signature"], again["signature"]);
        for signature in [&signed["signature"], &again["signature"]] {
            let signature = bytes(signature);
            assert!(palladin_mldsa::verify(
                public_key,
                &message,
                &[],
                &signature
            ));
            assert!(!palladin_mldsa::verify(
                public_key, &message, b"x", &signature
            ));
        }
    }
}

#[test]
fn signing_refuses_another_site_hash_size_or_entry_type() {
    let vectors = vectors();
    let content = &vectors["assertions"][0]["content"];
    let secret = secret_with(&vectors, content);
    let sign = |rp_id: &str, hash: &[u8]| passkey::sign_assertion(&secret, rp_id, hash).err();
    for rp_id in [
        "example.com",
        "www.login.example.com",
        "LOGIN.example.com",
        "",
    ] {
        assert_eq!(
            sign(rp_id, &[0; 32]),
            Some(PasskeyError::RpIdMismatch),
            "{rp_id}"
        );
    }
    for length in [0, 31, 33, 64] {
        assert_eq!(
            sign("login.example.com", &vec![0; length]),
            Some(PasskeyError::InvalidClientDataHash),
            "{length}"
        );
    }
    let key = plaintext::validated_member_secret(&json!({
        "schema": "palladin.member-secret.v1", "memberLabel": "Key", "agentLabel": null,
        "discoverable": false, "description": null, "icon": null, "color": null, "entryType": "key",
        "agentFieldAccess": { "memberLabel": "never", "agentLabel": "never", "description": "never",
            "icon": "never", "color": "never", "entryType": "never", "key.value": "never", "notes": "never" },
        "content": { "value": "synthetic", "notes": null, "customFields": [] },
    }))
    .unwrap();
    assert_eq!(
        passkey::sign_assertion(&key, "login.example.com", &[0; 32]).err(),
        Some(PasskeyError::NotAPasskey)
    );
}

#[cfg(feature = "test-vectors")]
#[test]
fn fixed_randomness_reproduces_every_byte() {
    let vectors = vectors();
    for case in cases(&vectors, "creations") {
        let created = passkey::create_credential_with_randomness(
            &case["input"],
            &bytes(&case["credentialId"]).try_into().unwrap(),
            &bytes(&case["privateKey"]),
        )
        .unwrap();
        assert_eq!(created.as_value(), &case["expected"], "{}", case["name"]);
    }
    for case in cases(&vectors, "assertions") {
        let signed = passkey::sign_assertion_with_randomness(
            &secret_with(&vectors, &case["content"]),
            case["rpId"].as_str().unwrap(),
            &bytes(&case["clientDataHash"]),
            &[0; 32],
        )
        .unwrap();
        assert_eq!(signed, case["expected"], "{}", case["name"]);
    }
}
