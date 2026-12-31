//! The `bankAccount` Entry type: strict content, a masked index and no path to an Agent.

use palladin_crypto::entry_share;
use palladin_crypto::vault_plaintext as plaintext;
use serde_json::{Value, json};

/// The published example IBAN of Poland.
const IBAN: &str = "PL61109010140000071219812874";
const FIELDS: [&str; 11] = [
    "memberLabel",
    "agentLabel",
    "description",
    "icon",
    "color",
    "entryType",
    "bankAccount.iban",
    "bankAccount.accountHolder",
    "bankAccount.bankName",
    "bankAccount.bic",
    "notes",
];

fn account() -> Value {
    let access: serde_json::Map<String, Value> = FIELDS
        .iter()
        .map(|field| ((*field).to_owned(), json!("never")))
        .collect();
    json!({
        "schema": "palladin.member-secret.v1", "entryType": "bankAccount", "memberLabel": "Konto",
        "agentLabel": null, "discoverable": false, "description": null, "icon": null, "color": null,
        "content": { "iban": IBAN, "accountHolder": "Jan Kowalski", "bankName": "Bank",
            "bic": "WBKPPLPP", "notes": null, "customFields": [] },
        "agentFieldAccess": access,
    })
}

fn with(key: &str, value: Value) -> Value {
    let mut account = account();
    account["content"][key] = value;
    account
}

#[test]
fn round_trips_with_and_without_the_optional_fields() {
    let mut minimal = account();
    for key in ["accountHolder", "bankName", "bic"] {
        minimal["content"][key] = Value::Null;
    }
    for value in [account(), minimal, with("bic", json!("WBKPPLPPXXX"))] {
        let bytes = plaintext::encode_member_secret(&value).unwrap();
        assert_eq!(
            plaintext::parse_member_secret(&bytes).unwrap().as_value(),
            &value
        );
    }
}

#[test]
fn accepts_published_example_ibans_only_in_electronic_format() {
    for iban in [
        IBAN,
        "NO9386011117947",
        "DE89370400440532013000",
        "GB29NWBK60161331926819",
        "MT84MALT011000012345MTLCAST001S",
    ] {
        assert!(
            plaintext::encode_member_secret(&with("iban", json!(iban))).is_ok(),
            "{iban}"
        );
    }
    for iban in [
        json!(null),
        json!(""),
        json!("PL61 1090 1014 0000 0712 1981 2874"),
        json!("pl61109010140000071219812874"),
        json!("PL61109010140000071219812875"),
        json!("PL6110901014000007121981287"),
        json!("61109010140000071219812874"),
        json!("PL61109010140000071219812８74"),
    ] {
        assert!(
            plaintext::encode_member_secret(&with("iban", iban.clone())).is_err(),
            "{iban}"
        );
    }
}

#[test]
fn refuses_malformed_optional_fields_and_unknown_keys() {
    for (key, value) in [
        ("bic", json!("wbkpplpp")),
        ("bic", json!("WBKPPL")),
        ("bic", json!("WBKP12PP")),
        ("accountHolder", json!("")),
        ("bankName", json!("x".repeat(257))),
        ("sortCode", json!("10-90-10")),
    ] {
        assert!(
            plaintext::encode_member_secret(&with(key, value)).is_err(),
            "{key}"
        );
    }
}

#[test]
fn the_index_carries_a_masked_iban_only() {
    let secret = plaintext::validated_member_secret(&account()).unwrap();
    let index = plaintext::project_member_index(&secret).unwrap();
    assert_eq!(index.as_value()["entryType"], "bankAccount");
    assert_eq!(index.as_value()["username"], "PL61 •••• 2874");
    assert_eq!(index.as_value()["urlDomain"], Value::Null);
    let text = index.as_value().to_string();
    assert!(!text.contains(&IBAN[4..24]) && !text.contains("Kowalski"));
}

#[test]
fn no_policy_exposes_a_bank_account_to_an_agent() {
    let custom = "custom:00112233-4455-4677-8899-aabbccddeeff";
    let mut base = account();
    base["content"]["customFields"] =
        json!([{ "id": custom, "label": "Waluta", "type": "text", "value": "PLN" }]);
    base["agentFieldAccess"][custom] = json!("never");
    plaintext::encode_member_secret(&base).unwrap();
    for field in FIELDS.into_iter().chain([custom]) {
        for mode in &plaintext::AGENT_FIELD_ACCESS[1..] {
            let mut exposed = base.clone();
            exposed["agentFieldAccess"][field] = json!(mode);
            assert!(
                plaintext::encode_member_secret(&exposed).is_err(),
                "{field} {mode}"
            );
        }
    }
    let mut discoverable = base.clone();
    discoverable["discoverable"] = json!(true);
    discoverable["agentLabel"] = json!("Konto");
    discoverable["agentFieldAccess"]["agentLabel"] = json!("discovery");
    discoverable["agentFieldAccess"]["entryType"] = json!("discovery");
    assert!(plaintext::encode_member_secret(&discoverable).is_err());

    let secret = plaintext::validated_member_secret(&base).unwrap();
    assert!(
        plaintext::project_agent_discovery(&secret)
            .unwrap()
            .is_none()
    );
    assert!(plaintext::list_grantable_field_ids(&secret).is_empty());
    let ids = ["bankAccount.iban".to_owned()];
    assert!(plaintext::project_grant_payload(&secret, &ids, 0.0).is_err());
    assert!(plaintext::project_grant_payload_v3(&secret, &ids).is_err());
    assert!(plaintext::project_grant_payload_v5(&secret, &ids).is_err());
    assert!(plaintext::project_script_reference_payload(&secret, &ids, 0.0).is_err());
    let payload = json!({ "schema": "palladin.grant-payload.v3", "entryType": "bankAccount",
        "fields": [{ "id": "bankAccount.iban", "kind": "text", "mode": "value", "value": IBAN }] });
    assert!(plaintext::encode_grant_payload_v3(&payload).is_err());
}

#[test]
fn a_share_carries_the_whole_account() {
    let snapshot = entry_share::create_snapshot(&account()).unwrap();
    let ids: Vec<&str> = snapshot["fields"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|field| field["id"].as_str())
        .collect();
    assert_eq!(
        ids,
        [
            "bankAccount.iban",
            "bankAccount.accountHolder",
            "bankAccount.bankName",
            "bankAccount.bic"
        ]
    );
    entry_share::snapshot_json(&snapshot).unwrap();
}

#[test]
fn a_share_without_a_valid_account_is_refused() {
    let snapshot = entry_share::create_snapshot(&account()).unwrap();
    let replace = |id: &str, value: &str| {
        let mut changed = snapshot.clone();
        for field in changed["fields"].as_array_mut().unwrap() {
            if field["id"] == id {
                field["value"] = json!(value);
            }
        }
        changed
    };
    let mut without_iban = snapshot.clone();
    without_iban["fields"].as_array_mut().unwrap().remove(0);
    for refused in [
        without_iban,
        replace("bankAccount.iban", "PL61109010140000071219812875"),
        replace("bankAccount.bic", "WBKPPL"),
        replace("bankAccount.accountHolder", ""),
    ] {
        assert!(entry_share::snapshot_json(&refused).is_err());
    }
}

#[test]
fn a_discovery_document_never_names_a_bank_account() {
    let discovery = |entry_type: &str| {
        json!({ "schema": "palladin.agent-discovery.v1", "entryType": entry_type, "agentLabel": "Konto",
            "capabilities": ["get"], "fields": [{ "id": "bankAccount.iban", "value": IBAN }] })
    };
    assert!(plaintext::encode_agent_discovery(&discovery("key")).is_ok());
    assert!(plaintext::encode_agent_discovery(&discovery("bankAccount")).is_err());
    let bytes = serde_json::to_vec(&discovery("bankAccount")).unwrap();
    assert!(plaintext::parse_agent_discovery(&bytes).is_err());
}
