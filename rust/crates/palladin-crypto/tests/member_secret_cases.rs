//! palladin-protocol `vault-v2/fixtures/member-secret-v1`: NFC only for structural text,
//! byte-exact secret values, unpaired surrogates, concealed fields outside Agent Discovery,
//! RFC 8785 fractions, the MemberIndex limit and lenient icon reads.

use palladin_crypto::vault_plaintext::{
    PlaintextError, checked_member_secret, encode_member_secret, parse_member_secret,
    project_member_index,
};
use serde_json::Value;

fn code(error: &PlaintextError) -> &'static str {
    match error {
        PlaintextError::Schema => "schema",
        PlaintextError::UnsafeAccess(_) => "unsafe-access",
        PlaintextError::UnpairedSurrogate => "unpaired-surrogate",
        PlaintextError::NonCanonicalNumber => "non-canonical-number",
        _ => "other",
    }
}

#[test]
fn member_secret_v1_conformance_cases() {
    let document: Value = serde_json::from_str(include_str!(
        "../../../../vectors/protocol/vault-v2/fixtures/member-secret-v1/cases.json"
    ))
    .unwrap();
    let cases = document["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 12);
    for case in cases {
        let id = case["id"].as_str().unwrap();
        let expected = &case["expected"];
        match case["operation"].as_str().unwrap() {
            "encode" => match encode_member_secret(&case["input"]) {
                Ok(bytes) => assert_eq!(
                    std::str::from_utf8(&bytes).unwrap(),
                    expected["canonical"].as_str().expect(id),
                    "{id}"
                ),
                Err(error) => assert_eq!(code(&error), expected["error"], "{id}"),
            },
            "parse" => {
                let text = case["inputJson"].as_str().unwrap();
                match parse_member_secret(text.as_bytes()) {
                    Ok(secret) => {
                        if let Some(canonical) = expected["canonical"].as_str() {
                            assert_eq!(
                                std::str::from_utf8(&secret.to_canonical_bytes().unwrap()).unwrap(),
                                canonical,
                                "{id}"
                            );
                        }
                        if expected.get("icon").is_some() {
                            assert_eq!(secret.as_value()["icon"], expected["icon"], "{id}");
                        }
                        assert!(expected.get("error").is_none(), "{id} must fail");
                    }
                    Err(error) => assert_eq!(code(&error), expected["error"], "{id}"),
                }
            }
            "projectMemberIndex" => {
                let index =
                    project_member_index(&checked_member_secret(&case["input"]).unwrap()).unwrap();
                let ids: Vec<&Value> = index.as_value()["customIndex"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|item| &item["id"])
                    .collect();
                let expected: Vec<&Value> = expected["customIndexIds"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .collect();
                assert_eq!(ids, expected, "{id}");
                assert!(encode_member_secret(&case["input"]).is_ok(), "{id}");
            }
            other => panic!("unknown operation {other}"),
        }
    }
}
