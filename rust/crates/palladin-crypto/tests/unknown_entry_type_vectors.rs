//! An Entry type this core does not know stays listable (`entryType: "unsupported"`), while its
//! MemberSecret and grants stay closed and nothing can be written with it.

use palladin_crypto::vault_plaintext as plaintext;
use serde_json::Value;

#[test]
fn unknown_entry_types_are_readable_only_in_the_index_and_discovery() {
    let document: Value = serde_json::from_str(include_str!(
        "../../../../vectors/local/unknown-entry-type-v1/vectors.json"
    ))
    .unwrap();
    for case in document["cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let text = case["plaintext"].as_str().unwrap();
        let value: Value = serde_json::from_str(text).unwrap();
        let bytes = text.as_bytes();
        let (parsed, encoded) = match case["kind"].as_str().unwrap() {
            "memberIndex" => (
                plaintext::parse_member_index(bytes),
                plaintext::encode_member_index(&value),
            ),
            "agentDiscovery" => (
                plaintext::parse_agent_discovery(bytes),
                plaintext::encode_agent_discovery(&value),
            ),
            "memberSecret" => (
                plaintext::parse_member_secret(bytes),
                plaintext::encode_member_secret(&value),
            ),
            "grantPayload" => (
                plaintext::parse_grant_payload(bytes),
                plaintext::encode_grant_payload(&value),
            ),
            "grantPayloadV2" => (
                plaintext::parse_grant_payload_v2(bytes),
                plaintext::encode_grant_payload_v2(&value),
            ),
            "grantPayloadV3" => (
                plaintext::parse_grant_payload_v3(bytes),
                plaintext::encode_grant_payload_v3(&value),
            ),
            kind => panic!("unknown kind {kind}"),
        };
        assert!(encoded.is_err(), "{id} must not encode");
        if case["expected"].is_null() {
            assert!(parsed.is_err(), "{id} must not parse");
        } else {
            let parsed = parsed.expect(id);
            assert_eq!(parsed.as_value(), &case["expected"], "{id}");
            assert!(
                plaintext::encode_member_index(parsed.as_value()).is_err()
                    && plaintext::encode_agent_discovery(parsed.as_value()).is_err(),
                "{id} must not encode after reading"
            );
        }
    }
}
