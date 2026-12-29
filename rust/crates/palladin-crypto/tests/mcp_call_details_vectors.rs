//! palladin-protocol `contracts/mcp-call-details/v1`. The envelopes come from the protocol
//! repository's independent JavaScript reference; a member must open every positive one to its
//! plaintext and refuse every negative one, and the writer must produce the listed plaintexts.

use palladin_crypto::mcp_call_details::{
    ExpectedMcpCallDetails, call_details_plaintext, open_mcp_call_details,
};
use palladin_crypto::{SigningKeyPublication, VAULT_XCHACHA_V1};
use serde_json::{Value, json};

fn fixture() -> Value {
    serde_json::from_str(include_str!(
        "../../../../vectors/protocol/mcp-call-details/v1/fixture.json"
    ))
    .unwrap()
}

fn private_keys(fixture: &Value, seed_hex: &str) -> Vec<Value> {
    let key = &fixture["keys"]["vaultAgentMessage"];
    vec![palladin_crypto::vault_entry::seal_vault_derived_envelope(
        &VAULT_KEY,
        &json!({
            "protocolVersion": 2, "cryptoSuiteId": VAULT_XCHACHA_V1, "purpose": 3,
            "scope": { "organizationId": fixture["row"]["organizationId"], "vaultId": fixture["row"]["vaultId"] },
            "resourceRevision": "1", "keyVersion": key["keyVersion"], "memberKeyGeneration": key["memberKeyGeneration"],
            "binding": { "wrappingVaultKeyVersion": 1 },
        }),
        &hex::decode(seed_hex).unwrap(),
    )
    .unwrap()]
}

const VAULT_KEY: [u8; 32] = [5; 32];

fn open(fixture: &Value, vector: &Value) -> Result<Value, palladin_crypto::CryptoError> {
    let keys = &fixture["keys"];
    let seed = if vector["messageKey"] == "other" {
        &keys["otherVaultAgentMessage"]["privateKeyHex"]
    } else {
        &keys["vaultAgentMessage"]["privateKeyHex"]
    };
    let publication = if vector["agentSigningKey"] == "other" {
        &keys["otherAgentSigning"]["publication"]
    } else {
        &keys["agentSigning"]["publication"]
    };
    let publication: SigningKeyPublication = serde_json::from_value(publication.clone()).unwrap();
    let expected = vector.get("expected").unwrap_or(&fixture["expected"]);
    let expected: ExpectedMcpCallDetails = serde_json::from_value(expected.clone()).unwrap();
    open_mcp_call_details(
        &vector["envelope"],
        &private_keys(fixture, seed.as_str().unwrap()),
        &VAULT_KEY,
        &publication,
        &expected,
    )
    .map(|document| document.as_value().clone())
}

#[test]
fn every_positive_envelope_opens_to_its_plaintext() {
    let fixture = fixture();
    let positive = fixture["envelopes"]["positive"].as_array().unwrap();
    assert!(!positive.is_empty());
    for vector in positive {
        let plaintext: Value = serde_json::from_str(vector["plaintext"].as_str().unwrap()).unwrap();
        assert_eq!(
            open(&fixture, vector).unwrap(),
            plaintext,
            "{}",
            vector["name"]
        );
    }
}

#[test]
fn every_negative_envelope_is_refused() {
    let fixture = fixture();
    let negative = fixture["envelopes"]["negative"].as_array().unwrap();
    assert!(negative.len() > 30);
    for vector in negative {
        assert!(open(&fixture, vector).is_err(), "{}", vector["name"]);
    }
}

#[test]
fn the_writer_produces_the_listed_plaintexts() {
    let fixture = fixture();
    for vector in fixture["plaintext"]["positive"].as_array().unwrap() {
        let plaintext =
            call_details_plaintext(vector["tool"].as_str().unwrap(), &vector["arguments"]).unwrap();
        assert_eq!(
            std::str::from_utf8(&plaintext).unwrap(),
            vector["plaintext"].as_str().unwrap(),
            "{}",
            vector["name"]
        );
    }
    for vector in fixture["plaintext"]["refusedInputs"].as_array().unwrap() {
        let tool = vector["tool"].as_str().unwrap();
        assert!(
            call_details_plaintext(tool, &vector["arguments"]).is_err(),
            "{}",
            vector["name"]
        );
    }
}
