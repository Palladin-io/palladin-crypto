//! palladin-protocol `contracts/agent-submission/v3`: an Agent proposes an MCP server. The
//! fixture comes from the protocol repository's independent JavaScript reference.

use palladin_crypto::approver_submission::{
    ApproverKeys, assert_submission_transport_shape, open_submission_as_approver,
};
use palladin_crypto::canonical_aad::JsError;
use palladin_crypto::encoding::from_base64_url;
use palladin_crypto::{AgentEntrySubmission, SubmissionEntryType, SubmissionError};
use serde_json::{Value, json};

/// Refused from the transport alone, so the Agent side refuses them too.
const SHAPE_CODES: [&str; 3] = [
    "unsupported-version",
    "unsupported-entry-type",
    "invalid-target",
];

fn fixture() -> Value {
    serde_json::from_slice(include_bytes!(
        "../../../../vectors/protocol/agent-submission/v3/fixture.json"
    ))
    .unwrap()
}

fn open(fixture: &Value, submission: &Value, expected: &Value) -> Result<Value, JsError> {
    let keys = &fixture["keys"];
    let approver = &keys["approverMessage"];
    let mut authority = expected.clone();
    authority["agentSigningKey"] = keys["agentSigning"]["publication"].clone();
    open_submission_as_approver(
        submission,
        &authority,
        &ApproverKeys {
            key_version: &approver["keyVersion"],
            message_public_key: &from_base64_url(approver["publicKey"].as_str().unwrap(), None)
                .unwrap(),
            message_private_key: &hex::decode(approver["privateKeyHex"].as_str().unwrap()).unwrap(),
            message_key_fingerprint: &approver["fingerprint"],
            message_key_suite_id: approver["suiteId"].as_str(),
        },
    )
}

#[test]
fn approvers_open_valid_proposals_and_reject_every_negative_vector() {
    let fixture = fixture();
    for vector in fixture["positive"].as_array().unwrap() {
        let submission = &vector["submission"];
        let expected = json!({
            "organizationId": submission["organizationId"],
            "submissionId": submission["submissionId"],
            "agentId": submission["agentId"],
        });
        assert_eq!(
            open(&fixture, submission, &expected).unwrap(),
            vector["payload"]
        );
        let parsed = AgentEntrySubmission::from_value(submission).unwrap();
        assert_eq!(parsed.identity.entry_type, SubmissionEntryType::Mcp);
        assert_eq!(&parsed.to_value(), submission);
        // No one can verify a shortened text in a submission; the first publication reports it.
        if let Some(publication) = vector.get("firstPublication") {
            let tool = &vector["payload"]["content"]["catalog"]["tools"][0];
            let changed =
                palladin_crypto::mcp_objects::tool_changed(tool, &publication["definition"]);
            assert_eq!(changed.unwrap(), publication["changed"] == true);
        }
    }
    for vector in fixture["negative"].as_array().unwrap() {
        let mut submission = vector["submission"].clone();
        if let Some(fill) = vector.get("fill") {
            let count = usize::try_from(fill["count"].as_u64().unwrap()).unwrap();
            let text = fill["text"].as_str().unwrap().repeat(count);
            submission[fill["field"].as_str().unwrap()] = text.into();
        }
        assert!(
            AgentEntrySubmission::from_value(&submission).is_err()
                || !SHAPE_CODES.contains(&vector["code"].as_str().unwrap()),
            "{}",
            vector["name"]
        );
        let error = open(&fixture, &submission, &vector["expected"]).unwrap_err();
        assert_eq!(error.message, vector["code"], "{}", vector["name"]);
    }
}

#[test]
fn an_mcp_server_is_only_a_new_entry_in_the_hybrid_transport() {
    let fixture = fixture();
    let submission = &fixture["positive"][0]["submission"];
    let mut frozen = submission.clone();
    let object = frozen.as_object_mut().unwrap();
    object.remove("signatureSuiteId");
    object.remove("agentSigningKeyVersion");
    object["schema"] = json!("palladin.agent-entry-submission.v2");
    object["agentSignature"] = json!(palladin_crypto::encoding::to_base64_url(&[0; 64]));
    assert_eq!(
        AgentEntrySubmission::from_value(&frozen).err(),
        Some(SubmissionError::UnsupportedEntryType)
    );
    assert_eq!(
        assert_submission_transport_shape(&frozen)
            .unwrap_err()
            .message,
        "unsupported-entry-type"
    );
    let update = fixture["negative"]
        .as_array()
        .unwrap()
        .iter()
        .find(|vector| vector["name"] == "update-target")
        .unwrap();
    assert_eq!(
        AgentEntrySubmission::from_value(&update["submission"]).err(),
        Some(SubmissionError::InvalidTarget)
    );
}
