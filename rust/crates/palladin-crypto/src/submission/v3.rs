//! Payload v3: an Agent proposes a new MCP server, inside the unchanged hybrid transport.
use super::*;
use crate::vault_plaintext::PlaintextError;
use crate::vault_plaintext::schema::mcp as schema;

const DESCRIPTION_MAX_BYTES: usize = 4096;

/// `content` is the `palladin.agent-submission-payload.v3` content. It holds the API key or the
/// tokens, so it is wiped here; the caller drops its own copies once the submission is stored.
pub fn build_agent_submission_v3(
    context: &SubmissionBuildContext<'_>,
    label: &str,
    description: Option<&str>,
    content: Value,
) -> Result<AgentEntrySubmission, SubmissionError> {
    let mut payload = json!({
        "schema": SCHEMA_V3,
        "identity": context.identity.to_value(),
        "label": label,
    });
    // Moved, because `json!` would copy it and leave the original unwiped.
    payload["content"] = content;
    if let Some(description) = description {
        payload["description"] = json!(description);
    }
    let valid = if context.identity.organization_id == context.approver.organization_id {
        validate_payload_v3(&payload, &context.identity)
    } else {
        Err(SubmissionError::ContextMismatch)
    };
    let plaintext = crate::mcp_objects::canonical(&payload);
    zeroize_json(&mut payload);
    valid?;
    let plaintext = plaintext.map_err(|_| SubmissionError::InvalidInput)?;
    if plaintext.len() > MCP_PAYLOAD_PLAINTEXT_MAX_BYTES {
        return Err(SubmissionError::FieldTooLarge);
    }
    if context.agent_signing.hybrid().is_none() {
        return Err(SubmissionError::KeyMigrationPending);
    }
    seal_first_revision(context, &plaintext)
}

pub(super) const SCHEMA_V3: &str = "palladin.agent-submission-payload.v3";

fn validate_payload_v3(
    payload: &Value,
    identity: &SubmissionIdentity,
) -> Result<(), SubmissionError> {
    if identity.entry_type != SubmissionEntryType::Mcp {
        return Err(SubmissionError::UnsupportedEntryType);
    }
    if identity.kind() != SubmissionKind::New {
        return Err(SubmissionError::InvalidTarget);
    }
    payload_shape_v3(payload)
}

/// The payload without its identity, which each side compares with its own expected one.
pub(crate) fn payload_shape_v3(payload: &Value) -> Result<(), SubmissionError> {
    let object = payload.as_object().ok_or(SubmissionError::InvalidField)?;
    check_fields(
        object,
        &["schema", "identity", "label", "content"],
        &["description"],
    )?;
    if object["schema"] != SCHEMA_V3 {
        return Err(SubmissionError::InvalidField);
    }
    payload_string(&object["label"], LABEL_MAX_BYTES)?;
    if let Some(description) = object.get("description") {
        payload_string(description, DESCRIPTION_MAX_BYTES)?;
    }
    schema::submission_content(&object["content"]).map_err(|error| match error {
        PlaintextError::Rule(schema::RESOURCE_MISMATCH) => SubmissionError::McpResourceMismatch,
        _ => SubmissionError::InvalidField,
    })
}
