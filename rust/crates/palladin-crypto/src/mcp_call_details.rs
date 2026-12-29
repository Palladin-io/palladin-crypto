//! palladin-protocol `contracts/mcp-call-details/v1`: the tool name and arguments of one audited
//! MCP tool call, sealed by the Agent runtime to the Vault Agent message key and signed by the
//! Agent's hybrid key. Vault members open it; Palladin stores it without being able to read it.
//!
//! Its envelope purpose (16) and signature context are its own, so a details envelope is never
//! read as an access reason (purpose 9) and a reason never as details. The DEK wrapper reuses the
//! `reasonDek` wrapper purpose: its parent descriptor hash binds the purpose-16 descriptor.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use secrecy::{ExposeSecret, SecretBox};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::hybrid_signing::verify_hybrid_agent_structure;
use crate::mcp_objects::{McpDocument, canonical};
use crate::reason::sealed_message_transcript;
use crate::vault_plaintext::schema::mcp as schema;
use crate::{
    AgentSigningIdentity, CryptoError, EncodedSuitePayload, EncryptionIdentity, EnvelopeBinding,
    EnvelopeDescriptor, EnvelopePurpose, EnvelopeScope, PROTOCOL_VERSION, RecipientKeyKind,
    RecipientPublicKey, SigningKeyPublication, VAULT_XCHACHA_V1, WrapperContext, WrapperPurpose,
    WrapperSuite, XChaChaVaultSuite,
};

const SIGNATURE_CONTEXT: &str = "PLDNV2SIG:MCP-CALL-DETAILS:";
const PURPOSE: &str = "mcpCallDetails";
const WRAPPER_PURPOSE: &str = "reasonDek";
const RECIPIENT_KEY_KIND: &str = "vaultAgentMessage";
/// A random DEK seals every record once, so revision and key version are constant.
const RESOURCE_REVISION: &str = "1";
const KEY_VERSION: u32 = 1;
/// The ciphertext with its 16-byte tag stays within 4096 bytes.
pub const MAX_PLAINTEXT_BYTES: usize = 4_080;
/// The deepest nesting a reader parses; the document object is the first level.
const MAX_DOCUMENT_DEPTH: usize = 127;
/// No JSON reader of a runtime passes deeper arguments on.
const MAX_ARGUMENTS_DEPTH: usize = 128;
const TOOL_REF_BYTES: usize = 16;
const NONCE_AND_TAG_BYTES: usize = 24 + 16;
const MAX_SEALED_KEY_PACKAGE_BYTES: usize = 1_168;
const MAX_SIGNATURE_BYTES: usize = 3_373;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpCallDetailsEnvelope {
    pub descriptor: McpCallDetailsDescriptor,
    pub encoded_suite_payload: String,
    pub wrapped_details_dek: WrappedDetailsDek,
    pub signature_suite_id: String,
    pub agent_signing_key_version: u32,
    pub agent_signature: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpCallDetailsDescriptor {
    pub protocol_version: u16,
    pub crypto_suite_id: String,
    pub purpose: String,
    pub scope: McpCallDetailsScope,
    pub resource_revision: String,
    pub key_version: u32,
    pub member_key_generation: u32,
    pub binding: McpCallDetailsBinding,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpCallDetailsScope {
    pub organization_id: String,
    pub vault_id: String,
    pub entry_id: String,
    pub grant_or_request_id: String,
    pub agent_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpCallDetailsBinding {
    pub wrapper_suite_id: String,
    pub recipient_key_version: u32,
    pub recipient_key_fingerprint: String,
    pub event_id: String,
    pub tool_ref: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WrappedDetailsDek {
    pub descriptor: DetailsDekDescriptor,
    pub encoded_sealed_key_package: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DetailsDekDescriptor {
    pub protocol_version: u16,
    pub wrapper_suite_id: String,
    pub purpose: String,
    pub scope: McpCallDetailsScope,
    pub resource_revision: String,
    pub wrapped_key_version: u32,
    pub member_key_generation: u32,
    pub recipient_key_kind: String,
    pub recipient_key_version: u32,
    pub recipient_fingerprint: String,
    pub parent_descriptor_hash: String,
}

/// The coordinates of one call record. `tool_ref` is the keyed reference the event reports.
#[derive(Clone, Debug)]
pub struct McpCallDetailsContext {
    pub organization_id: Uuid,
    pub vault_id: Uuid,
    pub entry_id: Uuid,
    pub grant_id: Uuid,
    pub agent_id: Uuid,
    pub event_id: Uuid,
    pub tool_ref: String,
    pub agent_message_key_version: u32,
    pub member_key_generation: u32,
    /// The Vault message key and the suite its signed Vault manifest publishes for it.
    pub recipient_agent_message_public_key: RecipientPublicKey,
    pub recipient_agent_message_key_fingerprint: [u8; 32],
}

/// What a member expects, from the audit row the details are shown in and the verified Vault
/// manifest; never from the envelope.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExpectedMcpCallDetails {
    pub organization_id: String,
    pub vault_id: String,
    pub entry_id: String,
    pub grant_id: String,
    pub agent_id: String,
    pub event_id: String,
    pub tool_ref: String,
    pub vault_agent_message_key_suite_id: String,
}

/// The coordinates of the envelope that the recipient key fixes rather than the audit row.
struct RecipientCoordinates<'a> {
    wrapper_suite_id: &'a str,
    key_version: u32,
    fingerprint: [u8; 32],
    member_key_generation: u32,
}

struct Coordinates {
    organization_id: [u8; 16],
    vault_id: [u8; 16],
    entry_id: [u8; 16],
    grant_id: [u8; 16],
    agent_id: [u8; 16],
    event_id: [u8; 16],
    tool_ref: [u8; TOOL_REF_BYTES],
}

impl Coordinates {
    fn from_context(context: &McpCallDetailsContext) -> Result<Self, CryptoError> {
        Ok(Self {
            organization_id: *context.organization_id.as_bytes(),
            vault_id: *context.vault_id.as_bytes(),
            entry_id: *context.entry_id.as_bytes(),
            grant_id: *context.grant_id.as_bytes(),
            agent_id: *context.agent_id.as_bytes(),
            event_id: *context.event_id.as_bytes(),
            tool_ref: tool_ref_bytes(&context.tool_ref)?,
        })
    }

    fn from_expected(expected: &ExpectedMcpCallDetails) -> Result<Self, CryptoError> {
        Ok(Self {
            organization_id: uuid_bytes(&expected.organization_id)?,
            vault_id: uuid_bytes(&expected.vault_id)?,
            entry_id: uuid_bytes(&expected.entry_id)?,
            grant_id: uuid_bytes(&expected.grant_id)?,
            agent_id: uuid_bytes(&expected.agent_id)?,
            event_id: uuid_bytes(&expected.event_id)?,
            tool_ref: tool_ref_bytes(&expected.tool_ref)?,
        })
    }

    fn envelope_scope(&self) -> EnvelopeScope {
        EnvelopeScope {
            organization_id: self.organization_id,
            vault_id: self.vault_id,
            entry_id: Some(self.entry_id),
            grant_or_request_id: Some(self.grant_id),
            agent_id: Some(self.agent_id),
            member_id: None,
        }
    }

    fn wire_scope(&self) -> McpCallDetailsScope {
        let text = |bytes: [u8; 16]| Uuid::from_bytes(bytes).to_string();
        McpCallDetailsScope {
            organization_id: text(self.organization_id),
            vault_id: text(self.vault_id),
            entry_id: text(self.entry_id),
            grant_or_request_id: text(self.grant_id),
            agent_id: text(self.agent_id),
        }
    }

    fn descriptor(&self, recipient: &RecipientCoordinates<'_>) -> EnvelopeDescriptor {
        EnvelopeDescriptor {
            protocol_version: PROTOCOL_VERSION,
            crypto_suite_id: VAULT_XCHACHA_V1.to_owned(),
            purpose: EnvelopePurpose::McpCallDetails,
            scope: self.envelope_scope(),
            resource_revision: 1,
            key_version: KEY_VERSION,
            member_key_generation: Some(recipient.member_key_generation),
            binding: EnvelopeBinding::McpCallDetails {
                wrapper_suite_id: recipient.wrapper_suite_id.to_owned(),
                agent_message_key_version: recipient.key_version,
                recipient_vault_message_key_fingerprint: recipient.fingerprint,
                event_id: self.event_id,
                tool_ref: self.tool_ref,
            },
        }
    }

    fn wrapper_context(
        &self,
        recipient: &RecipientCoordinates<'_>,
        parent_descriptor_hash: [u8; 32],
    ) -> WrapperContext {
        WrapperContext {
            protocol_version: PROTOCOL_VERSION,
            wrapper_suite_id: recipient.wrapper_suite_id.to_owned(),
            purpose: WrapperPurpose::ReasonDek,
            scope: self.envelope_scope(),
            resource_revision: 1,
            wrapped_key_version: KEY_VERSION,
            member_key_generation: Some(recipient.member_key_generation),
            recipient_key_kind: RecipientKeyKind::VaultAgentMessage,
            recipient_key_version: recipient.key_version,
            recipient_fingerprint: recipient.fingerprint,
            parent_descriptor_hash: Some(parent_descriptor_hash),
        }
    }

    /// Both wire descriptors, so a reader compares each received field with one expected value.
    fn wire_descriptors(
        &self,
        recipient: &RecipientCoordinates<'_>,
        parent_descriptor_hash: &[u8; 32],
    ) -> (McpCallDetailsDescriptor, DetailsDekDescriptor) {
        let fingerprint = URL_SAFE_NO_PAD.encode(recipient.fingerprint);
        (
            McpCallDetailsDescriptor {
                protocol_version: PROTOCOL_VERSION,
                crypto_suite_id: VAULT_XCHACHA_V1.to_owned(),
                purpose: PURPOSE.to_owned(),
                scope: self.wire_scope(),
                resource_revision: RESOURCE_REVISION.to_owned(),
                key_version: KEY_VERSION,
                member_key_generation: recipient.member_key_generation,
                binding: McpCallDetailsBinding {
                    wrapper_suite_id: recipient.wrapper_suite_id.to_owned(),
                    recipient_key_version: recipient.key_version,
                    recipient_key_fingerprint: fingerprint.clone(),
                    event_id: Uuid::from_bytes(self.event_id).to_string(),
                    tool_ref: URL_SAFE_NO_PAD.encode(self.tool_ref),
                },
            },
            DetailsDekDescriptor {
                protocol_version: PROTOCOL_VERSION,
                wrapper_suite_id: recipient.wrapper_suite_id.to_owned(),
                purpose: WRAPPER_PURPOSE.to_owned(),
                scope: self.wire_scope(),
                resource_revision: RESOURCE_REVISION.to_owned(),
                wrapped_key_version: KEY_VERSION,
                member_key_generation: recipient.member_key_generation,
                recipient_key_kind: RECIPIENT_KEY_KIND.to_owned(),
                recipient_key_version: recipient.key_version,
                recipient_fingerprint: fingerprint,
                parent_descriptor_hash: URL_SAFE_NO_PAD.encode(parent_descriptor_hash),
            },
        )
    }
}

/// The canonical plaintext `{ arguments, tool, truncated }`. Arguments that do not fit
/// [`MAX_PLAINTEXT_BYTES`] or the reader's nesting limit become the longest prefix of whole
/// Unicode scalar values of their RFC 8785 text that fits, with `truncated` true.
pub fn call_details_plaintext(
    tool: &str,
    arguments: &Value,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let nesting = depth(arguments);
    if !arguments.is_object() || nesting > MAX_ARGUMENTS_DEPTH {
        return Err(CryptoError::InvalidProfile);
    }
    if nesting < MAX_DOCUMENT_DEPTH {
        let full = McpDocument::new(
            json!({ "arguments": arguments, "tool": tool, "truncated": false }),
            schema::call_details,
        )?
        .canonical_bytes()?;
        if full.len() <= MAX_PLAINTEXT_BYTES {
            return Ok(full);
        }
    }
    let text = canonical(arguments)?;
    let text = std::str::from_utf8(&text).map_err(|_| CryptoError::InvalidEncoding)?;
    let frame = McpDocument::new(
        json!({ "arguments": "", "tool": tool, "truncated": true }),
        schema::call_details,
    )?
    .canonical_bytes()?
    .len();
    let mut budget = MAX_PLAINTEXT_BYTES
        .checked_sub(frame)
        .ok_or(CryptoError::InvalidLength)?;
    let mut end = 0;
    for (index, character) in text.char_indices() {
        let cost = escaped_length(character);
        if cost > budget {
            break;
        }
        budget -= cost;
        end = index + character.len_utf8();
    }
    let truncated = McpDocument::new(
        json!({ "arguments": &text[..end], "tool": tool, "truncated": true }),
        schema::call_details,
    )?
    .canonical_bytes()?;
    if truncated.len() > MAX_PLAINTEXT_BYTES {
        return Err(CryptoError::InvalidLength);
    }
    Ok(truncated)
}

/// Bytes of one character inside an RFC 8785 string.
fn escaped_length(character: char) -> usize {
    match character {
        '"' | '\\' | '\u{8}' | '\u{c}' | '\n' | '\r' | '\t' => 2,
        '\u{0}'..='\u{1f}' => 6,
        _ => character.len_utf8(),
    }
}

/// Nested objects and arrays; a scalar is 0. Iterative, so no input exhausts the stack.
fn depth(value: &Value) -> usize {
    let mut deepest = 0;
    let mut pending = vec![(value, 1)];
    while let Some((value, level)) = pending.pop() {
        let children: Box<dyn Iterator<Item = &Value>> = match value {
            Value::Object(map) => Box::new(map.values()),
            Value::Array(items) => Box::new(items.iter()),
            _ => continue,
        };
        deepest = deepest.max(level);
        pending.extend(children.map(|child| (child, level + 1)));
    }
    deepest
}

/// Seals the details of one call. Only an Agent with its hybrid signing key seals them.
pub fn seal_mcp_call_details(
    tool: &str,
    arguments: &Value,
    context: McpCallDetailsContext,
    signer: &AgentSigningIdentity,
) -> Result<McpCallDetailsEnvelope, CryptoError> {
    seal_plaintext(&call_details_plaintext(tool, arguments)?, context, signer)
}

fn seal_plaintext(
    plaintext: &[u8],
    context: McpCallDetailsContext,
    signer: &AgentSigningIdentity,
) -> Result<McpCallDetailsEnvelope, CryptoError> {
    let Some(signing_key) = signer.structure_signing_key() else {
        return Err(CryptoError::InvalidProfile);
    };
    if context.agent_message_key_version == 0 || context.member_key_generation == 0 {
        return Err(CryptoError::InvalidProfile);
    }
    let recipient_key = &context.recipient_agent_message_public_key;
    if !recipient_key.can_seal() {
        return Err(CryptoError::KeyMigrationPending);
    }
    if recipient_key.fingerprint(RecipientKeyKind::VaultAgentMessage)
        != context.recipient_agent_message_key_fingerprint
    {
        return Err(CryptoError::AuthenticationFailed);
    }
    let coordinates = Coordinates::from_context(&context)?;
    let recipient = RecipientCoordinates {
        wrapper_suite_id: recipient_key.suite_id(),
        key_version: context.agent_message_key_version,
        fingerprint: context.recipient_agent_message_key_fingerprint,
        member_key_generation: context.member_key_generation,
    };
    let descriptor = coordinates.descriptor(&recipient);
    let descriptor_bytes = descriptor.canonical_aad()?;
    let parent_descriptor_hash: [u8; 32] = Sha256::digest(&descriptor_bytes).into();

    let mut dek_bytes = Zeroizing::new([0_u8; 32]);
    getrandom::fill(dek_bytes.as_mut()).map_err(|_| CryptoError::RandomGenerationFailed)?;
    let dek = SecretBox::new(Box::new(*dek_bytes));
    let payload_key = XChaChaVaultSuite::derive_key(dek.expose_secret(), &descriptor)?;
    let payload = XChaChaVaultSuite::seal(&payload_key, plaintext, &descriptor_bytes)?;
    let wrapped = coordinates
        .wrapper_context(&recipient, parent_descriptor_hash)
        .seal(&dek, recipient_key)?;
    let transcript = sealed_message_transcript(
        SIGNATURE_CONTEXT,
        Some(signing_key),
        &descriptor_bytes,
        payload.as_bytes(),
        recipient.wrapper_suite_id,
        wrapped.as_bytes(),
    )?;
    let signature = signer.sign_structure(SIGNATURE_CONTEXT, &transcript)?;
    let (descriptor, wrapper_descriptor) =
        coordinates.wire_descriptors(&recipient, &parent_descriptor_hash);
    Ok(McpCallDetailsEnvelope {
        descriptor,
        encoded_suite_payload: URL_SAFE_NO_PAD.encode(payload.as_bytes()),
        wrapped_details_dek: WrappedDetailsDek {
            descriptor: wrapper_descriptor,
            encoded_sealed_key_package: URL_SAFE_NO_PAD.encode(wrapped.as_bytes()),
        },
        signature_suite_id: signing_key.0.to_owned(),
        agent_signing_key_version: signing_key.1,
        agent_signature: URL_SAFE_NO_PAD.encode(signature),
    })
}

/// Opens the details of one call after every coordinate, the recipient key and the Agent's
/// signature verify. `private_keys` are the Vault's private-key envelopes (purpose 3, registry
/// numbers) and `agent_signing_key` the Agent's current signing key publication from an
/// authenticated Palladin response. The envelope is the wire form the runtime sealed.
pub fn open_mcp_call_details(
    envelope: &Value,
    private_keys: &[Value],
    vault_key: &[u8],
    agent_signing_key: &SigningKeyPublication,
    expected: &ExpectedMcpCallDetails,
) -> Result<McpDocument, CryptoError> {
    let envelope = McpCallDetailsEnvelope::deserialize(envelope)
        .map_err(|_| CryptoError::InvalidDescriptor)?;
    let coordinates = Coordinates::from_expected(expected)?;
    let suite_id = expected.vault_agent_message_key_suite_id.as_str();
    let suite = WrapperSuite::from_id(suite_id).map_err(|_| CryptoError::UnsupportedSuite)?;
    let binding = &envelope.descriptor.binding;
    let recipient = RecipientCoordinates {
        wrapper_suite_id: suite.id(),
        key_version: binding.recipient_key_version,
        fingerprint: fixed_base64_url(&binding.recipient_key_fingerprint)?,
        member_key_generation: envelope.descriptor.member_key_generation,
    };
    let descriptor = coordinates.descriptor(&recipient);
    let descriptor_bytes = descriptor.canonical_aad()?;
    let parent_descriptor_hash: [u8; 32] = Sha256::digest(&descriptor_bytes).into();
    let (expected_descriptor, expected_wrapper) =
        coordinates.wire_descriptors(&recipient, &parent_descriptor_hash);
    if envelope.descriptor != expected_descriptor
        || envelope.wrapped_details_dek.descriptor != expected_wrapper
    {
        return Err(CryptoError::InvalidDescriptor);
    }

    let payload = EncodedSuitePayload::from_bytes(bounded_base64_url(
        &envelope.encoded_suite_payload,
        MAX_PLAINTEXT_BYTES + NONCE_AND_TAG_BYTES,
    )?)?;
    let wrapped = bounded_base64_url(
        &envelope.wrapped_details_dek.encoded_sealed_key_package,
        MAX_SEALED_KEY_PACKAGE_BYTES,
    )?;
    let signature = bounded_base64_url(&envelope.agent_signature, MAX_SIGNATURE_BYTES)?;
    let signing_key = (
        envelope.signature_suite_id.as_str(),
        envelope.agent_signing_key_version,
    );
    let transcript = sealed_message_transcript(
        SIGNATURE_CONTEXT,
        Some(signing_key),
        &descriptor_bytes,
        payload.as_bytes(),
        recipient.wrapper_suite_id,
        &wrapped,
    )?;
    verify_hybrid_agent_structure(
        agent_signing_key,
        signing_key,
        &signature,
        SIGNATURE_CONTEXT,
        &transcript,
    )?;

    let identity = agent_message_identity(private_keys, vault_key, expected, suite, &recipient)?;
    let dek = coordinates
        .wrapper_context(&recipient, parent_descriptor_hash)
        .open(&wrapped, &identity)
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    let payload_key = XChaChaVaultSuite::derive_key(dek.expose_secret(), &descriptor)?;
    let plaintext = XChaChaVaultSuite::open(&payload_key, &payload, &descriptor_bytes)?;
    let plaintext = plaintext.expose_secret();
    if plaintext.len() > MAX_PLAINTEXT_BYTES {
        return Err(CryptoError::InvalidProfile);
    }
    McpDocument::parse(plaintext, schema::call_details)
}

/// The Vault Agent message key of the recipient version, opened with the Vault key. Its scope,
/// generation and public key must be those the envelope names.
fn agent_message_identity(
    private_keys: &[Value],
    vault_key: &[u8],
    expected: &ExpectedMcpCallDetails,
    suite: WrapperSuite,
    recipient: &RecipientCoordinates<'_>,
) -> Result<EncryptionIdentity, CryptoError> {
    let private_envelope = private_keys
        .iter()
        .find(|candidate| {
            candidate.pointer("/descriptor/purpose") == Some(&json!(3))
                && candidate.pointer("/descriptor/keyVersion")
                    == Some(&json!(recipient.key_version))
        })
        .ok_or(CryptoError::AuthenticationFailed)?;
    if private_envelope.pointer("/descriptor/memberKeyGeneration")
        != Some(&json!(recipient.member_key_generation))
    {
        return Err(CryptoError::AuthenticationFailed);
    }
    let seed = crate::reason_open::open_agent_message_private_key(
        private_envelope,
        vault_key,
        &json!(expected.organization_id),
        &json!(expected.vault_id),
        &json!(recipient.key_version),
    )
    .map_err(|_| CryptoError::AuthenticationFailed)?;
    let identity = EncryptionIdentity::from_suite_private_key(suite, seed.to_vec())?;
    if identity
        .recipient_public_key()
        .fingerprint(RecipientKeyKind::VaultAgentMessage)
        != recipient.fingerprint
    {
        return Err(CryptoError::AuthenticationFailed);
    }
    Ok(identity)
}

/// Lowercase hyphenated text only, as the scope and binding carry it.
fn uuid_bytes(text: &str) -> Result<[u8; 16], CryptoError> {
    Uuid::parse_str(text)
        .ok()
        .filter(|uuid| !uuid.is_nil() && uuid.to_string() == text)
        .map(|uuid| *uuid.as_bytes())
        .ok_or(CryptoError::InvalidDescriptor)
}

fn tool_ref_bytes(text: &str) -> Result<[u8; TOOL_REF_BYTES], CryptoError> {
    fixed_base64_url(text)
}

fn fixed_base64_url<const N: usize>(text: &str) -> Result<[u8; N], CryptoError> {
    bounded_base64_url(text, N)?
        .try_into()
        .map_err(|_| CryptoError::InvalidDescriptor)
}

/// Canonical unpadded base64url of at most `maximum` bytes.
fn bounded_base64_url(text: &str, maximum: usize) -> Result<Vec<u8>, CryptoError> {
    if text.len() > maximum.div_ceil(3) * 4 {
        return Err(CryptoError::InvalidLength);
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| CryptoError::InvalidEncoding)?;
    if bytes.len() > maximum || URL_SAFE_NO_PAD.encode(&bytes) != text {
        return Err(CryptoError::InvalidEncoding);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use uuid::Uuid;

    use super::*;
    use crate::{
        Ed25519Identity, EncryptedReasonContext, HybridSigningIdentity, seal_mcp_access_reason,
    };

    const ORGANIZATION: &str = "11111111-1111-4111-8111-111111111111";
    const VAULT: &str = "22222222-2222-4222-8222-222222222222";
    const ENTRY: &str = "33333333-3333-4333-8333-333333333333";
    const GRANT: &str = "77777777-7777-4777-8777-777777777777";
    const AGENT: &str = "55555555-5555-4555-8555-555555555555";
    const EVENT: &str = "0194b2c8-7a1e-7c3d-9e2f-0a1b2c3d4e5f";
    const OTHER: &str = "66666666-6666-4666-8666-666666666666";
    const TOOL_REF: &str = "AAECAwQFBgcICQoLDA0ODw";
    const VAULT_KEY: [u8; 32] = [5; 32];
    const MESSAGE_KEY_VERSION: u32 = 4;
    const GENERATION: u32 = 2;

    struct Setup {
        signer: AgentSigningIdentity,
        message: EncryptionIdentity,
        private_keys: Vec<Value>,
    }

    fn setup() -> Setup {
        let seed = vec![3_u8; 32];
        let message =
            EncryptionIdentity::from_suite_private_key(WrapperSuite::XWingV1, seed.clone())
                .unwrap();
        let private_envelope = crate::vault_entry::seal_vault_derived_envelope(
            &VAULT_KEY,
            &json!({
                "protocolVersion": 2, "cryptoSuiteId": VAULT_XCHACHA_V1, "purpose": 3,
                "scope": { "organizationId": ORGANIZATION, "vaultId": VAULT },
                "resourceRevision": "1", "keyVersion": MESSAGE_KEY_VERSION, "memberKeyGeneration": GENERATION,
                "binding": { "wrappingVaultKeyVersion": 1 },
            }),
            &seed,
        )
        .unwrap();
        let signer = AgentSigningIdentity::new(
            Ed25519Identity::from_seed(vec![9; 32]).unwrap(),
            Some(HybridSigningIdentity::generate().unwrap()),
        );
        Setup {
            signer,
            message,
            private_keys: vec![private_envelope],
        }
    }

    fn context(setup: &Setup) -> McpCallDetailsContext {
        let recipient = setup.message.recipient_public_key();
        McpCallDetailsContext {
            organization_id: Uuid::parse_str(ORGANIZATION).unwrap(),
            vault_id: Uuid::parse_str(VAULT).unwrap(),
            entry_id: Uuid::parse_str(ENTRY).unwrap(),
            grant_id: Uuid::parse_str(GRANT).unwrap(),
            agent_id: Uuid::parse_str(AGENT).unwrap(),
            event_id: Uuid::parse_str(EVENT).unwrap(),
            tool_ref: TOOL_REF.to_owned(),
            agent_message_key_version: MESSAGE_KEY_VERSION,
            member_key_generation: GENERATION,
            recipient_agent_message_key_fingerprint: recipient
                .fingerprint(RecipientKeyKind::VaultAgentMessage),
            recipient_agent_message_public_key: recipient,
        }
    }

    fn expected() -> ExpectedMcpCallDetails {
        ExpectedMcpCallDetails {
            organization_id: ORGANIZATION.to_owned(),
            vault_id: VAULT.to_owned(),
            entry_id: ENTRY.to_owned(),
            grant_id: GRANT.to_owned(),
            agent_id: AGENT.to_owned(),
            event_id: EVENT.to_owned(),
            tool_ref: TOOL_REF.to_owned(),
            vault_agent_message_key_suite_id: "palladin-xwing-v1".to_owned(),
        }
    }

    fn open(
        setup: &Setup,
        envelope: &Value,
        expected: &ExpectedMcpCallDetails,
    ) -> Result<Value, CryptoError> {
        let publication = setup.signer.hybrid().unwrap().publication();
        open_mcp_call_details(
            envelope,
            &setup.private_keys,
            &VAULT_KEY,
            &publication,
            expected,
        )
        .map(|document| document.as_value().clone())
    }

    fn sealed(setup: &Setup, tool: &str, arguments: &Value) -> Value {
        serde_json::to_value(
            seal_mcp_call_details(tool, arguments, context(setup), &setup.signer).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn a_member_opens_the_tool_and_arguments_of_the_call() {
        let setup = setup();
        let arguments = json!({ "command": "posthog query run", "limit": 5 });
        let envelope = sealed(&setup, "exec", &arguments);
        assert!(!envelope.to_string().contains("posthog"));
        assert_eq!(envelope["descriptor"]["purpose"], "mcpCallDetails");
        assert_eq!(envelope["descriptor"]["binding"]["eventId"], EVENT);
        assert_eq!(envelope["descriptor"]["binding"]["toolRef"], TOOL_REF);
        assert_eq!(
            envelope["wrappedDetailsDek"]["descriptor"]["purpose"],
            "reasonDek"
        );
        assert_eq!(
            open(&setup, &envelope, &expected()).unwrap(),
            json!({ "arguments": arguments, "tool": "exec", "truncated": false })
        );
    }

    #[test]
    fn every_coordinate_comes_from_the_audit_row() {
        let setup = setup();
        let envelope = sealed(&setup, "exec", &json!({}));
        let variants: [fn(&mut ExpectedMcpCallDetails); 9] = [
            |e| e.organization_id = OTHER.to_owned(),
            |e| e.vault_id = OTHER.to_owned(),
            |e| e.entry_id = OTHER.to_owned(),
            |e| e.grant_id = OTHER.to_owned(),
            |e| e.agent_id = OTHER.to_owned(),
            |e| e.event_id = OTHER.to_owned(),
            |e| e.tool_ref = "DwAAAAAAAAAAAAAAAAAAAA".to_owned(),
            |e| e.event_id = EVENT.to_uppercase(),
            |e| e.vault_agent_message_key_suite_id = "palladin-x25519-sealed-box-v1".to_owned(),
        ];
        for change in variants {
            let mut expected = expected();
            change(&mut expected);
            assert!(open(&setup, &envelope, &expected).is_err());
        }
    }

    #[test]
    fn a_changed_envelope_is_refused() {
        let setup = setup();
        let envelope = sealed(&setup, "exec", &json!({ "a": 1 }));
        fn flip(text: &Value) -> Value {
            let mut bytes = URL_SAFE_NO_PAD.decode(text.as_str().unwrap()).unwrap();
            bytes[30] ^= 1;
            json!(URL_SAFE_NO_PAD.encode(bytes))
        }
        let changes: Vec<fn(&mut Value)> = vec![
            |e| e["encodedSuitePayload"] = flip(&e["encodedSuitePayload"]),
            |e| {
                let package = &mut e["wrappedDetailsDek"]["encodedSealedKeyPackage"];
                *package = flip(package);
            },
            |e| e["agentSignature"] = flip(&e["agentSignature"]),
            |e| e["agentSigningKeyVersion"] = json!(3),
            |e| e["descriptor"]["memberKeyGeneration"] = json!(GENERATION + 1),
            |e| e["descriptor"]["binding"]["recipientKeyVersion"] = json!(5),
            |e| e["descriptor"]["purpose"] = json!("encryptedReason"),
            |e| e["descriptor"]["purpose"] = json!(16),
            |e| {
                e["wrappedDetailsDek"]["descriptor"]["parentDescriptorHash"] = json!("A".repeat(43))
            },
            |e| e["descriptor"]["binding"]["requestedMethods"] = json!(8),
            |e| e["extra"] = json!(true),
        ];
        assert!(open(&setup, &envelope, &expected()).is_ok());
        for change in changes {
            let mut changed = envelope.clone();
            change(&mut changed);
            assert!(open(&setup, &changed, &expected()).is_err(), "{changed}");
        }
        let other_agent = HybridSigningIdentity::generate().unwrap().publication();
        assert!(
            open_mcp_call_details(
                &envelope,
                &setup.private_keys,
                &VAULT_KEY,
                &other_agent,
                &expected()
            )
            .is_err()
        );
    }

    #[test]
    fn details_and_reasons_never_open_as_each_other() {
        let setup = setup();
        let recipient = setup.message.recipient_public_key();
        let reason = seal_mcp_access_reason(
            "Synthetic reason",
            &json!({ "kind": "all" }),
            EncryptedReasonContext {
                organization_id: Uuid::parse_str(ORGANIZATION).unwrap(),
                vault_id: Uuid::parse_str(VAULT).unwrap(),
                entry_id: Uuid::parse_str(ENTRY).unwrap(),
                grant_request_id: Uuid::parse_str(GRANT).unwrap(),
                agent_id: Uuid::parse_str(AGENT).unwrap(),
                request_revision: 1,
                reason_key_version: 1,
                agent_message_key_version: MESSAGE_KEY_VERSION,
                member_key_generation: GENERATION,
                requested_methods: crate::reason::MCP_CALL_METHOD,
                recipient_agent_message_key_fingerprint: recipient
                    .fingerprint(RecipientKeyKind::VaultAgentMessage),
                recipient_agent_message_public_key: recipient,
            },
            &setup.signer,
        )
        .unwrap();
        let reason = serde_json::to_value(reason).unwrap();
        assert!(open(&setup, &reason, &expected()).is_err());
        let mut renamed = reason.clone();
        let wrapper = renamed
            .as_object_mut()
            .unwrap()
            .remove("wrappedReasonDek")
            .unwrap();
        renamed["wrappedDetailsDek"] = wrapper;
        assert!(open(&setup, &renamed, &expected()).is_err());

        // Details dressed as an MCP access reason: the purpose, AAD and signature context differ.
        let mut details = sealed(&setup, "exec", &json!({}));
        let wrapper = details
            .as_object_mut()
            .unwrap()
            .remove("wrappedDetailsDek")
            .unwrap();
        details["wrappedReasonDek"] = wrapper;
        details["descriptor"]["purpose"] = json!(9);
        details["descriptor"]["binding"] = json!({
            "wrapperSuiteId": "palladin-xwing-v1", "recipientKeyVersion": MESSAGE_KEY_VERSION,
            "recipientKeyFingerprint": details["descriptor"]["binding"]["recipientKeyFingerprint"],
            "requestedMethods": crate::reason::MCP_CALL_METHOD,
        });
        details["wrappedReasonDek"]["descriptor"]["purpose"] = json!(3);
        details["wrappedReasonDek"]["descriptor"]["recipientKeyKind"] = json!(4);
        let publication = setup.signer.hybrid().unwrap().publication();
        let agent_signing = json!({
            "publicKey": "", "keyVersion": 1, "keyFingerprint": "",
            "current": serde_json::to_value(&publication).unwrap(),
        });
        let reason_expected = json!({
            "organizationId": ORGANIZATION, "vaultId": VAULT, "entryId": ENTRY, "grantId": GRANT,
            "agentId": AGENT, "vaultAgentMessageKeySuiteId": "palladin-xwing-v1",
        });
        assert!(
            crate::reason_open::open_mcp_access(
                &details,
                &setup.private_keys,
                &VAULT_KEY,
                &agent_signing,
                &reason_expected
            )
            .is_err()
        );
    }

    #[test]
    fn arguments_over_the_limit_become_a_prefix_of_their_canonical_text() {
        let arguments = json!({ "query": "\"quoted\"\n".repeat(1_000), "z": "ż".repeat(10) });
        let plaintext = call_details_plaintext("query-run", &arguments).unwrap();
        assert!(plaintext.len() <= MAX_PLAINTEXT_BYTES);
        assert!(plaintext.len() > MAX_PLAINTEXT_BYTES - 6);
        let document: Value = serde_json::from_slice(&plaintext).unwrap();
        assert_eq!(document["truncated"], true);
        assert_eq!(document["tool"], "query-run");
        let full = String::from_utf8(canonical(&arguments).unwrap().to_vec()).unwrap();
        let prefix = document["arguments"].as_str().unwrap();
        assert!(full.starts_with(prefix) && prefix.len() < full.len());

        let setup = setup();
        let envelope = sealed(&setup, "query-run", &arguments);
        assert_eq!(open(&setup, &envelope, &expected()).unwrap(), document);
    }

    #[test]
    fn plaintext_rules_hold_for_writer_and_reader() {
        let fits = |bytes: usize| {
            let frame = br#"{"arguments":{"a":""},"tool":"t","truncated":false}"#.len();
            json!({ "a": "x".repeat(bytes - frame) })
        };
        let exact = call_details_plaintext("t", &fits(MAX_PLAINTEXT_BYTES)).unwrap();
        assert_eq!(exact.len(), MAX_PLAINTEXT_BYTES);
        assert!(
            !serde_json::from_slice::<Value>(&exact).unwrap()["truncated"]
                .as_bool()
                .unwrap()
        );
        let over = call_details_plaintext("t", &fits(MAX_PLAINTEXT_BYTES + 1)).unwrap();
        assert!(
            serde_json::from_slice::<Value>(&over).unwrap()["truncated"]
                .as_bool()
                .unwrap()
        );

        let mut deep = json!({});
        for _ in 0..127 {
            deep = json!({ "a": deep });
        }
        let truncated = call_details_plaintext("t", &deep).unwrap();
        assert!(
            serde_json::from_slice::<Value>(&truncated).unwrap()["truncated"]
                .as_bool()
                .unwrap()
        );
        assert_eq!(
            call_details_plaintext("t", &json!({ "a": deep })).unwrap_err(),
            CryptoError::InvalidProfile
        );

        for (tool, arguments) in [
            ("bad name", json!({})),
            ("", json!({})),
            ("t", json!([1])),
            ("t", json!("text")),
        ] {
            assert_eq!(
                call_details_plaintext(tool, &arguments).unwrap_err(),
                CryptoError::InvalidProfile
            );
        }

        let setup = setup();
        let raw = |plaintext: &[u8]| {
            serde_json::to_value(seal_plaintext(plaintext, context(&setup), &setup.signer).unwrap())
                .unwrap()
        };
        let oversized = format!(
            r#"{{"arguments":"{}","tool":"t","truncated":true}}"#,
            "x".repeat(4_050)
        );
        assert!(oversized.len() > MAX_PLAINTEXT_BYTES);
        for refused in [
            oversized.as_str(),
            r#"{"arguments":"x","tool":"t","truncated":false}"#,
            r#"{"arguments":{},"tool":"t","truncated":true}"#,
            r#"{"arguments":{},"tool":"t"}"#,
            r#"{"arguments":{},"tool":"t","truncated":false,"result":1}"#,
            r#"{"tool":"t","arguments":{},"truncated":false}"#,
            r#"{"reason":"x","mcpScope":{"kind":"all"}}"#,
        ] {
            assert!(
                open(&setup, &raw(refused.as_bytes()), &expected()).is_err(),
                "{refused}"
            );
        }
    }

    #[test]
    fn only_a_hybrid_agent_seals_to_a_current_message_key() {
        let setup = setup();
        let frozen =
            AgentSigningIdentity::new(Ed25519Identity::from_seed(vec![9; 32]).unwrap(), None);
        assert_eq!(
            seal_mcp_call_details("t", &json!({}), context(&setup), &frozen).unwrap_err(),
            CryptoError::InvalidProfile
        );
        let legacy = EncryptionIdentity::from_legacy_storage(vec![7; 32]).unwrap();
        let mut legacy_context = context(&setup);
        legacy_context.recipient_agent_message_key_fingerprint = legacy
            .recipient_public_key()
            .fingerprint(RecipientKeyKind::VaultAgentMessage);
        legacy_context.recipient_agent_message_public_key = legacy.recipient_public_key();
        assert_eq!(
            seal_mcp_call_details("t", &json!({}), legacy_context, &setup.signer).unwrap_err(),
            CryptoError::KeyMigrationPending
        );
        let mut wrong = context(&setup);
        wrong.tool_ref = "short".to_owned();
        assert!(seal_mcp_call_details("t", &json!({}), wrong, &setup.signer).is_err());
    }
}
