//! palladin-protocol `contracts/mcp-access/v1`: the objects encrypted under the MCP state,
//! catalog and policy keys (token state, catalog, tool policy, catalog proposal, member grant
//! scope), the keyed references the server sees instead of names, the catalog reduction and the
//! shared tool scope rules.
//!
//! Every expected coordinate is the caller's [`McpObjectContext`], built from authenticated
//! state. The descriptor inside an envelope is compared with it and never used as a source.

use hmac::{Hmac, Mac};
use palladin_crypto_primitives::{hash, kdf, rng};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Number, Value, json};
use sha2::Sha256;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::encoding::{from_base64_url, to_base64_url};
use crate::key_wrapper::{RecipientKeyKind, RecipientPublicKey};
use crate::vault_plaintext::PlaintextError;
use crate::vault_plaintext::js::zeroize_json;
use crate::vault_plaintext::schema::mcp as schema;
use crate::{
    CryptoError, EncodedSuitePayload, EnvelopeBinding, EnvelopeDescriptor, EnvelopePurpose,
    EnvelopeScope, Fixed, PROTOCOL_VERSION, VAULT_XCHACHA_V1, XChaChaVaultSuite,
};

const REFERENCE_KEY_DOMAIN: &[u8] = b"PLDNMCPREF1";
const TOOL_REF_DOMAIN: &[u8] = b"PLDNMCPTOOL1";
const TOOL_DIGEST_DOMAIN: &[u8] = b"PLDNMCPDEF1";
const DEFINITION_FIELD_DOMAIN: &[u8] = b"PLDNMCPFLD1";
const DEFINITION_DOMAIN: &[u8] = b"PLDNMCPDFN1";
const APPROVED_TOOLS_DOMAIN: &[u8] = b"PLDNMCPAPR1";
const CATALOG_REF_DOMAIN: &[u8] = b"PLDNMCPCAT1";
const TOOL_REF_BYTES: usize = 16;
const MAX_SUITE_PAYLOAD_BYTES: usize = 1024 * 1024;
/// The lengths the reduction may shorten a description to.
const DESCRIPTION_LIMITS: [usize; 3] = [schema::MAX_DESCRIPTION_BYTES, 512, 128];

/// A validated MCP document. Every string is wiped on drop and `Debug` shows no content.
pub struct McpDocument(Value);

impl McpDocument {
    pub(crate) fn new(
        value: Value,
        check: impl FnOnce(&Value) -> Result<(), PlaintextError>,
    ) -> Result<Self, CryptoError> {
        let document = Self(value);
        check(&document.0).map_err(check_error)?;
        Ok(document)
    }

    /// Plaintext must arrive in its only canonical encoding, so duplicate keys, unknown number
    /// forms and reordered fields fail.
    pub(crate) fn parse(
        bytes: &[u8],
        check: impl FnOnce(&Value) -> Result<(), PlaintextError>,
    ) -> Result<Self, CryptoError> {
        json_text::check(bytes)?;
        let document =
            Self(serde_json::from_slice(bytes).map_err(|_| CryptoError::InvalidEncoding)?);
        if document.canonical_bytes()?.as_slice() != bytes {
            return Err(CryptoError::InvalidEncoding);
        }
        check(&document.0).map_err(check_error)?;
        Ok(document)
    }

    #[must_use]
    pub fn as_value(&self) -> &Value {
        &self.0
    }

    pub(crate) fn canonical_bytes(&self) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        canonical(&self.0)
    }
}

/// `serde_json` frees a partly built tree on an error and the earlier value of a repeated key
/// without wiping them. This check refuses, before any value exists, every text it would refuse
/// and every repeated key, so the parse that follows cannot fail or drop a secret.
pub(crate) mod json_text {
    use std::collections::HashSet;

    use crate::CryptoError;

    /// The deepest nesting `serde_json` reads.
    const MAX_DEPTH: usize = 127;

    enum Frame {
        /// Keys only: no MCP document keeps a secret in a key.
        Object(HashSet<String>),
        Array,
    }

    enum Next {
        Value,
        Key,
        AfterValue,
    }

    pub(crate) fn check(bytes: &[u8]) -> Result<(), CryptoError> {
        let invalid = CryptoError::InvalidEncoding;
        let text = std::str::from_utf8(bytes).map_err(|_| invalid)?;
        let bytes = text.as_bytes();
        let mut stack = Vec::new();
        let mut index = whitespace(bytes, 0);
        let mut next = Next::Value;
        loop {
            match next {
                Next::Value => match bytes.get(index) {
                    Some(open @ (b'{' | b'[')) => {
                        if stack.len() == MAX_DEPTH {
                            return Err(invalid);
                        }
                        index = whitespace(bytes, index + 1);
                        let object = *open == b'{';
                        stack.push(if object {
                            Frame::Object(HashSet::new())
                        } else {
                            Frame::Array
                        });
                        next = match (object, bytes.get(index)) {
                            (true, Some(b'}')) | (false, Some(b']')) => {
                                stack.pop();
                                index += 1;
                                Next::AfterValue
                            }
                            (true, _) => Next::Key,
                            (false, _) => Next::Value,
                        };
                    }
                    Some(b'"') => {
                        index = string(bytes, index)?;
                        next = Next::AfterValue;
                    }
                    Some(_) => {
                        index = literal(text, index)?;
                        next = Next::AfterValue;
                    }
                    None => return Err(invalid),
                },
                Next::Key => {
                    let end = string(bytes, index)?;
                    let key =
                        serde_json::from_str::<String>(&text[index..end]).map_err(|_| invalid)?;
                    let Some(Frame::Object(keys)) = stack.last_mut() else {
                        return Err(invalid);
                    };
                    if !keys.insert(key) {
                        return Err(invalid);
                    }
                    index = whitespace(bytes, end);
                    if bytes.get(index) != Some(&b':') {
                        return Err(invalid);
                    }
                    index = whitespace(bytes, index + 1);
                    next = Next::Value;
                }
                Next::AfterValue => {
                    index = whitespace(bytes, index);
                    let Some(frame) = stack.last() else {
                        return if index == bytes.len() {
                            Ok(())
                        } else {
                            Err(invalid)
                        };
                    };
                    let object = matches!(frame, Frame::Object(_));
                    next = match (object, bytes.get(index)) {
                        (_, Some(b',')) => {
                            index = whitespace(bytes, index + 1);
                            if object { Next::Key } else { Next::Value }
                        }
                        (true, Some(b'}')) | (false, Some(b']')) => {
                            stack.pop();
                            index += 1;
                            Next::AfterValue
                        }
                        _ => return Err(invalid),
                    };
                }
            }
        }
    }

    fn whitespace(bytes: &[u8], mut index: usize) -> usize {
        while matches!(bytes.get(index), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            index += 1;
        }
        index
    }

    fn hex(bytes: &[u8], index: usize) -> Option<u16> {
        let digits = std::str::from_utf8(bytes.get(index..index + 4)?).ok()?;
        digits
            .bytes()
            .all(|digit| digit.is_ascii_hexdigit())
            .then(|| u16::from_str_radix(digits, 16).ok())?
    }

    /// The index after the closing quote of the string that starts at `index`.
    fn string(bytes: &[u8], mut index: usize) -> Result<usize, CryptoError> {
        let invalid = CryptoError::InvalidEncoding;
        if bytes.get(index) != Some(&b'"') {
            return Err(invalid);
        }
        index += 1;
        loop {
            match *bytes.get(index).ok_or(invalid)? {
                b'"' => return Ok(index + 1),
                0..=0x1f => return Err(invalid),
                b'\\' => match bytes.get(index + 1).ok_or(invalid)? {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => index += 2,
                    b'u' => {
                        let unit = hex(bytes, index + 2).ok_or(invalid)?;
                        index += 6;
                        match unit {
                            0xD800..=0xDBFF => {
                                let low = (bytes.get(index..index + 2) == Some(&b"\\u"[..]))
                                    .then(|| hex(bytes, index + 2))
                                    .flatten();
                                if !matches!(low, Some(0xDC00..=0xDFFF)) {
                                    return Err(invalid);
                                }
                                index += 6;
                            }
                            0xDC00..=0xDFFF => return Err(invalid),
                            _ => {}
                        }
                    }
                    _ => return Err(invalid),
                },
                _ => index += 1,
            }
        }
    }

    /// `true`, `false`, `null` or a number with a finite value.
    fn literal(text: &str, index: usize) -> Result<usize, CryptoError> {
        let bytes = text.as_bytes();
        for word in ["true", "false", "null"] {
            if bytes[index..].starts_with(word.as_bytes()) {
                return Ok(index + word.len());
            }
        }
        let digits = |mut at: usize| {
            let start = at;
            while bytes.get(at).is_some_and(u8::is_ascii_digit) {
                at += 1;
            }
            (at > start).then_some(at)
        };
        let invalid = CryptoError::InvalidEncoding;
        let mut end = index + usize::from(bytes.get(index) == Some(&b'-'));
        end = match bytes.get(end) {
            Some(b'0') => end + 1,
            Some(b'1'..=b'9') => digits(end).ok_or(invalid)?,
            _ => return Err(invalid),
        };
        if bytes.get(end) == Some(&b'.') {
            end = digits(end + 1).ok_or(invalid)?;
        }
        if matches!(bytes.get(end), Some(b'e' | b'E')) {
            let sign = usize::from(matches!(bytes.get(end + 1), Some(b'+' | b'-')));
            end = digits(end + 1 + sign).ok_or(invalid)?;
        }
        match text[index..end].parse::<f64>() {
            Ok(number) if number.is_finite() => Ok(end),
            _ => Err(invalid),
        }
    }
}

/// Every refusal of a document is one error, except a resource of another server.
fn check_error(error: PlaintextError) -> CryptoError {
    match error {
        PlaintextError::Rule(schema::RESOURCE_MISMATCH) => CryptoError::McpResourceMismatch,
        _ => CryptoError::InvalidProfile,
    }
}

impl Drop for McpDocument {
    fn drop(&mut self) {
        zeroize_json(&mut self.0);
    }
}

impl std::fmt::Debug for McpDocument {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("McpDocument([REDACTED])")
    }
}

/// RFC 8785. Tool schemas hold arbitrary JSON numbers, so every number first takes the IEEE 754
/// value a JavaScript client reads; otherwise two clients would digest one schema differently.
pub(crate) fn canonical(value: &Value) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let mut value = value.clone();
    normalize_numbers(&mut value);
    let encoded = serde_jcs::to_vec(&value).map(Zeroizing::new);
    zeroize_json(&mut value);
    encoded.map_err(|_| CryptoError::InvalidEncoding)
}

fn normalize_numbers(value: &mut Value) {
    match value {
        Value::Number(_) => {
            if let Some(integer) = crate::vault_plaintext::js::safe_integer(value) {
                *value = json!(integer);
            } else if let Some(float) = value.as_f64().and_then(Number::from_f64) {
                *value = Value::Number(float);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(normalize_numbers),
        Value::Object(map) => map.values_mut().for_each(normalize_numbers),
        _ => {}
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum McpObjectKind {
    TokenState,
    Catalog,
    ToolPolicy,
    CatalogProposal,
    GrantScope,
}

impl McpObjectKind {
    const fn purpose(self) -> EnvelopePurpose {
        match self {
            Self::TokenState => EnvelopePurpose::McpTokenState,
            Self::Catalog => EnvelopePurpose::McpCatalog,
            Self::ToolPolicy => EnvelopePurpose::McpToolPolicy,
            Self::CatalogProposal => EnvelopePurpose::McpCatalogProposal,
            Self::GrantScope => EnvelopePurpose::McpGrantScope,
        }
    }

    /// The purpose name of the HTTP descriptor.
    const fn name(self) -> &'static str {
        match self {
            Self::TokenState => "mcpTokenState",
            Self::Catalog => "mcpCatalog",
            Self::ToolPolicy => "mcpToolPolicy",
            Self::CatalogProposal => "mcpCatalogProposal",
            Self::GrantScope => "mcpGrantScope",
        }
    }

    const fn maximum_plaintext_bytes(self) -> usize {
        match self {
            Self::TokenState => 65_536,
            Self::Catalog | Self::CatalogProposal => 1_000_000,
            Self::ToolPolicy | Self::GrantScope => 262_144,
        }
    }

    fn check(self, document: &Value) -> Result<(), PlaintextError> {
        match self {
            Self::TokenState => schema::token_state(document),
            Self::Catalog | Self::CatalogProposal => schema::catalog(document),
            Self::ToolPolicy => schema::tool_policy(document),
            Self::GrantScope => schema::grant_scope(document),
        }
    }
}

/// The MCP Entry an object belongs to, from the caller's authenticated context and the route.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct McpEntryScope {
    pub organization_id: Uuid,
    pub vault_id: Uuid,
    pub entry_id: Uuid,
}

/// What an object must be bound to. `state_key_version` is the `stateKey.version` of the opened
/// MemberSecret or package; the policy key shares it. The catalog key has the constant version 1.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct McpObjectContext {
    kind: McpObjectKind,
    scope: McpEntryScope,
    grant_id: Option<Uuid>,
    revision: u64,
    key_version: u32,
}

impl McpObjectContext {
    #[must_use]
    pub const fn token_state(
        scope: McpEntryScope,
        state_revision: u64,
        state_key_version: u32,
    ) -> Self {
        Self {
            kind: McpObjectKind::TokenState,
            scope,
            grant_id: None,
            revision: state_revision,
            key_version: state_key_version,
        }
    }

    #[must_use]
    pub const fn catalog(scope: McpEntryScope, catalog_revision: u64) -> Self {
        Self::under_catalog_key(McpObjectKind::Catalog, scope, catalog_revision)
    }

    #[must_use]
    pub const fn tool_policy(
        scope: McpEntryScope,
        policy_revision: u64,
        state_key_version: u32,
    ) -> Self {
        Self {
            kind: McpObjectKind::ToolPolicy,
            scope,
            grant_id: None,
            revision: policy_revision,
            key_version: state_key_version,
        }
    }

    /// A proposal is bound to the catalog revision it would become.
    pub fn catalog_proposal(
        scope: McpEntryScope,
        base_catalog_revision: u64,
    ) -> Result<Self, CryptoError> {
        let revision = base_catalog_revision
            .checked_add(1)
            .ok_or(CryptoError::InvalidDescriptor)?;
        Ok(Self::under_catalog_key(
            McpObjectKind::CatalogProposal,
            scope,
            revision,
        ))
    }

    /// A member's scope copy is sealed with the Vault key; `vault_key_version` comes from the
    /// member's own opened Vault key envelope.
    #[must_use]
    pub const fn grant_scope(
        scope: McpEntryScope,
        grant_id: Uuid,
        package_revision: u64,
        vault_key_version: u32,
    ) -> Self {
        Self {
            kind: McpObjectKind::GrantScope,
            scope,
            grant_id: Some(grant_id),
            revision: package_revision,
            key_version: vault_key_version,
        }
    }

    const fn under_catalog_key(kind: McpObjectKind, scope: McpEntryScope, revision: u64) -> Self {
        Self {
            kind,
            scope,
            grant_id: None,
            revision,
            key_version: 1,
        }
    }

    fn descriptor(&self) -> EnvelopeDescriptor {
        EnvelopeDescriptor {
            protocol_version: PROTOCOL_VERSION,
            crypto_suite_id: VAULT_XCHACHA_V1.to_owned(),
            purpose: self.kind.purpose(),
            scope: EnvelopeScope {
                organization_id: *self.scope.organization_id.as_bytes(),
                vault_id: *self.scope.vault_id.as_bytes(),
                entry_id: Some(*self.scope.entry_id.as_bytes()),
                grant_or_request_id: self.grant_id.map(Uuid::into_bytes),
                agent_id: None,
                member_id: None,
            },
            resource_revision: self.revision,
            key_version: self.key_version,
            member_key_generation: None,
            binding: EnvelopeBinding::None,
        }
    }

    fn wire_descriptor(&self) -> McpObjectDescriptor {
        McpObjectDescriptor {
            protocol_version: PROTOCOL_VERSION,
            crypto_suite_id: VAULT_XCHACHA_V1.to_owned(),
            purpose: self.kind.name().to_owned(),
            scope: McpObjectScope {
                organization_id: self.scope.organization_id.to_string(),
                vault_id: self.scope.vault_id.to_string(),
                entry_id: Some(self.scope.entry_id.to_string()),
                grant_or_request_id: self.grant_id.map(|id| id.to_string()),
                agent_id: None,
                member_id: None,
            },
            resource_revision: self.revision.to_string(),
            key_version: self.key_version,
            member_key_generation: None,
            binding: EmptyBinding {},
        }
    }

    /// Rules that need more than the document itself.
    fn check_keyed(&self, key: &[u8], document: &Value) -> Result<(), CryptoError> {
        if !matches!(
            self.kind,
            McpObjectKind::Catalog | McpObjectKind::CatalogProposal
        ) {
            return Ok(());
        }
        let references = McpReferences::new(key, &self.scope)?;
        for tool in document["tools"].as_array().into_iter().flatten() {
            if tool["toolDigest"] != references.keyed_digest(tool)? {
                return Err(CryptoError::AuthenticationFailed);
            }
        }
        if document["catalogRef"] == references.catalog_ref(&document["tools"])? {
            Ok(())
        } else {
            Err(CryptoError::AuthenticationFailed)
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpObjectEnvelope {
    pub descriptor: McpObjectDescriptor,
    pub encoded_suite_payload: String,
}

/// The HTTP descriptor. The server writes absent optional fields as null.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpObjectDescriptor {
    pub protocol_version: u16,
    pub crypto_suite_id: String,
    #[serde(deserialize_with = "purpose_name")]
    pub purpose: String,
    pub scope: McpObjectScope,
    pub resource_revision: String,
    pub key_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_key_generation: Option<u32>,
    pub binding: EmptyBinding,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpObjectScope {
    pub organization_id: String,
    pub vault_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_or_request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EmptyBinding {}

/// Clients may map purpose names to the registry numbers, as for every other envelope.
fn purpose_name<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Purpose {
        Name(String),
        Code(u16),
    }
    Ok(match Purpose::deserialize(deserializer)? {
        Purpose::Name(name) => name,
        Purpose::Code(code) => [
            McpObjectKind::TokenState,
            McpObjectKind::Catalog,
            McpObjectKind::ToolPolicy,
            McpObjectKind::CatalogProposal,
            McpObjectKind::GrantScope,
        ]
        .into_iter()
        .find(|kind| kind.purpose() as u16 == code)
        .map_or("", McpObjectKind::name)
        .to_owned(),
    })
}

/// A scope copy has its own writer, [`seal_grant_scope`], which computes the recipient itself.
pub fn seal_object(
    key: &[u8],
    context: &McpObjectContext,
    document: Value,
) -> Result<McpObjectEnvelope, CryptoError> {
    if context.kind == McpObjectKind::GrantScope {
        return Err(CryptoError::InvalidDescriptor);
    }
    seal_object_inner(key, context, document, None)
}

/// The Agent and key a member grants access to.
pub struct GrantScopeRecipient<'a> {
    pub agent_id: Uuid,
    pub agent_access_epoch: u32,
    pub key_version: u32,
    pub public_key: &'a RecipientPublicKey,
}

/// The members' copy of a member's new decision, at package revision 1 (`{ kind, tools? }`). The
/// fingerprint comes from the public key, never from the caller; `expires_at` is an instant or
/// `None`. Every later copy comes from the package producer, which takes the recipient from the
/// copy before it.
pub fn seal_grant_scope(
    vault_key: &[u8],
    context: &McpObjectContext,
    scope: &Value,
    recipient: &GrantScopeRecipient<'_>,
    expires_at: Option<&str>,
    state_key_version: u32,
) -> Result<McpObjectEnvelope, CryptoError> {
    if context.revision != 1 {
        return Err(CryptoError::InvalidDescriptor);
    }
    seal_next_grant_scope(
        vault_key,
        context,
        scope,
        recipient,
        expires_at,
        state_key_version,
    )
}

pub(crate) fn seal_next_grant_scope(
    vault_key: &[u8],
    context: &McpObjectContext,
    scope: &Value,
    recipient: &GrantScopeRecipient<'_>,
    expires_at: Option<&str>,
    state_key_version: u32,
) -> Result<McpObjectEnvelope, CryptoError> {
    if context.kind != McpObjectKind::GrantScope {
        return Err(CryptoError::InvalidDescriptor);
    }
    let fingerprint = recipient
        .public_key
        .fingerprint(RecipientKeyKind::AgentEncryption);
    let mut document = json!({
        "schema": "palladin.mcp-grant-scope.v1",
        "kind": scope["kind"],
        "recipient": {
            "agentId": recipient.agent_id.to_string(),
            "agentAccessEpoch": recipient.agent_access_epoch,
            "agentKeyVersion": recipient.key_version,
            "agentKeyFingerprint": to_base64_url(&fingerprint),
        },
        "expiresAt": expires_at,
        "stateKeyVersion": state_key_version,
    });
    if let Some(tools) = scope.get("tools") {
        document["tools"] = tools.clone();
    }
    seal_object_inner(vault_key, context, document, None)
}

/// Opens a scope copy. `state_key_version` is the `stateKey.version` of the opened MemberSecret;
/// a copy of another version is refused, also a newer one.
pub fn open_grant_scope(
    vault_key: &[u8],
    expected: &McpObjectContext,
    envelope: &McpObjectEnvelope,
    state_key_version: u32,
) -> Result<McpDocument, CryptoError> {
    if expected.kind != McpObjectKind::GrantScope {
        return Err(CryptoError::InvalidDescriptor);
    }
    let document = open_envelope(vault_key, expected, envelope)?;
    if document.as_value()["stateKeyVersion"] == state_key_version {
        Ok(document)
    } else {
        Err(CryptoError::InvalidDescriptor)
    }
}

/// [`seal_object`] with an explicit nonce, only to reproduce shared vectors.
#[cfg(feature = "test-vectors")]
pub fn seal_object_with_nonce(
    key: &[u8],
    context: &McpObjectContext,
    document: Value,
    nonce: &[u8; 24],
) -> Result<McpObjectEnvelope, CryptoError> {
    seal_object_inner(key, context, document, Some(Fixed(nonce)))
}

fn seal_object_inner(
    key: &[u8],
    context: &McpObjectContext,
    document: Value,
    nonce: Option<Fixed<'_, 24>>,
) -> Result<McpObjectEnvelope, CryptoError> {
    let document = McpDocument::new(document, |value| context.kind.check(value))?;
    context.check_keyed(key, document.as_value())?;
    let plaintext = document.canonical_bytes()?;
    if plaintext.len() > context.kind.maximum_plaintext_bytes() {
        return Err(CryptoError::InvalidLength);
    }
    let descriptor = context.descriptor();
    let aad = descriptor.canonical_aad()?;
    let payload_key = XChaChaVaultSuite::derive_key(key, &descriptor)?;
    let payload = seal_payload(&payload_key, &plaintext, &aad, nonce)?;
    Ok(McpObjectEnvelope {
        descriptor: context.wire_descriptor(),
        encoded_suite_payload: to_base64_url(payload.as_bytes()),
    })
}

pub(crate) fn seal_payload(
    key: &secrecy::SecretBox<[u8; 32]>,
    plaintext: &[u8],
    aad: &[u8],
    nonce: Option<Fixed<'_, 24>>,
) -> Result<EncodedSuitePayload, CryptoError> {
    match nonce {
        None => XChaChaVaultSuite::seal(key, plaintext, aad),
        #[cfg(feature = "test-vectors")]
        Some(Fixed(nonce)) => XChaChaVaultSuite::seal_with_nonce(key, plaintext, aad, *nonce),
        #[cfg(not(feature = "test-vectors"))]
        Some(fixed) => fixed.never(),
    }
}

/// Opens any object except a token state, which also needs its issuer ([`open_token_state`]).
pub fn open_object(
    key: &[u8],
    expected: &McpObjectContext,
    envelope: &McpObjectEnvelope,
) -> Result<McpDocument, CryptoError> {
    if matches!(
        expected.kind,
        McpObjectKind::TokenState | McpObjectKind::GrantScope
    ) {
        return Err(CryptoError::InvalidDescriptor);
    }
    open_envelope(key, expected, envelope)
}

fn open_envelope(
    key: &[u8],
    expected: &McpObjectContext,
    envelope: &McpObjectEnvelope,
) -> Result<McpDocument, CryptoError> {
    if envelope.descriptor != expected.wire_descriptor() {
        return Err(CryptoError::InvalidDescriptor);
    }
    let descriptor = expected.descriptor();
    let aad = descriptor.canonical_aad()?;
    let payload = from_base64_url(
        &envelope.encoded_suite_payload,
        Some(MAX_SUITE_PAYLOAD_BYTES),
    )
    .map_err(|_| CryptoError::InvalidEncoding)?;
    let payload_key = XChaChaVaultSuite::derive_key(key, &descriptor)?;
    let plaintext = XChaChaVaultSuite::open(
        &payload_key,
        &EncodedSuitePayload::from_bytes(payload)?,
        &aad,
    )?;
    let plaintext = secrecy::ExposeSecret::expose_secret(&plaintext);
    if plaintext.len() > expected.kind.maximum_plaintext_bytes() {
        return Err(CryptoError::InvalidLength);
    }
    let document = McpDocument::parse(plaintext, |value| expected.kind.check(value))?;
    expected.check_keyed(key, document.as_value())?;
    Ok(document)
}

/// What the member approved, from the opened tool policy: `approvedCatalogRef` and
/// `approvedToolsDigest`.
#[derive(Clone, Copy, Debug)]
pub struct ApprovedCatalog<'a> {
    pub catalog_ref: &'a str,
    pub tools_digest: &'a str,
}

/// Opens the catalog of a server in approval mode. `catalogRef` alone would miss a forged
/// shortened text, which no digest of the definition can cover.
pub fn open_approved_catalog(
    key: &[u8],
    expected: &McpObjectContext,
    envelope: &McpObjectEnvelope,
    approved: ApprovedCatalog<'_>,
) -> Result<McpDocument, CryptoError> {
    if expected.kind != McpObjectKind::Catalog {
        return Err(CryptoError::InvalidDescriptor);
    }
    let document = open_envelope(key, expected, envelope)?;
    let catalog = document.as_value();
    if catalog["catalogRef"] == approved.catalog_ref
        && approved_tools_digest(&catalog["tools"])? == approved.tools_digest
    {
        Ok(document)
    } else {
        Err(CryptoError::AuthenticationFailed)
    }
}

/// Whether `next` may follow `previous` as a revision of the same MCP Entry: all three keys stay,
/// or one state key rotation moves `stateKey` to exactly the next version with a new value and a
/// new `policyKey`, while `catalogKey` stays. Both are encoded MemberSecrets the caller opened.
pub fn check_member_secret_successor(previous: &[u8], next: &[u8]) -> Result<(), CryptoError> {
    let parse = |bytes| {
        crate::vault_plaintext::parse_member_secret(bytes)
            .ok()
            .filter(|secret| secret.as_value()["entryType"] == "mcp")
            .ok_or(CryptoError::InvalidProfile)
    };
    let (previous, next) = (parse(previous)?, parse(next)?);
    let (before, after) = (&previous.as_value()["content"], &next.as_value()["content"]);
    let same = |key: &str| before[key] == after[key];
    if same("stateKey") && same("policyKey") && same("catalogKey") {
        return Ok(());
    }
    let version = |content: &Value| content["stateKey"]["version"].as_u64();
    // Both new keys are fresh: neither equals the other nor any key of the previous revision.
    let old = [
        &before["stateKey"]["value"],
        &before["policyKey"]["value"],
        &before["catalogKey"]["value"],
    ];
    let (state, policy) = (&after["stateKey"]["value"], &after["policyKey"]["value"]);
    let rotation = same("catalogKey")
        && version(before).and_then(|value| value.checked_add(1)) == version(after)
        && state != policy
        && !old.contains(&state)
        && !old.contains(&policy);
    if rotation {
        Ok(())
    } else {
        Err(CryptoError::McpKeysChanged)
    }
}

/// The origin of a server URL as a token state names it: `https://host[:port]`, lowercase ASCII
/// host, no default port, no slash. The only way to derive the value.
pub fn server_origin(url: &str) -> Result<String, CryptoError> {
    schema::server_origin(url).ok_or(CryptoError::InvalidProfile)
}

/// Where the tokens must come from and go to, from the opened MemberSecret or package and never
/// from the state itself: `auth.issuer` and [`server_origin`] of `server.url`.
#[derive(Clone, Copy, Debug)]
pub struct ExpectedTokenState<'a> {
    pub issuer: &'a str,
    pub server_origin: &'a str,
}

/// Opens a token state and rejects one of another authorization server or another MCP server. The
/// state key survives a change of the server URL, so without the second check the Palladin server
/// could pair an old signed package with the current tokens and send them to the old host.
pub fn open_token_state(
    key: &[u8],
    expected: &McpObjectContext,
    envelope: &McpObjectEnvelope,
    source: ExpectedTokenState<'_>,
) -> Result<McpDocument, CryptoError> {
    if expected.kind != McpObjectKind::TokenState {
        return Err(CryptoError::InvalidDescriptor);
    }
    let document = open_envelope(key, expected, envelope)?;
    let state = document.as_value();
    if state["issuer"] == source.issuer && state["serverOrigin"] == source.server_origin {
        Ok(document)
    } else {
        Err(CryptoError::InvalidProfile)
    }
}

/// Keyed references of one MCP Entry: catalogs of popular services are public, so a plain hash
/// would tell the server which service and tool it is.
pub struct McpReferences(Zeroizing<Vec<u8>>);

impl McpReferences {
    pub fn new(catalog_key: &[u8], scope: &McpEntryScope) -> Result<Self, CryptoError> {
        if catalog_key.len() != 32 {
            return Err(CryptoError::InvalidLength);
        }
        let info = [
            REFERENCE_KEY_DOMAIN,
            scope.organization_id.as_bytes(),
            scope.vault_id.as_bytes(),
            scope.entry_id.as_bytes(),
        ]
        .concat();
        kdf::hkdf_sha256(catalog_key, &[], &info, 32)
            .map(Self)
            .map_err(|_| CryptoError::InvalidLength)
    }

    fn mac(&self, domain: &[u8], message: &[u8]) -> Result<[u8; 32], CryptoError> {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(&self.0).map_err(|_| CryptoError::InvalidLength)?;
        mac.update(domain);
        mac.update(message);
        Ok(mac.finalize().into_bytes().into())
    }

    pub fn tool_ref(&self, name: &str) -> Result<String, CryptoError> {
        self.mac(TOOL_REF_DOMAIN, name.as_bytes())
            .map(|mac| to_base64_url(&mac[..TOOL_REF_BYTES]))
    }

    /// `tool` is one that [`reduce_catalog`] returned or an opened submission holds. The digest
    /// is that of the full definition, however much of it the tool still carries.
    pub fn tool_digest(&self, tool: &Value) -> Result<String, CryptoError> {
        schema::submission_tool(tool).map_err(|_| CryptoError::InvalidProfile)?;
        self.keyed_digest(tool)
    }

    fn keyed_digest(&self, tool: &Value) -> Result<String, CryptoError> {
        self.mac(TOOL_DIGEST_DOMAIN, &definition_digest(tool)?)
            .map(|mac| to_base64_url(&mac))
    }

    /// `tools` are catalog tools or `{ name, toolDigest }` pairs, ascending by name.
    pub fn catalog_ref(&self, tools: &Value) -> Result<String, CryptoError> {
        let tools = tools.as_array().ok_or(CryptoError::InvalidProfile)?;
        let names = tools.iter().map(|tool| tool["name"].as_str());
        if names.clone().any(|name| name.is_none())
            || !names.is_sorted_by(|left, right| left < right)
        {
            return Err(CryptoError::InvalidProfile);
        }
        let pairs = tools
            .iter()
            .map(|tool| match tool["toolDigest"].as_str() {
                Some(digest) => Ok(json!({ "name": tool["name"], "toolDigest": digest })),
                None => Err(CryptoError::InvalidProfile),
            })
            .collect::<Result<Vec<_>, _>>()?;
        self.mac(CATALOG_REF_DOMAIN, &canonical(&Value::Array(pairs))?)
            .map(|mac| to_base64_url(&mac))
    }
}

/// The digest of one member of a definition, numbered from 1 in the contract's order.
pub(crate) fn field_digest(field: &str, value: &Value) -> Result<[u8; 32], CryptoError> {
    encoded_field_digest(field, &canonical(value)?)
}

fn encoded_field_digest(field: &str, canonical: &[u8]) -> Result<[u8; 32], CryptoError> {
    let number = schema::DEFINITION_FIELDS
        .iter()
        .zip(1_u8..)
        .find_map(|(name, number)| (*name == field).then_some(number))
        .ok_or(CryptoError::InvalidProfile)?;
    Ok(hash::sha256(
        &[DEFINITION_FIELD_DOMAIN, &[number], canonical].concat(),
    ))
}

/// The digest of the full definition of a stored tool: `reduced` supplies the digest of every
/// field the tool no longer holds in full. It is not keyed and never leaves the client.
fn definition_digest(tool: &Value) -> Result<[u8; 32], CryptoError> {
    let mut message = DEFINITION_DOMAIN.to_vec();
    for field in schema::DEFINITION_FIELDS {
        match tool["reduced"][field].as_str() {
            Some(digest) => message.extend_from_slice(&decode_key(digest)?),
            None => message.extend_from_slice(&field_digest(field, &tool[field])?),
        }
    }
    Ok(hash::sha256(&message))
}

/// `approvedToolsDigest` of the tool policy: every byte of the catalog tools a member approved,
/// except when each one changed.
pub fn approved_tools_digest(tools: &Value) -> Result<String, CryptoError> {
    schema::catalog_tools(tools).map_err(|_| CryptoError::InvalidProfile)?;
    let mut tools = tools.clone();
    for tool in tools.as_array_mut().into_iter().flatten() {
        if let Some(tool) = tool.as_object_mut() {
            tool.remove("change");
        }
    }
    let canonical = canonical(&tools)?;
    Ok(to_base64_url(&hash::sha256(
        &[APPROVED_TOOLS_DOMAIN, &canonical].concat(),
    )))
}

/// Whether a stored tool (of a catalog or a submission) differs from the listed one, or showed a
/// shortened text the reduction never makes from the current one. The second case keeps
/// `toolDigest`, so comparing digests alone would never report the lie. A true but shorter start
/// is a lie too: it can hide the rest of a sentence.
pub fn tool_changed(stored: &Value, listed: &Value) -> Result<bool, CryptoError> {
    schema::submission_tool(stored)
        .or_else(|_| schema::catalog_tool(stored))
        .and_then(|_| schema::listed_tool(listed))
        .map_err(|_| CryptoError::InvalidProfile)?;
    let false_text = |field: &str, limits: &[usize]| {
        !stored["reduced"][field].is_null()
            && !limits
                .iter()
                .any(|limit| shorten(&listed[field], *limit).as_ref() == Some(&stored[field]))
    };
    Ok(false_text("title", &[schema::MAX_TITLE_BYTES])
        || false_text("description", &DESCRIPTION_LIMITS)
        || definition_digest(stored)? != definition_digest(listed)?)
}

/// The text with a final `…` inside `maximum` bytes, or `None` when it already fits.
fn shorten(text: &Value, maximum: usize) -> Option<Value> {
    let text = text.as_str().filter(|text| text.len() > maximum)?;
    let end = text.floor_char_boundary(maximum - schema::ELLIPSIS.len_utf8());
    Some(json!(format!("{}{}", &text[..end], schema::ELLIPSIS)))
}

/// The one size reduction of every catalog, proposal and submission, so all clients derive the
/// same references from the same server. `listed` is the result of
/// [`crate::mcp_tool_list::list_tools`]. Returns the `tools` array of a submission, ascending by
/// name, in at most `max_bytes` of canonical JSON.
pub fn reduce_catalog(listed: &Value, max_bytes: usize) -> Result<Value, CryptoError> {
    let [full, medium, short] = DESCRIPTION_LIMITS;
    let steps = [
        (full, false, false),
        (full, true, false),
        (full, true, true),
        (medium, true, true),
        (short, true, true),
    ];
    let mut tools = schema::listed_tools(listed)
        .map_err(|_| CryptoError::InvalidProfile)?
        .iter()
        .map(MeasuredTool::new)
        .collect::<Result<Vec<_>, _>>()?;
    tools.sort_by_key(|tool| tool.full["name"].as_str());

    for (description_bytes, drop_output, drop_input) in steps {
        // A schema is encoded once, however many steps run: an MCP server chooses its size.
        let schema_bytes: usize = tools
            .iter()
            .flat_map(|tool| [(&tool.input, drop_input), (&tool.output, drop_output)])
            .filter_map(|(schema, drop)| {
                schema
                    .as_ref()
                    .filter(|schema| !drop && schema.within_depth)
            })
            .map(|schema| schema.bytes)
            .sum();
        if schema_bytes > max_bytes {
            continue;
        }
        let reduced = tools
            .iter()
            .map(|tool| tool.reduce(description_bytes, drop_output, drop_input))
            .collect::<Result<Vec<_>, _>>()?;
        let reduced = Value::Array(reduced);
        if canonical(&reduced)?.len() <= max_bytes {
            schema::submission_tools(&reduced).map_err(|_| CryptoError::InvalidProfile)?;
            return Ok(reduced);
        }
    }
    Err(CryptoError::McpCatalogTooLarge)
}

struct MeasuredSchema {
    bytes: usize,
    digest: String,
    within_depth: bool,
}

impl MeasuredSchema {
    fn new(field: &str, value: &Value) -> Result<Option<Self>, CryptoError> {
        if value.is_null() {
            return Ok(None);
        }
        let canonical = canonical(value)?;
        Ok(Some(Self {
            bytes: canonical.len(),
            digest: to_base64_url(&encoded_field_digest(field, &canonical)?),
            within_depth: schema::within_depth(value, schema::MAX_DEPTH),
        }))
    }
}

struct MeasuredTool<'a> {
    full: &'a Value,
    input: Option<MeasuredSchema>,
    output: Option<MeasuredSchema>,
}

impl<'a> MeasuredTool<'a> {
    fn new(full: &'a Value) -> Result<Self, CryptoError> {
        Ok(Self {
            full,
            input: MeasuredSchema::new("inputSchema", &full["inputSchema"])?,
            output: MeasuredSchema::new("outputSchema", &full["outputSchema"])?,
        })
    }

    fn reduce(
        &self,
        description_bytes: usize,
        drop_output: bool,
        drop_input: bool,
    ) -> Result<Value, CryptoError> {
        let mut tool =
            json!({ "name": self.full["name"], "annotations": self.full["annotations"] });
        let mut digests = Map::new();
        for (field, limit) in [
            ("title", schema::MAX_TITLE_BYTES),
            ("description", description_bytes),
        ] {
            let text = &self.full[field];
            tool[field] = match shorten(text, limit) {
                Some(shortened) => {
                    let digest = to_base64_url(&field_digest(field, text)?);
                    digests.insert(field.to_owned(), json!(digest));
                    shortened
                }
                None => text.clone(),
            };
        }
        for (field, schema, drop) in [
            ("inputSchema", &self.input, drop_input),
            ("outputSchema", &self.output, drop_output),
        ] {
            tool[field] = match schema {
                Some(schema) if drop || !schema.within_depth => {
                    digests.insert(field.to_owned(), json!(schema.digest));
                    Value::Null
                }
                _ => self.full[field].clone(),
            };
        }
        tool["reduced"] = if digests.is_empty() {
            Value::Null
        } else {
            Value::Object(digests)
        };
        Ok(tool)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum McpToolAccess {
    Read,
    Write,
    Destructive,
    Unknown,
}

impl McpToolAccess {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Destructive => "destructive",
            Self::Unknown => "unknown",
        }
    }

    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        [Self::Read, Self::Write, Self::Destructive, Self::Unknown]
            .into_iter()
            .find(|access| access.name() == name)
    }
}

/// The member's classification first, then the server's hints. A tool that says it is not read
/// only and omits `destructiveHint` is destructive: the MCP schema defaults that hint to true.
///
/// Annotations that are not an object or null, and `Unknown` as a member's classification, are
/// errors: `readWrite` covers unknown tools, so neither may turn into that class.
pub fn tool_access(
    annotations: &Value,
    classification: Option<McpToolAccess>,
) -> Result<McpToolAccess, CryptoError> {
    if !(annotations.is_null() || annotations.is_object())
        || classification == Some(McpToolAccess::Unknown)
    {
        return Err(CryptoError::InvalidProfile);
    }
    let hint = |name: &str| annotations.get(name).and_then(Value::as_bool);
    Ok(
        classification.unwrap_or(match (hint("readOnlyHint"), hint("destructiveHint")) {
            (Some(true), _) => McpToolAccess::Read,
            (_, Some(true)) | (Some(false), None) => McpToolAccess::Destructive,
            (_, Some(false)) => McpToolAccess::Write,
            (None, None) => McpToolAccess::Unknown,
        }),
    )
}

/// Whether a grant scope `{ kind, tools? }` covers a tool. A malformed scope covers nothing.
#[must_use]
pub fn scope_includes(scope: &Value, tool: &str, access: McpToolAccess) -> bool {
    use McpToolAccess::{Read, Unknown, Write};
    match scope["kind"].as_str() {
        Some("all") => true,
        Some("readOnly") => access == Read,
        Some("readWrite") => matches!(access, Read | Write | Unknown),
        Some("selected") => scope["tools"]
            .as_array()
            .is_some_and(|tools| tools.iter().any(|name| name == tool)),
        _ => false,
    }
}

/// Fresh, independent `stateKey`, `catalogKey` and `policyKey` values for the content of a new
/// MCP Entry.
pub fn generate_keys() -> Result<McpDocument, CryptoError> {
    let key = || rng::array::<32>().map_err(|_| CryptoError::RandomGenerationFailed);
    let (state, catalog, policy) = (key()?, key()?, key()?);
    Ok(McpDocument(json!({
        "stateKey": { "version": 1, "value": to_base64_url(state.as_slice()) },
        "catalogKey": { "value": to_base64_url(catalog.as_slice()) },
        "policyKey": { "value": to_base64_url(policy.as_slice()) },
    })))
}

/// The 32 bytes of a key value of an opened MemberSecret, for a [`crate::key_handle::SecretKey`].
pub fn decode_key(value: &str) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let bytes =
        Zeroizing::new(from_base64_url(value, Some(32)).map_err(|_| CryptoError::InvalidEncoding)?);
    if bytes.len() == 32 {
        Ok(bytes)
    } else {
        Err(CryptoError::InvalidLength)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plaintext_that_is_not_canonical_or_is_nested_too_deeply_fails() {
        let parse = |text: &str| McpDocument::parse(text.as_bytes(), |_| Ok(())).map(|_| ());
        assert_eq!(parse(r#"{"a":1,"b":[0.1,1e+21]}"#), Ok(()));
        let nested = format!("{}{}", "[".repeat(500_000), "]".repeat(500_000));
        for invalid in [
            r#"{"a":1,"a":1}"#,
            r#"{"b":1,"a":1}"#,
            r#"{"a": 1}"#,
            r#"{"a":1.0}"#,
            r#"{"a":"\ud800"}"#,
            &nested,
        ] {
            assert_eq!(parse(invalid), Err(CryptoError::InvalidEncoding));
        }
    }

    /// The text check refuses exactly what `serde_json` refuses, plus repeated keys, so a refused
    /// plaintext is never partly parsed. Mutations of real documents probe each JSON form.
    #[test]
    fn text_check_refuses_what_the_parser_refuses_before_parsing() {
        let parses = |text: &[u8]| serde_json::from_slice::<Value>(text).is_ok();
        let repeats_key = |text: &[u8]| {
            std::str::from_utf8(text).is_ok_and(|text| {
                matches!(
                    crate::vault_plaintext::js::reject_duplicate_keys(text),
                    Err(PlaintextError::DuplicateProperty(_))
                )
            })
        };
        let nested = |depth: usize| format!("{}{}", "[".repeat(depth), "]".repeat(depth));
        let mut corpus: Vec<Vec<u8>> = [
            r#"{"a":"\ud83d\ude00","b":[1,-0,0.5e-400,1E+2,"\u0000\/"]}"#,
            r#"{"a":1,"\u0061":2}"#,
            r#"{"a":"\ud800"}"#,
            r#"{"a":"\udc00\ud800"}"#,
            r#"{"a":"\udc00"}"#,
            r#"{"a":"\ud800\u0041"}"#,
            r#"[1e400]"#,
            r#"[-1e309]"#,
            "[\"\t\"]",
            "[\"\u{7f}\"]",
            "\u{feff}[]",
            "[]\u{a0}",
            r#"[01]"#,
            r#"[1.]"#,
            r#"[.5]"#,
            r#"[1e]"#,
            r#"[+1]"#,
            r#"[tru]"#,
            r#"{"a" 1}"#,
            r#"{"a":1,}"#,
            r#"[1,]"#,
            r#"{,}"#,
            r#""\x""#,
            r#"[] []"#,
        ]
        .iter()
        .map(|text| text.as_bytes().to_vec())
        .collect();
        corpus.push(nested(127).into_bytes());
        corpus.push(nested(128).into_bytes());
        corpus.push(vec![b'"', 0xff, b'"']);
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../../vectors/protocol/mcp-access/v1/fixture.json"
        ))
        .unwrap();
        let documents: Vec<Vec<u8>> = fixture["objects"]["positive"]
            .as_array()
            .unwrap()
            .iter()
            .map(|vector| serde_json::to_vec(&vector["document"]).unwrap())
            .collect();
        let alphabet = b"{}[]\",:\\u0123456789abcdefABCDEF-+.eEtrufalsn \t\n\r\x00\x1f\x7f\xff";
        let mut seed = 0x9E37_79B9_7F4A_7C15_u64;
        let mut random = |bound: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            usize::try_from(seed % bound as u64).unwrap()
        };
        for _ in 0..40_000 {
            let mut text = documents[random(documents.len())].clone();
            for _ in 0..1 + random(3) {
                let at = random(text.len());
                match random(3) {
                    0 => text[at] = alphabet[random(alphabet.len())],
                    1 => text.insert(at, alphabet[random(alphabet.len())]),
                    _ => {
                        text.remove(at);
                    }
                }
            }
            corpus.push(text);
        }
        for text in &corpus {
            let checked = json_text::check(text).is_ok();
            assert_eq!(
                checked,
                parses(text) && !repeats_key(text),
                "{}",
                String::from_utf8_lossy(text)
            );
        }
    }
}
