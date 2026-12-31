#![forbid(unsafe_code)]

pub mod account_kdf;
pub mod account_private_key;
pub mod account_recovery;
pub mod agent_request;
pub mod approver_submission;
pub mod browser_session;
pub mod canonical_aad;
pub mod create_vault;
pub mod device_pairing;
pub mod encoding;
pub mod entry_share;
pub mod entry_usage;
mod envelope;
pub mod extension_connect;
pub mod generators;
mod grant;
pub mod grant_methods;
pub mod grant_producer;
pub mod hibp;
mod hybrid_signing;
mod identity;
pub mod inject_session;
pub mod js_value;
pub mod key_handle;
mod key_wrapper;
pub mod key_wrapper_api;
mod manifest;
pub mod mcp_access;
pub mod mcp_access_producer;
pub mod mcp_call_details;
pub mod mcp_json;
pub mod mcp_objects;
pub mod mcp_tool_list;
pub mod member_search_index;
mod pairing;
pub mod passkey;
pub mod presentation_asset;
pub mod qr_sign_in;
mod reason;
pub mod reason_open;
pub mod recovery_phrase;
mod runtime_totp;
mod script_execution;
pub mod script_execution_producer;
pub mod shared_unlock;
pub mod signature_suite;
pub mod signature_suite_api;
mod submission;
/// An Agent's side of a submission for consumers' tests.
#[cfg(feature = "test-vectors")]
pub use submission::test_vectors as submission_test_vectors;
mod suite;
pub mod totp;
pub mod totp_uri;
/// Unicode NFC as JavaScript's `String.prototype.normalize('NFC')` computes it.
pub mod unicode {
    pub use crate::vault_plaintext::js::{is_nfc, to_nfc};
}
pub mod vault_entry;
pub mod vault_key_wrapping;
pub mod vault_keys;
pub mod vault_object;
pub mod vault_plaintext;
mod vault_signing;
pub mod vault_signing_key;
mod vault_v2;
pub mod vault_v2_protocol;
mod xwing;

pub use envelope::{
    AgentVaultKeyWrapper, AgentVaultKeyWrapperDescriptor, AgentWrappedVaultKey,
    CredentialEnvelopeContext, DecryptedCredential, DecryptedPasskey, EncryptedCredential,
    FullCredentialEnvelopeContext, FullScriptMemberSecretContext, GrantEnvelopeBinding,
    GrantEnvelopeDescriptor, GrantEnvelopeScope, MemberSecretBinding, MemberSecretDescriptor,
    MemberSecretEnvelope, VaultEntryKeyDescriptor, VaultEntryKeyEnvelope, VaultKeyBinding,
    WrappedGrantDek, WrappedGrantDekDescriptor, decrypt_credential, decrypt_credential_at,
    decrypt_full_credential, decrypt_full_credential_at, decrypt_full_passkey_credential_at,
    decrypt_full_script_member_secret, decrypt_passkey_credential_at, is_valid_grant_field_label,
    verify_agent_wrapped_vault_key_producer,
};
pub use grant::{
    DecryptedGrantPayload, ExpectedGrantContext, GrantEnvelopeV2, decrypt_grant_payload,
};
pub use hybrid_signing::{
    AGENT_ED25519_SIGNING_KEY_VERSION, AGENT_HYBRID_SIGNING_KEY_VERSION, AGENT_SIGNING_KEY_KIND,
    AgentSigningAuthority, AgentSigningIdentity, EncryptionKeyBinding, HybridSigningIdentity,
    encryption_key_rotation_statement_v2, signing_key_continuity_statement,
    verify_hybrid_browser_pairing_state, verify_hybrid_profile_binding,
};
pub use identity::{
    Ed25519Identity, X25519Identity, encryption_key_rotation_statement,
    verify_encryption_key_rotation, verify_profile_binding,
};
pub use key_wrapper::{
    AgentEncryptionKeys, EncryptionIdentity, MAX_SELF_SEAL_OVERHEAD_BYTES, RecipientKeyKind,
    RecipientPublicKey, SELF_SEAL_OVERHEAD_BYTES, SealedWrappedKey, WrapperContext, WrapperError,
    WrapperPurpose, WrapperSuite, compute_key_fingerprint, seal_to_self,
};
pub use manifest::{
    AgentIdentityBinding, AgentSigningKeyPins, MemberPairingConfirmation, PairingCandidate,
    PairingRelayStatus, PairingTranscript, PairingVault, PinnedVaultTrust, TrustedVdkSet,
    VaultManifestV2, confirm_pairing, confirm_pairing_from_relay, manifest_signing_key_pin,
    prepare_pairing, vault_manifest_transcript, verify_current_manifest, verify_manifest_update,
    verify_vault_manifest,
};
pub use pairing::{
    BrowserPairingContext, BrowserPairingEnvelope, browser_pairing_agent_key_identifier,
    open_browser_pairing_credential,
};
pub use reason::{
    EncryptedReasonBinding, EncryptedReasonContext, EncryptedReasonDescriptor,
    EncryptedReasonEnvelope, EncryptedReasonScope, ReasonWrapperDescriptor, WrappedReasonDek,
    encrypt_reason, encrypted_reason_signature_transcript, seal_mcp_access_reason,
};
pub use runtime_totp::validate_runtime_totp_source;
pub use script_execution::{
    ExpectedScriptExecutionPackageContext, OpenedScriptExecutionPackage,
    OpenedScriptExecutionReference, ScriptExecutionAuthorization, ScriptExecutionBinding,
    ScriptExecutionEncryptedPackage, ScriptExecutionManifest, ScriptExecutionMetadata,
    ScriptExecutionParameter, ScriptExecutionParameterType, ScriptExecutionParameters,
    ScriptExecutionReference, ScriptExecutionScope, ScriptExecutionTransportScope,
    encode_script_execution_parameters, open_script_execution_package,
    validate_script_execution_parameters,
};
pub use signature_suite::{
    PinnedSigningKey, SIGNATURE_SUITE_ED25519_MLDSA65_V1, SIGNATURE_SUITE_ED25519_V1,
    SIGNING_KEY_KINDS, SignatureSuite, SignatureSuiteError, SigningKeyPublication, sign_with_suite,
    signing_public_key, verify_with_suite,
};
pub use submission::{
    AgentEntrySubmission, OpenedSubmission, OpenedSubmissionV2, OrganizationApproverManifest,
    PinnedApproverTrust, SubmissionAuthority, SubmissionBuildContext, SubmissionContent,
    SubmissionContentV2, SubmissionCustomFieldV2, SubmissionEntryType, SubmissionError,
    SubmissionIdentity, SubmissionKind, SubmissionRecipient, SubmissionTarget,
    approver_reintroduction_candidate, build_agent_submission, build_agent_submission_v2,
    build_agent_submission_v3, build_agent_submission_v4, open_agent_submission,
    open_agent_submission_for_inject, open_agent_submission_v2, open_agent_submission_v4,
    reintroduce_approver_manifest, rewrap_agent_submission, verify_approver_manifest_chain,
    verify_rewrap,
};
pub use suite::{
    CryptoSuiteRegistry, EncodedSuitePayload, EnvelopeBinding, EnvelopeDescriptor, EnvelopePurpose,
    EnvelopeScope, InstantBinding, VAULT_XCHACHA_V1, XChaChaVaultSuite,
    compute_field_set_commitment,
};
pub use vault_signing::{
    ClientSigningKeyError, VAULT_SIGNING_KEY_KIND, VaultSigningKeyChainItem, pin_signing_key,
    vault_signing_key_continuity_transcript, verify_vault_producer_signature,
    walk_vault_signing_key_chain,
};
pub use vault_v2::{
    ALGORITHM_SUITE, AadField, AadProfile, AadValue, EnvelopeHeader, HkdfContext, PROTOCOL_VERSION,
    SecretBytes, SignatureProfile, decode_base64url, decrypt_envelope, derive_projection_key,
    encode_aad, key_fingerprint, open_sealed_box, verify_domain_signature,
};
#[cfg(feature = "test-vectors")]
pub use xwing::xwing_encapsulate_deterministic;
pub use xwing::{
    CIPHERTEXT_BYTES as XWING_CIPHERTEXT_BYTES, PUBLIC_KEY_BYTES as XWING_PUBLIC_KEY_BYTES,
    XWingKeyPair, xwing_encapsulate,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum CryptoError {
    #[error("cryptographic input has an invalid length")]
    InvalidLength,
    #[error("cryptographic input has an invalid encoding")]
    InvalidEncoding,
    #[error("FULL grant binding has an invalid encoding")]
    InvalidFullGrantBindingEncoding,
    #[error("FULL grant wrapped Vault key has an invalid encoding")]
    InvalidFullGrantVaultKeyEncoding,
    #[error("FULL grant Entry key envelope has an invalid encoding")]
    InvalidFullGrantEntryKeyEncoding,
    #[error("FULL grant MemberSecret descriptor has an invalid encoding")]
    InvalidFullGrantMemberSecretDescriptorEncoding,
    #[error("FULL grant MemberSecret ciphertext has an invalid encoding")]
    InvalidFullGrantMemberSecretCiphertextEncoding,
    #[error("FULL grant MemberSecret plaintext has an invalid encoding")]
    InvalidFullGrantMemberSecretPlaintextEncoding,
    #[error("decrypted grant payload has an invalid encoding")]
    InvalidGrantPayloadEncoding,
    #[error("cryptographic authentication failed")]
    AuthenticationFailed,
    #[error("cryptographic random generation failed")]
    RandomGenerationFailed,
    #[error("request signing input is invalid")]
    InvalidSigningInput,
    #[error("cryptographic suite is not supported")]
    UnsupportedSuite,
    #[error("cryptographic envelope descriptor is invalid")]
    InvalidDescriptor,
    #[error("unsupported cryptographic protocol")]
    UnsupportedProtocol,
    #[error("cryptographic input is stale")]
    StaleInput,
    #[error("cryptographic input does not match its declared profile")]
    InvalidProfile,
    /// The recipient's published key uses a read-only suite; its owner must publish a current
    /// key before anything is sealed to it.
    #[error("key-migration-pending")]
    KeyMigrationPending,
    /// The MCP catalog does not fit even after every reduction step.
    #[error("mcp-catalog-too-large")]
    McpCatalogTooLarge,
    /// The OAuth `resource` of an MCP server names another service.
    #[error("mcp-resource-mismatch")]
    McpResourceMismatch,
    /// An opened scope copy names another Agent or key than the package would be sealed to.
    #[error("mcp-recipient-changed")]
    McpRecipientChanged,
    /// An opened scope copy has expired; nothing is sealed from it.
    #[error("mcp-grant-expired")]
    McpGrantExpired,
    /// A new revision of an MCP Entry changes its keys other than by one state key rotation.
    #[error("mcp-keys-changed")]
    McpKeysChanged,
    /// The Vault still signs with a frozen Ed25519 key; a Member client must migrate it before
    /// it can sign a format that has no Ed25519 form.
    #[error("vault-signing-key-migration-required")]
    VaultSigningKeyMigrationRequired,
}

/// Strict Ed25519 verification shared by every protocol: canonical encodings, no small-order
/// points. An undecodable or non-canonical public key is `InvalidEncoding`.
pub(crate) fn ed25519_verify_strict(
    public_key: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> Result<(), CryptoError> {
    palladin_crypto_primitives::ed25519::verify_strict(public_key, message, signature).map_err(
        |error| match error {
            palladin_crypto_primitives::PrimitiveError::InvalidKey => CryptoError::InvalidEncoding,
            _ => CryptoError::AuthenticationFailed,
        },
    )
}

/// Caller-supplied randomness that reproduces a shared vector. Without the `test-vectors`
/// feature the type is uninhabited, so production code cannot pass anything but fresh
/// randomness.
#[cfg(feature = "test-vectors")]
#[derive(Clone, Copy)]
pub(crate) struct Fixed<'a, const N: usize>(pub(crate) &'a [u8; N]);

#[cfg(not(feature = "test-vectors"))]
#[derive(Clone, Copy)]
pub(crate) struct Fixed<'a, const N: usize>(Never, core::marker::PhantomData<&'a [u8; N]>);

#[cfg(not(feature = "test-vectors"))]
#[derive(Clone, Copy)]
pub(crate) enum Never {}

#[cfg(not(feature = "test-vectors"))]
impl<const N: usize> Fixed<'_, N> {
    pub(crate) fn never<T>(self) -> T {
        match self.0 {}
    }
}

/// Production builds cannot reach any API that takes caller-supplied randomness or a nonce:
/// each block below fails to compile without the `test-vectors` feature and compiles with it.
#[cfg_attr(not(feature = "test-vectors"), doc = "```compile_fail")]
#[cfg_attr(feature = "test-vectors", doc = "```no_run")]
#[doc = "let _ = palladin_crypto::qr_sign_in::seal_with_randomness;"]
#[doc = "```"]
///
#[cfg_attr(not(feature = "test-vectors"), doc = "```compile_fail")]
#[cfg_attr(feature = "test-vectors", doc = "```no_run")]
#[doc = "let _ = palladin_crypto::device_pairing::seal_account_secret_with_randomness;"]
#[doc = "```"]
///
#[cfg_attr(not(feature = "test-vectors"), doc = "```compile_fail")]
#[cfg_attr(feature = "test-vectors", doc = "```no_run")]
#[doc = "let _ = palladin_crypto::key_wrapper_api::seal_key_with_randomness;"]
#[doc = "```"]
///
#[cfg_attr(not(feature = "test-vectors"), doc = "```compile_fail")]
#[cfg_attr(feature = "test-vectors", doc = "```no_run")]
#[doc = "let _ = palladin_crypto::key_wrapper_api::suite_seal_with_randomness;"]
#[doc = "```"]
///
#[cfg_attr(not(feature = "test-vectors"), doc = "```compile_fail")]
#[cfg_attr(feature = "test-vectors", doc = "```no_run")]
#[doc = "let _ = palladin_crypto::signature_suite_api::sign_with_suite_with_randomness;"]
#[doc = "```"]
///
#[cfg_attr(not(feature = "test-vectors"), doc = "```compile_fail")]
#[cfg_attr(feature = "test-vectors", doc = "```no_run")]
#[doc = "let _ = palladin_crypto::signature_suite_api::composite_sign_with_randomness;"]
#[doc = "```"]
///
#[cfg_attr(not(feature = "test-vectors"), doc = "```compile_fail")]
#[cfg_attr(feature = "test-vectors", doc = "```no_run")]
#[doc = "let _ = palladin_crypto::xwing_encapsulate_deterministic;"]
#[doc = "```"]
///
#[cfg_attr(not(feature = "test-vectors"), doc = "```compile_fail")]
#[cfg_attr(feature = "test-vectors", doc = "```no_run")]
#[doc = "let _ = palladin_crypto::passkey::create_credential_with_randomness;"]
#[doc = "```"]
///
#[cfg_attr(not(feature = "test-vectors"), doc = "```compile_fail")]
#[cfg_attr(feature = "test-vectors", doc = "```no_run")]
#[doc = "let _ = palladin_crypto::passkey::sign_assertion_with_randomness;"]
#[doc = "```"]
///
#[cfg_attr(not(feature = "test-vectors"), doc = "```compile_fail")]
#[cfg_attr(feature = "test-vectors", doc = "```no_run")]
#[doc = "let _ = palladin_crypto::XWingKeyPair::from_seed_for_vectors;"]
#[doc = "```"]
///
#[cfg_attr(not(feature = "test-vectors"), doc = "```compile_fail")]
#[cfg_attr(feature = "test-vectors", doc = "```no_run")]
#[doc = "let _ = palladin_crypto::WrapperContext::seal_with_randomness;"]
#[doc = "```"]
///
#[cfg_attr(not(feature = "test-vectors"), doc = "```compile_fail")]
#[cfg_attr(feature = "test-vectors", doc = "```no_run")]
#[doc = "let _ = palladin_crypto::XChaChaVaultSuite::seal_with_nonce;"]
#[doc = "```"]
///
#[cfg_attr(not(feature = "test-vectors"), doc = "```compile_fail")]
#[cfg_attr(feature = "test-vectors", doc = "```no_run")]
#[doc = "let _ = palladin_crypto::vault_entry::vault_xchacha_seal_with_nonce;"]
#[doc = "```"]
///
#[cfg_attr(not(feature = "test-vectors"), doc = "```compile_fail")]
#[cfg_attr(feature = "test-vectors", doc = "```no_run")]
#[doc = "let _ = palladin_crypto::vault_entry::seal_vault_envelope_with_nonce;"]
#[doc = "```"]
///
#[cfg_attr(not(feature = "test-vectors"), doc = "```compile_fail")]
#[cfg_attr(feature = "test-vectors", doc = "```no_run")]
#[doc = "let _ = palladin_crypto_primitives::xwing::encapsulate_deterministic;"]
#[doc = "```"]
///
#[cfg_attr(not(feature = "test-vectors"), doc = "```compile_fail")]
#[cfg_attr(feature = "test-vectors", doc = "```no_run")]
#[doc = "let _ = palladin_crypto_primitives::sealed_box::seal_with_ephemeral;"]
#[doc = "```"]
///
#[cfg_attr(not(feature = "test-vectors"), doc = "```compile_fail")]
#[cfg_attr(feature = "test-vectors", doc = "```no_run")]
#[doc = "let _ = palladin_mldsa::SigningKey::sign_with_randomness;"]
#[doc = "```"]
///
#[cfg_attr(not(feature = "test-vectors"), doc = "```compile_fail")]
#[cfg_attr(feature = "test-vectors", doc = "```no_run")]
#[doc = "let _ = palladin_crypto::account_private_key::seal_account_private_key_with_nonce;"]
#[doc = "```"]
///
#[cfg_attr(not(feature = "test-vectors"), doc = "```compile_fail")]
#[cfg_attr(feature = "test-vectors", doc = "```no_run")]
#[doc = "let _ = palladin_crypto::presentation_asset::seal_presentation_asset_with_nonce;"]
#[doc = "```"]
///
#[cfg_attr(not(feature = "test-vectors"), doc = "```compile_fail")]
#[cfg_attr(feature = "test-vectors", doc = "```no_run")]
#[doc = "let _ = palladin_crypto::shared_unlock::seal_with_nonce;"]
#[doc = "```"]
///
#[cfg_attr(not(feature = "test-vectors"), doc = "```compile_fail")]
#[cfg_attr(feature = "test-vectors", doc = "```no_run")]
#[doc = "let _ = palladin_crypto::vault_v2_protocol::encrypt_vault_envelope_with_nonce;"]
#[doc = "```"]
///
#[cfg_attr(not(feature = "test-vectors"), doc = "```compile_fail")]
#[cfg_attr(feature = "test-vectors", doc = "```no_run")]
#[doc = "let _ = palladin_crypto::mcp_objects::seal_object_with_nonce;"]
#[doc = "```"]
///
#[cfg_attr(not(feature = "test-vectors"), doc = "```compile_fail")]
#[cfg_attr(feature = "test-vectors", doc = "```no_run")]
#[doc = "let _ = palladin_crypto::mcp_access_producer::seal_package_with_randomness;"]
#[doc = "```"]
#[doc(hidden)]
pub mod test_vectors_gate {}
