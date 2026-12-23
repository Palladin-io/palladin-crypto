/**
 * @palladin/crypto — candidate shared package for Palladin's client-side
 * zero-knowledge crypto. Consumer cutover and Protocol 2 integration are
 * pending; this package is not yet the production single source.
 *
 * Every operation runs in the Rust core; keys stay inside it as {@link SecretKeyHandle}
 * objects.
 *
 * SECURITY: this package defines the wire crypto contract (KDF parameters,
 * secretbox/sealed-box formats) shared with the mobile and MCP-agent clients.
 * Never change the behaviour of an existing operation without a migration.
 */

// --- Byte helpers ---
export { randomBytes, wipe } from './sodium'

// --- Key derivation (Argon2id) ---
export {
  ARGON2_PARAMS,
  MASTER_KEY_SALT_BYTES,
  RECOVERY_KEY_SALT_BYTES,
  AUTH_SALT_BYTES,
  deriveRecoveryKeyHandle,
} from './argon2'

// --- Identity password KDF v1 (Argon2id account root + HKDF domains) ---
export {
  IDENTITY_SECURITY_VERSION,
  IDENTITY_KDF_PROFILE_ID,
  IDENTITY_KDF_SALT_BYTES,
  IDENTITY_MAXIMUM_PASSWORD_UTF8_BYTES,
  IDENTITY_KDF_PROFILE,
  assertIdentityKdfProfile,
  deriveIdentityV1Keys,
} from './identity-kdf'
export type { IdentityKdfMetadata, IdentityKeys } from './identity-kdf'

// --- Identity Account Secret KDF v2, Secret Key and Emergency Kit encodings ---
export {
  IDENTITY_ACCOUNT_SECRET_PROFILE,
  ACCOUNT_SECRET_BYTES,
  SecretKeyError,
  assertIdentityAccountSecretProfile,
  identityKdfProfileVersion,
  generateAccountSecret,
  deriveIdentityV2Keys,
  formatSecretKey,
  parseSecretKey,
  encodeEmergencyKitQr,
  parseEmergencyKitQr,
} from './identity-account-secret'
export type { SecretKeyErrorCode } from './identity-account-secret'

// --- Secret Key transfer between devices (device pairing v2) ---
export {
  DEVICE_PAIRING_PROTOCOL_VERSION,
  DEVICE_PAIRING_SESSION_LIFETIME_SECONDS,
  PairingError,
  generatePairingKeyPair,
  encodePairingQr,
  parsePairingQr,
  pairingRecipientKeyDigest,
  encodePairingOffer,
  computePairingSas,
  sealAccountSecretForPairing,
  openPairingEnvelope,
  createPairingRecipientSession,
} from './device-pairing'
export type {
  PairingErrorCode,
  PairingKeyPair,
  PairingQr,
  PairingSession,
  PairingEnvelope,
  PairingRecipientSession,
  SealPairingInput,
} from './device-pairing'

// --- Passwordless QR sign-in (qr-sign-in v1) ---
export {
  QR_SIGN_IN_PROTOCOL_VERSION,
  QR_SIGN_IN_QR_PREFIX,
  QR_SIGN_IN_ENVELOPE_SUITE_ID,
  QR_SIGN_IN_SESSION_LIFETIME_SECONDS,
  QrSignInError,
  generateQrSignInKeyPair,
  qrSignInRecipientKeyDigest,
  encodeQrSignInQr,
  parseQrSignInQr,
  encodeQrSignInOffer,
  computeQrSignInSas,
  sealQrSignInEnvelope,
  parseQrSignInApprovedClaim,
  openQrSignInMaterialHandle,
  createQrSignInBrowserSession,
} from './qr-sign-in'
export type {
  QrSignInErrorCode,
  QrSignInKeyPair,
  QrSignInRequest,
  QrSignInQr,
  QrSignInSession,
  QrSignInEnvelope,
  QrSignInApprovedClaim,
  QrSignInMaterial,
  QrSignInAccountMemberKey,
  QrSignInBrowserSession,
  SealQrSignInInput,
} from './qr-sign-in'

// --- Browser device wrapper for the Account Secret (web panel and extension) ---
export {
  DeviceWrapperError,
  canInstallSharedAccountSecret,
  declineSharedAccountSecret,
  installSharedAccountSecret,
  storeAccountSecretOnDevice,
  loadAccountSecretFromDevice,
  deleteAccountSecretFromDevice,
} from './browser-device-wrapper'

// --- Algorithm-neutral key wrapper (key-wrapper v1 suite registry) ---
export {
  KEY_WRAPPER_PROTOCOL_VERSION,
  KEY_WRAPPER_SUITE,
  KEY_WRAPPER_PURPOSE,
  RECIPIENT_KEY_KIND,
  KEY_WRAPPER_ERROR_CODES,
  KeyWrapperError,
} from './key-wrapper/registry'
export type {
  KeyWrapperSuiteId,
  KeyWrapperPurpose,
  KeyWrapperErrorCode,
  RecipientKeyKind,
} from './key-wrapper/registry'
export {
  sealKey,
  openKeyHandle,
  generateRecipientKeyPairHandle,
  encodeKeyWrapperContext,
  computeRecipientFingerprint,
  deriveRecipientPublicKey,
  sealingSuiteForRecipientKey,
} from './key-wrapper/key-wrapper'
export { fromWireKeyWrapperDescriptor, toWireKeyWrapperDescriptor } from './key-wrapper/wire'
export type { WireKeyWrapperDescriptor, WireKeyWrapperPurpose, WireRecipientKeyKind } from './key-wrapper/wire'
export type { KeyWrapperDescriptor, KeyWrapperRecipient, WrappedKeyKind } from './key-wrapper/key-wrapper'

// --- Signature suites (signature-suite v1 registry; the Agent signs encrypted reasons with the hybrid suite) ---
export {
  SIGNATURE_SUITE,
  SIGNATURE_SUITE_ERROR_CODES,
  SIGNING_KEY_KIND,
  SignatureSuiteError,
} from './signature-suite/registry'
export type { SignatureSuiteId, SignatureSuiteErrorCode } from './signature-suite/registry'
export {
  signWithSuite,
  verifyWithSuite,
  signingKeyFingerprint,
  generateSigningKeyPairHandle,
  deriveSigningPublicKey,
} from './signature-suite/signature-suite'
export type { SigningKeyPublication, PinnedSigningKey, SignatureEnvelope, SigningKeyPairHandle } from './signature-suite/signature-suite'
export {
  VAULT_SIGNING_KEY_CONTINUITY_CONTEXT,
  deriveApproverHybridSigningKeyHandle,
  pinSigningKey,
  vaultSigningKeyContinuityTranscript,
  verifyVaultObjectWithSuite,
} from './client-signing-keys'

// --- Encoding ---
export { toBase64, fromBase64, toBase64Url, fromBase64Url } from './encoding'

// --- Canonical Vault protocol 2 (frozen PLDNENV2 / PLDNKDF2 contract) ---
export * from './crypto-suite'
export * from './canonical-aad'
export {
  INJECT_PROVIDER_PROTOCOL,
  INJECT_PROVIDER_SESSION_PROTOCOL,
  InjectChannelError,
  createInjectClientSession,
  parseInjectSessionOffer,
} from './inject-provider-channel'
export type {
  CreateInjectClientSessionOptions,
  InjectChannelErrorCode,
  InjectClientSession,
  InjectSecureChannel,
  InjectSecureFrame,
  InjectSessionOffer,
  InjectSessionOpen,
  InjectSessionReady,
} from './inject-provider-channel'
export * from './shared-unlock'
// --- Extension connect (extension-connect v1) ---
export {
  EXTENSION_CONNECT_PROTOCOL,
  EXTENSION_CONNECT_SUITE,
  EXTENSION_CONNECT_LIFETIME_MS,
  ExtensionConnectError,
  parseExtensionConnectMessage,
  sealExtensionConnectMaterial,
  createExtensionConnectRecipient,
  verifyExtensionConnectRedeem,
} from './extension-connect'
export type {
  ExtensionConnectErrorCode,
  ExtensionConnectContext,
  ExtensionConnectEnvelope,
  ExtensionConnectRequest,
  ExtensionConnectIssueResponse,
  ExtensionConnectMessageType,
  ExtensionConnectPanelAuthority,
  SealExtensionConnectMaterialInput,
  ExtensionConnectExpected,
  ExtensionConnectOpened,
  ExtensionConnectRecipient,
} from './extension-connect'
export * from './envelope'
export * from './portable-sha256'
export * from './vault-envelope'
export * from './account-recovery-challenge'
export * from './current-vault-plaintext'
export * from './vault-protocol'
export * from './entry-protocol'
export * from './script-execution'
export * from './browser-session-envelope'
export * from './grant-protocol'
export * from './credential-policy'
export * from './credential-discovery'
export * from './credential-host'
export * from './constant-time'
export { init } from './core/wasm'
export type { CoreSource } from './core/wasm'
export * from './account-private-key'
export * from './vault-v2-envelope'
export * from './recovery-phrase'
export * from './vault-signing-key'
export * from './vault-key-wrapping'
export * from './vault-v2-rotation'
export * from './create-vault-protocol'
export * from './approver-submission'
export * from './vault-keys'
export { SecretKeyHandle, KeyHandleError, exportMasterKeyForDeviceEnvelope, importMasterKeyFromDeviceEnvelope } from './key-handle'
export type { SecretKeyKind } from './key-handle'
export * from './presentation-asset'
export * from './vault-v2-bytes'
export * from './vault-v2-protocol'
export * from './vault-v2-signatures'
export * from './sign-in-method'
export * from './canonical-grant-payload'
export * as currentVaultPlaintext from './current-vault-plaintext'

// --- Entry encryption ---

// --- Protocol 1 Vault key opening (read-only; new wraps use sealKey) ---

// --- Password generator ---
export {
  generatePassword,
  PASSWORD_MIN_LENGTH,
  PASSWORD_MAX_LENGTH,
  PASSWORD_DEFAULT_LENGTH,
} from './password-generator'
export type { PasswordOptions } from './password-generator'

// --- Passphrase generator ---
export {
  generatePassphrase,
  PASSPHRASE_MIN_WORDS,
  PASSPHRASE_MAX_WORDS,
  PASSPHRASE_DEFAULT_WORDS,
  PASSPHRASE_SEPARATORS,
} from './passphrase-generator'
export type { PassphraseOptions, PassphraseSeparator } from './passphrase-generator'

// --- TOTP (RFC 6238) ---
export { base32Decode, formatOtpauthUri, parseOtpauthUri, totpParamsFromSecret, generateTotp } from './totp'
export type { TotpCode } from './totp'

// --- Crypto payload types (structurally match the app's vault types) ---
export {
  ENTRY_TYPE_KEY,
  ENTRY_TYPE_CREDENTIAL,
  ENTRY_TYPE_SCRIPT,
  BLOB_VERSION_V2,
  SCRIPT_INTERPRETERS,
} from './payload-types'
export type {
  EntryType,
  CustomFieldType,
  TotpParams,
  CustomField,
  ScriptInterpreter,
  ScriptRef,
  EntryContent,
  EntryPlaintextV2Common,
  EntryPlaintext,
} from './payload-types'

// --- Browser shared unlock receiver proof (candidate Identity contract) ---
export {
  SHARED_UNLOCK_IDENTITY_PROOF_PROTOCOL,
  createSharedUnlockIdentityProofSigner,
  encodeSharedUnlockIdentityProof,
} from './shared-unlock-identity-proof'
export type {
  SharedUnlockIdentityProofContext,
  SharedUnlockIdentityProofSigner,
  SharedUnlockIdentityProofSignerOptions,
  SharedUnlockProofPurpose,
} from './shared-unlock-identity-proof'
export * from './shared-unlock-key-context'

export {
  PasskeyError,
  createPasskey,
  normalizePasskeyPrivateKey,
  selectPasskeyAlgorithm,
  signPasskeyAssertion,
} from './passkey'
export type {
  CreatePasskeyInput,
  CreatedPasskey,
  PasskeyAlgorithm,
  PasskeyAssertion,
  PasskeyErrorCode,
} from './passkey'
export * from './entry-share'
export * from './entry-share-selection'
export * from './entry-share-link'
export * from './reason-protocol'
export * from './mcp'
export { McpTunnelError, type McpTunnelErrorCode } from './mcp-tunnel/error'
