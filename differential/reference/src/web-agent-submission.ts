// Frozen copy of palladin-react-web-panel src/shared/crypto/agent-submission.ts (4e180766), the web
// implementation the core's approver_submission module replaces. Imports are adapted and the
// Entry-draft helpers after buildApproverKeySetChange (not cryptography) are omitted.
import { SUBMISSION_PAYLOAD_V2_SCHEMA, submissionPayloadV2, type SubmissionCustomField } from './web-agent-submission-v2'
import {
  deriveApproverHybridSigningKey, deriveRecipientPublicKey, deriveSigningPublicKey, encodeKeyWrapperContext,
  generateRecipientKeyPair, KeyWrapperError, openKey, pinSigningKey, SIGNATURE_SUITE,
  signingKeyFingerprint as signingKeyPublicationFingerprint, signVaultObjectWithSuite, verifyWithSuite,
  type SignatureSuiteId, type SigningKeyPublication,
} from './index'
import { loadSodium } from './sodium-loader'
import { sha256Digest } from './portable-sha256'

const wipe = (bytes: Uint8Array) => bytes.fill(0)
import { concatBytes, decodeBase64Url, decodeUuid, encodeBase64Url, encodeU32, encodeUtf8 } from './vault-v2-bytes'
import { canonicalizeVaultJson, vaultSignatureInput, verifyVaultSignature, type CanonicalJson } from './vault-v2-signatures'
import {
  derivePublicKeyFor,
  KEY_WRAPPER_PURPOSE,
  KEY_WRAPPER_SUITE,
  RECIPIENT_KEY_KIND,
  recipientFingerprint,
  unwrapKeyForRecipient,
  wrapKeyForRecipient,
  type KeyWrapperDescriptorContract,
  type RecipientPrivateKey,
} from './vault-key-wrapping'

// Frozen by palladin-protocol contracts/agent-submission/v1.
export const SUBMISSION_CONTRACT_VERSION = 1
const PROTOCOL_VERSION = 2
export const SUBMISSION_SCHEMA = 'palladin.agent-entry-submission.v1'
// recipient-key-publication successors: same transcripts, plus signed suite fields.
export const SUBMISSION_SCHEMA_V2 = 'palladin.agent-entry-submission.v2'
// agent-structure-signatures/v1: v2 plus the Agent's hybrid signing key inside the signed bytes.
export const SUBMISSION_SCHEMA_V3 = 'palladin.agent-entry-submission.v3'
export const SUBMISSION_PAYLOAD_SCHEMA = 'palladin.agent-submission-payload.v1'
export const APPROVER_MANIFEST_SCHEMA = 'palladin.organization-approver-manifest.v1'
export const APPROVER_MANIFEST_SCHEMA_V2 = 'palladin.organization-approver-manifest.v2'
/** client-signing-keys v1: hybrid approver signing key (signingKeySuiteId, signatureSuiteId). */
export const APPROVER_MANIFEST_SCHEMA_V3 = 'palladin.organization-approver-manifest.v3'
const MANIFEST_SIGNATURE_DOMAIN = 'PLDNSUB1SIG:APPROVER-MANIFEST:'
const CONTINUITY_SIGNATURE_DOMAIN = 'PLDNSUB1SIG:APPROVER-CONTINUITY:'
const SUBMISSION_SIGNATURE_DOMAIN = 'PLDNSUB1SIG:AGENT-SUBMISSION:'
const SIGNATURE_FIELDS = ['signature', 'continuitySignature', 'agentSignature']
const APPROVER_WRAP_SCOPE_BITMAP = 33
const PACKAGE_MAGIC = new TextEncoder().encode('PLDNX2K1')

export const SUBMISSION_KIND = { new: 1, update: 2 } as const
export const SUBMISSION_ENTRY_TYPE = { key: 0, credential: 1 } as const

export const SUBMISSION_TRANSPORT_FIELDS = [
  'schema', 'contractVersion', 'protocolVersion', 'organizationId', 'submissionId', 'agentId',
  'submissionKind', 'entryType', 'target', 'submissionRevision', 'agentAccessEpoch', 'agentKeyVersion',
  'agentKeyFingerprint', 'approverKeyVersion', 'approverMessageKeyFingerprint', 'approverManifestRevision',
  'encodedPayload', 'encodedAgentWrappedDek', 'encodedApproverWrappedDek', 'agentSignature',
] as const
export const SUBMISSION_IDENTITY_FIELDS = [
  'contractVersion', 'protocolVersion', 'organizationId', 'submissionId', 'agentId', 'submissionKind',
  'entryType', 'target',
] as const
const TARGET_FIELDS = {
  new: { required: ['kind'], optional: ['suggestedVaultId'] },
  update: { required: ['kind', 'vaultId', 'entryId', 'expectedEntryRevision'], optional: [] },
} as const
const CONTENT_FIELDS = {
  new: {
    key: { required: ['value'], optional: ['url', 'notes'] },
    credential: { required: ['username', 'password'], optional: ['url', 'notes'] },
  },
  update: {
    key: { required: ['value'], optional: ['url', 'notes'] },
    credential: { required: ['password'], optional: ['username', 'url', 'notes'] },
  },
} as const
export const SUBMISSION_LIMITS = {
  labelUtf8Bytes: 256,
  usernameUtf8Bytes: 1024,
  passwordUtf8Bytes: 4096,
  keyValueUtf8Bytes: 16384,
  urlUtf8Bytes: 2048,
  notesUtf8Bytes: 8192,
  payloadPlaintextBytes: 32768,
} as const
const CONTENT_LIMIT: Record<string, number> = {
  username: SUBMISSION_LIMITS.usernameUtf8Bytes,
  password: SUBMISSION_LIMITS.passwordUtf8Bytes,
  value: SUBMISSION_LIMITS.keyValueUtf8Bytes,
  url: SUBMISSION_LIMITS.urlUtf8Bytes,
  notes: SUBMISSION_LIMITS.notesUtf8Bytes,
}
const AEAD_NONCE_BYTES = 24
const AEAD_TAG_BYTES = 16
const LOWERCASE_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
const CANONICAL_U64 = /^(0|[1-9][0-9]{0,19})$/
const U64_MAX = 0xffffffffffffffffn
const INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z$/
const SEALED_KEY_PACKAGE_BYTES: Readonly<Record<string, number>> = {
  [KEY_WRAPPER_SUITE.legacy]: 120,
  [KEY_WRAPPER_SUITE.active]: 1168,
}
const MESSAGE_PUBLIC_KEY_BYTES: Readonly<Record<string, number>> = {
  [KEY_WRAPPER_SUITE.legacy]: 32,
  [KEY_WRAPPER_SUITE.active]: 1216,
}
const SUBMISSION_SUITE_FIELDS = ['agentWrappedDekSuiteId', 'approverWrappedDekSuiteId'] as const
const SUBMISSION_SIGNING_FIELDS = ['signatureSuiteId', 'agentSigningKeyVersion'] as const
// A hybrid submission never names the Ed25519 suite: an Ed25519 Agent keeps the frozen schemas.
const HYBRID_SIGNATURE_BYTES: Readonly<Record<string, number>> = {
  [SIGNATURE_SUITE.ed25519MlDsa65]: 3373,
}
const MANIFEST_FIELDS = [
  'schema', 'contractVersion', 'protocolVersion', 'organizationId', 'keyVersion', 'manifestRevision',
  'approverSetRevision', 'approverSetDigest', 'messagePublicKey', 'messageKeyFingerprint', 'signingPublicKey',
  'signingKeyFingerprint', 'issuedAt', 'signature',
]
const MANIFEST_CONDITIONAL_FIELDS = ['continuitySignature', 'previousSigningKeyFingerprint']
const MANIFEST_V3_FIELDS = ['messageKeySuiteId', 'signingKeySuiteId', 'signatureSuiteId']
const MANIFEST_V3_CONDITIONAL_FIELDS = [...MANIFEST_CONDITIONAL_FIELDS, 'previousSigningKeySuiteId']
const APPROVER_SIGNING_KEY_KIND = 7
const SIGNING_PUBLIC_KEY_BYTES: Readonly<Record<string, number>> = {
  [SIGNATURE_SUITE.ed25519]: 32,
  [SIGNATURE_SUITE.ed25519MlDsa65]: 1984,
}
const SIGNATURE_BYTES: Readonly<Record<string, number>> = {
  [SIGNATURE_SUITE.ed25519]: 64,
  [SIGNATURE_SUITE.ed25519MlDsa65]: 3373,
}

/** Value-free failure codes shared with the contract's reference verifier. */
export type AgentSubmissionErrorCode =
  | 'unknown-field' | 'missing-field' | 'invalid-target' | 'unsupported-entry-type' | 'invalid-field'
  | 'unsupported-version' | 'field-too-large'
  | 'invalid-agent-signature' | 'context-mismatch' | 'recipient-key-mismatch' | 'wrapper-open-failed'
  | 'wrapper-context-mismatch' | 'payload-auth-failed' | 'identity-mismatch'
  | 'manifest-organization-mismatch' | 'manifest-fingerprint-mismatch' | 'manifest-signature-invalid'
  | 'manifest-continuity-invalid' | 'manifest-rollback' | 'manifest-key-version-skip'
  | 'manifest-reintroduction-required' | 'approver-wrap-invalid' | 'approver-not-recipient'
  | 'entry-type-mismatch' | 'secret-not-nfc'
  | 'manifest-legacy-rejected' | 'manifest-key-reuse'

export class AgentSubmissionCryptoError extends Error {
  readonly code: AgentSubmissionErrorCode
  constructor(code: AgentSubmissionErrorCode) {
    // The message is the code only: no field value or plaintext may leak into logs.
    super(code)
    this.name = 'AgentSubmissionCryptoError'
    this.code = code
  }
}

function fail(code: AgentSubmissionErrorCode): never {
  throw new AgentSubmissionCryptoError(code)
}

export interface AgentSubmissionTarget {
  kind: string
  suggestedVaultId?: string
  vaultId?: string
  entryId?: string
  expectedEntryRevision?: string
}

export interface AgentEntrySubmission {
  schema: string
  contractVersion: number
  protocolVersion: number
  organizationId: string
  submissionId: string
  agentId: string
  submissionKind: number
  entryType: number
  target: AgentSubmissionTarget
  submissionRevision: string
  agentAccessEpoch: string
  agentKeyVersion: number
  agentKeyFingerprint: string
  approverKeyVersion: number
  approverMessageKeyFingerprint: string
  approverManifestRevision: string
  encodedPayload: string
  encodedAgentWrappedDek: string
  encodedApproverWrappedDek: string
  agentSignature: string
  /** Successor (v2, v3) only. */
  agentWrappedDekSuiteId?: string
  approverWrappedDekSuiteId?: string
  /** Hybrid (v3) only: the Agent signing key that signed the submission. */
  signatureSuiteId?: string
  agentSigningKeyVersion?: number
}

export interface OrganizationApproverManifest {
  schema: string
  contractVersion: number
  protocolVersion: number
  organizationId: string
  keyVersion: number
  manifestRevision: string
  approverSetRevision: string
  approverSetDigest: string
  messagePublicKey: string
  messageKeyFingerprint: string
  /** Successor (v2) only; absent means the legacy suite. */
  messageKeySuiteId?: string
  /** v3 only: the signing key's signature suite; v1/v2 keys are Ed25519. */
  signingKeySuiteId?: string
  signingPublicKey: string
  signingKeyFingerprint: string
  /** v3 only: equals `signingKeySuiteId`. */
  signatureSuiteId?: string
  previousSigningKeyFingerprint?: string
  /** v3 only, with `previousSigningKeyFingerprint`: the suite of the previous key version. */
  previousSigningKeySuiteId?: string
  issuedAt: string
  signature: string
  continuitySignature?: string
}

export interface ApproverKeyWrapDescriptor {
  /** Suite of the recipient Member key; absent on wraps created before suite publication (legacy). */
  wrapperSuiteId?: string
  purpose: number
  scopeBitmap: number
  organizationId: string
  memberId: string
  resourceRevision: string
  wrappedKeyVersion: number
  recipientKeyKind: number
  recipientKeyVersion: number
  recipientFingerprint: string
}

export interface ApproverKeyWrap {
  descriptor: ApproverKeyWrapDescriptor
  encodedSealedKeyPackage: string
}

/** One current approver as listed by the authoritative approver set. */
export interface ApproverRecipient {
  memberId: string
  memberKeyVersion: number
  memberKeyFingerprint: string
  memberPublicKey: string
  /** Suite of `memberPublicKey` in the Member key directory; absent means the legacy suite. */
  memberKeySuiteId?: string | null
  hasWrap: boolean
}

export type SubmissionContentField = 'value' | 'username' | 'password' | 'url' | 'notes'

export interface AgentSubmissionPayload {
  schema: string
  identity: Record<string, unknown>
  label?: string
  description?: string
  content: Partial<Record<SubmissionContentField, string>> & { customFields?: SubmissionCustomField[] }
}

/**
 * The caller's own approver keys after opening their wraps. Callers own every
 * buffer and must call {@link wipeApproverKeys} when done.
 */
export interface OpenedApproverKeys {
  keyVersion: number
  manifest: OrganizationApproverManifest
  messagePublicKey: Uint8Array
  messagePrivateKey: Uint8Array
  messageKeyFingerprint: string
  messageKeySuiteId: string
  /** v1/v2: the Ed25519 seed (purpose 9); v3: the hybrid seed root (purpose 10). */
  signingSecret: Uint8Array
}

export function wipeApproverKeys(keys: OpenedApproverKeys): void {
  wipe(keys.messagePrivateKey)
  wipe(keys.signingSecret)
}

function omit<T extends object>(value: T, keys: readonly string[]): CanonicalJson {
  return Object.fromEntries(Object.entries(value).filter(([key]) => !keys.includes(key))) as CanonicalJson
}

function ascii(value: string): Uint8Array {
  return new TextEncoder().encode(value)
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false
  let difference = 0
  for (let index = 0; index < left.length; index++) difference |= left[index] ^ right[index]
  return difference === 0
}

function decode(value: unknown, code: AgentSubmissionErrorCode = 'invalid-field', bytes?: number): Uint8Array {
  if (typeof value !== 'string') fail(code)
  let decoded: Uint8Array
  try { decoded = decodeBase64Url(value) } catch { fail(code) }
  if (bytes !== undefined && decoded.length !== bytes) fail(code)
  return decoded
}

function utf8Length(value: string): number {
  return new TextEncoder().encode(value).length
}

// Manifest v1 publishes a legacy-suite approver message key; signing keys keep the vault-v2 fingerprint.
function manifestMessageSuite(manifest: Pick<OrganizationApproverManifest, 'messageKeySuiteId'>): string {
  return manifest.messageKeySuiteId ?? KEY_WRAPPER_SUITE.legacy
}

async function messageKeyFingerprint(publicKey: Uint8Array, keySuiteId: string): Promise<Uint8Array> {
  return decode(recipientFingerprint({
    keySuiteId, keyKind: RECIPIENT_KEY_KIND.organizationApproverMessage, publicKey,
  }), 'manifest-fingerprint-mismatch', 32)
}

function isFrozenApproverManifest(manifest: Pick<OrganizationApproverManifest, 'schema'>): boolean {
  return manifest.schema !== APPROVER_MANIFEST_SCHEMA_V3
}

// v1/v2 keys are Ed25519; a v3 manifest names its suite (checked to be hybrid by the shape check).
function approverSigningSuite(manifest: Pick<OrganizationApproverManifest, 'schema' | 'signingKeySuiteId'>): string {
  return isFrozenApproverManifest(manifest) ? SIGNATURE_SUITE.ed25519 : manifest.signingKeySuiteId!
}

function approverPublication(signatureSuiteId: string, keyVersion: number, publicKey: string): SigningKeyPublication {
  return { signatureSuiteId, keyKind: APPROVER_SIGNING_KEY_KIND, keyVersion, publicKey }
}

function manifestPublication(manifest: OrganizationApproverManifest): SigningKeyPublication {
  return approverPublication(approverSigningSuite(manifest), manifest.keyVersion, manifest.signingPublicKey)
}

function publicationFingerprint(publication: SigningKeyPublication): string {
  return encodeBase64Url(signingKeyPublicationFingerprint(publication))
}

/** The Ed25519 key of a publication: the key itself or the hybrid key's trailing Ed25519 component. */
function ed25519Component(publication: SigningKeyPublication): Uint8Array {
  const key = decodeBase64Url(publication.publicKey)
  return publication.signatureSuiteId === SIGNATURE_SUITE.ed25519 ? key : key.subarray(key.length - 32)
}

export function submissionIdentity(submission: AgentEntrySubmission): Record<string, unknown> {
  return Object.fromEntries(SUBMISSION_IDENTITY_FIELDS.map((key) => [key, submission[key]]))
}

function identityAad(identity: Record<string, unknown>): Uint8Array {
  return concatBytes(ascii('PLDNSUB1AAD'), encodeUtf8(canonicalizeVaultJson(identity as CanonicalJson)))
}

function identityDescriptorHash(identity: Record<string, unknown>): Uint8Array {
  return sha256Digest(concatBytes(ascii('PLDNSUB1ID'), encodeUtf8(canonicalizeVaultJson(identity as CanonicalJson))))
}

export function submissionKindName(kind: number): 'new' | 'update' | null {
  return kind === SUBMISSION_KIND.new ? 'new' : kind === SUBMISSION_KIND.update ? 'update' : null
}

export function submissionEntryTypeName(entryType: number): 'key' | 'credential' | null {
  return entryType === SUBMISSION_ENTRY_TYPE.key ? 'key'
    : entryType === SUBMISSION_ENTRY_TYPE.credential ? 'credential' : null
}

function isNonNegativeInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
}

/** Closed transport shape: unknown or missing fields, kinds and entry types fail before any key use. */
function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function assertObject(value: unknown): asserts value is Record<string, unknown> {
  if (!isObject(value)) fail('invalid-field')
}

function assertHeader(object: Record<string, unknown>, schema: string): void {
  if (object.schema !== schema || object.contractVersion !== SUBMISSION_CONTRACT_VERSION
    || object.protocolVersion !== PROTOCOL_VERSION) fail('unsupported-version')
}

function assertUuid(value: unknown): void {
  if (typeof value !== 'string' || !LOWERCASE_UUID.test(value)) fail('invalid-field')
}

function assertU64(value: unknown, positive: boolean): void {
  if (typeof value !== 'string' || !CANONICAL_U64.test(value) || BigInt(value) > U64_MAX
    || (positive && value === '0')) fail('invalid-field')
}

function assertPositiveU32(value: unknown): void {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 1 || value > 0xffffffff) fail('invalid-field')
}

function assertBinary(value: unknown, bytes?: number): Uint8Array {
  return decode(value, 'invalid-field', bytes)
}

/** `wireEncoding` and the closed transport shape, checked before any key or signature use. */
export function assertSubmissionTransportShape(submission: unknown): asserts submission is AgentEntrySubmission {
  assertObject(submission)
  const hybrid = submission.schema === SUBMISSION_SCHEMA_V3
  const successor = hybrid || submission.schema === SUBMISSION_SCHEMA_V2
  const allowed = new Set<string>([
    ...SUBMISSION_TRANSPORT_FIELDS, ...(successor ? SUBMISSION_SUITE_FIELDS : []), ...(hybrid ? SUBMISSION_SIGNING_FIELDS : []),
  ])
  for (const key of Object.keys(submission)) if (!allowed.has(key)) fail('unknown-field')
  for (const key of allowed) if (!(key in submission)) fail('missing-field')
  assertHeader(submission, hybrid ? SUBMISSION_SCHEMA_V3 : successor ? SUBMISSION_SCHEMA_V2 : SUBMISSION_SCHEMA)
  if (hybrid) {
    if (typeof submission.signatureSuiteId !== 'string' || !Object.hasOwn(HYBRID_SIGNATURE_BYTES, submission.signatureSuiteId)) {
      fail('unsupported-version')
    }
    assertPositiveU32(submission.agentSigningKeyVersion)
  }
  const agentSuite = successor ? submission.agentWrappedDekSuiteId : KEY_WRAPPER_SUITE.legacy
  const approverSuite = successor ? submission.approverWrappedDekSuiteId : KEY_WRAPPER_SUITE.legacy
  if (typeof agentSuite !== 'string' || typeof approverSuite !== 'string'
    || !Object.hasOwn(SEALED_KEY_PACKAGE_BYTES, agentSuite) || !Object.hasOwn(SEALED_KEY_PACKAGE_BYTES, approverSuite)) {
    fail('unsupported-version')
  }
  for (const key of ['organizationId', 'submissionId', 'agentId']) assertUuid(submission[key])
  for (const key of ['submissionRevision', 'agentAccessEpoch', 'approverManifestRevision']) assertU64(submission[key], true)
  assertPositiveU32(submission.agentKeyVersion)
  assertPositiveU32(submission.approverKeyVersion)
  assertBinary(submission.agentKeyFingerprint, 32)
  assertBinary(submission.approverMessageKeyFingerprint, 32)
  assertBinary(submission.encodedAgentWrappedDek, SEALED_KEY_PACKAGE_BYTES[agentSuite])
  assertBinary(submission.encodedApproverWrappedDek, SEALED_KEY_PACKAGE_BYTES[approverSuite])
  assertBinary(submission.agentSignature, hybrid ? HYBRID_SIGNATURE_BYTES[submission.signatureSuiteId as string] : 64)
  if (assertBinary(submission.encodedPayload).length < AEAD_NONCE_BYTES + AEAD_TAG_BYTES) fail('invalid-field')
  const target = submission.target
  const kind = isNonNegativeInteger(submission.submissionKind) ? submissionKindName(submission.submissionKind) : null
  assertObject(target)
  if (!kind || target.kind !== kind) fail('invalid-target')
  if (!isNonNegativeInteger(submission.entryType) || submissionEntryTypeName(submission.entryType) === null) {
    fail('unsupported-entry-type')
  }
  const targetSpec = TARGET_FIELDS[kind]
  const targetFields: readonly string[] = [...targetSpec.required, ...targetSpec.optional]
  for (const key of Object.keys(target)) if (!targetFields.includes(key)) fail('unknown-field')
  for (const key of targetSpec.required) if (!(key in target)) fail('missing-field')
  for (const key of ['vaultId', 'entryId', 'suggestedVaultId']) if (key in target) assertUuid(target[key])
  if ('expectedEntryRevision' in target) assertU64(target.expectedEntryRevision, true)
}

const UNPAIRED_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/

/** Vault protocol 2 rejects non-NFC Entry strings; normalizing would change the secret the Agent used. */
function assertPayloadString(value: unknown, maximumBytes: number): asserts value is string {
  if (typeof value !== 'string' || value.length === 0 || UNPAIRED_SURROGATE.test(value)
    || value !== value.normalize('NFC')) fail('invalid-field')
  if (utf8Length(value) > maximumBytes) fail('field-too-large')
}

function assertHttpsUrl(value: string): void {
  let url: URL
  try { url = new URL(value) } catch { fail('invalid-field') }
  if (url.protocol !== 'https:' || url.hostname === '') fail('invalid-field')
}

/** Decrypted content is untrusted Agent input: closed shape, types, NFC label, HTTPS URL and limits. */
function assertPayloadShape(payload: unknown): asserts payload is AgentSubmissionPayload {
  assertObject(payload)
  if (payload.schema === SUBMISSION_PAYLOAD_V2_SCHEMA) {
    if (!submissionPayloadV2.safeParse(payload).success) fail('invalid-field')
    return
  }
  for (const key of Object.keys(payload)) {
    if (!['schema', 'identity', 'content', 'label'].includes(key)) fail('unknown-field')
  }
  for (const key of ['schema', 'identity', 'content']) if (!(key in payload)) fail('missing-field')
  if (payload.schema !== SUBMISSION_PAYLOAD_SCHEMA) fail('invalid-field')
  assertObject(payload.identity)
  assertObject(payload.content)
  const kind = submissionKindName(payload.identity.submissionKind as number)
  if (kind === 'new' && !('label' in payload)) fail('missing-field')
  if ('label' in payload) {
    assertPayloadString(payload.label, SUBMISSION_LIMITS.labelUtf8Bytes)
  }
  const type = submissionEntryTypeName(payload.identity.entryType as number)
  if (!kind || !type) fail('unsupported-entry-type')
  const spec = CONTENT_FIELDS[kind][type]
  const fields: readonly string[] = [...spec.required, ...spec.optional]
  for (const key of Object.keys(payload.content)) if (!fields.includes(key)) fail('unknown-field')
  for (const key of spec.required) if (!(key in payload.content)) fail('missing-field')
  for (const [key, value] of Object.entries(payload.content)) assertPayloadString(value, CONTENT_LIMIT[key])
  if (type === 'credential' && 'url' in payload.content) assertHttpsUrl(payload.content.url as string)
}

function assertManifestShape(manifest: unknown): asserts manifest is OrganizationApproverManifest {
  assertObject(manifest)
  const v3 = manifest.schema === APPROVER_MANIFEST_SCHEMA_V3
  const successor = v3 || manifest.schema === APPROVER_MANIFEST_SCHEMA_V2
  const required = v3 ? [...MANIFEST_FIELDS, ...MANIFEST_V3_FIELDS]
    : successor ? [...MANIFEST_FIELDS, 'messageKeySuiteId'] : MANIFEST_FIELDS
  const conditional = v3 ? MANIFEST_V3_CONDITIONAL_FIELDS : MANIFEST_CONDITIONAL_FIELDS
  for (const key of Object.keys(manifest)) if (!required.includes(key) && !conditional.includes(key)) fail('unknown-field')
  for (const key of required) if (!(key in manifest)) fail('missing-field')
  const continuityFields = conditional.filter((key) => key in manifest).length
  if (continuityFields !== 0 && continuityFields !== conditional.length) fail('manifest-continuity-invalid')
  assertHeader(manifest, v3 ? APPROVER_MANIFEST_SCHEMA_V3 : successor ? APPROVER_MANIFEST_SCHEMA_V2 : APPROVER_MANIFEST_SCHEMA)
  const suite = successor ? manifest.messageKeySuiteId : KEY_WRAPPER_SUITE.legacy
  if (typeof suite !== 'string' || !Object.hasOwn(MESSAGE_PUBLIC_KEY_BYTES, suite)) fail('unsupported-version')
  // A successor approver key is always hybrid and signs in its own suite (client-signing-keys v1).
  if (v3 && (manifest.signingKeySuiteId !== SIGNATURE_SUITE.ed25519MlDsa65
    || manifest.signatureSuiteId !== manifest.signingKeySuiteId)) fail('unsupported-version')
  const signingSuite = v3 ? SIGNATURE_SUITE.ed25519MlDsa65 : SIGNATURE_SUITE.ed25519
  assertBinary(manifest.messagePublicKey, MESSAGE_PUBLIC_KEY_BYTES[suite])
  assertUuid(manifest.organizationId)
  assertPositiveU32(manifest.keyVersion)
  assertU64(manifest.manifestRevision, true)
  assertU64(manifest.approverSetRevision, true)
  for (const key of ['approverSetDigest', 'messageKeyFingerprint', 'signingKeyFingerprint']) assertBinary(manifest[key], 32)
  assertBinary(manifest.signingPublicKey, SIGNING_PUBLIC_KEY_BYTES[signingSuite])
  if ('previousSigningKeyFingerprint' in manifest) assertBinary(manifest.previousSigningKeyFingerprint, 32)
  assertBinary(manifest.signature, SIGNATURE_BYTES[signingSuite])
  // A v3 continuity signature is sized by the pinned predecessor's suite, checked in the chain.
  if ('continuitySignature' in manifest) assertBinary(manifest.continuitySignature, v3 ? undefined : SIGNATURE_BYTES[signingSuite])
  if ('previousSigningKeySuiteId' in manifest && typeof manifest.previousSigningKeySuiteId !== 'string') fail('invalid-field')
  if (typeof manifest.issuedAt !== 'string' || !INSTANT.test(manifest.issuedAt)
    || Number.isNaN(Date.parse(manifest.issuedAt))) fail('invalid-field')
}

/** Submission v1 seals the DEK with the legacy suite; the context is rebuilt from the signed submission. */
function approverSubmissionContextHash(submission: AgentEntrySubmission): Uint8Array {
  const descriptor: KeyWrapperDescriptorContract = {
    protocolVersion: PROTOCOL_VERSION,
    wrapperSuiteId: KEY_WRAPPER_SUITE.legacy,
    purpose: KEY_WRAPPER_PURPOSE.submissionDek,
    scope: {
      organizationId: submission.organizationId,
      grantOrRequestId: submission.submissionId,
      agentId: submission.agentId,
    },
    resourceRevision: submission.submissionRevision,
    wrappedKeyVersion: 1,
    recipientKeyKind: RECIPIENT_KEY_KIND.organizationApproverMessage,
    recipientKeyVersion: submission.approverKeyVersion,
    recipientFingerprint: submission.approverMessageKeyFingerprint,
    parentDescriptorHash: encodeBase64Url(identityDescriptorHash(submissionIdentity(submission))),
  }
  let encoded: Uint8Array
  try { encoded = encodeKeyWrapperContext(descriptor) } catch { fail('wrapper-context-mismatch') }
  return sha256Digest(concatBytes(ascii('PLDNX2CTX'), encoded))
}

/**
 * Independent authority for opening a submission as an approver:
 * - `organizationId` from the authenticated JWT;
 * - `agentId` and `agentSigningKey` (the Agent's current signing key publication) from the Agent
 *   directory row matched to the submission. A v3 submission verifies only with that key; a frozen
 *   v1/v2 submission verifies only while that key is Ed25519 (no downgrade);
 * - `approverKeys` opened from the caller's own wraps and bound to a self-verified manifest.
 */
export interface SubmissionApproverAuthority {
  organizationId: string
  /** The id the client requested; a different correctly signed submission is never opened. */
  submissionId: string
  agentId: string
  agentSigningKey: SigningKeyPublication
  approverKeys: Pick<OpenedApproverKeys, 'keyVersion' | 'messagePublicKey' | 'messagePrivateKey' | 'messageKeyFingerprint'>
    & { messageKeySuiteId?: string }
}

async function verifyAgentSignature(
  submission: AgentEntrySubmission,
  authority: SubmissionApproverAuthority,
): Promise<boolean> {
  const current = authority.agentSigningKey
  const unsigned = omit(submission, SIGNATURE_FIELDS)
  try {
    if (submission.signatureSuiteId === undefined) {
      if (current.signatureSuiteId !== SIGNATURE_SUITE.ed25519) return false
      return await verifyVaultSignature(SUBMISSION_SIGNATURE_DOMAIN, unsigned, submission.agentSignature,
        decodeBase64Url(current.publicKey, 32))
    }
    if (submission.signatureSuiteId !== current.signatureSuiteId
      || submission.agentSigningKeyVersion !== current.keyVersion) {
      return false
    }
    await verifyWithSuite({
      pinned: {
        signatureSuiteId: current.signatureSuiteId,
        keyKind: current.keyKind,
        keyVersion: current.keyVersion,
        fingerprint: encodeBase64Url(signingKeyPublicationFingerprint(current)),
      },
      publication: current,
      envelope: { signatureSuiteId: submission.signatureSuiteId, signature: submission.agentSignature },
      context: SUBMISSION_SIGNATURE_DOMAIN,
      message: vaultSignatureInput(SUBMISSION_SIGNATURE_DOMAIN, unsigned),
    })
    return true
  } catch {
    return false
  }
}

/**
 * Verifies and opens a submission in the contract's validation order. The
 * returned payload contains plaintext secrets and must stay in memory only.
 */
export async function openSubmissionAsApprover(
  submission: unknown,
  authority: SubmissionApproverAuthority,
): Promise<AgentSubmissionPayload> {
  assertSubmissionTransportShape(submission)
  if (!await verifyAgentSignature(submission, authority)) fail('invalid-agent-signature')
  if (submission.organizationId !== authority.organizationId || submission.submissionId !== authority.submissionId
    || submission.agentId !== authority.agentId) {
    fail('context-mismatch')
  }
  if (submission.approverKeyVersion !== authority.approverKeys.keyVersion
    || submission.approverMessageKeyFingerprint !== authority.approverKeys.messageKeyFingerprint) {
    fail('recipient-key-mismatch')
  }
  const approverSuite = authority.approverKeys.messageKeySuiteId ?? KEY_WRAPPER_SUITE.legacy
  if (submission.schema !== SUBMISSION_SCHEMA) {
    // The suite the Agent signed must be the one the verified approver manifest publishes.
    if (submission.approverWrappedDekSuiteId !== approverSuite) fail('recipient-key-mismatch')
    const dek = await openSuccessorDek(submission, approverSuite, authority.approverKeys)
    try {
      return await decryptPayload(submission, dek)
    } finally {
      wipe(dek)
    }
  }
  if (approverSuite !== KEY_WRAPPER_SUITE.legacy) fail('recipient-key-mismatch')
  return openPayload(
    submission,
    decode(submission.encodedApproverWrappedDek, 'wrapper-open-failed'),
    authority.approverKeys.messagePublicKey,
    authority.approverKeys.messagePrivateKey,
  )
}

async function openSuccessorDek(
  submission: AgentEntrySubmission,
  keySuiteId: string,
  keys: Pick<OpenedApproverKeys, 'keyVersion' | 'messagePublicKey' | 'messagePrivateKey'>,
): Promise<Uint8Array> {
  try {
    return await openKey({
      protocolVersion: PROTOCOL_VERSION,
      wrapperSuiteId: keySuiteId,
      purpose: KEY_WRAPPER_PURPOSE.submissionDek,
      scope: {
        organizationId: submission.organizationId,
        grantOrRequestId: submission.submissionId,
        agentId: submission.agentId,
      },
      resourceRevision: submission.submissionRevision,
      wrappedKeyVersion: 1,
      recipientKeyKind: RECIPIENT_KEY_KIND.organizationApproverMessage,
      recipientKeyVersion: submission.approverKeyVersion,
      recipientFingerprint: submission.approverMessageKeyFingerprint,
      parentDescriptorHash: encodeBase64Url(identityDescriptorHash(submissionIdentity(submission))),
    }, submission.encodedApproverWrappedDek, {
      keySuiteId, keyKind: RECIPIENT_KEY_KIND.organizationApproverMessage, keyVersion: keys.keyVersion,
      publicKey: keys.messagePublicKey, privateKey: keys.messagePrivateKey,
    })
  } catch (error) {
    if (error instanceof KeyWrapperError && error.code === 'recipient-mismatch') fail('recipient-key-mismatch')
    fail('wrapper-open-failed')
  }
}

async function openPayload(
  submission: AgentEntrySubmission,
  sealedDek: Uint8Array,
  recipientPublicKey: Uint8Array,
  recipientPrivateKey: Uint8Array,
): Promise<AgentSubmissionPayload> {
  const sodium = await loadSodium()
  let opened: Uint8Array
  try {
    opened = sodium.crypto_box_seal_open(sealedDek, recipientPublicKey, recipientPrivateKey)
  } catch {
    fail('wrapper-open-failed')
  }
  const expectedHash = approverSubmissionContextHash(submission)
  try {
    if (opened.length !== PACKAGE_MAGIC.length + 64 || !equalBytes(opened.subarray(0, 8), PACKAGE_MAGIC)) {
      fail('wrapper-open-failed')
    }
    if (!equalBytes(opened.subarray(40), expectedHash)) fail('wrapper-context-mismatch')
    return await decryptPayload(submission, opened.subarray(8, 40))
  } finally {
    wipe(opened)
    wipe(expectedHash)
  }
}

/** Payload AAD covers the identity fields only (unchanged for successor submissions). */
async function decryptPayload(submission: AgentEntrySubmission, dek: Uint8Array): Promise<AgentSubmissionPayload> {
  const sodium = await loadSodium()
  const sealed = decode(submission.encodedPayload, 'payload-auth-failed')
  // The ciphertext length fixes the plaintext length, so the plaintext limit is enforced before decryption.
  if (sealed.length > AEAD_NONCE_BYTES + AEAD_TAG_BYTES + SUBMISSION_LIMITS.payloadPlaintextBytes) fail('field-too-large')
  const identity = submissionIdentity(submission)
  let plaintext: Uint8Array
  try {
    plaintext = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
      null, sealed.subarray(AEAD_NONCE_BYTES), identityAad(identity), sealed.subarray(0, AEAD_NONCE_BYTES), dek,
    )
  } catch {
    fail('payload-auth-failed')
  }
  let payload: unknown
  try {
    payload = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plaintext))
  } catch {
    fail('invalid-field')
  } finally {
    wipe(plaintext)
  }
  assertPayloadShape(payload)
  let sameIdentity = false
  try {
    sameIdentity = canonicalizeVaultJson(payload.identity as CanonicalJson)
      === canonicalizeVaultJson(identity as CanonicalJson)
  } catch {
    sameIdentity = false
  }
  if (!sameIdentity) fail('identity-mismatch')
  return payload
}

async function manifestFingerprintsMatch(manifest: OrganizationApproverManifest): Promise<boolean> {
  const suite = manifestMessageSuite(manifest)
  const message = decode(manifest.messagePublicKey, 'manifest-fingerprint-mismatch', MESSAGE_PUBLIC_KEY_BYTES[suite])
  return publicationFingerprint(manifestPublication(manifest)) === manifest.signingKeyFingerprint
    && equalBytes(await messageKeyFingerprint(message, suite),
      decode(manifest.messageKeyFingerprint, 'manifest-fingerprint-mismatch', 32))
}

/** Verifies `field` with `signer` in the signer's suite; the frozen Ed25519 suite signs the transcript directly. */
async function verifyManifestSignature(
  domain: string, manifest: OrganizationApproverManifest, field: 'signature' | 'continuitySignature',
  signer: SigningKeyPublication, code: AgentSubmissionErrorCode,
): Promise<void> {
  const unsigned = omit(manifest, SIGNATURE_FIELDS)
  let valid = false
  try {
    if (signer.signatureSuiteId === SIGNATURE_SUITE.ed25519) {
      valid = await verifyVaultSignature(domain, unsigned, manifest[field] ?? '', decodeBase64Url(signer.publicKey, 32))
    } else {
      await verifyWithSuite({
        pinned: pinSigningKey(signer),
        publication: signer,
        envelope: { signatureSuiteId: signer.signatureSuiteId, signature: manifest[field] ?? '' },
        context: domain,
        message: vaultSignatureInput(domain, unsigned),
      })
      valid = true
    }
  } catch {
    valid = false
  }
  if (!valid) fail(code)
}

/** Self-contained manifest checks: wire shape, organization, fingerprints, self-signature and continuity pairing. */
export async function verifyApproverManifest(
  manifest: unknown,
  organizationId: string,
): Promise<void> {
  assertManifestShape(manifest)
  if (manifest.organizationId !== organizationId) fail('manifest-organization-mismatch')
  if (!await manifestFingerprintsMatch(manifest)) fail('manifest-fingerprint-mismatch')
  await verifyManifestSignature(MANIFEST_SIGNATURE_DOMAIN, manifest, 'signature', manifestPublication(manifest),
    'manifest-signature-invalid')
  if (manifest.continuitySignature !== undefined && manifest.keyVersion === 1) fail('manifest-continuity-invalid')
}

/** The trust anchor a manifest chain starts from: the last manifest the verifier accepted. */
export interface PinnedApproverManifest {
  signatureSuiteId: string
  keyVersion: number
  manifestRevision: string
  signingPublicKey: string
  messageKeyFingerprint: string
}

/**
 * Trust-on-first-use chain rules the Agent runtime applies (client-signing-keys v1); reused to
 * self-check a change before upload. The signing suite of each step comes from the pinned
 * predecessor: a frozen v1/v2 manifest is never accepted after a v3 one, and a rotation must
 * be proven by the previous key in its own suite with a fresh Ed25519 component.
 */
export async function verifyApproverManifestChain(
  manifests: readonly OrganizationApproverManifest[],
  organizationId: string,
  pin: PinnedApproverManifest | null = null,
): Promise<PinnedApproverManifest | null> {
  let pinned = pin
  for (const manifest of manifests) {
    const frozen = isFrozenApproverManifest(manifest)
    if (pinned !== null && frozen && pinned.signatureSuiteId !== SIGNATURE_SUITE.ed25519) fail('manifest-legacy-rejected')
    await verifyApproverManifest(manifest, organizationId)
    const publication = manifestPublication(manifest)
    const hasContinuity = manifest.continuitySignature !== undefined
    if (pinned !== null) {
      if (BigInt(manifest.manifestRevision) <= BigInt(pinned.manifestRevision)) fail('manifest-rollback')
      const pinnedPublication = approverPublication(pinned.signatureSuiteId, pinned.keyVersion, pinned.signingPublicKey)
      if (manifest.keyVersion === pinned.keyVersion) {
        if (manifest.signingPublicKey !== pinned.signingPublicKey
          || publication.signatureSuiteId !== pinned.signatureSuiteId || hasContinuity) {
          fail('manifest-signature-invalid')
        }
        // A different message key under the same version would let a server substitute recipients.
        if (manifest.messageKeyFingerprint !== pinned.messageKeyFingerprint) fail('manifest-fingerprint-mismatch')
      } else if (manifest.keyVersion === pinned.keyVersion + 1) {
        if (!hasContinuity) fail('manifest-reintroduction-required')
        if (manifest.previousSigningKeyFingerprint !== publicationFingerprint(pinnedPublication)
          || (!frozen && manifest.previousSigningKeySuiteId !== pinned.signatureSuiteId)) fail('manifest-continuity-invalid')
        if (!frozen && equalBytes(ed25519Component(publication), ed25519Component(pinnedPublication))) {
          fail('manifest-key-reuse')
        }
        await verifyManifestSignature(CONTINUITY_SIGNATURE_DOMAIN, manifest, 'continuitySignature',
          pinnedPublication, 'manifest-continuity-invalid')
      } else {
        fail('manifest-key-version-skip')
      }
    }
    pinned = {
      signatureSuiteId: publication.signatureSuiteId,
      keyVersion: manifest.keyVersion,
      manifestRevision: manifest.manifestRevision,
      signingPublicKey: manifest.signingPublicKey,
      messageKeyFingerprint: manifest.messageKeyFingerprint,
    }
  }
  return pinned
}

/**
 * Independent authority for opening the caller's own approver wraps: the JWT
 * organization and principal, Identity's current Member key version and the
 * in-memory Member private key (its public key and fingerprint are derived locally).
 */
export interface ApproverMemberAuthority {
  organizationId: string
  memberId: string
  memberKeyVersion: number
  /** The in-memory Member key with the suite Identity publishes for it. */
  memberKey: RecipientPrivateKey
}

/** The approver wrap descriptor is flat on the wire; its suite is the recipient Member key's published suite. */
function approverWrapDescriptor(descriptor: ApproverKeyWrapDescriptor, keySuiteId: string): KeyWrapperDescriptorContract {
  return {
    protocolVersion: PROTOCOL_VERSION,
    wrapperSuiteId: keySuiteId,
    purpose: descriptor.purpose,
    scope: { organizationId: descriptor.organizationId, memberId: descriptor.memberId },
    resourceRevision: descriptor.resourceRevision,
    wrappedKeyVersion: descriptor.wrappedKeyVersion,
    recipientKeyKind: descriptor.recipientKeyKind,
    recipientKeyVersion: descriptor.recipientKeyVersion,
    recipientFingerprint: descriptor.recipientFingerprint,
  }
}

// v3 key sets distribute the hybrid seed root (purpose 10); v1/v2 the Ed25519 seed (purpose 9).
function approverSigningPurpose(manifest: Pick<OrganizationApproverManifest, 'schema'>): number {
  return isFrozenApproverManifest(manifest)
    ? KEY_WRAPPER_PURPOSE.approverSigningPrivateKey : KEY_WRAPPER_PURPOSE.approverHybridSigningSeedRoot
}

/** The manifest's signing private key in its suite's seed form, derived from the distributed secret. The caller wipes it. */
function approverSigningPrivateKey(
  manifest: Pick<OrganizationApproverManifest, 'schema' | 'organizationId' | 'keyVersion'>,
  signingSecret: Uint8Array,
): Uint8Array {
  if (signingSecret.length !== 32) fail('approver-wrap-invalid')
  return isFrozenApproverManifest(manifest)
    ? new Uint8Array(signingSecret)
    : deriveApproverHybridSigningKey(signingSecret, manifest.organizationId, manifest.keyVersion)
}

async function signingSecretReproduces(manifest: OrganizationApproverManifest, signingSecret: Uint8Array): Promise<boolean> {
  const privateKey = approverSigningPrivateKey(manifest, signingSecret)
  let publicKey: Uint8Array | undefined
  try {
    publicKey = await deriveSigningPublicKey(approverSigningSuite(manifest) as SignatureSuiteId, privateKey)
    return encodeBase64Url(publicKey) === manifest.signingPublicKey
  } catch {
    return false
  } finally {
    wipe(privateKey)
    if (publicKey) wipe(publicKey)
  }
}

/** Signs as `signer`, whose private key must reproduce its publication (checked before signing). */
async function signApproverManifest(
  signer: SigningKeyPublication,
  privateKey: Uint8Array,
  domain: string,
  unsigned: CanonicalJson,
): Promise<string> {
  try {
    return await signVaultObjectWithSuite(signer, privateKey, domain, unsigned)
  } catch {
    fail('manifest-fingerprint-mismatch')
  }
}

/** Opens the caller's two approver wraps and binds them to a manifest whose public keys they must reproduce. */
export async function openOwnApproverKeys(
  manifest: OrganizationApproverManifest,
  wraps: readonly ApproverKeyWrap[],
  authority: ApproverMemberAuthority,
): Promise<OpenedApproverKeys> {
  await verifyApproverManifest(manifest, authority.organizationId)
  const memberPublicKey = await derivePublicKeyFor(authority.memberKey)
  const memberFingerprint = recipientFingerprint({
    keySuiteId: authority.memberKey.keySuiteId, keyKind: RECIPIENT_KEY_KIND.memberEncryption, publicKey: memberPublicKey,
  })
  wipe(memberPublicKey)
  const signingPurpose = approverSigningPurpose(manifest)
  const purposes = [KEY_WRAPPER_PURPOSE.approverMessagePrivateKey, signingPurpose]
  if (wraps.length !== 2 || purposes.some((purpose) => wraps.filter((wrap) => wrap.descriptor.purpose === purpose).length !== 1)) {
    fail('approver-not-recipient')
  }
  const opened = new Map<number, Uint8Array>()
  try {
    for (const wrap of wraps) {
      const descriptor = wrap.descriptor
      if ((descriptor.wrapperSuiteId ?? KEY_WRAPPER_SUITE.legacy) !== authority.memberKey.keySuiteId
        || descriptor.scopeBitmap !== APPROVER_WRAP_SCOPE_BITMAP
        || descriptor.organizationId !== authority.organizationId
        || descriptor.memberId !== authority.memberId
        || descriptor.recipientKeyKind !== RECIPIENT_KEY_KIND.memberEncryption
        || descriptor.recipientKeyVersion !== authority.memberKeyVersion
        || descriptor.recipientFingerprint !== memberFingerprint
        || descriptor.wrappedKeyVersion !== manifest.keyVersion
        || !CANONICAL_U64.test(descriptor.resourceRevision)
        || BigInt(descriptor.resourceRevision) > BigInt(manifest.approverSetRevision)) {
        fail('approver-not-recipient')
      }
      try {
        opened.set(descriptor.purpose, await unwrapKeyForRecipient({
          descriptor: approverWrapDescriptor(descriptor, authority.memberKey.keySuiteId),
          encodedSealedKeyPackage: wrap.encodedSealedKeyPackage,
        }, authority.memberKey, RECIPIENT_KEY_KIND.memberEncryption))
      } catch (error) {
        if (error instanceof AgentSubmissionCryptoError) throw error
        fail('approver-wrap-invalid')
      }
    }
    const messagePrivateKey = opened.get(KEY_WRAPPER_PURPOSE.approverMessagePrivateKey)!
    const signingSecret = opened.get(signingPurpose)!
    const messageKeySuiteId = manifestMessageSuite(manifest)
    let messagePublicKey: Uint8Array
    try {
      messagePublicKey = await deriveRecipientPublicKey(messageKeySuiteId, messagePrivateKey)
    } catch {
      fail('manifest-fingerprint-mismatch')
    }
    if (encodeBase64Url(messagePublicKey) !== manifest.messagePublicKey
      || !await signingSecretReproduces(manifest, signingSecret)) {
      fail('manifest-fingerprint-mismatch')
    }
    opened.clear()
    return {
      keyVersion: manifest.keyVersion,
      manifest,
      messagePublicKey,
      messagePrivateKey,
      messageKeyFingerprint: manifest.messageKeyFingerprint,
      messageKeySuiteId,
      signingSecret,
    }
  } finally {
    for (const key of opened.values()) wipe(key)
  }
}

export async function computeApproverSetDigest(
  approvers: readonly Pick<ApproverRecipient, 'memberId' | 'memberKeyVersion' | 'memberKeyFingerprint'>[],
): Promise<string> {
  const sorted = approvers.map((approver) => ({ approver, id: decodeUuid(approver.memberId) }))
    .sort((left, right) => {
      for (let index = 0; index < 16; index++) {
        if (left.id[index] !== right.id[index]) return left.id[index] - right.id[index]
      }
      return 0
    })
  return encodeBase64Url(sha256Digest(concatBytes(
    ascii('PLDNSUB1SET'),
    ...sorted.flatMap(({ approver, id }) => [
      id, encodeU32(approver.memberKeyVersion), decode(approver.memberKeyFingerprint, 'invalid-field', 32),
    ]),
  )))
}

/** Server-issued single-use binding for the next signed manifest. */
export interface ApproverKeyChallenge {
  issuedAt: string
  approverSetRevision: string
  approvers: readonly ApproverRecipient[]
}

export type ApproverKeySetChangeKind = 'bootstrap' | 'addApprovers' | 'rotate' | 'rebootstrap'

export interface ApproverKeySetChangeInput {
  kind: ApproverKeySetChangeKind
  organizationId: string
  /** The caller; must be a listed approver so the change never locks them out. */
  memberId: string
  memberKey: RecipientPrivateKey
  challenge: ApproverKeyChallenge
  /** Required except for bootstrap: the last committed manifest. */
  currentManifest?: OrganizationApproverManifest
  /** Required for addApprovers and rotate: the caller's opened current keys. */
  currentKeys?: OpenedApproverKeys
}

export interface ApproverKeySetChange {
  manifest: OrganizationApproverManifest
  wraps: ApproverKeyWrap[]
}

async function sealApproverWraps(
  recipients: readonly ApproverRecipient[],
  keys: { messagePrivateKey: Uint8Array; signingSecret: Uint8Array; signingPurpose: number },
  organizationId: string,
  keyVersion: number,
  approverSetRevision: string,
): Promise<ApproverKeyWrap[]> {
  const wraps: ApproverKeyWrap[] = []
  for (const recipient of recipients) {
    const keySuiteId = recipient.memberKeySuiteId ?? KEY_WRAPPER_SUITE.legacy
    const recipientPublicKey = decode(recipient.memberPublicKey, 'invalid-field')
    try {
      for (const [purpose, key] of [
        [KEY_WRAPPER_PURPOSE.approverMessagePrivateKey, keys.messagePrivateKey],
        [keys.signingPurpose, keys.signingSecret],
      ] as const) {
        const wrapped = await wrapKeyForRecipient(key, {
          keySuiteId, keyKind: RECIPIENT_KEY_KIND.memberEncryption,
          keyVersion: recipient.memberKeyVersion, publicKey: recipientPublicKey,
        }, {
          purpose: purpose as KeyWrapperDescriptorContract['purpose'],
          scope: { organizationId, memberId: recipient.memberId },
          resourceRevision: approverSetRevision,
          wrappedKeyVersion: keyVersion,
        })
        // Rejects a listed public key that does not reproduce its listed fingerprint.
        if (wrapped.descriptor.recipientFingerprint !== recipient.memberKeyFingerprint) fail('approver-not-recipient')
        wraps.push({
          descriptor: {
            wrapperSuiteId: keySuiteId,
            purpose,
            scopeBitmap: APPROVER_WRAP_SCOPE_BITMAP,
            organizationId,
            memberId: recipient.memberId,
            resourceRevision: approverSetRevision,
            wrappedKeyVersion: keyVersion,
            recipientKeyKind: RECIPIENT_KEY_KIND.memberEncryption,
            recipientKeyVersion: recipient.memberKeyVersion,
            recipientFingerprint: recipient.memberKeyFingerprint,
          },
          encodedSealedKeyPackage: wrapped.encodedSealedKeyPackage,
        })
      }
    } finally {
      wipe(recipientPublicKey)
    }
  }
  return wraps
}

/**
 * Produces the manifest and wraps for one approver key-set change. Every new
 * key set is schema v3 with an X-Wing message key and a hybrid signing key
 * derived from a fresh 32-byte root (client-signing-keys v1). Adding
 * approvers re-wraps the published v3 keys; a v1/v2 key set is rotated to v3
 * first, with continuity signed by its Ed25519 key. Generated private keys
 * never leave this function except as wraps.
 */
export async function buildApproverKeySetChange(input: ApproverKeySetChangeInput): Promise<ApproverKeySetChange> {
  const sodium = await loadSodium()
  const { challenge, kind } = input
  const memberPublicKey = await derivePublicKeyFor(input.memberKey)
  const memberFingerprint = recipientFingerprint({
    keySuiteId: input.memberKey.keySuiteId, keyKind: RECIPIENT_KEY_KIND.memberEncryption, publicKey: memberPublicKey,
  })
  wipe(memberPublicKey)
  if (!challenge.approvers.some((approver) => approver.memberId === input.memberId
    && approver.memberKeyFingerprint === memberFingerprint)) fail('approver-not-recipient')
  if (kind !== 'bootstrap' && !input.currentManifest) fail('missing-field')
  if ((kind === 'addApprovers' || kind === 'rotate') && !input.currentKeys) fail('missing-field')
  const current = input.currentManifest
  const reuseKeys = kind === 'addApprovers'
  if (reuseKeys && isFrozenApproverManifest(current!)) fail('unsupported-version')

  const messageKeySuiteId = reuseKeys ? input.currentKeys!.messageKeySuiteId : KEY_WRAPPER_SUITE.active
  const messagePrivateKey = reuseKeys
    ? new Uint8Array(input.currentKeys!.messagePrivateKey) : (await generateRecipientKeyPair()).privateKey
  const signingSecret = reuseKeys ? new Uint8Array(input.currentKeys!.signingSecret) : sodium.randombytes_buf(32)
  const keyVersion = kind === 'bootstrap' ? 1 : reuseKeys ? current!.keyVersion : current!.keyVersion + 1
  const privateKeys: Uint8Array[] = []
  try {
    const signingPrivateKey = deriveApproverHybridSigningKey(signingSecret, input.organizationId, keyVersion)
    privateKeys.push(signingPrivateKey)
    const signingPublicKey = await deriveSigningPublicKey(SIGNATURE_SUITE.ed25519MlDsa65, signingPrivateKey)
    const signer = approverPublication(SIGNATURE_SUITE.ed25519MlDsa65, keyVersion, encodeBase64Url(signingPublicKey))
    wipe(signingPublicKey)
    const messagePublicKey = await deriveRecipientPublicKey(messageKeySuiteId, messagePrivateKey)
    const manifestRevision = kind === 'bootstrap' ? '1' : (BigInt(current!.manifestRevision) + 1n).toString()
    const unsigned: Omit<OrganizationApproverManifest, 'signature' | 'continuitySignature'> = {
      schema: APPROVER_MANIFEST_SCHEMA_V3,
      contractVersion: SUBMISSION_CONTRACT_VERSION,
      protocolVersion: PROTOCOL_VERSION,
      organizationId: input.organizationId,
      keyVersion,
      manifestRevision,
      approverSetRevision: challenge.approverSetRevision,
      approverSetDigest: await computeApproverSetDigest(challenge.approvers),
      messagePublicKey: encodeBase64Url(messagePublicKey),
      messageKeyFingerprint: encodeBase64Url(await messageKeyFingerprint(messagePublicKey, messageKeySuiteId)),
      messageKeySuiteId,
      signingKeySuiteId: SIGNATURE_SUITE.ed25519MlDsa65,
      signingPublicKey: signer.publicKey,
      signingKeyFingerprint: publicationFingerprint(signer),
      signatureSuiteId: SIGNATURE_SUITE.ed25519MlDsa65,
      ...(kind === 'rotate' ? {
        previousSigningKeyFingerprint: current!.signingKeyFingerprint,
        previousSigningKeySuiteId: approverSigningSuite(current!),
      } : {}),
      issuedAt: challenge.issuedAt,
    }
    wipe(messagePublicKey)
    const unsignedJson = unsigned as unknown as CanonicalJson
    let continuitySignature: string | undefined
    if (kind === 'rotate') {
      // The previous key version proves the successor in its own suite (Ed25519 for v1/v2).
      const previousPrivateKey = approverSigningPrivateKey(current!, input.currentKeys!.signingSecret)
      privateKeys.push(previousPrivateKey)
      continuitySignature = await signApproverManifest(
        manifestPublication(current!), previousPrivateKey, CONTINUITY_SIGNATURE_DOMAIN, unsignedJson)
    }
    const manifest: OrganizationApproverManifest = {
      ...unsigned,
      signature: await signApproverManifest(signer, signingPrivateKey, MANIFEST_SIGNATURE_DOMAIN, unsignedJson),
      ...(continuitySignature ? { continuitySignature } : {}),
    }
    if (kind === 'rotate' || kind === 'addApprovers') {
      await verifyApproverManifestChain([current!, manifest], input.organizationId)
    } else {
      await verifyApproverManifest(manifest, input.organizationId)
    }
    const recipients = kind === 'addApprovers'
      ? challenge.approvers.filter((approver) => !approver.hasWrap)
      : challenge.approvers
    if (recipients.length === 0) fail('approver-not-recipient')
    const wraps = await sealApproverWraps(recipients, {
      messagePrivateKey, signingSecret, signingPurpose: KEY_WRAPPER_PURPOSE.approverHybridSigningSeedRoot,
    }, input.organizationId, keyVersion, challenge.approverSetRevision)
    return { manifest, wraps }
  } finally {
    wipe(messagePrivateKey)
    wipe(signingSecret)
    for (const key of privateKeys) wipe(key)
  }
}

/**
 * Secrets enter the Entry exactly as the Agent sent them. Vault protocol 2 fails
 * closed on non-NFC MemberSecret strings (vault-v2 README, `normalizedString` in
 * the MemberSecret schema), so such a submission is refused rather than altered.
 */
