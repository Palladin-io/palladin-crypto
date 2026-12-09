import { toCoreJson } from './core/json'
import { call } from './core/wasm'
import { keyHandleError, SecretKeyHandle, withKey, type KeyInput } from './key-handle'
import type { SigningKeyPublication } from './signature-suite/signature-suite'
import { fromBase64Url } from './encoding'
import { keyWrapperError } from './key-wrapper/suites/xwing-v1'
import { signatureSuiteError } from './signature-suite/suites/ed25519-mldsa65-v1'

export const SUBMISSION_SCHEMA = 'palladin.agent-entry-submission.v1'
export const SUBMISSION_SCHEMA_V2 = 'palladin.agent-entry-submission.v2'
export const SUBMISSION_SCHEMA_V3 = 'palladin.agent-entry-submission.v3'
export const APPROVER_MANIFEST_SCHEMA = 'palladin.organization-approver-manifest.v1'
export const APPROVER_MANIFEST_SCHEMA_V2 = 'palladin.organization-approver-manifest.v2'
export const APPROVER_MANIFEST_SCHEMA_V3 = 'palladin.organization-approver-manifest.v3'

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

const submissionError = (kind: string, detail: string): Error | undefined =>
  kind === 'AgentSubmissionCryptoError'
    ? new AgentSubmissionCryptoError(detail as AgentSubmissionErrorCode)
    : keyWrapperError(kind, detail) ?? signatureSuiteError(kind, detail) ?? keyHandleError(kind, detail)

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
  messageKeySuiteId?: string
  signingKeySuiteId?: string
  signingPublicKey: string
  signingKeyFingerprint: string
  signatureSuiteId?: string
  previousSigningKeyFingerprint?: string
  previousSigningKeySuiteId?: string
  issuedAt: string
  signature: string
  continuitySignature?: string
}

export interface ApproverKeyWrap {
  descriptor: {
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
  encodedSealedKeyPackage: string
}

/** The caller's own approver keys; both private keys stay in the core as handles. */
export interface OpenedApproverKeys {
  keyVersion: number
  manifest: OrganizationApproverManifest
  messagePublicKey: Uint8Array
  messagePrivateKey: SecretKeyHandle
  messageKeyFingerprint: string
  messageKeySuiteId: string
  /** v1/v2: the Ed25519 seed (purpose 9); v3: the hybrid seed root (purpose 10). */
  signingSecret: SecretKeyHandle
}

export function wipeApproverKeys(keys: OpenedApproverKeys): void {
  keys.messagePrivateKey.free()
  keys.signingSecret.free()
}

/** `wireEncoding` and the closed transport shape, checked before any key or signature use. */
export function assertSubmissionTransportShape(submission: unknown): void {
  call((core) => core.assertSubmissionTransportShape(toCoreJson(submission)), submissionError)
}

/**
 * Independent authority for opening a submission as an approver: the JWT organization, the
 * requested submission id, the Agent and its current signing key publication from the Agent
 * directory, and the approver keys opened from the caller's own wraps.
 */
export interface SubmissionApproverAuthority {
  organizationId: string
  submissionId: string
  agentId: string
  agentSigningKey: SigningKeyPublication
  approverKeys: Pick<OpenedApproverKeys, 'keyVersion' | 'messagePublicKey' | 'messageKeyFingerprint'>
    & { messagePrivateKey: SecretKeyHandle, messageKeySuiteId?: string }
}

/** Verifies and opens a submission in the contract's validation order; the payload holds plaintext secrets. */
export async function openSubmissionAsApprover(submission: unknown, authority: SubmissionApproverAuthority): Promise<Record<string, unknown>> {
  const { approverKeys, ...context } = authority
  const approver = { keyVersion: approverKeys.keyVersion, messageKeyFingerprint: approverKeys.messageKeyFingerprint, messageKeySuiteId: approverKeys.messageKeySuiteId }
  return JSON.parse(call((core) => core.openSubmissionAsApprover(
    toCoreJson(submission), toCoreJson(context), toCoreJson(approver), approverKeys.messagePublicKey, approverKeys.messagePrivateKey,
  ), submissionError)) as Record<string, unknown>
}

/** Self-contained manifest checks: wire shape, organization, fingerprints, self-signature and continuity pairing. */
export async function verifyApproverManifest(manifest: unknown, organizationId: string): Promise<void> {
  call((core) => core.verifyApproverManifest(toCoreJson(manifest), toCoreJson(organizationId)), submissionError)
}

/** The trust anchor a manifest chain starts from: the last manifest the verifier accepted. */
export interface PinnedApproverManifest {
  signatureSuiteId: string
  keyVersion: number
  manifestRevision: string
  signingPublicKey: string
  messageKeyFingerprint: string
}

/** Trust-on-first-use chain rules; the signing suite of each step comes from the pinned predecessor. */
export async function verifyApproverManifestChain(
  manifests: readonly OrganizationApproverManifest[],
  organizationId: string,
  pin: PinnedApproverManifest | null = null,
): Promise<PinnedApproverManifest | null> {
  return JSON.parse(call((core) => core.verifyApproverManifestChain(toCoreJson(manifests), toCoreJson(organizationId), toCoreJson(pin)), submissionError)) as PinnedApproverManifest | null
}

/** Independent authority for opening the caller's own approver wraps. */
export interface ApproverMemberAuthority {
  organizationId: string
  memberId: string
  memberKeyVersion: number
  memberKey: { keySuiteId: string, privateKey: KeyInput }
}

/** Opens the caller's two approver wraps and binds them to a manifest whose public keys they must reproduce. */
export async function openOwnApproverKeys(
  manifest: OrganizationApproverManifest,
  wraps: readonly ApproverKeyWrap[],
  authority: ApproverMemberAuthority,
): Promise<OpenedApproverKeys> {
  const { memberKey, ...context } = authority
  const opened = withKey('member-private-key', memberKey.privateKey, (key) => call((core) => core.openOwnApproverKeys(
    toCoreJson(manifest), toCoreJson(wraps), toCoreJson({ ...context, memberKeySuiteId: memberKey.keySuiteId }), key,
  ), submissionError))
  try {
    const summary = JSON.parse(opened.summary) as { keyVersion: number, manifest: OrganizationApproverManifest, messagePublicKey: string, messageKeyFingerprint: string, messageKeySuiteId: string }
    return {
      ...summary,
      messagePublicKey: fromBase64Url(summary.messagePublicKey),
      messagePrivateKey: opened.takeMessagePrivateKey(),
      signingSecret: opened.takeSigningSecret(),
    }
  } finally {
    opened.free()
  }
}

export async function computeApproverSetDigest(
  approvers: readonly { memberId: string, memberKeyVersion: number, memberKeyFingerprint: string }[],
): Promise<string> {
  return call((core) => core.computeApproverSetDigest(toCoreJson(approvers)), submissionError)
}

/** One approver as listed by the authoritative approver set. */
export interface ApproverRecipient {
  memberId: string
  memberKeyVersion: number
  memberKeyFingerprint: string
  memberPublicKey: string
  /** Suite of `memberPublicKey` in the Member key directory; absent means the legacy suite. */
  memberKeySuiteId?: string | null
  hasWrap: boolean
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
  memberKey: { keySuiteId: string, privateKey: KeyInput }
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

/**
 * The manifest and wraps of one approver key-set change, built in the core: new key sets get a
 * fresh X-Wing message key and a hybrid signing key from a fresh root, `addApprovers` re-wraps
 * the published v3 keys and `rotate` is proven by the previous key. Private keys leave only as wraps.
 */
export async function buildApproverKeySetChange(input: ApproverKeySetChangeInput): Promise<ApproverKeySetChange> {
  const { memberKey, currentKeys, ...fields } = input
  const context = {
    ...fields,
    memberKeySuiteId: memberKey.keySuiteId,
    ...(currentKeys ? { currentKeys: { messageKeySuiteId: currentKeys.messageKeySuiteId } } : {}),
  }
  // Without current keys the core receives empty placeholders and ignores them.
  const message = currentKeys?.messagePrivateKey ?? SecretKeyHandle.importBytes('approver-message-private-key', new Uint8Array(0))
  const signing = currentKeys?.signingSecret ?? SecretKeyHandle.importBytes('signing-private-key', new Uint8Array(0))
  try {
    return JSON.parse(withKey('member-private-key', memberKey.privateKey, (key) => call((core) => core.buildApproverKeySetChange(
      toCoreJson(context), key, Boolean(currentKeys), message, signing,
    ), submissionError))) as ApproverKeySetChange
  } finally {
    if (!currentKeys) { message.free(); signing.free() }
  }
}
