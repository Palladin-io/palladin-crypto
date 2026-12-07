/**
 * Build-time copy of palladin-protocol `contracts/signature-suite/v1/registry.json`.
 * There is no runtime registration or negotiation: a suite is usable only when
 * it is listed here and implemented in `./suites`.
 */

export const SIGNATURE_SUITE_PROTOCOL_VERSION = 2

export const SIGNATURE_SUITE = {
  ed25519: 'palladin-ed25519-v1',
  ed25519MlDsa65: 'palladin-ed25519-mldsa65-v1',
} as const

export type SignatureSuiteId = (typeof SIGNATURE_SUITE)[keyof typeof SIGNATURE_SUITE]

export type SignatureSuiteStatus = 'active' | 'read-only' | 'retired'

export const SIGNATURE_SUITES: Readonly<Record<SignatureSuiteId, { readonly status: SignatureSuiteStatus }>> = Object.freeze({
  'palladin-ed25519-v1': { status: 'active' },
  'palladin-ed25519-mldsa65-v1': { status: 'active' },
})

export const SIGNATURE_SUITE_LIFECYCLE: Readonly<Record<SignatureSuiteStatus, { readonly sign: boolean, readonly verify: boolean }>> = Object.freeze({
  active: { sign: true, verify: true },
  'read-only': { sign: false, verify: true },
  retired: { sign: false, verify: false },
})

export const SIGNING_KEY_KIND = {
  agentSigning: 2,
  vaultSigning: 3,
  organizationApproverSigning: 7,
  browserHostSigning: 8,
  sharedUnlockProofSigning: 9,
} as const

export const SIGNATURE_SUITE_ERROR_CODES = [
  'unsupported-suite',
  'suite-not-writable',
  'malformed-publication',
  'signer-mismatch',
  'suite-mismatch',
  'invalid-context',
  'malformed-signature',
  'verification-failed',
] as const

export type SignatureSuiteErrorCode = (typeof SIGNATURE_SUITE_ERROR_CODES)[number]

/** Carries only a registry error code; never key material or signed content. */
export class SignatureSuiteError extends Error {
  readonly code: SignatureSuiteErrorCode

  constructor(code: SignatureSuiteErrorCode) {
    super(code)
    this.name = 'SignatureSuiteError'
    this.code = code
  }
}

export function isSignatureSuiteId(value: unknown): value is SignatureSuiteId {
  return typeof value === 'string' && Object.hasOwn(SIGNATURE_SUITES, value)
}
