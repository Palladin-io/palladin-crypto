import { toCoreJson } from './core/json'
import { call } from './core/wasm'
import { listCanonicalGrantableFieldIds } from './canonical-grant-payload'
import { plaintextError, type MemberSecretV1 } from './current-vault-plaintext'
import { keyWrapperError } from './key-wrapper/registry'
import type { EnvelopeDescriptorContract } from './vault-envelope'
import type { KeyWrapperDescriptor } from './key-wrapper/key-wrapper'

/** GrantMethods bits (palladin-protocol `contracts/grant-methods/v1`). */
export const GRANT_METHODS = { get: 1, exec: 2, inject: 4, call: 8, hermes: 16, playwright: 32 } as const
/** Every bit a granular Grant may approve; Call is only for FULL and McpAccess Grants. */
export const GRANT_CREDENTIAL_DELIVERY_METHODS = 0x37

export const GRANT_DELIVERY_POLICY = { standard: 0, execOnly: 1, injectOnly: 2 } as const
export type GrantDeliveryPolicy = (typeof GRANT_DELIVERY_POLICY)[keyof typeof GRANT_DELIVERY_POLICY]
export const GRANT_DELIVERY_POLICY_NAME = {
  standard: 'standard',
  execOnly: 'execOnly',
  injectOnly: 'injectOnly',
} as const
export type GrantDeliveryPolicyName =
  (typeof GRANT_DELIVERY_POLICY_NAME)[keyof typeof GRANT_DELIVERY_POLICY_NAME]

export interface BuildGrantEnvelopeInput {
  organizationId: string; vaultId: string; entryId: string; grantId: string; agentId: string
  entryRevision: string; memberKeyGeneration: number
  /** Agent encryption key and its suite, both from the authenticated Agent key directory. */
  agentPublicKey: string; agentKeySuiteId: string; recipientKeyVersion: number
  grantEnvelopeRevision: string; grantKeyVersion: number; approvedFieldIds: string[]
  approvedMethods: number; deliveryPolicy?: 0 | 1 | 2
  expiresAt?: string; remainingUses?: number; secret: MemberSecretV1
}

export interface GrantableField {
  id: string
  label: string
  access: 'onGrantValue' | 'onGrantDerived' | 'onGrantRuntime'
}

export function listGrantableFields(secret: MemberSecretV1): GrantableField[] {
  const labels = new Map(secret.content.customFields.map((field) => [field.id, field.label]))
  const registered = new Set(listCanonicalGrantableFieldIds(secret))
  return Object.entries(secret.agentFieldAccess)
    .filter((entry): entry is [string, GrantableField['access']] =>
      registered.has(entry[0])
      && (entry[1] === 'onGrantValue' || entry[1] === 'onGrantDerived' || entry[1] === 'onGrantRuntime'))
    .map(([id, access]) => ({ id, access, label: labels.get(id) ?? id }))
    .sort((left, right) => left.label.localeCompare(right.label))
}

function instant(value?: string): { seconds: bigint; nanoseconds: number } | undefined {
  if (!value) return undefined
  const millis = Date.parse(value)
  if (!Number.isFinite(millis)) throw new TypeError('Invalid grant expiry')
  const match = /(?:\.(\d{1,9}))?(?:Z|[+-]\d{2}:\d{2})$/.exec(value)
  if (!match) throw new TypeError('Invalid grant expiry')
  return { seconds: BigInt(Math.floor(millis / 1000)), nanoseconds: Number((match[1] ?? '').padEnd(9, '0')) }
}

interface GrantBinding {
  entryRevision: string
  wrapperSuiteId: string
  recipientKeyVersion: number
  recipientKeyFingerprint: string
  approvedMethods: number
  deliveryPolicy: 0 | 1 | 2
  fieldSetCommitment: string
  expiresAt: string | null
  remainingUses: number | null
}

interface GrantEnvelope {
  descriptor: EnvelopeDescriptorContract<GrantBinding>
  encodedSuitePayload: string
  wrappedGrantDek: { descriptor: KeyWrapperDescriptor, encodedSealedKeyPackage: string }
  fieldIds: string[]
}

export function buildCanonicalGrantEnvelope(input: BuildGrantEnvelopeInput) {
  return buildGrantEnvelope(input, 1)
}

/** Explicit migration API: consumers must understand GrantPayload v2 before cutover. */
export function buildCanonicalGrantEnvelopeV2(input: BuildGrantEnvelopeInput) {
  return buildGrantEnvelope(input, 2)
}

/** GrantPayload v3 (v2 plus custom field labels). Requires a v3-capable Agent runtime. */
export function buildCanonicalGrantEnvelopeV3(input: BuildGrantEnvelopeInput) {
  return buildGrantEnvelope(input, 3)
}

/**
 * GrantPayload v4: one passkey, for an inject-only Grant (`approvedMethods: 4`, `deliveryPolicy: 2`)
 * with `approvedFieldIds` exactly `listCanonicalGrantableFieldIds(secret)`. The Agent runtime only
 * signs with it. Requires a v4-capable Agent runtime; other Entry types keep v3.
 */
export function buildCanonicalGrantEnvelopeV4(input: BuildGrantEnvelopeInput) {
  return buildGrantEnvelope(input, 4)
}

/**
 * GrantPayload v5: v3 that may approve Hermes and Playwright, or a passkey as in v4. Requires a
 * v5-capable Agent runtime. Hermes and Playwright need a key or credential with a URL.
 */
export function buildCanonicalGrantEnvelopeV5(input: BuildGrantEnvelopeInput) {
  return buildGrantEnvelope(input, 5)
}

async function buildGrantEnvelope(input: BuildGrantEnvelopeInput, version: 1 | 2 | 3 | 4 | 5) {
  const { secret, ...fields } = input
  // `Date.parse` semantics stay in TypeScript; the core receives the resulting instant.
  // An unparsable expiry is reported by the core at the contract's position in the checks.
  let expiresAtInstant: ReturnType<typeof instant> | 'invalid'
  try {
    expiresAtInstant = instant(input.expiresAt)
  } catch {
    expiresAtInstant = 'invalid'
  }
  const envelope = call((core) => core.buildGrantEnvelope(
    toCoreJson({ ...fields, expiresAtInstant }), toCoreJson(secret), version, Date.now(),
  ), (kind, detail) => keyWrapperError(kind, detail) ?? plaintextError(kind, detail))
  return JSON.parse(envelope) as GrantEnvelope
}
