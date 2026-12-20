/**
 * Removal gate, step 5: grant envelope producer (GrantPayload v1/v2/v3). Every deterministic part
 * (descriptors, bindings, field IDs, commitments) agrees; the randomized ciphertext and the
 * wrapped DEK open with the other implementation's primitives.
 */
import fc from 'fast-check'
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'
import * as current from '../src/index'
import * as reference from './reference/src/index'
import { requireCryptoSuite } from './reference/src/crypto-suite'
import { RUNS, outcomeAsync, settings } from './harness'

const secret = (password: string, totp: boolean) => ({
  schema: 'palladin.member-secret.v1', memberLabel: 'Synthetic', agentLabel: null, discoverable: false,
  description: null, icon: null, color: null, entryType: 'credential',
  agentFieldAccess: {
    memberLabel: 'never', agentLabel: 'never', description: 'never', icon: 'never', color: 'never', entryType: 'never',
    'credential.username': 'onGrantValue', 'credential.password': 'onGrantValue', 'credential.url': 'never',
    'credential.urlDomain': 'never', 'credential.totp': totp ? 'onGrantDerived' : 'never', notes: 'onGrantValue',
  },
  content: {
    username: 'synthetic-user', password, url: null, urlDomain: null,
    totp: totp ? { secret: 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP', algorithm: 'SHA1', digits: 6, period: 30, issuer: null, account: null } : null,
    notes: null, customFields: [],
  },
})

async function openGrant(envelope: Record<string, any>, recipient: Record<string, unknown>) {
  const dek = await reference.openKey(envelope.wrappedGrantDek.descriptor, envelope.wrappedGrantDek.encodedSealedKeyPackage, recipient as never)
  const model = reference.toEnvelopeDescriptor(envelope.descriptor)
  const { resourceRevision: _, ...kdf } = model
  const key = await reference.deriveVaultSubkey(dek, kdf)
  const binding = envelope.descriptor.binding
  const expiresAt = binding.expiresAt === null ? undefined : (() => {
    const millis = Date.parse(binding.expiresAt)
    const fraction = /(?:\.(\d{1,9}))?(?:Z|[+-]\d{2}:\d{2})$/.exec(binding.expiresAt)?.[1] ?? ''
    return { seconds: BigInt(Math.floor(millis / 1000)), nanoseconds: Number(fraction.padEnd(9, '0')) }
  })()
  const aad = reference.encodeDeliveryBoundGrantAad(model, {
    entryRevision: BigInt(binding.entryRevision), wrapperSuiteId: binding.wrapperSuiteId,
    recipientKeyVersion: binding.recipientKeyVersion, recipientKeyFingerprint: reference.fromBase64Url(binding.recipientKeyFingerprint),
    methods: binding.approvedMethods, deliveryPolicy: binding.deliveryPolicy,
    fieldSetCommitment: reference.fromBase64Url(binding.fieldSetCommitment), expiresAt,
    remainingUses: binding.remainingUses ?? undefined,
  } as never)
  const bytes = await requireCryptoSuite('palladin-vault-xchacha-v1').open({ payload: reference.fromBase64Url(envelope.encodedSuitePayload) as never, key, aad })
  return JSON.parse(new TextDecoder().decode(bytes))
}

const deterministic = (envelope: Record<string, any>) => ({
  descriptor: envelope.descriptor,
  wrapper: envelope.wrappedGrantDek.descriptor,
  fieldIds: envelope.fieldIds,
})

describe('grant envelopes', () => {
  // GrantPayload v1 projects TOTP to the code at Date.now(); both implementations see one clock.
  beforeAll(() => { vi.useFakeTimers({ toFake: ['Date'] }); vi.setSystemTime(1_900_000_000_000) })
  afterAll(() => { vi.useRealTimers() })

  it('agree on every deterministic part and open with the other implementation', async () => {
    const pair = await reference.generateRecipientKeyPair()
    const recipient = { keySuiteId: pair.keySuiteId, keyKind: 1, keyVersion: 3, publicKey: pair.publicKey, privateKey: pair.privateKey }
    await fc.assert(fc.asyncProperty(
      fc.string({ maxLength: 16 }), fc.boolean(), fc.constantFrom(1, 2, 3), fc.constantFrom(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 16, 17, 32, 48, 64),
      fc.subarray(['credential.username', 'credential.password', 'credential.totp', 'notes', 'credential.url'], { minLength: 0 }),
      fc.option(fc.constantFrom('2030-01-01T00:00:00Z', '2030-01-01T00:00:00.123456789+02:00', 'not a date'), { nil: undefined }),
      fc.option(fc.integer({ min: 0, max: 5 }), { nil: undefined }), fc.constantFrom(0, 1, 2),
      async (password, totp, version, methods, fieldIds, expiresAt, remainingUses, deliveryPolicy) => {
        const input = {
          organizationId: '11111111-1111-4111-8111-111111111111', vaultId: '22222222-2222-4222-8222-222222222222',
          entryId: '33333333-3333-4333-8333-333333333333', grantId: '44444444-4444-4444-8444-444444444444',
          agentId: '55555555-5555-4555-8555-555555555555', entryRevision: '9', memberKeyGeneration: 2,
          agentPublicKey: reference.toBase64(pair.publicKey), agentKeySuiteId: pair.keySuiteId, recipientKeyVersion: 3,
          grantEnvelopeRevision: '4', grantKeyVersion: 1, approvedFieldIds: fieldIds, approvedMethods: methods,
          deliveryPolicy: deliveryPolicy as 0 | 1 | 2, expiresAt, remainingUses, secret: secret(password, totp) as never,
        }
        const build = (impl: typeof current | typeof reference) => () => (version === 3 ? impl.buildCanonicalGrantEnvelopeV3(input)
          : version === 2 ? impl.buildCanonicalGrantEnvelopeV2(input) : impl.buildCanonicalGrantEnvelope(input))
        const fresh = await outcomeAsync(build(current))
        const old = await outcomeAsync(build(reference))
        expect(fresh.ok).toBe(old.ok)
        if (!fresh.ok || !old.ok) {
          expect(fresh).toEqual(old)
          return
        }
        const made = await build(current)() as Record<string, any>
        const baseline = await build(reference)() as Record<string, any>
        expect(deterministic(made)).toEqual(deterministic(baseline))
        const payload = await openGrant(made, recipient)
        const expected = await openGrant(baseline, recipient)
        expect(payload).toEqual(expected)
      },
    ), settings(Math.min(RUNS, 2_000)))
  })
})
