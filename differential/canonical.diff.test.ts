/**
 * Removal gate, step 5: canonical Vault protocol 2 encodings (PLDNENV2, PLDNKDF2,
 * PLDNV2FS), including hostile JavaScript inputs.
 */
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import * as current from '../src/index'
import * as reference from './reference/src/index'
import { bytes, exact, outcome, outcomeAsync, settings, uuid } from './harness'

const same = (left: unknown, right: unknown) => expect(left).toEqual(right)

const hostile = fc.oneof(
  fc.constant(undefined), fc.constant(null), fc.constant(''), fc.constant(Number.NaN), fc.constant(-1),
  fc.constant(1.5), fc.constant(2 ** 53), fc.bigInt({ min: -(2n ** 70n), max: 2n ** 70n }), fc.string({ maxLength: 6 }), fc.boolean(),
)
const integer = (max: number) => fc.oneof({ weight: 8, arbitrary: fc.integer({ min: 0, max }) }, { weight: 2, arbitrary: hostile })
const revision = fc.oneof(
  { weight: 4, arbitrary: fc.integer({ min: 0, max: Number.MAX_SAFE_INTEGER }) },
  { weight: 4, arbitrary: fc.bigInt({ min: 0n, max: 2n ** 64n + 3n }) },
  { weight: 2, arbitrary: hostile },
)
const optionalId = fc.option(fc.oneof({ weight: 9, arbitrary: uuid }, { weight: 1, arbitrary: hostile }), { nil: undefined })

const descriptor = fc.record({
  protocolVersion: integer(3),
  cryptoSuiteId: fc.oneof(fc.constant('palladin-vault-xchacha-v1'), fc.string({ maxLength: 8 }), hostile),
  purpose: fc.oneof({ weight: 9, arbitrary: fc.integer({ min: 0, max: 11 }) }, { weight: 1, arbitrary: hostile }),
  organizationId: uuid,
  vaultId: fc.oneof({ weight: 9, arbitrary: uuid }, { weight: 1, arbitrary: hostile }),
  entryId: optionalId,
  grantOrRequestId: optionalId,
  agentId: optionalId,
  memberId: optionalId,
  resourceRevision: revision,
  keyVersion: integer(2 ** 32),
  memberKeyGeneration: fc.option(integer(2 ** 32), { nil: undefined }),
}, { requiredKeys: ['protocolVersion', 'cryptoSuiteId', 'purpose', 'organizationId', 'vaultId', 'resourceRevision', 'keyVersion'] })

const extension = fc.oneof(
  fc.constant(undefined),
  fc.record({ operation: integer(70_000) }),
  fc.record({ wrappingVkVersion: integer(2 ** 32) }),
  fc.record({
    wrapperSuiteId: fc.constantFrom('palladin-xwing-v1', 'palladin-x25519-sealed-box-v1', 'other'),
    recipientKeyVersion: integer(2 ** 32),
    recipientKeyFingerprint: fc.oneof({ weight: 9, arbitrary: exact(32) }, { weight: 1, arbitrary: bytes(0, 40) }),
    methods: integer(70_000),
  }),
  fc.record({
    entryRevision: revision,
    wrapperSuiteId: fc.constantFrom('palladin-xwing-v1', 'palladin-x25519-sealed-box-v1', 'other'),
    recipientKeyVersion: integer(2 ** 32),
    recipientKeyFingerprint: exact(32),
    methods: integer(70_000),
    fieldSetCommitment: fc.oneof({ weight: 9, arbitrary: exact(32) }, { weight: 1, arbitrary: bytes(0, 40) }),
    expiresAt: fc.option(fc.oneof(
      fc.record({ seconds: fc.oneof(fc.integer(), fc.bigInt({ min: -(2n ** 64n), max: 2n ** 64n })), nanoseconds: fc.integer({ min: -1, max: 1_000_000_000 }) }),
      fc.constant(null),
    ), { nil: undefined }),
    remainingUses: fc.option(integer(2 ** 32), { nil: undefined }),
    deliveryPolicy: fc.option(fc.oneof(fc.constantFrom(0, 1, 2, 3), hostile), { nil: undefined }),
  }, { requiredKeys: ['entryRevision', 'wrapperSuiteId', 'recipientKeyVersion', 'recipientKeyFingerprint', 'methods', 'fieldSetCommitment'] }),
)

describe('canonical encodings (deterministic, hostile inputs)', () => {
  it('PLDNENV2, delivery-bound grant AAD and PLDNKDF2 agree byte for byte or fail alike', () => {
    fc.assert(fc.property(descriptor, extension, (input, ext) => {
      same(outcome(() => current.encodeCanonicalEnvelopeAad(input as never, ext as never)),
        outcome(() => reference.encodeCanonicalEnvelopeAad(input as never, ext as never)))
      if (ext && 'fieldSetCommitment' in ext) {
        same(outcome(() => current.encodeDeliveryBoundGrantAad(input as never, ext as never)),
          outcome(() => reference.encodeDeliveryBoundGrantAad(input as never, ext as never)))
      }
      same(outcome(() => current.encodeCanonicalKdfContext(input as never)), outcome(() => reference.encodeCanonicalKdfContext(input as never)))
    }), settings())
  })

  it('field-set commitments agree', async () => {
    const fieldId = fc.oneof(
      { weight: 8, arbitrary: fc.stringMatching(/^[A-Za-z0-9._:-]{1,20}$/) },
      { weight: 1, arbitrary: fc.string({ maxLength: 10 }) },
      { weight: 1, arbitrary: hostile },
    )
    await fc.assert(fc.asyncProperty(fc.array(fieldId, { maxLength: 8 }), async (ids) => {
      same(await outcomeAsync(() => current.computeFieldSetCommitment(ids as never)), await outcomeAsync(() => reference.computeFieldSetCommitment(ids as never)))
    }), settings())
  })
})
