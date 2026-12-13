/**
 * Removal gate: GrantPayload v3 (v2 plus the Member's label on every granted custom field) against
 * the TypeScript producer, encoder and parser of 0.17.3 (#48).
 *
 * Intended divergences: the core validates the whole MemberSecret first, so an invalid
 * MemberSecret is refused even when its invalid part is not granted, and it normalizes structural
 * text such as custom field labels to NFC, so a decomposed label is granted in NFC where 0.17.3
 * refused the grant.
 */
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import * as current from '../src/current-vault-plaintext'
import * as reference from './reference/src/current-vault-plaintext'
import fixture from '../vectors/protocol/grant-payload/v3/vectors.json'
import { RUNS, outcome, outcomeAsync, settings } from './harness'

const CUSTOM = ['custom:0b5c7a8e-3f1d-4c2a-9e6b-1d2c3b4a5f60', 'custom:7d9e1f20-6a4b-4c3d-8e5f-0a1b2c3d4e5f']
const label = fc.oneof(
  fc.constantFrom('auth_token', 'ct0', 'Zażółć', 'é', 'Hangul 가', '', 'a'.repeat(128), 'a'.repeat(129)),
  fc.string({ minLength: 0, maxLength: 140 }),
)

function secret(labels: string[], kinds: string[]) {
  return {
    schema: 'palladin.member-secret.v1', memberLabel: 'Synthetic', agentLabel: null, discoverable: false,
    description: null, icon: null, color: null, entryType: 'key',
    agentFieldAccess: {
      memberLabel: 'never', agentLabel: 'never', description: 'never', icon: 'never', color: 'never', entryType: 'never',
      'key.value': 'onGrantValue', 'key.url': 'never', notes: 'never',
      ...Object.fromEntries(CUSTOM.map((id) => [id, 'onGrantValue'])),
    },
    content: {
      value: 'synthetic-key', url: null, notes: null,
      customFields: CUSTOM.map((id, index) => ({ id, label: labels[index], type: kinds[index], value: `value-${index}` })),
    },
  }
}

describe('GrantPayload v3', () => {
  it('projects the same labelled payload, apart from NFC normalization', async () => {
    await fc.assert(fc.asyncProperty(fc.array(label, { minLength: 2, maxLength: 2 }),
      fc.array(fc.constantFrom('text', 'concealed', 'multiline'), { minLength: 2, maxLength: 2 }),
      fc.subarray(['key.value', ...CUSTOM], { minLength: 1 }),
      async (labels, kinds, fieldIds) => {
        const memberSecret = secret(labels, kinds) as never
        const ours = await outcomeAsync(() => current.projectGrantPayloadV3(memberSecret, fieldIds))
        const theirs = await outcomeAsync(() => reference.projectGrantPayloadV3(memberSecret, fieldIds))
        const normalizedSecret = secret(labels.map((value) => value.normalize('NFC')), kinds) as never
        const valid = outcome(() => reference.encodeMemberSecret(normalizedSecret)).ok
        if (!valid) {
          // The core validates the whole MemberSecret; 0.17.3 checked only the granted fields.
          expect(ours.ok).toBe(false)
          return
        }
        expect(ours).toEqual(await outcomeAsync(() => reference.projectGrantPayloadV3(normalizedSecret, fieldIds)))
        if (theirs.ok) expect(ours).toEqual(theirs)
      }), settings(RUNS))
  })

  it('encodes and parses the same payloads and rejects the same mutations', () => {
    const base = fixture.vectors.map((vector) => vector.plaintext)
    const invalid = fixture.invalidPayloads.map((entry) => entry.plaintext)
    const mutate = (payload: Record<string, any>, change: string, value: string) => {
      const copy = structuredClone(payload)
      const field = copy.fields.find((candidate: Record<string, unknown>) => String(candidate.id).startsWith('custom:'))
        ?? copy.fields[0]
      if (change === 'label') field.label = value
      if (change === 'dropLabel') delete field.label
      if (change === 'builtInLabel') copy.fields[0].label = value
      if (change === 'schema') copy.schema = 'palladin.grant-payload.v2'
      return copy
    }
    fc.assert(fc.property(fc.constantFrom(...base, ...invalid), fc.constantFrom('none', 'label', 'dropLabel', 'builtInLabel', 'schema'), label,
      (payload, change, value) => {
        const candidate = change === 'none' ? payload : mutate(payload as never, change, value)
        const ours = outcome(() => current.encodeGrantPayloadV3(candidate as never))
        const theirs = outcome(() => reference.encodeGrantPayloadV3(candidate as never))
        expect(ours.ok).toBe(theirs.ok)
        if (!theirs.ok) return
        expect(ours).toEqual(theirs)
        const bytes = reference.encodeGrantPayloadV3(candidate as never)
        expect(outcome(() => current.parseGrantPayloadV3(bytes))).toEqual(outcome(() => reference.parseGrantPayloadV3(bytes)))
      }), settings(RUNS))
  })
})
