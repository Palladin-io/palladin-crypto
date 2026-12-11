import { describe, expect, it } from 'vitest'
import {
  encodeGrantPayloadV3, parseGrantPayloadV2, parseGrantPayloadV3, projectGrantPayloadV3,
  type MemberSecretV1,
} from './current-vault-plaintext'
import fixture from '../vectors/protocol/grant-payload/v3/vectors.json'

type Field = { id: string; kind: string; label?: string; value: unknown }
const labelled = fixture.vectors.find(({ id }) => id === 'credential-custom-labels')!
const fields = labelled.plaintext.fields as Field[]
const field = (id: string) => fields.find((candidate) => candidate.id === id)!
const { source: _source, ...totp } = field('credential.totp').value as Record<string, unknown>
const memberTotp = { ...totp, issuer: null, account: null } as never
const customFields = fields.filter(({ id }) => id.startsWith('custom:'))

function memberSecret(authTokenLabel = 'auth_token'): MemberSecretV1 {
  return {
    schema: 'palladin.member-secret.v1', entryType: 'credential', memberLabel: 'Synthetic',
    agentLabel: 'Synthetic', description: null, icon: null, color: null, discoverable: true,
    agentFieldAccess: {
      memberLabel: 'never', agentLabel: 'discovery', description: 'never', icon: 'never', color: 'never',
      entryType: 'discovery', 'credential.username': 'onGrantValue', 'credential.password': 'never',
      'credential.url': 'onGrantValue', 'credential.urlDomain': 'discovery', 'credential.totp': 'onGrantDerived',
      notes: 'never',
      ...Object.fromEntries(customFields.map(({ id, kind }) => [id, kind === 'totp' ? 'onGrantDerived' : 'onGrantValue'])),
    },
    content: {
      username: field('credential.username').value as string, password: 'not-granted',
      url: field('credential.url').value as string, urlDomain: null, totp: memberTotp, notes: null,
      customFields: customFields.map(({ id, kind, label, value }) => ({
        id, type: kind, label: label === 'auth_token' ? authTokenLabel : label!,
        value: kind === 'totp' ? memberTotp : value,
      })),
    },
  } as MemberSecretV1
}

const grantedIds = ['credential.username', 'credential.url', 'credential.totp', ...customFields.map(({ id }) => id)]

describe('GrantPayload v3 custom field labels', () => {
  it('produces the exact public labelled vector bytes', async () => {
    const payload = await projectGrantPayloadV3(memberSecret(), grantedIds)
    expect(new TextDecoder().decode(encodeGrantPayloadV3(payload))).toBe(labelled.plaintextCanonical)
    expect(() => parseGrantPayloadV2(encodeGrantPayloadV3(payload))).toThrow()
  })

  it.each(['', 'a'.repeat(129)])('refuses a label the Agent runtime would reject: %j', async (label) => {
    await expect(projectGrantPayloadV3(memberSecret(label), grantedIds)).rejects.toThrow()
  })

  it('carries a decomposed label in NFC, as the MemberSecret model normalizes structural text', async () => {
    const payload = await projectGrantPayloadV3(memberSecret('e\u0301'), grantedIds)
    expect(payload.fields.find(({ id }) => id === 'custom:0b5c7a8e-3f1d-4c2a-9e6b-1d2c3b4a5f60')?.label).toBe('\u00e9')
  })

  it('round-trips every public vector and rejects every invalid payload', () => {
    for (const vector of fixture.vectors) {
      const bytes = new TextEncoder().encode(vector.plaintextCanonical)
      expect(parseGrantPayloadV3(bytes)).toEqual(vector.plaintext)
      expect(encodeGrantPayloadV3(parseGrantPayloadV3(bytes))).toEqual(bytes)
    }
    for (const invalid of fixture.invalidPayloads) {
      expect(() => encodeGrantPayloadV3(invalid.plaintext as never), invalid.id).toThrow('Invalid GrantPayload v3')
    }
  })
})
