import { describe, expect, it } from 'vitest'
import { toBase64 } from './encoding'
import { buildCanonicalGrantEnvelope } from './grant-protocol'
import { parseGrantPayload, type MemberSecretV1 } from './current-vault-plaintext'
import { generateAgentKeyPair, openGrantEnvelopeAsAgent } from './test-vectors'

const secret: MemberSecretV1 = {
  schema: 'palladin.member-secret.v1', memberLabel: 'Database', agentLabel: 'Database',
  discoverable: true, description: null, icon: null, color: null, entryType: 'credential',
  agentFieldAccess: {
    memberLabel: 'never', agentLabel: 'discovery', description: 'never', icon: 'never', color: 'never',
    entryType: 'discovery', 'credential.username': 'onGrantValue', 'credential.password': 'onGrantValue',
    'credential.url': 'never', 'credential.urlDomain': 'discovery', 'credential.totp': 'never', notes: 'never',
  },
  content: { username: 'alice', password: 'secret', url: null, urlDomain: null, totp: null, notes: null, customFields: [] },
}
const scope = {
  organizationId: '00112233-4455-6677-8899-aabbccddeeff', vaultId: '11112222-3333-4444-8555-666677778888',
  entryId: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee', grantId: 'bbbbbbbb-cccc-4ddd-8eee-ffffffffffff',
  agentId: 'cccccccc-dddd-4eee-8fff-000000000000',
}

describe('agent simulation in the test package', () => {
  it('opens a Grant envelope the Member produced, only with the bindings it was sealed for', async () => {
    const agent = { ...generateAgentKeyPair(), keyVersion: 4 }
    const envelope = await buildCanonicalGrantEnvelope({
      ...scope, entryRevision: '7', memberKeyGeneration: 3,
      agentPublicKey: toBase64(agent.publicKey), agentKeySuiteId: agent.keySuiteId, recipientKeyVersion: 4,
      grantEnvelopeRevision: '8', grantKeyVersion: 5, approvedFieldIds: ['credential.password'], approvedMethods: 1, secret,
    })
    const expected = {
      ...scope, resourceRevision: '8', keyVersion: 5, memberKeyGeneration: 3, entryRevision: '7',
      methods: 1, deliveryPolicy: envelope.descriptor.binding.deliveryPolicy, fieldIds: ['credential.password'],
    }
    expect(parseGrantPayload(openGrantEnvelopeAsAgent(envelope, agent, expected))).toEqual({
      schema: 'palladin.grant-payload.v1', entryType: 'credential',
      fields: [{ id: 'credential.password', kind: 'concealed', mode: 'value', value: 'secret' }],
    })
    expect(() => openGrantEnvelopeAsAgent(envelope, agent, { ...expected, methods: 2 })).toThrow()
    expect(() => openGrantEnvelopeAsAgent(envelope, agent, { ...expected, agentId: scope.grantId })).toThrow()
  })
})
