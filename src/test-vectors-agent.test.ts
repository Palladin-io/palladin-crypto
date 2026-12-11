import { describe, expect, it } from 'vitest'
import { toBase64 } from './encoding'
import { buildCanonicalGrantEnvelope } from './grant-protocol'
import { parseGrantPayload, type MemberSecretV1 } from './current-vault-plaintext'
import { buildAgentSubmission, generateAgentKeyPair, openAgentDiscoveryAsAgent, openGrantEnvelopeAsAgent, resignAgentSubmission } from './test-vectors'
import { buildApproverKeySetChange, openOwnApproverKeys, openSubmissionAsApprover } from './approver-submission'
import { computeRecipientFingerprint, generateRecipientKeyPairHandle } from './key-wrapper/key-wrapper'
import { toBase64Url } from './encoding'
import { sealCurrentCanonicalEntry } from './entry-protocol'
import { wrapKeyForRecipient } from './vault-key-wrapping'
import { projectAgentDiscovery } from './current-vault-plaintext'
import { SecretKeyHandle } from './key-handle'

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

  it('reads AgentDiscovery with a Vault Discovery key wrapped to the agent, only for its coordinates', async () => {
    const agent = { ...generateAgentKeyPair(), keyVersion: 2 }
    const vaultKey = SecretKeyHandle.importBytes('vault-key', new Uint8Array(32).fill(4))
    const vdk = SecretKeyHandle.importBytes('vault-discovery-key', new Uint8Array(32).fill(5))
    const coordinates = { organizationId: scope.organizationId, vaultId: scope.vaultId, entryId: scope.entryId, revision: '1',
      vaultKeyVersion: 1, vdkVersion: 3, memberKeyGeneration: 1 }
    const envelopes = await sealCurrentCanonicalEntry(coordinates, secret, vaultKey, vdk, 1)
    const wrappedVdk = await wrapKeyForRecipient(vdk, { keySuiteId: agent.keySuiteId, keyKind: 1, keyVersion: 2, publicKey: agent.publicKey }, {
      purpose: 2, scope: { organizationId: scope.organizationId, vaultId: scope.vaultId, agentId: scope.agentId },
      resourceRevision: '3', wrappedKeyVersion: 3,
    } as never)
    const expected = { organizationId: scope.organizationId, vaultId: scope.vaultId, agentId: scope.agentId, vdkVersion: 3 }
    expect(openAgentDiscoveryAsAgent(envelopes.agentDiscovery as never, { wrappedVdk, agent, expected })).toEqual(projectAgentDiscovery(secret))
    expect(() => openAgentDiscoveryAsAgent(envelopes.agentDiscovery as never, { wrappedVdk, agent, expected: { ...expected, vdkVersion: 4 } })).toThrow()
    expect(() => openAgentDiscoveryAsAgent(envelopes.agentDiscovery as never, { wrappedVdk, agent, expected: { ...expected, agentId: scope.grantId } })).toThrow()
    for (const handle of [vaultKey, vdk]) handle.free()
  })

  it('builds an Agent submission the approvers of a fresh key set open, and re-signs edited copies', async () => {
    const member = await generateRecipientKeyPairHandle()
    const memberId = 'dddddddd-eeee-4fff-8000-111111111111'
    const recipient = {
      memberId, memberKeyVersion: 1, memberKeySuiteId: member.keySuiteId, hasWrap: false,
      memberPublicKey: toBase64Url(member.publicKey),
      memberKeyFingerprint: toBase64Url(computeRecipientFingerprint(member.keySuiteId, 5, member.publicKey)),
    }
    const memberKey = { keySuiteId: member.keySuiteId, privateKey: member.privateKey }
    const keySet = await buildApproverKeySetChange({ kind: 'bootstrap', organizationId: scope.organizationId, memberId, memberKey,
      challenge: { issuedAt: '2026-12-11T10:00:00Z', approverSetRevision: '1', approvers: [recipient] } })
    const approverKeys = await openOwnApproverKeys(keySet.manifest, keySet.wraps, { organizationId: scope.organizationId, memberId, memberKeyVersion: 1, memberKey })
    const identity = { organizationId: scope.organizationId, submissionId: scope.grantId, agentId: scope.agentId, submissionKind: 1, entryType: 1,
      target: { kind: 'new' } }
    const content = { username: 'alice', password: 'synthetic-password', url: 'http://insecure.example' }
    const built = buildAgentSubmission({ ...identity, approverManifest: keySet.manifest, payload: content, label: 'Synthetic' })
    const authority = { organizationId: scope.organizationId, submissionId: scope.grantId, agentId: scope.agentId,
      agentSigningKey: built.agentSigningKey, approverKeys }
    // The content breaks the contract on purpose; the approver refuses it after every binding verifies.
    await expect(openSubmissionAsApprover(built.submission, authority)).rejects.toThrow()
    const valid = buildAgentSubmission({ ...identity, approverManifest: keySet.manifest, payload: { ...content, url: 'https://example.com' }, label: 'Synthetic' })
    const opened = await openSubmissionAsApprover(valid.submission, { ...authority, agentSigningKey: valid.agentSigningKey })
    expect(JSON.stringify(opened)).toContain('synthetic-password')
    const moved = resignAgentSubmission({ ...valid.submission, submissionId: scope.entryId }, valid.agentSigningSecret)
    await expect(openSubmissionAsApprover(moved, { ...authority, submissionId: scope.entryId, agentSigningKey: valid.agentSigningKey })).rejects.toThrow()
    approverKeys.messagePrivateKey.free()
    approverKeys.signingSecret.free()
    member.privateKey.free()
  })
})
