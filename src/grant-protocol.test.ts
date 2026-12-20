import { describe, expect, it, vi } from 'vitest'
import { fromBase64Url, toBase64 } from './encoding'
import {
  buildCanonicalGrantEnvelope, buildCanonicalGrantEnvelopeV2, buildCanonicalGrantEnvelopeV3, buildCanonicalGrantEnvelopeV4,
  buildCanonicalGrantEnvelopeV5, GRANT_METHODS,
} from './grant-protocol'
import { listGrantableFieldIds } from './current-vault-plaintext'
import passkeyVectors from '../vectors/local/passkey-v1/vectors.json'
import { encodeDeliveryBoundGrantAad } from './canonical-aad'
import { wipe } from './sodium'
import { toEnvelopeDescriptor } from './vault-envelope'
import { KEY_WRAPPER_SUITE } from './key-wrapper/registry'
import type { MemberSecretV1 } from './current-vault-plaintext'
import { getCryptoProvider } from './testing/legacy/provider/active-provider'
import { requireCryptoSuite } from './testing/legacy/crypto-suite'
import { deriveVaultSubkey } from './testing/legacy/hkdf'
import { generateRecipientKeyPair, openKey } from './testing/legacy/bytes'

const secret: MemberSecretV1 = {
  schema: 'palladin.member-secret.v1', memberLabel: 'Database', agentLabel: 'Database',
  discoverable: true, description: null, icon: null, color: null, entryType: 'credential',
  agentFieldAccess: {
    memberLabel: 'never', agentLabel: 'discovery', description: 'never', icon: 'never', color: 'never',
    entryType: 'discovery', 'credential.username': 'onGrantValue',
    'credential.password': 'onGrantValue', 'credential.url': 'never',
    'credential.urlDomain': 'discovery', 'credential.totp': 'never', notes: 'never',
  },
  content: {
    username: 'alice', password: 'secret', url: null, urlDomain: null, totp: null,
    notes: null, customFields: [],
  },
}

describe('passkey Grant (GrantPayload v4 and v5)', () => {
  const passkey = passkeyVectors.memberSecrets[0]!.memberSecret as unknown as MemberSecretV1
  const input = async () => {
    const agent = await generateRecipientKeyPair()
    return {
      organizationId: '00112233-4455-6677-8899-aabbccddeeff', vaultId: '11112222-3333-4444-8555-666677778888',
      entryId: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee', grantId: 'bbbbbbbb-cccc-4ddd-8eee-ffffffffffff',
      agentId: 'cccccccc-dddd-4eee-8fff-000000000000', entryRevision: '7', memberKeyGeneration: 3,
      agentPublicKey: toBase64(agent.publicKey), agentKeySuiteId: agent.keySuiteId, recipientKeyVersion: 4,
      grantEnvelopeRevision: '8', grantKeyVersion: 5, approvedFieldIds: listGrantableFieldIds(passkey),
      approvedMethods: 4, deliveryPolicy: 2 as const, secret: passkey,
    }
  }

  it.each([
    ['v4', buildCanonicalGrantEnvelopeV4],
    ['v5', buildCanonicalGrantEnvelopeV5],
  ])('seals the signing fields for Inject only (%s)', async (_version, build) => {
    const envelope = await build(await input())
    expect(envelope.fieldIds).toEqual(['passkey.algorithm', 'passkey.credentialId', 'passkey.privateKey', 'passkey.rpId', 'passkey.userHandle'])
    expect(envelope.descriptor.binding.approvedMethods).toBe(4)
    expect(envelope.descriptor.binding.deliveryPolicy).toBe(2)
    expect(JSON.stringify(envelope)).not.toContain(passkey.entryType === 'passkey' ? passkey.content.privateKey : '-')
  })

  it.each([
    ['payload v3', async () => buildCanonicalGrantEnvelopeV3(await input())],
    ['Get', async () => buildCanonicalGrantEnvelopeV4({ ...await input(), approvedMethods: 5 })],
    ['a standard delivery policy', async () => buildCanonicalGrantEnvelopeV4({ ...await input(), deliveryPolicy: 0 })],
    ['a partial field set', async () => buildCanonicalGrantEnvelopeV4({ ...await input(), approvedFieldIds: ['passkey.privateKey'] })],
    ['another Entry type', async () => buildCanonicalGrantEnvelopeV4({ ...await input(), secret, approvedFieldIds: ['credential.password'] })],
    ['Hermes in v5', async () => buildCanonicalGrantEnvelopeV5({ ...await input(), approvedMethods: 16 })],
    ['Playwright with Inject in v5', async () => buildCanonicalGrantEnvelopeV5({ ...await input(), approvedMethods: 36 })],
  ])('refuses %s', async (_name, build) => {
    await expect(build()).rejects.toThrow()
  })
})

describe('canonical Grant protocol', () => {
  it('approves Hermes and Playwright only in GrantPayload v5, for a credential with a URL', async () => {
    const agent = await generateRecipientKeyPair()
    const withUrl: MemberSecretV1 = {
      ...secret, agentFieldAccess: { ...secret.agentFieldAccess, 'credential.url': 'onGrantValue' },
      content: { ...secret.content, url: 'https://db.example.test' },
    }
    const input = (approvedMethods: number, approvedFieldIds: string[], source = withUrl) => ({
      organizationId: '00112233-4455-6677-8899-aabbccddeeff', vaultId: '11112222-3333-4444-8555-666677778888',
      entryId: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee', grantId: 'bbbbbbbb-cccc-4ddd-8eee-ffffffffffff',
      agentId: 'cccccccc-dddd-4eee-8fff-000000000000', entryRevision: '7', memberKeyGeneration: 3,
      agentPublicKey: toBase64(agent.publicKey), agentKeySuiteId: agent.keySuiteId, recipientKeyVersion: 4,
      grantEnvelopeRevision: '8', grantKeyVersion: 5, approvedFieldIds, approvedMethods, secret: source,
    })
    try {
      const both = GRANT_METHODS.hermes | GRANT_METHODS.playwright
      const envelope = await buildCanonicalGrantEnvelopeV5(input(both | GRANT_METHODS.get, ['credential.password', 'credential.url']))
      expect(envelope.descriptor.binding.approvedMethods).toBe(49)
      await expect(buildCanonicalGrantEnvelopeV3(input(both, ['credential.password', 'credential.url']))).rejects.toThrow(RangeError)
      await expect(buildCanonicalGrantEnvelopeV4(input(both, ['credential.password', 'credential.url']))).rejects.toThrow(RangeError)
      await expect(buildCanonicalGrantEnvelopeV5(input(GRANT_METHODS.call, ['credential.password']))).rejects.toThrow(RangeError)
      await expect(buildCanonicalGrantEnvelopeV5(input(GRANT_METHODS.hermes, ['credential.password']))).rejects.toThrow(RangeError)
      const withNotes: MemberSecretV1 = {
        ...withUrl, agentFieldAccess: { ...withUrl.agentFieldAccess, notes: 'onGrantValue' },
        content: { ...withUrl.content, notes: 'synthetic-notes' },
      }
      const notesEnvelope = await buildCanonicalGrantEnvelopeV5(input(GRANT_METHODS.hermes, ['credential.password', 'credential.url', 'notes'], withNotes))
      expect(notesEnvelope.fieldIds).toEqual(['credential.notes', 'credential.password', 'credential.url'])
    } finally {
      wipe(agent.privateKey); wipe(agent.publicKey)
    }
  })

  it.each([1, 2, 3, 5])('binds the selected fields and caller-provided revision/key version (payload v%i)', async (version) => {
    const agent = await generateRecipientKeyPair()
    try {
      const build = { 1: buildCanonicalGrantEnvelope, 2: buildCanonicalGrantEnvelopeV2, 3: buildCanonicalGrantEnvelopeV3, 5: buildCanonicalGrantEnvelopeV5 }[version]!
      const totpSource = { source: 'totp', secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', algorithm: 'SHA1', digits: 8, period: 30 } as const // gitleaks:allow (RFC 6238 Appendix B seed)
      const inputSecret: MemberSecretV1 = version === 1 ? secret : {
        ...secret, agentFieldAccess: { ...secret.agentFieldAccess, 'credential.totp': 'onGrantDerived' },
        content: { ...secret.content, totp: { secret: totpSource.secret, algorithm: totpSource.algorithm, digits: totpSource.digits, period: totpSource.period, issuer: null, account: null } },
      }
      // Source is supplied by the Member; the grant endpoint receives only ciphertext.
      const selected = version === 1 ? ['credential.password'] : ['credential.password', 'credential.totp']
      const envelope = await build({
        organizationId: '00112233-4455-6677-8899-aabbccddeeff',
        vaultId: '11112222-3333-4444-8555-666677778888',
        entryId: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
        grantId: 'bbbbbbbb-cccc-4ddd-8eee-ffffffffffff',
        agentId: 'cccccccc-dddd-4eee-8fff-000000000000',
        entryRevision: '7', memberKeyGeneration: 3,
        agentPublicKey: toBase64(agent.publicKey), agentKeySuiteId: agent.keySuiteId, recipientKeyVersion: 4,
        grantEnvelopeRevision: '8', grantKeyVersion: 5,
        approvedFieldIds: selected, approvedMethods: 1, secret: inputSecret,
      })
      expect(envelope.descriptor.resourceRevision).toBe('8')
      expect(envelope.descriptor.keyVersion).toBe(5)
      expect(envelope.wrappedGrantDek.descriptor.resourceRevision).toBe('8')
      expect(envelope.wrappedGrantDek.descriptor.wrappedKeyVersion).toBe(5)
      expect(envelope.fieldIds).toEqual(selected)
      const wrapper = envelope.wrappedGrantDek.descriptor
      expect(wrapper.wrapperSuiteId).toBe(KEY_WRAPPER_SUITE.active)
      expect(envelope.descriptor.binding.wrapperSuiteId).toBe(KEY_WRAPPER_SUITE.active)
      const grantDek = await openKey(wrapper, envelope.wrappedGrantDek.encodedSealedKeyPackage, {
        keySuiteId: agent.keySuiteId, keyKind: 1, keyVersion: 4, publicKey: agent.publicKey, privateKey: agent.privateKey,
      })
      const descriptor = toEnvelopeDescriptor(envelope.descriptor)
      const { resourceRevision, ...kdfContext } = descriptor
      void resourceRevision
      const payloadKey = await deriveVaultSubkey(grantDek, kdfContext)
      try {
        const aad = encodeDeliveryBoundGrantAad(descriptor, {
          entryRevision: 7n,
          wrapperSuiteId: envelope.descriptor.binding.wrapperSuiteId,
          recipientKeyVersion: envelope.descriptor.binding.recipientKeyVersion,
          recipientKeyFingerprint: fromBase64Url(envelope.descriptor.binding.recipientKeyFingerprint),
          methods: envelope.descriptor.binding.approvedMethods,
          deliveryPolicy: envelope.descriptor.binding.deliveryPolicy,
          fieldSetCommitment: fromBase64Url(envelope.descriptor.binding.fieldSetCommitment),
        })
        const suite = requireCryptoSuite(envelope.descriptor.cryptoSuiteId)
        const plaintext = await suite.open({ key: payloadKey, aad,
          payload: suite.validateEncodedPayload(fromBase64Url(envelope.encodedSuitePayload)) })
        const decoded = JSON.parse(new TextDecoder().decode(plaintext))
        expect(decoded).toEqual({
          schema: `palladin.grant-payload.v${version}`, entryType: 'credential', fields: [
            { id: 'credential.password', kind: 'concealed', mode: 'value', value: 'secret' },
            ...(version >= 2 ? [{ id: 'credential.totp', kind: 'totp', mode: 'derived', value: totpSource }] : []),
          ],
        })
        // The same ciphertext must not open under another scope or revision.
        for (const offset of [10, Math.floor(aad.length / 2), aad.length - 1]) {
          const substituted = new Uint8Array(aad); substituted[offset] ^= 1
          await expect(suite.open({ key: payloadKey, aad: substituted as typeof aad,
            payload: suite.validateEncodedPayload(fromBase64Url(envelope.encodedSuitePayload)) })).rejects.toThrow()
        }
        wipe(plaintext)
      } finally {
        wipe(payloadKey)
        wipe(grantDek)
      }
    } finally {
      wipe(agent.privateKey); wipe(agent.publicKey)
    }
  })

  it('refuses to seal a grant to an Agent key still published under the read-only suite', async () => {
    await getCryptoProvider().ready()
    const legacyAgent = getCryptoProvider().boxKeypair()
    const sealSpy = vi.spyOn(getCryptoProvider(), 'boxSeal')
    try {
      await expect(buildCanonicalGrantEnvelope({
        organizationId: '00112233-4455-6677-8899-aabbccddeeff',
        vaultId: '11112222-3333-4444-8555-666677778888',
        entryId: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
        grantId: 'bbbbbbbb-cccc-4ddd-8eee-ffffffffffff',
        agentId: 'cccccccc-dddd-4eee-8fff-000000000000', entryRevision: '1', memberKeyGeneration: 1,
        agentPublicKey: toBase64(legacyAgent.publicKey), agentKeySuiteId: KEY_WRAPPER_SUITE.legacy,
        recipientKeyVersion: 1, grantEnvelopeRevision: '1', grantKeyVersion: 1,
        approvedFieldIds: ['credential.password'], approvedMethods: 1, secret,
      })).rejects.toThrow('key-migration-pending')
      expect(sealSpy).not.toHaveBeenCalled()
    } finally {
      sealSpy.mockRestore()
      wipe(legacyAgent.privateKey); wipe(legacyAgent.publicKey)
    }
  })

  it('preserves selected methods with standard delivery for Script payloads', async () => {
    const agent = await generateRecipientKeyPair()
    const scriptSecret: MemberSecretV1 = {
      schema: 'palladin.member-secret.v1', memberLabel: 'Deploy', agentLabel: 'Deploy',
      discoverable: true, description: null, icon: null, color: null, entryType: 'script',
      agentFieldAccess: {
        memberLabel: 'never', agentLabel: 'discovery', description: 'never', icon: 'never', color: 'never',
        entryType: 'discovery', 'script.source': 'onGrantRuntime', 'script.interpreter': 'onGrantRuntime',
        'script.refs': 'onGrantRuntime', notes: 'never',
      },
      content: { source: 'echo ok', interpreter: 'bash', refs: [], notes: null, customFields: [] },
    }
    try {
      const envelope = await buildCanonicalGrantEnvelope({
        organizationId: '00112233-4455-6677-8899-aabbccddeeff',
        vaultId: '11112222-3333-4444-8555-666677778888',
        entryId: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
        grantId: 'bbbbbbbb-cccc-4ddd-8eee-ffffffffffff',
        agentId: 'cccccccc-dddd-4eee-8fff-000000000000', entryRevision: '1',
        memberKeyGeneration: 1, agentPublicKey: toBase64(agent.publicKey), agentKeySuiteId: agent.keySuiteId, recipientKeyVersion: 1,
        grantEnvelopeRevision: '1', grantKeyVersion: 1,
        approvedFieldIds: ['script.source'], approvedMethods: 6, secret: scriptSecret,
      })
      expect(envelope.fieldIds).toEqual(['script.source'])
      expect(envelope.descriptor.binding.approvedMethods).toBe(6)
      expect(envelope.descriptor.binding.deliveryPolicy).toBe(0)
    } finally {
      wipe(agent.privateKey); wipe(agent.publicKey)
    }
  })

  it('derives structural field IDs from the namespaced payload', async () => {
    const agent = await generateRecipientKeyPair()
    const notesSecret: MemberSecretV1 = {
      ...secret,
      content: { ...secret.content, notes: 'private note' },
      agentFieldAccess: { ...secret.agentFieldAccess, notes: 'onGrantValue' },
    }
    try {
      const envelope = await buildCanonicalGrantEnvelope({
        organizationId: '00112233-4455-6677-8899-aabbccddeeff',
        vaultId: '11112222-3333-4444-8555-666677778888',
        entryId: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
        grantId: 'bbbbbbbb-cccc-4ddd-8eee-ffffffffffff',
        agentId: 'cccccccc-dddd-4eee-8fff-000000000000',
        entryRevision: '1', memberKeyGeneration: 1,
        agentPublicKey: toBase64(agent.publicKey), agentKeySuiteId: agent.keySuiteId, recipientKeyVersion: 1,
        grantEnvelopeRevision: '1', grantKeyVersion: 1,
        approvedFieldIds: ['notes'], approvedMethods: 1, secret: notesSecret,
      })

      expect(envelope.fieldIds).toEqual(['credential.notes'])
    } finally {
      wipe(agent.privateKey); wipe(agent.publicKey)
    }
  })

  it('rejects the unregistered Credit Card preview from GrantPayload v1', async () => {
    const agent = await generateRecipientKeyPair()
    const cardSecret: MemberSecretV1 = {
      schema: 'palladin.member-secret.v1', memberLabel: 'Company card', agentLabel: 'Company card',
      discoverable: true, description: null, icon: null, color: null, entryType: 'creditCard',
      agentFieldAccess: {
        memberLabel: 'never', agentLabel: 'discovery', description: 'never', icon: 'never', color: 'never',
        entryType: 'discovery', 'creditCard.cardholderName': 'onGrantRuntime',
        'creditCard.cardNumber': 'onGrantRuntime', 'creditCard.expiryMonth': 'onGrantRuntime',
        'creditCard.expiryYear': 'onGrantRuntime', 'creditCard.billingAddress': 'never', notes: 'never',
      },
      content: {
        cardholderName: 'Ada Lovelace', cardNumber: '4242424242424242', expiryMonth: '12',
        expiryYear: '2030', billingAddress: null,
        notes: null, customFields: [],
      },
    }
    try {
      await expect(buildCanonicalGrantEnvelope({
        organizationId: '00112233-4455-6677-8899-aabbccddeeff',
        vaultId: '11112222-3333-4444-8555-666677778888',
        entryId: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
        grantId: 'bbbbbbbb-cccc-4ddd-8eee-ffffffffffff',
        agentId: 'cccccccc-dddd-4eee-8fff-000000000000', entryRevision: '1',
        memberKeyGeneration: 1, agentPublicKey: toBase64(agent.publicKey), agentKeySuiteId: agent.keySuiteId, recipientKeyVersion: 1,
        grantEnvelopeRevision: '1', grantKeyVersion: 1,
        approvedFieldIds: ['creditCard.cardNumber'], approvedMethods: 6, secret: cardSecret,
      })).rejects.toThrow(/not registered/)
    } finally {
      wipe(agent.privateKey); wipe(agent.publicKey)
    }
  })

  it('rejects fields outside the approved Agent policy', async () => {
    const agent = await generateRecipientKeyPair()
    try {
      await expect(buildCanonicalGrantEnvelope({
        organizationId: '00112233-4455-6677-8899-aabbccddeeff',
        vaultId: '11112222-3333-4444-8555-666677778888',
        entryId: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
        grantId: 'bbbbbbbb-cccc-4ddd-8eee-ffffffffffff',
        agentId: 'cccccccc-dddd-4eee-8fff-000000000000', entryRevision: '1',
        memberKeyGeneration: 1, agentPublicKey: toBase64(agent.publicKey), agentKeySuiteId: agent.keySuiteId, recipientKeyVersion: 1,
        grantEnvelopeRevision: '1', grantKeyVersion: 1,
        approvedFieldIds: ['credential.url'], approvedMethods: 1, secret,
      })).rejects.toThrow('not grantable')
    } finally {
      wipe(agent.privateKey); wipe(agent.publicKey)
    }
  })
})
