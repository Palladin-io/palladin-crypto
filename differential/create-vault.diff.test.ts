/**
 * Removal gate: the web `create-vault-protocol` payload is produced by the Rust core. The
 * reference implementation opens every part: the creator's Vault key, the metadata, the Vault
 * Discovery key and both Vault private keys, whose public keys and fingerprints must match the
 * published contracts.
 */
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import * as current from '../src/index'
import * as reference from './reference/src/index'
import * as referenceVault from './reference/src/vault-protocol'
import { settings } from './harness'
import { importKey } from '../src/testing/legacy/bytes'

const ids = { vaultId: '11112222-3333-4444-8555-666677778888', organizationId: '00112233-4455-6677-8899-aabbccddeeff', memberId: 'fedcba98-7654-4321-8765-abcdefabcdef' }
const b64url = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url')

describe('create-vault payload', () => {
  it('opens completely with the reference implementation', async () => {
    const metadata = fc.record({
      schema: fc.constant('palladin.member-vault-metadata.v1' as const), name: fc.constantFrom('Personal', 'Zespół', 'Ops ✓'),
      description: fc.constantFrom(null, 'Shared'), icon: fc.constant(null), color: fc.constantFrom(null, '#AABBCC'), grantMode: fc.constantFrom('granular', 'full'),
    })
    await fc.assert(fc.asyncProperty(metadata, fc.integer({ min: 1, max: 4 }), async (meta, memberKeyVersion) => {
      const member = await reference.generateRecipientKeyPair()
      const payload = await current.createVaultProtocolPayload({ ...ids, memberKeyVersion, memberKey: { keySuiteId: member.keySuiteId, privateKey: importKey('member-private-key', member.privateKey) }, metadata: meta as never })
      const projection = { id: ids.vaultId, organizationId: ids.organizationId, metadataRevision: '1', memberKeyGeneration: 1,
        currentKeyEpoch: { vaultKeyVersion: 1 }, memberVaultMetadata: payload.memberVaultMetadata, memberVaultKey: payload.creatorVaultKey }
      const opened = await referenceVault.openVaultProjection(projection as never,
        { keySuiteId: member.keySuiteId, keyKind: 5, keyVersion: memberKeyVersion, publicKey: member.publicKey, privateKey: member.privateKey }, ids.memberId)
      expect(opened.metadata).toEqual(meta)
      expect(await referenceVault.openVaultDerivedEnvelope(payload.discoveryKey as never, opened.vaultKey)).toHaveLength(32)
      const [agentPrivate, signingPrivate] = payload.vaultPrivateKeys
      const agentKey = await referenceVault.openVaultDerivedEnvelope(agentPrivate as never, opened.vaultKey)
      const agentPublic = await reference.deriveRecipientPublicKey(payload.vaultAgentMessagePublicKey.schemeId, agentKey)
      expect(b64url(agentPublic)).toBe(payload.vaultAgentMessagePublicKey.encodedPublicKey)
      expect(b64url(reference.computeRecipientFingerprint(payload.vaultAgentMessagePublicKey.schemeId, 4, agentPublic))).toBe(payload.vaultAgentMessagePublicKey.fingerprint)
      const signingKey = await referenceVault.openVaultDerivedEnvelope(signingPrivate as never, opened.vaultKey)
      const signing = payload.vaultManifestSigningPublicKey
      expect(b64url(await reference.deriveSigningPublicKey(signing.schemeId as never, signingKey))).toBe(signing.encodedPublicKey)
      const publication = { signatureSuiteId: signing.schemeId, keyKind: 3, keyVersion: 1, publicKey: signing.encodedPublicKey }
      expect(b64url(reference.signingKeyFingerprint(publication))).toBe(signing.fingerprint)
      expect(payload.currentKeyEpoch).toEqual({ vaultKeyVersion: 1, vdkVersion: 1, agentMessageKeyVersion: 1, manifestSigningKeyVersion: 1 })
      const sealed = await current.sealVaultDerivedEnvelope(importKey('vault-key', opened.vaultKey), payload.discoveryKey.descriptor, new Uint8Array(32).fill(7))
      expect(await referenceVault.openVaultDerivedEnvelope(sealed as never, opened.vaultKey)).toEqual(new Uint8Array(32).fill(7))
    }), settings(100)) // randomized cross-implementation matrix (fresh randomness on both sides)
  })

  it('refuses invalid Member key versions and metadata before generating anything', async () => {
    const member = await reference.generateRecipientKeyPair()
    const valid = { schema: 'palladin.member-vault-metadata.v1', name: 'Personal', description: null, icon: null, color: null, grantMode: 'granular' }
    for (const memberKeyVersion of [0, -1, 1.5, Number.NaN]) {
      await expect(current.createVaultProtocolPayload({ ...ids, memberKeyVersion, memberKey: { keySuiteId: member.keySuiteId, privateKey: importKey('member-private-key', member.privateKey) }, metadata: valid as never })).rejects.toThrow(RangeError)
    }
    await expect(current.createVaultProtocolPayload({ ...ids, memberKeyVersion: 1, memberKey: { keySuiteId: member.keySuiteId, privateKey: importKey('member-private-key', member.privateKey) }, metadata: { ...valid, name: '' } as never })).rejects.toThrow()
  })
})
