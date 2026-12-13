/**
 * Removal gate: the web `key-wrapper` (recipient wrapping, AgentWrappedVaultKey) and
 * `vault-v2-rotation` (Agent Discovery material) modules now come from the Rust core. Sealing is
 * randomized, so each side opens and verifies what the other produced, and both reject the same
 * substitutions.
 */
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import * as current from '../src/index'
import * as referenceIndex from './reference/src/index'
import * as referenceWrap from './reference/src/vault-key-wrapping'
import * as referenceRotation from './reference/src/vault-v2-rotation'
import * as referenceSigning from './reference/src/vault-signing-key'
import { exact, outcomeAsync, settings } from './harness'
import * as legacy from '../src/testing/legacy/compat'
import { importKey } from '../src/testing/legacy/bytes'

const ACTIVE = 'palladin-xwing-v1'
const LEGACY = 'palladin-x25519-sealed-box-v1'
const scope = { organizationId: '00112233-4455-6677-8899-aabbccddeeff', vaultId: '11112222-3333-4444-8555-666677778888' }
const agentId = 'fedcba98-7654-4321-8765-abcdefabcdef'
const grantId = '12345678-1234-4234-8234-1234567890ab'
const name = (outcome: { ok: boolean, error?: string }) => (outcome.ok ? 'ok' : outcome.error!.split(':')[0])
const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64')
const b64url = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url')
const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString('hex')

async function recipient(suite: string) {
  if (suite === ACTIVE) return referenceIndex.generateRecipientKeyPair()
  const sodium = await (await import('./reference/src/sodium-loader')).loadSodium()
  const pair = sodium.crypto_box_keypair()
  return { keySuiteId: suite, publicKey: pair.publicKey, privateKey: pair.privateKey }
}

async function vaultSigning(suite = 'palladin-ed25519-mldsa65-v1') {
  const pair = await referenceIndex.generateSigningKeyPair(suite as never)
  return { publication: { signatureSuiteId: suite, keyKind: 3, keyVersion: 1, publicKey: b64url(pair.publicKey) }, privateKey: pair.privateKey }
}

describe('recipient wrapping', () => {
  it('wraps and unwraps across implementations with identical descriptors', async () => {
    const binding = fc.oneof(
      fc.record({ purpose: fc.constant(1), scope: fc.constant({ ...scope, memberId: agentId }), resourceRevision: fc.constantFrom('1', '7'),
        wrappedKeyVersion: fc.integer({ min: 1, max: 3 }), memberKeyGeneration: fc.option(fc.integer({ min: 1, max: 3 }), { nil: undefined }) }),
      fc.record({ purpose: fc.constant(5), scope: fc.constant({ ...scope, grantOrRequestId: grantId, agentId, entryId: null as never }),
        resourceRevision: fc.constant('2'), wrappedKeyVersion: fc.constant(1), memberKeyGeneration: fc.constantFrom(undefined, null as never) }),
    )
    await fc.assert(fc.asyncProperty(fc.constantFrom(ACTIVE, LEGACY), exact(32), binding, fc.constantFrom(1, 5, 9), async (suite, key, wrapBinding, keyKind) => {
      const pair = await recipient(suite)
      const kind = wrapBinding.purpose === 1 ? 5 : 1
      const target = { keySuiteId: suite, keyKind: keyKind === 9 ? 9 : kind, keyVersion: 1, publicKey: pair.publicKey }
      const theirs = await outcomeAsync(() => referenceWrap.wrapKeyForRecipient(key, target, wrapBinding as never))
      const ours = await outcomeAsync(() => current.wrapKeyForRecipient(importKey('vault-key', key), target, wrapBinding as never))
      expect(name(ours)).toBe(name(theirs))
      if (!theirs.ok) return
      const theirWrapped = await referenceWrap.wrapKeyForRecipient(key, target, wrapBinding as never)
      const ourWrapped = await current.wrapKeyForRecipient(importKey('vault-key', key), target, wrapBinding as never)
      expect(ourWrapped.descriptor).toEqual(theirWrapped.descriptor)
      const own = { keySuiteId: suite, privateKey: pair.privateKey }
      // The expectation comes from the binding the test chose, never from a wrapper.
      const expected = { purpose: wrapBinding.purpose, scope: wrapBinding.scope, recipientKeyVersion: target.keyVersion,
        resourceRevision: wrapBinding.resourceRevision, wrappedKeyVersion: wrapBinding.wrappedKeyVersion } as never
      expect(hex(await referenceWrap.unwrapKeyForRecipient(ourWrapped as never, own, target.keyKind))).toBe(hex(key))
      expect(hex(await legacy.unwrapKeyForRecipient(theirWrapped, own, target.keyKind, expected))).toBe(hex(key))
      const wrong = { ...theirWrapped, descriptor: { ...theirWrapped.descriptor, wrappedKeyVersion: theirWrapped.descriptor.wrappedKeyVersion + 1 } }
      expect(name(await outcomeAsync(() => legacy.unwrapKeyForRecipient(wrong, own, target.keyKind, expected))))
        .toBe(name(await outcomeAsync(() => referenceWrap.unwrapKeyForRecipient(wrong as never, own, target.keyKind))))
      // Intended change: the core compares the caller's expectation; the frozen web module did not.
      const replayed = { purpose: wrapBinding.purpose, scope: { ...wrapBinding.scope, vaultId: agentId }, recipientKeyVersion: target.keyVersion,
        resourceRevision: wrapBinding.resourceRevision } as never
      expect(await outcomeAsync(() => legacy.unwrapKeyForRecipient(theirWrapped, own, target.keyKind, replayed)))
        .toEqual({ ok: false, error: 'KeyWrapperError:recipient-mismatch' })
    }), settings(300)) // randomized cross-implementation matrix (fresh randomness on both sides)
  })
})

describe('AgentWrappedVaultKey', () => {
  it('builds, signs and verifies across implementations and rejects the same substitutions', async () => {
    const mutation = fc.constantFrom('none', 'descriptor', 'version', 'fingerprint', 'suite', 'signature', 'frozen')
    // A legacy agent key cannot be sealed to (key-migration-pending, compared in the wrapping test).
    await fc.assert(fc.asyncProperty(fc.constant(ACTIVE), exact(32), mutation, async (suite, vaultKey, change) => {
      const agent = await recipient(suite)
      const signing = await vaultSigning()
      const input = { vaultKey, ...scope, grantId, agentId, agentAccessEpoch: 4, vaultKeyVersion: 2, recipientAgentKeyVersion: 1,
        agentPublicKey: b64(agent.publicKey), agentKeySuiteId: suite }
      const ourSigning = await legacy.openedVaultSigningKey(signing.publication, signing.privateKey)
      for (const wrapper of [
        await referenceWrap.buildAgentWrappedVaultKey({ ...input, vaultSigning: signing }),
        await current.buildAgentWrappedVaultKey({ ...input, vaultKey: importKey('vault-key', vaultKey), vaultSigning: ourSigning }),
      ]) {
        let candidate: Record<string, unknown> = { ...wrapper }
        if (change === 'descriptor') candidate = { ...wrapper, wrappedVaultKey: { ...wrapper.wrappedVaultKey, descriptor: { ...wrapper.wrappedVaultKey.descriptor, resourceRevision: '5' } } }
        if (change === 'version') candidate = { ...wrapper, vaultSigningKeyVersion: 2 }
        if (change === 'fingerprint') candidate = { ...wrapper, vaultSigningKeyFingerprint: b64url(new Uint8Array(32)) }
        if (change === 'suite') candidate = { ...wrapper, signatureSuiteId: 'palladin-ed25519-v1' }
        if (change === 'signature') candidate = { ...wrapper, producerSignature: b64url(new Uint8Array(10)) }
        if (change === 'frozen') { const { signatureSuiteId, ...rest } = wrapper; void signatureSuiteId; candidate = rest }
        const theirs = await outcomeAsync(() => referenceWrap.verifyAgentWrappedVaultKey(signing.publication, candidate as never))
        const ours = await outcomeAsync(() => current.verifyAgentWrappedVaultKey(signing.publication, candidate as never))
        expect(name(ours)).toBe(name(theirs))
        if (change === 'none') expect(ours.ok).toBe(true)
      }
      const opened = await legacy.unwrapKeyForRecipient((await current.buildAgentWrappedVaultKey({ ...input, vaultKey: importKey('vault-key', vaultKey), vaultSigning: ourSigning })).wrappedVaultKey,
        { keySuiteId: suite, privateKey: agent.privateKey }, 1,
        { purpose: 5, scope: { ...scope, grantOrRequestId: grantId, agentId }, recipientKeyVersion: 1, resourceRevision: '4', wrappedKeyVersion: 2 })
      expect(hex(opened)).toBe(hex(vaultKey))
      current.wipeVaultSigningKey(ourSigning)
    }), settings(100)) // randomized cross-implementation matrix (fresh randomness on both sides)
  })
})

describe('Agent Discovery material', () => {
  it('creates and re-signs across implementations and refuses the same substituted state', async () => {
    const mutation = fc.constantFrom('none', 'envelopeVdk', 'descriptorScope', 'recipientVersion', 'manifestRevision', 'manifestDigest', 'signature', 'signer')
    await fc.assert(fc.asyncProperty(fc.constant(ACTIVE), fc.constantFrom(ACTIVE, LEGACY), exact(32), mutation, fc.constantFrom(null, '0', '41'),
      async (agentSuite, messageSuite, vdk, change, manifestRevision) => {
        const agentKey = await recipient(agentSuite)
        const agentSigning = await referenceIndex.generateSigningKeyPair('palladin-ed25519-mldsa65-v1')
        const agent = { agentId, encryptionPublicKey: b64(agentKey.publicKey), encryptionKeySuiteId: agentSuite, recipientKeyVersion: 1, manifestRevision,
          agentSigningKey: { signatureSuiteId: 'palladin-ed25519-mldsa65-v1', keyKind: 2, keyVersion: 1, publicKey: b64url(agentSigning.publicKey) } }
        const message = await recipient(messageSuite)
        const signing = await vaultSigning()
        const ourSigning = await legacy.openedVaultSigningKey(signing.publication, signing.privateKey)
        const versions = { vdkVersion: 3, agentMessageKeyVersion: 2 }
        const now = new Date(Date.UTC(2026, 11, 9, 6, 0, 0, 120))
        const theirKeys = { agentMessagePrivateKey: message.privateKey, agentMessageKeySuiteId: messageSuite, manifestSigning: signing }
        const ourKeys = { agentMessagePrivateKey: importKey('vault-agent-message-private-key', message.privateKey), agentMessageKeySuiteId: messageSuite, manifestSigning: ourSigning }
        const theirs = await referenceRotation.createAgentDiscoveryMaterial(agent, scope, versions, { ...theirKeys, vdk }, now)
        const ours = await current.createAgentDiscoveryMaterial(agent, scope, versions, { ...ourKeys, vdk: importKey('vault-discovery-key', vdk) }, now)
        const stable = (material: typeof theirs) => {
          const { wrappedVdk, manifestSignature, ...envelope } = material.envelope
          const { signature, agentWrappedVdkDigest, ...manifest } = material.manifest as Record<string, unknown>
          void manifestSignature; void signature; void agentWrappedVdkDigest
          return { envelope, descriptor: wrappedVdk.descriptor, manifest }
        }
        expect(stable(ours as never)).toEqual(stable(theirs))
        for (const stored of [theirs, ours as never as typeof theirs]) {
          let envelope: Record<string, unknown> = { ...stored.envelope }
          let manifest: Record<string, unknown> = { ...stored.manifest }
          let signer = signing.publication
          if (change === 'envelopeVdk') envelope = { ...envelope, vdkVersion: 4 }
          if (change === 'descriptorScope') envelope = { ...envelope, wrappedVdk: { ...stored.envelope.wrappedVdk, descriptor: { ...stored.envelope.wrappedVdk.descriptor, scope: { ...scope, agentId: grantId } } } }
          if (change === 'recipientVersion') envelope = { ...envelope, wrappedVdk: { ...stored.envelope.wrappedVdk, descriptor: { ...stored.envelope.wrappedVdk.descriptor, recipientKeyVersion: 2 } } }
          if (change === 'manifestRevision') manifest = { ...manifest, manifestRevision: '99' }
          if (change === 'manifestDigest') manifest = { ...manifest, agentWrappedVdkDigest: b64url(new Uint8Array(32)) }
          if (change === 'signature') { manifest = { ...manifest, signature: b64url(new Uint8Array(8)) }; envelope = { ...envelope, manifestSignature: manifest.signature } }
          if (change === 'signer') signer = (await vaultSigning()).publication
          const theirResign = await outcomeAsync(() => referenceRotation.resignAgentDiscoveryMaterial(agent, scope, versions, theirKeys,
            { envelope: envelope as never, manifest, signing: { ...signing, publication: signer } }, now))
          const ourResign = await outcomeAsync(() => current.resignAgentDiscoveryMaterial(agent, scope, versions, ourKeys,
            { envelope: envelope as never, manifest, signing: { publication: signer, privateKey: ourSigning.privateKey } }, now))
          expect(name(ourResign)).toBe(name(theirResign))
          if (change === 'none') expect(ourResign.ok).toBe(true)
        }
        current.wipeVaultSigningKey(ourSigning)
      }), settings(60)) // randomized cross-implementation matrix (fresh randomness on both sides)
  })
})
