/**
 * Removal gate: Vault protocol 2 AAD, envelope bindings and projection keys (the TypeScript
 * `vault-v2-protocol` and `vault-v2-kdf` modules) now come from the Rust core.
 */
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import * as current from '../src/index'
import { assertEnvelopeBindings as referenceAssert, encodeVaultAad as referenceAad } from './reference/src/vault-v2-protocol'
import { deriveVaultProjectionKey as referenceKdf } from './reference/src/vault-v2-kdf'
import { outcome, outcomeAsync, exact, settings, uuid } from './harness'
import * as legacy from '../src/testing/legacy/compat'

const profiles = ['member-vault-metadata', 'member-index', 'member-secret', 'agent-discovery', 'entry-key-wrapper',
  'vault-private-key', 'vault-discovery-key', 'encrypted-reason', 'grant-payload'] as const
const small = fc.oneof({ weight: 8, arbitrary: fc.integer({ min: 0, max: 12 }) }, { weight: 1, arbitrary: fc.constantFrom(-1, 1.5, 0x10000, 2 ** 32) })
const revision = fc.oneof(fc.bigInt({ min: 0n, max: 2n ** 64n }).map(String), fc.constantFrom('01', '', 'x'))
const fingerprint = fc.oneof(exact(32).map((bytes) => Buffer.from(bytes).toString('base64url')), fc.constantFrom('', 'A'.repeat(90), '+/='))
const context = fc.record({
  header: fc.record({ protocolVersion: fc.constantFrom(2, 2, 2, 1), algorithmSuite: fc.constantFrom(1, 1, 1, 2), resourceKind: small,
    projectionKind: small, resourceRevision: revision, keyVersion: small, memberKeyGeneration: small, nonce: fc.constant('') }),
  organizationId: uuid, vaultId: uuid, entryId: uuid, grantId: uuid, grantRequestId: uuid, agentId: uuid,
  metadataRevision: revision, memberIndexRevision: revision, revision, agentDiscoveryRevision: revision, wrapperRevision: revision,
  privateKeyRevision: revision, discoveryKeyRevision: revision, requestRevision: revision, grantEnvelopeRevision: revision, entryRevision: revision,
  keyVersion: small, memberKeyGeneration: small, wrappingKeyVersion: small, privateKeyVersion: small, privateKeyKind: small, vdkVersion: small,
  reasonKeyVersion: small, grantKeyVersion: small, operation: small, requestedMethods: small, approvedMethods: small,
  agentMessageKeyVersion: small, recipientAgentKeyVersion: small, useLimit: small,
  expiresAt: fc.constantFrom('2026-01-01T00:00:00Z', 'x'.repeat(28)),
  recipientAgentKeyFingerprint: fingerprint, recipientAgentMessageKeyFingerprint: fingerprint,
}, { requiredKeys: ['header'] })

describe('Vault protocol 2 AAD and projection keys', () => {
  it('AAD bytes and binding checks agree', () => {
    fc.assert(fc.property(fc.constantFrom(...profiles), context, (profile, value) => {
      const ours = outcome(() => current.encodeVaultAad(profile, value as never))
      const theirs = outcome(() => referenceAad(profile, value as never))
      expect(ours).toEqual(theirs)
      expect(outcome(() => current.assertEnvelopeBindings(profile, value as never)))
        .toEqual(outcome(() => referenceAssert(profile, value as never)))
    }), settings())
  })

  it('projection keys agree for valid contexts', async () => {
    await fc.assert(fc.asyncProperty(exact(32), fc.constantFrom('member-vault-metadata', 'member-index', 'member-secret', 'agent-discovery', 'encrypted-asset'),
      fc.constantFrom(1, 2), uuid, uuid, fc.option(uuid, { nil: undefined }), fc.integer({ min: 1, max: 2 ** 32 - 1 }), fc.integer({ min: 1, max: 2 ** 32 - 1 }),
      async (baseKey, purpose, resourceKind, organizationId, vaultId, entryId, keyVersion, memberKeyGeneration) => {
        const params = { baseKey, purpose, resourceKind, organizationId, vaultId, entryId, keyVersion, memberKeyGeneration } as never
        const theirs = await outcomeAsync(() => referenceKdf(params))
        const ours = await outcomeAsync(() => legacy.deriveVaultProjectionKey(params))
        // The core also rejects a purpose that does not belong to the resource kind.
        if (theirs.ok) expect(ours.ok ? ours : theirs).toEqual(theirs)
        else expect(ours.ok).toBe(false)
      }), settings())
  })
})
