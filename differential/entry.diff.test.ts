/**
 * Removal gate, step 5: Vault protocol 2 envelopes, per-purpose subkeys and the current
 * canonical Entry envelope set.
 */
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import * as current from '../src/index'
import * as reference from './reference/src/index'
import { RUNS, exact, outcomeAsync, settings , keyFor } from './harness'
import * as legacy from '../src/testing/legacy/compat'
import { importKey } from '../src/testing/legacy/bytes'

const same = async (left: Promise<unknown> | (() => Promise<unknown>), right: () => Promise<unknown>) =>
  expect(await outcomeAsync(typeof left === 'function' ? left : () => left)).toEqual(await outcomeAsync(right))

const id = fc.uuid({ version: [4, 7] })
const contract = fc.record({
  protocolVersion: fc.oneof({ weight: 9, arbitrary: fc.constant(2) }, { weight: 1, arbitrary: fc.constant(1) }),
  cryptoSuiteId: fc.oneof({ weight: 9, arbitrary: fc.constant('palladin-vault-xchacha-v1') }, { weight: 1, arbitrary: fc.constant('other') }),
  purpose: fc.constantFrom(1, 5, 6, 7, 8),
  scope: fc.record({ organizationId: id, vaultId: id, entryId: fc.option(id, { nil: undefined }), memberId: fc.option(fc.oneof(id, fc.constant(null)), { nil: undefined }) }, { requiredKeys: ['organizationId', 'vaultId'] }),
  resourceRevision: fc.oneof(fc.bigInt({ min: 1n, max: 2n ** 64n }).map(String), fc.constantFrom('0', '01', 'x')),
  keyVersion: fc.integer({ min: 1, max: 9 }),
  memberKeyGeneration: fc.option(fc.integer({ min: 1, max: 9 }), { nil: undefined }),
  binding: fc.constant({}),
}, { requiredKeys: ['protocolVersion', 'cryptoSuiteId', 'purpose', 'scope', 'resourceRevision', 'keyVersion', 'binding'] })
const extensionFor = (purpose: number) =>
  purpose === 6 ? { operation: 1 } : purpose === 8 ? { wrappingVkVersion: 3 } : undefined

describe('Vault envelopes (randomized cross matrix, deterministic KDF)', () => {
  it('subkeys agree and envelopes open across implementations', async () => {
    await fc.assert(fc.asyncProperty(contract, exact(32), fc.uint8Array({ maxLength: 120 }), async (descriptor, key, plaintext) => {
      const extension = extensionFor(descriptor.purpose)
      const { resourceRevision: _, binding: __, scope, ...rest } = descriptor
      const kdf = { ...rest, ...scope } as never
      await same(() => legacy.deriveVaultSubkey(key, kdf), () => reference.deriveVaultSubkey(key, kdf))
      const sealedNew = await outcomeAsync(() => legacy.sealVaultEnvelope(descriptor as never, plaintext, key, extension as never))
      const sealedOld = await outcomeAsync(() => reference.sealVaultEnvelope(descriptor as never, plaintext, key, extension as never))
      expect(sealedNew.ok).toBe(sealedOld.ok)
      if (!sealedNew.ok || !sealedOld.ok) {
        expect(sealedNew).toEqual(sealedOld)
        return
      }
      const fromNew = await legacy.sealVaultEnvelope(descriptor as never, plaintext, key, extension as never)
      const fromOld = await reference.sealVaultEnvelope(descriptor as never, plaintext, key, extension as never)
      expect(await reference.openVaultEnvelope(fromNew, key, extension as never)).toEqual(plaintext)
      expect(await legacy.openVaultEnvelope(fromOld, key, extension as never)).toEqual(plaintext)
      const tampered = { ...fromOld, descriptor: { ...fromOld.descriptor, keyVersion: fromOld.descriptor.keyVersion + 1 } }
      await same(() => legacy.openVaultEnvelope(tampered, key, extension as never), () => reference.openVaultEnvelope(tampered, key, extension as never))
    }), settings(Math.min(RUNS, 5_000)))
  })
})

const secret = (password: string, username: string) => ({
  schema: 'palladin.member-secret.v1', memberLabel: 'Synthetic', agentLabel: 'Agent label', discoverable: true,
  description: null, icon: null, color: null, entryType: 'credential',
  agentFieldAccess: {
    memberLabel: 'never', agentLabel: 'discovery', description: 'never', icon: 'never', color: 'never', entryType: 'discovery',
    'credential.username': 'discovery', 'credential.password': 'onGrantValue', 'credential.url': 'never',
    'credential.urlDomain': 'never', 'credential.totp': 'never', notes: 'never',
  },
  content: { username, password, url: null, urlDomain: null, totp: null, notes: null, customFields: [] },
}) as const

describe('current canonical Entry envelopes (randomized cross matrix)', () => {
  it('an Entry sealed by one implementation opens in the other; wrong coordinates fail alike', async () => {
    await fc.assert(fc.asyncProperty(id, id, id, fc.bigInt({ min: 1n, max: 2n ** 40n }), exact(32), exact(32), fc.string({ maxLength: 20 }), fc.string({ maxLength: 12 }), fc.constantFrom(1, 2, 3, 4, 5), async (organizationId, vaultId, entryId, revision, vaultKey, discoveryKey, password, username, operation) => {
      const coordinates = { organizationId, vaultId, entryId, revision: revision.toString(), vaultKeyVersion: 2, vdkVersion: 3, memberKeyGeneration: 4 }
      const expected = { organizationId, vaultId, entryId, revision: revision.toString() }
      const body = secret(password, username)
      for (const [sealer, opener] of [[current, reference], [reference, current]] as const) {
        const sealed = await sealer.sealCurrentCanonicalEntry(coordinates, body as never, keyFor(sealer === current, 'vault-key', vaultKey), keyFor(sealer === current, 'vault-discovery-key', discoveryKey), operation as never)
        expect(await opener.openCurrentMemberSecret(sealed.entryKey, sealed.memberSecret, keyFor(opener === current, 'vault-key', vaultKey), expected)).toEqual(body)
        expect(sealed.agentDiscovery).not.toBeNull()
        expect(await current.openMemberIndex(sealed.entryKey, sealed.memberIndex, importKey('vault-key', vaultKey), expected))
          .toEqual(await reference.openMemberIndex(sealed.entryKey, sealed.memberIndex, vaultKey, expected))
        const wrong = { ...expected, revision: `${expected.revision}1` }
        await same(() => current.openCurrentMemberSecret(sealed.entryKey, sealed.memberSecret, importKey('vault-key', vaultKey), wrong),
          () => reference.openCurrentMemberSecret(sealed.entryKey, sealed.memberSecret, vaultKey, wrong))
      }
    }), settings(Math.min(RUNS, 2_000)))
  })
})
