/**
 * Removal gate: per-envelope Vault protocol 2 decrypt and encrypt (the web `vault-v2-envelope`
 * module, the Dart `VaultEnvelopeCryptography`) now come from the Rust core. Seal in either
 * implementation and open in the other; tampered envelopes and expectations fail the same way.
 *
 * Intended divergence: profiles that carry a key (Entry DEK, Vault private key, VDK) open only
 * as a key handle (`decryptVaultEnvelopeKey`); the byte-returning opener refuses them.
 */
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import * as current from '../src/index'
import * as reference from './reference/src/vault-v2-envelope'
import { HEAVY_RUNS, exact, outcomeAsync, settings, uuid } from './harness'
import { importKey } from '../src/testing/legacy/bytes'

const profiles = ['member-vault-metadata', 'member-index', 'member-secret', 'agent-discovery', 'entry-key-wrapper',
  'vault-private-key', 'vault-discovery-key', 'encrypted-reason', 'grant-payload'] as const
const keyProfiles = new Set<string>(['entry-key-wrapper', 'vault-private-key', 'vault-discovery-key'])
// An encrypted reason is sealed directly under its ReasonDEK; every other profile under a projection key.
const roleOf = (profile: string) => (profile === 'encrypted-reason' ? 'reason-key' : 'vault-key')
const small = fc.oneof({ weight: 12, arbitrary: fc.integer({ min: 1, max: 4 }) }, { weight: 1, arbitrary: fc.constantFrom(0, -1, 1.5, 0x10000) })
const revision = fc.oneof({ weight: 12, arbitrary: fc.constantFrom('1', '2', '7') }, { weight: 1, arbitrary: fc.constantFrom('01', '', 'x') })
const fingerprint = exact(32).map((bytes) => Buffer.from(bytes).toString('base64url'))
const shared = { revision: fc.constant('3') }
const context = fc.record({
  header: fc.record({ protocolVersion: fc.constant(2), algorithmSuite: fc.constant(1), resourceKind: small, projectionKind: small,
    resourceRevision: shared.revision, keyVersion: small, memberKeyGeneration: small, nonce: fc.constant('') }),
  organizationId: uuid, vaultId: uuid, entryId: uuid, grantId: uuid, grantRequestId: uuid, agentId: uuid,
  metadataRevision: shared.revision, memberIndexRevision: shared.revision, revision: shared.revision, agentDiscoveryRevision: shared.revision,
  wrapperRevision: shared.revision, privateKeyRevision: shared.revision, discoveryKeyRevision: shared.revision, requestRevision: shared.revision,
  grantEnvelopeRevision: shared.revision, entryRevision: revision,
  keyVersion: small, memberKeyGeneration: small, wrappingKeyVersion: small, privateKeyVersion: small, privateKeyKind: small, vdkVersion: small,
  reasonKeyVersion: small, grantKeyVersion: small, operation: small, requestedMethods: small, approvedMethods: small,
  agentMessageKeyVersion: small, recipientAgentKeyVersion: small, useLimit: small,
  expiresAt: fc.constant('2026-01-01T00:00:00Z'),
  recipientAgentKeyFingerprint: fingerprint, recipientAgentMessageKeyFingerprint: fingerprint,
})
const kinds: Record<(typeof profiles)[number], [number, number]> = {
  'member-vault-metadata': [1, 1], 'member-index': [2, 2], 'member-secret': [2, 3], 'agent-discovery': [2, 4],
  'entry-key-wrapper': [2, 8], 'vault-private-key': [1, 7], 'vault-discovery-key': [1, 12], 'encrypted-reason': [3, 5], 'grant-payload': [4, 6],
}
// Mostly a context whose header repeats the profile's kinds, key version and generation, so the
// bindings hold; sometimes the random kinds.
const aligned = fc.tuple(context, fc.constantFrom(...profiles), fc.boolean(), fc.boolean()).map(([value, profile, keepKinds, random]) => ({
  profile,
  value: {
    ...value,
    header: {
      ...value.header,
      ...(random && keepKinds ? {} : { resourceKind: kinds[profile][0], projectionKind: kinds[profile][1] }),
      keyVersion: value.keyVersion, memberKeyGeneration: value.memberKeyGeneration,
    },
    vdkVersion: value.keyVersion, privateKeyVersion: value.keyVersion, reasonKeyVersion: value.keyVersion, grantKeyVersion: value.keyVersion,
  },
}))

const flip = (text: string) => (text.length === 0 ? 'A' : `${text.slice(0, -1)}${text.endsWith('A') ? 'B' : 'A'}`)

describe('per-envelope Vault protocol 2 ciphertexts', () => {
  it('cross between the web implementation and the core and fail the same way', async () => {
    let opened = 0
    const mutation = fc.constantFrom('none', 'nonce', 'ciphertext', 'key', 'generation', 'context', 'missing', 'wrapped')
    await fc.assert(fc.asyncProperty(aligned, fc.uint8Array({ maxLength: 40 }), exact(32), mutation, fc.integer({ min: 0, max: 5 }),
      async ({ profile, value }, plaintext, key, change, minimum) => {
        const theirsSealed = await outcomeAsync(() => reference.encryptVaultEnvelope(profile, value as never, plaintext, key))
        const oursSealed = await outcomeAsync(() => current.encryptVaultEnvelope(profile, value as never, plaintext, importKey(roleOf(profile), key)))
        expect(oursSealed.ok ? 'ok' : oursSealed.error).toBe(theirsSealed.ok ? 'ok' : theirsSealed.error)
        if (!theirsSealed.ok) return
        for (const sealed of [await reference.encryptVaultEnvelope(profile, value as never, plaintext, key), await current.encryptVaultEnvelope(profile, value as never, plaintext, importKey(roleOf(profile), key))]) {
          const envelope: Record<string, unknown> = { ...value, header: { ...value.header, nonce: sealed.nonce }, ciphertext: sealed.ciphertext }
          let openKey = key
          let expected = { aadContext: value as never, minimumMemberKeyGeneration: Math.min(minimum, value.memberKeyGeneration) }
          if (change === 'nonce') envelope.header = { ...value.header, nonce: flip(sealed.nonce) }
          if (change === 'ciphertext') envelope.ciphertext = flip(sealed.ciphertext)
          if (change === 'key') openKey = key.map((byte, index) => (index === 0 ? byte ^ 1 : byte))
          if (change === 'generation') expected = { ...expected, minimumMemberKeyGeneration: value.memberKeyGeneration + 1 }
          if (change === 'context') expected = { ...expected, aadContext: { ...value, vaultId: value.organizationId } as never }
          if (change === 'missing') delete envelope.ciphertext
          if (change === 'wrapped') { delete envelope.ciphertext; envelope.wrappedEntryDekByVk = sealed.ciphertext }
          const theirs = await outcomeAsync(() => reference.decryptVaultEnvelope(profile, envelope as never, openKey, expected))
          const open = () => current.decryptVaultEnvelope(profile, envelope as never, importKey(roleOf(profile), openKey), expected)
          if (keyProfiles.has(profile)) {
            expect(await open().then(() => 'opened', (error: Error) => error.message)).toBe('Vault key envelopes open only as key handles')
            continue
          }
          const ours = await outcomeAsync(open)
          expect(ours).toEqual(theirs)
          if (change === 'none' || change === 'wrapped') {
            expect(ours).toEqual({ ok: true, value: { bytes: Buffer.from(plaintext).toString('hex') } })
            opened += 1
          }
        }
      }), settings(HEAVY_RUNS))
    expect(opened).toBeGreaterThan(HEAVY_RUNS / 20)
  })
})
