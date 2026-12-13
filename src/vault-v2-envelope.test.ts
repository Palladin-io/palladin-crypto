import { describe, expect, it } from 'vitest'
import envelopes from '../vectors/protocol/vault-v2/fixtures/v2/vectors/envelopes.json'
import derivations from '../vectors/protocol/vault-v2/fixtures/v2/vectors/key-derivation.json'
import { decryptVaultEnvelope, deriveVaultProjectionKeyHandle, encryptVaultEnvelope, type VaultKdfPurpose } from './vault-v2-envelope'
import { importKey } from './testing/legacy/bytes'
import type { SecretKeyKind } from './key-handle'
import { decodeHex, encodeHex } from './vault-v2-bytes'

const hex = decodeHex
const baseKind: Record<string, SecretKeyKind> = { VK: 'vault-key', EntryDEK: 'entry-key', VDK: 'vault-discovery-key' }

describe('per-envelope Vault protocol 2 ciphertexts over handles', () => {
  it.each(['member-vault-metadata', 'member-index', 'member-secret', 'agent-discovery'] as const)(
    'opens the pinned %s vector under the projection key of its base key', async (profile) => {
      const vector = envelopes.aeadVectors.find(({ aadProfile }) => aadProfile === profile)!
      const derivation = derivations.hkdfVectors.find(({ id }) => id === `hkdf-${profile}`)!
      const base = importKey(baseKind[derivation.baseKeyName], hex(derivation.baseKeyHex))
      const context = {
        purpose: profile as VaultKdfPurpose, resourceKind: derivation.resourceKind === 'vault' ? 1 : 2,
        organizationId: derivation.organizationId, vaultId: derivation.vaultId, entryId: derivation.entryId ?? undefined,
        keyVersion: derivation.keyVersion, memberKeyGeneration: derivation.memberKeyGeneration,
      } as const
      const key = deriveVaultProjectionKeyHandle(base, context)
      expect(key.kind).toBe(base.kind)
      const expected = { aadContext: vector.envelope as never, minimumMemberKeyGeneration: 1 }
      const opened = await decryptVaultEnvelope(profile, vector.envelope as never, key, expected)
      expect(encodeHex(opened)).toBe(vector.plaintextHex)
      const sealed = await encryptVaultEnvelope(profile, vector.envelope as never, opened, key)
      const reopened = await decryptVaultEnvelope(profile, { ...vector.envelope, header: { ...vector.envelope.header, nonce: sealed.nonce }, ciphertext: sealed.ciphertext } as never, key, expected)
      expect(reopened).toEqual(opened)
      expect(() => deriveVaultProjectionKeyHandle(importKey('master-key', hex(derivation.baseKeyHex)), context)).toThrow()
    })

  it('opens an encrypted reason with its ReasonDEK handle and refuses other roles', async () => {
    const vector = envelopes.aeadVectors.find(({ aadProfile }) => aadProfile === 'encrypted-reason')!
    const expected = { aadContext: vector.envelope as never, minimumMemberKeyGeneration: 1 }
    const opened = await decryptVaultEnvelope('encrypted-reason', vector.envelope as never, importKey('reason-key', hex(vector.decryptionKeyHex)), expected)
    expect(encodeHex(opened)).toBe(vector.plaintextHex)
    await expect(decryptVaultEnvelope('encrypted-reason', vector.envelope as never, importKey('vault-key', hex(vector.decryptionKeyHex)), expected))
      .rejects.toMatchObject({ code: 'key-kind' })
  })
})
