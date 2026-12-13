import { describe, expect, it } from 'vitest'
import { deriveRecipientPublicKey } from './key-wrapper/key-wrapper'
import { SecretKeyHandle } from './key-handle'
import { generateAgentMessageKeyPair, generateVaultSigningKey, openEntryKey, openVaultDerivedKey, openVaultSigningKey, sealEntryKey, sealVaultDerivedKey } from './vault-keys'
import { importKey } from './testing/legacy/bytes'

const scope = { organizationId: '00112233-4455-6677-8899-aabbccddeeff', vaultId: '11112222-3333-4444-8555-666677778888' }
const descriptor = (purpose: number, extraScope: Record<string, string> = {}) => ({
  protocolVersion: 2, cryptoSuiteId: 'palladin-vault-xchacha-v1', purpose, scope: { ...scope, ...extraScope },
  resourceRevision: '1', keyVersion: 1, memberKeyGeneration: 1, binding: { wrappingVaultKeyVersion: 1 },
}) as never

describe('Vault keys as handles', () => {
  it('seals and opens Agent Message and Entry keys without bytes and refuses other kinds', async () => {
    const vaultKey = importKey('vault-key', new Uint8Array(32).fill(5))
    const message = await generateAgentMessageKeyPair()
    expect(message.privateKey.kind).toBe('vault-agent-message-private-key')
    expect(await deriveRecipientPublicKey(message.keySuiteId, message.privateKey)).toEqual(message.publicKey)
    const expected = { ...scope, keyVersion: 1 }
    const sealed = sealVaultDerivedKey(vaultKey, descriptor(3), message.privateKey) as never
    const opened = openVaultDerivedKey(sealed, vaultKey, expected, 'vault-agent-message-private-key')
    expect(opened.kind).toBe('vault-agent-message-private-key')
    expect(opened.matches(message.privateKey)).toBe(true)
    expect(() => openVaultDerivedKey(sealed, vaultKey, { ...expected, keyVersion: 2 }, 'vault-agent-message-private-key')).toThrow()
    expect(() => sealVaultDerivedKey(vaultKey, descriptor(2), message.privateKey)).toThrow(expect.objectContaining({ code: 'key-kind' }))

    const entryId = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'
    const dek = importKey('entry-key', new Uint8Array(32).fill(9))
    const entryKey = openEntryKey(sealEntryKey(vaultKey, descriptor(8, { entryId }), dek) as never, vaultKey, { ...scope, entryId })
    expect(entryKey.kind).toBe('entry-key')
    expect(entryKey.matches(dek)).toBe(true)
    const signing = await generateVaultSigningKey(1)
    const signingOpened = openVaultSigningKey(sealVaultDerivedKey(vaultKey, descriptor(4), signing.privateKey) as never, vaultKey, expected, signing.publication)
    expect(signingOpened.matches(signing.privateKey)).toBe(true)
    for (const handle of [vaultKey, message.privateKey, opened, dek, entryKey, signing.privateKey, signingOpened]) handle.free()
  })
})
