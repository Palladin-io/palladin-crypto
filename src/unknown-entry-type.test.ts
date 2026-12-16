import { describe, expect, it } from 'vitest'
import fixture from '../vectors/local/unknown-entry-type-v1/vectors.json'
import * as plaintext from './current-vault-plaintext'
import { openCurrentMemberSecret, openMemberIndex, resealUnsupportedEntryForDeletion } from './entry-protocol'
import { randomBytes } from './sodium'
import { sealEntryPlaintexts } from './test-vectors'
import { importKey, openVaultEnvelope } from './testing/legacy/bytes'
import { deriveVaultSubkey } from './testing/legacy/hkdf'

const parse: Record<string, (bytes: Uint8Array) => unknown> = {
  memberIndex: plaintext.parseMemberIndex, agentDiscovery: plaintext.parseAgentDiscovery, memberSecret: plaintext.parseMemberSecret,
  grantPayload: plaintext.parseGrantPayload, grantPayloadV2: plaintext.parseGrantPayloadV2, grantPayloadV3: plaintext.parseGrantPayloadV3,
}
const encode: Record<string, (value: never) => Uint8Array> = {
  memberIndex: plaintext.encodeMemberIndex, agentDiscovery: plaintext.encodeAgentDiscovery, memberSecret: plaintext.encodeMemberSecret,
  grantPayload: plaintext.encodeGrantPayload, grantPayloadV2: plaintext.encodeGrantPayloadV2, grantPayloadV3: plaintext.encodeGrantPayloadV3,
}

describe('Entry types this package does not know', () => {
  it.each(fixture.cases)('$id', ({ kind, plaintext: text, expected }) => {
    const bytes = new TextEncoder().encode(text)
    if (expected) expect(parse[kind](bytes)).toEqual(expected)
    else expect(() => parse[kind](bytes)).toThrow()
    expect(() => encode[kind](JSON.parse(text) as never)).toThrow()
    if (expected) expect(() => encode[kind](expected as never)).toThrow()
  })
})

describe('an Entry of an unknown type moved to Recently Deleted', () => {
  const scope = {
    organizationId: '00112233-4455-4677-8899-aabbccddeeff', vaultId: '11112222-3333-4444-8555-666677778888',
    entryId: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
  }
  const current = { ...scope, revision: '7', memberIndexRevision: '6', entryKeyRevision: '1', entryKeyVersion: 3, vaultKeyVersion: 2, vdkVersion: 1, memberKeyGeneration: 2 }
  const next = { ...current, revision: '8', memberIndexRevision: '8', entryKeyVersion: 4 }
  const index = JSON.parse(fixture.cases[0].plaintext) as Record<string, unknown>
  // Not canonical and not a known schema: the bytes must survive as they are.
  const secret = { z: 'future secret', entryType: 'futureType', a: { nested: [1.5, 'é'] } }

  async function sealed(memberIndex = index) {
    const vaultKey = await randomBytes(32)
    const envelopes = sealEntryPlaintexts(current, { memberIndex, memberSecret: secret }, vaultKey)
    return { vaultKey, handle: importKey('vault-key', vaultKey), envelopes: { ...envelopes, revision: '7', memberIndexRevision: '6' } }
  }
  async function read(envelopes: Awaited<ReturnType<typeof resealUnsupportedEntryForDeletion>>, vaultKey: Uint8Array) {
    const derive = (root: Uint8Array, { descriptor }: { descriptor: Record<string, any> }) => deriveVaultSubkey(root, {
      protocolVersion: 2, cryptoSuiteId: descriptor.cryptoSuiteId, purpose: descriptor.purpose, ...scope,
      keyVersion: descriptor.keyVersion, memberKeyGeneration: descriptor.memberKeyGeneration,
    } as never)
    const dek = await openVaultEnvelope(envelopes.entryKey as never, await derive(vaultKey, envelopes.entryKey), { wrappingVkVersion: 2 })
    const open = async (envelope: typeof envelopes.memberIndex | typeof envelopes.memberSecret, extension?: object) =>
      new TextDecoder().decode(await openVaultEnvelope(envelope as never, await derive(dek, envelope), extension as never))
    return { dek, index: await open(envelopes.memberIndex), secret: await open(envelopes.memberSecret, { operation: envelopes.memberSecret.descriptor.binding.operation }) }
  }

  it('keeps both plaintexts byte for byte under a fresh Entry key and never returns them', async () => {
    const { vaultKey, handle, envelopes } = await sealed()
    const deleted = await resealUnsupportedEntryForDeletion(next, envelopes, handle)
    expect(Object.keys(deleted).sort()).toEqual(['entryKey', 'memberIndex', 'memberSecret'])
    expect(deleted.memberSecret.descriptor).toMatchObject({ resourceRevision: '8', keyVersion: 4, binding: { operation: 5 } })
    expect(deleted.memberIndex.descriptor.resourceRevision).toBe('8')
    expect(JSON.stringify(deleted)).not.toContain('future')
    const [before, after] = [await read(envelopes, vaultKey), await read(deleted, vaultKey)]
    expect(after.secret).toBe(JSON.stringify(secret))
    expect(after.index).toBe(JSON.stringify(index))
    expect(after.dek).not.toEqual(before.dek)
    await expect(openMemberIndex(deleted.entryKey, deleted.memberIndex, handle, { ...scope, revision: '8' }))
      .resolves.toMatchObject({ entryType: 'unsupported', memberLabel: 'Future entry' })
    await expect(openCurrentMemberSecret(deleted.entryKey, deleted.memberSecret, handle, { ...scope, revision: '8' })).rejects.toThrow()
  })

  it('refuses a known type, another Entry, another revision, a swapped envelope and another Vault key', async () => {
    const { handle, envelopes } = await sealed()
    const other = await sealed()
    const known = await sealed({ ...index, entryType: 'key' })
    const reseal = resealUnsupportedEntryForDeletion
    await expect(reseal(next, known.envelopes, known.handle)).rejects.toThrow('unsupported type')
    await expect(reseal({ ...next, entryId: 'bbbbbbbb-cccc-4ddd-8eee-ffffffffffff' }, envelopes, handle)).rejects.toThrow()
    await expect(reseal(next, { ...envelopes, revision: '6' }, handle)).rejects.toThrow()
    await expect(reseal(next, { ...envelopes, memberSecret: other.envelopes.memberSecret }, handle)).rejects.toThrow()
    await expect(reseal(next, envelopes, other.handle)).rejects.toThrow()
  })
})
