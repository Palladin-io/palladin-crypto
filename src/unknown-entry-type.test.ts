import { describe, expect, it } from 'vitest'
import fixture from '../vectors/local/unknown-entry-type-v1/vectors.json'
import * as plaintext from './current-vault-plaintext'
import mcpFixture from '../vectors/protocol/mcp-access/v1/fixture.json'
import { openCurrentMemberSecret, openMemberIndex, resealCurrentCanonicalEntry, resealUnsupportedEntryForDeletion, resealUnsupportedEntryForRotation, sealCurrentCanonicalEntry } from './entry-protocol'
import { openEntryKey } from './vault-keys'
import { randomBytes } from './sodium'
import { sealEntryPlaintexts } from './test-vectors'
import { importKey, openVaultEnvelope, sealVaultEnvelope } from './testing/legacy/bytes'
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

describe('an Entry of an unknown type in a Vault-key rotation', () => {
  const scope = {
    organizationId: '00112233-4455-4677-8899-aabbccddeeff', vaultId: '11112222-3333-4444-8555-666677778888',
    entryId: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
  }
  const current = { ...scope, revision: '7', memberIndexRevision: '6', entryKeyRevision: '1', entryKeyVersion: 3, vaultKeyVersion: 2, vdkVersion: 1, memberKeyGeneration: 2 }
  const target = { ...current, entryKeyRevision: '2', agentDiscoveryRevision: '7', vaultKeyVersion: 3, vdkVersion: 2, memberKeyGeneration: 3 }
  const index = JSON.parse(fixture.cases[0].plaintext) as Record<string, unknown>
  const secret = { z: 'future secret', entryType: 'futureType', a: { nested: [1.5, 'é'] } }
  const discovery = { schema: 'future-discovery', entryType: 'futureType' }
  const text = (value: unknown) => new TextEncoder().encode(JSON.stringify(value))
  type Envelope = { descriptor: Record<string, any>, encodedSuitePayload: string }
  const derive = (root: Uint8Array, descriptor: Record<string, any>) => deriveVaultSubkey(root, {
    protocolVersion: 2, cryptoSuiteId: descriptor.cryptoSuiteId, purpose: descriptor.purpose, ...scope,
    keyVersion: descriptor.keyVersion, memberKeyGeneration: descriptor.memberKeyGeneration,
  } as never)
  const open = async (envelope: Envelope, root: Uint8Array, extension?: object) =>
    openVaultEnvelope(envelope as never, await derive(root, envelope.descriptor), extension as never)

  async function vault(memberIndex = index) {
    const keys = { vaultKey: await randomBytes(32), vdk: await randomBytes(32), targetVaultKey: await randomBytes(32), targetVdk: await randomBytes(32) }
    const sealed = sealEntryPlaintexts(current, { memberIndex, memberSecret: secret }, keys.vaultKey,
      { agentDiscovery: discovery, vaultDiscoveryKey: keys.vdk })
    const dek = await open(sealed.entryKey as never, keys.vaultKey, { wrappingVkVersion: 2 })
    // An earlier revision under the same Entry key, as a mobile edit leaves it.
    const descriptor = { ...sealed.memberSecret.descriptor, resourceRevision: '6' }
    const history = await sealVaultEnvelope(descriptor, text({ older: true }), await derive(dek, descriptor), { operation: 1 }) as Envelope
    const handles = {
      current: { vaultKey: importKey('vault-key', keys.vaultKey), vaultDiscoveryKey: importKey('vault-discovery-key', keys.vdk) },
      target: { vaultKey: importKey('vault-key', keys.targetVaultKey), vaultDiscoveryKey: importKey('vault-discovery-key', keys.targetVdk) },
    }
    const envelopes = { ...sealed, revision: '7', memberIndexRevision: '6', agentDiscoveryRevision: '7' }
    return { keys, dek, history, handles, envelopes }
  }

  it('keeps every plaintext byte for byte under the same Entry key, and a newer client reads the Entry and its history', async () => {
    const { keys, dek, history, handles, envelopes } = await vault()
    const rotated = await resealUnsupportedEntryForRotation(target, envelopes, handles)
    expect(JSON.stringify(rotated)).not.toContain('future')
    expect(rotated.memberSecret.descriptor).toMatchObject({ resourceRevision: '7', keyVersion: 3, memberKeyGeneration: 3, binding: { operation: 1 } })
    expect(rotated.agentDiscovery?.descriptor).toMatchObject({ resourceRevision: '7', keyVersion: 2, memberKeyGeneration: 3 })

    const sameDek = await open(rotated.entryKey as never, keys.targetVaultKey, { wrappingVkVersion: 3 })
    expect(sameDek).toEqual(dek)
    const decode = (bytes: Uint8Array) => new TextDecoder().decode(bytes)
    expect(decode(await open(rotated.memberIndex as never, sameDek))).toBe(JSON.stringify(index))
    expect(decode(await open(rotated.memberSecret as never, sameDek, { operation: 1 }))).toBe(JSON.stringify(secret))
    expect(decode(await open(rotated.agentDiscovery as never, keys.targetVdk))).toBe(JSON.stringify(discovery))
    expect(decode(await open(history, sameDek, { operation: 1 }))).toBe('{"older":true}')
    await expect(openMemberIndex(rotated.entryKey, rotated.memberIndex, handles.target.vaultKey, { ...scope, revision: '6' }))
      .resolves.toMatchObject({ entryType: 'unsupported', memberLabel: 'Future entry' })

    const withoutDiscovery = await resealUnsupportedEntryForRotation(target, { ...envelopes, agentDiscovery: null }, handles)
    expect(withoutDiscovery.agentDiscovery).toBeNull()
  })

  it('refuses a known type, a tampered envelope, wrong bindings, revisions and keys', async () => {
    const { handles, envelopes } = await vault()
    const other = await vault()
    const known = await vault({ ...index, entryType: 'key' })
    const reseal = resealUnsupportedEntryForRotation
    const payload = envelopes.memberSecret.encodedSuitePayload
    const tampered = { ...envelopes.memberSecret, encodedSuitePayload: `${payload.slice(0, -1)}${payload.endsWith('A') ? 'B' : 'A'}` }
    const moved = { ...envelopes.agentDiscovery as Envelope }
    moved.descriptor = { ...moved.descriptor, scope: { ...moved.descriptor.scope, entryId: 'bbbbbbbb-cccc-4ddd-8eee-ffffffffffff' } }

    await expect(reseal(target, known.envelopes, known.handles)).rejects.toThrow('unsupported type')
    await expect(reseal(target, { ...envelopes, memberSecret: tampered }, handles)).rejects.toThrow()
    await expect(reseal(target, { ...envelopes, memberSecret: other.envelopes.memberSecret }, handles)).rejects.toThrow()
    await expect(reseal(target, { ...envelopes, agentDiscovery: other.envelopes.agentDiscovery }, handles)).rejects.toThrow()
    await expect(reseal(target, { ...envelopes, agentDiscovery: moved as never }, handles)).rejects.toThrow()
    await expect(reseal(target, { ...envelopes, revision: '6' }, handles)).rejects.toThrow()
    await expect(reseal(target, { ...envelopes, agentDiscoveryRevision: '6' }, handles)).rejects.toThrow()
    await expect(reseal({ ...target, entryId: 'bbbbbbbb-cccc-4ddd-8eee-ffffffffffff' }, envelopes, handles)).rejects.toThrow()
    await expect(reseal({ ...target, entryKeyVersion: 4 }, envelopes, handles)).rejects.toThrow()
    await expect(reseal(target, envelopes, { ...handles, current: other.handles.current })).rejects.toThrow()
    await expect(reseal(target, envelopes, { ...handles, current: { ...handles.current, vaultDiscoveryKey: other.handles.current.vaultDiscoveryKey } })).rejects.toThrow()
    await expect(reseal(target, envelopes, { ...handles, target: { ...handles.target, vaultKey: handles.current.vaultDiscoveryKey } })).rejects.toThrow()
  })
  it('treats an MCP server Entry as a known type: the unread reseal refuses it, the canonical reseal keeps its keys and fields', async () => {
    const mcp = mcpFixture.entry.memberSecrets.oauth as unknown as plaintext.MemberSecretV1
    const refused = await vault(plaintext.projectMemberIndex(mcp) as unknown as Record<string, unknown>)
    await expect(resealUnsupportedEntryForRotation(target, refused.envelopes, refused.handles)).rejects.toThrow('unsupported type')

    const { handles } = await vault()
    const sealed = await sealCurrentCanonicalEntry(current, mcp, handles.current.vaultKey, handles.current.vaultDiscoveryKey, 2)
    const expected = { ...scope, revision: '7' }
    const secret = await openCurrentMemberSecret(sealed.entryKey, sealed.memberSecret, handles.current.vaultKey, expected)
    const dek = openEntryKey(sealed.entryKey, handles.current.vaultKey, scope)
    const rotated = await resealCurrentCanonicalEntry({ ...target, memberIndexRevision: '7' }, secret, dek,
      handles.target.vaultKey, handles.target.vaultDiscoveryKey, 2)
    dek.free()
    await expect(openCurrentMemberSecret(rotated.entryKey, rotated.memberSecret, handles.target.vaultKey, expected)).resolves.toEqual(secret)
    expect(secret.content).toEqual(mcp.content)
    await expect(openMemberIndex(rotated.entryKey, rotated.memberIndex, handles.target.vaultKey, expected)).resolves.toMatchObject({ entryType: 'mcp' })
    expect(rotated.agentDiscovery?.descriptor).toMatchObject({ keyVersion: 2, memberKeyGeneration: 3 })
  })
})
