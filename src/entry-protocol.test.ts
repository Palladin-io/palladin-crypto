import { openAgentDiscoveryAsAgent } from './test-vectors'
import { describe, expect, it, vi } from 'vitest'
import { openCurrentMemberSecret, openHistoricalMemberSecret, openMemberIndex, openMemberSecret, resealCurrentCanonicalEntry, sealCanonicalEntry, sealCurrentCanonicalEntry } from './entry-protocol'
import { openEntryKey, sealEntryKey } from './vault-keys'
import { randomBytes, wipe } from './sodium'
import type { KdfContextDescriptor } from './envelope'
import type { EnvelopeDescriptorContract } from './vault-envelope'
import { VAULT_XCHACHA20_POLY1305_V1 } from './crypto-suite'
import type { MemberSecretV1 } from './current-vault-plaintext'
import { projectAgentDiscovery, projectGrantPayload, type MemberSecretV1 as CurrentMemberSecretV1 } from './current-vault-plaintext'
import { deriveVaultSubkey } from './testing/legacy/hkdf'
import { openVaultEnvelope } from './testing/legacy/bytes'
import { getCryptoProvider } from './testing/legacy/provider/active-provider'
import { importKey } from './testing/legacy/bytes'

describe('canonical Entry protocol', () => {
  it('seals and opens a current Key URL', async () => {
    const vaultKey = await randomBytes(32)
    const discoveryKey = await randomBytes(32)
    const coordinates = {
      organizationId: '00112233-4455-6677-8899-aabbccddeeff',
      vaultId: '11112222-3333-4444-8555-666677778888',
      entryId: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee', revision: '1',
      vaultKeyVersion: 1, vdkVersion: 1, memberKeyGeneration: 1,
    }
    const secret: CurrentMemberSecretV1 = {
      schema: 'palladin.member-secret.v1', entryType: 'key', memberLabel: 'API key',
      agentLabel: 'API key', discoverable: true, description: null, icon: null, color: null,
      agentFieldAccess: { memberLabel: 'never', agentLabel: 'discovery', description: 'never',
        icon: 'never', color: 'never', entryType: 'discovery', 'key.value': 'onGrantValue',
        'key.url': 'onGrantValue', notes: 'never' },
      content: { value: 'synthetic-key', url: 'https://example.test/key', notes: null, customFields: [] },
    }
    try {
      const envelopes = await sealCurrentCanonicalEntry(coordinates, secret, importKey('vault-key', vaultKey), importKey('vault-discovery-key', discoveryKey), 1)
      await expect(openCurrentMemberSecret(envelopes.entryKey, envelopes.memberSecret, importKey('vault-key', vaultKey), coordinates))
        .resolves.toMatchObject({ entryType: 'key', content: { value: 'synthetic-key', url: 'https://example.test/key' } })
      await expect(openMemberSecret(envelopes.entryKey, envelopes.memberSecret, importKey('vault-key', vaultKey), coordinates))
        .resolves.toMatchObject({ content: { url: 'https://example.test/key' } })
      await expect(openMemberIndex(envelopes.entryKey, envelopes.memberIndex, importKey('vault-key', vaultKey), coordinates))
        .resolves.toMatchObject({ entryType: 'key', memberLabel: 'API key' })
      expect(envelopes.agentDiscovery).not.toBeNull()
      expect(JSON.stringify(projectAgentDiscovery(secret))).not.toContain('https://example.test/key')
      expect(openAgentDiscoveryAsAgent(envelopes.agentDiscovery as never, discoveryKey)).toEqual(projectAgentDiscovery(secret))
      expect(() => openAgentDiscoveryAsAgent(envelopes.agentDiscovery as never, vaultKey)).toThrow()
      await expect(projectGrantPayload(secret, ['key.url'])).resolves.toMatchObject({
        fields: [{ id: 'key.url', kind: 'url', mode: 'value', value: 'https://example.test/key' }],
      })
    } finally { wipe(vaultKey); wipe(discoveryKey) }
  })
  it('rejects an invalid MemberSecret before sealing (the core generates and wipes the DEK)', async () => {
    const invalidSecret = { entryType: 'key', content: { customFields: [] }, agentFieldAccess: {} } as unknown as MemberSecretV1
    await expect(sealCanonicalEntry({
      organizationId: '00112233-4455-6677-8899-aabbccddeeff',
      vaultId: '11112222-3333-4444-8555-666677778888',
      entryId: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
      revision: '1', vaultKeyVersion: 1, vdkVersion: 1, memberKeyGeneration: 1,
    }, invalidSecret, importKey('vault-key', new Uint8Array(32)), importKey('vault-discovery-key', new Uint8Array(32)), 1)).rejects.toThrow()
  })

  it('round-trips independently keyed MemberIndex and MemberSecret envelopes', async () => {
    const vaultKey = await randomBytes(32)
    const discoveryKey = await randomBytes(32)
    const secret = {
      schema: 'palladin.member-secret.v1' as const,
      memberLabel: 'Database', agentLabel: null, discoverable: false,
      description: null, icon: null, color: null, entryType: 'credential' as const,
      agentFieldAccess: {
        memberLabel: 'never' as const, agentLabel: 'never' as const, description: 'never' as const,
        icon: 'never' as const, color: 'never' as const, entryType: 'never' as const,
        'credential.username': 'never' as const, 'credential.password': 'never' as const,
        'credential.url': 'never' as const, 'credential.urlDomain': 'never' as const,
        'credential.totp': 'never' as const, notes: 'never' as const,
      },
      content: { username: 'alice', password: 'secret', url: null, urlDomain: null, totp: null, notes: null, customFields: [] },
    }
    try {
      const coordinates = {
        organizationId: '00112233-4455-6677-8899-aabbccddeeff',
        vaultId: '11112222-3333-4444-8555-666677778888',
        entryId: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee', revision: '1',
        vaultKeyVersion: 1, vdkVersion: 1, memberKeyGeneration: 1,
      }
      const envelopes = await sealCanonicalEntry(coordinates, secret, importKey('vault-key', vaultKey), importKey('vault-discovery-key', discoveryKey), 1)
      expect(envelopes.agentDiscovery).toBeNull()
      const descriptorContext = (descriptor: EnvelopeDescriptorContract<unknown>): KdfContextDescriptor => ({
        protocolVersion: descriptor.protocolVersion,
        cryptoSuiteId: VAULT_XCHACHA20_POLY1305_V1,
        purpose: descriptor.purpose,
        organizationId: descriptor.scope.organizationId,
        vaultId: descriptor.scope.vaultId,
        entryId: descriptor.scope.entryId ?? undefined,
        keyVersion: descriptor.keyVersion,
        memberKeyGeneration: descriptor.memberKeyGeneration ?? undefined,
      })
      const wrapKey = await deriveVaultSubkey(vaultKey, descriptorContext(envelopes.entryKey.descriptor))
      const entryDek = await openVaultEnvelope(envelopes.entryKey, wrapKey, { wrappingVkVersion: 1 })
      const indexKey = await deriveVaultSubkey(entryDek, descriptorContext(envelopes.memberIndex.descriptor))
      const secretKey = await deriveVaultSubkey(entryDek, descriptorContext(envelopes.memberSecret.descriptor))
      await expect(openVaultEnvelope(envelopes.memberIndex, indexKey)).resolves.toBeInstanceOf(Uint8Array)
      await expect(openVaultEnvelope(envelopes.memberSecret, secretKey, { operation: 1 })).resolves.toBeInstanceOf(Uint8Array)
      await expect(openVaultEnvelope(envelopes.memberSecret, entryDek, { operation: 1 })).rejects.toThrow()
      wipe(wrapKey); wipe(entryDek); wipe(indexKey); wipe(secretKey)
      expect((await openMemberIndex(envelopes.entryKey, envelopes.memberIndex, importKey('vault-key', vaultKey), coordinates)).memberLabel).toBe('Database')
      const openedSecret = await openMemberSecret(envelopes.entryKey, envelopes.memberSecret, importKey('vault-key', vaultKey), coordinates)
      expect(openedSecret.entryType).toBe('credential')
      if (openedSecret.entryType !== 'credential') throw new Error('Expected credential fixture')
      expect(openedSecret.content.password).toBe('secret')
      await expect(openMemberIndex(envelopes.entryKey, envelopes.memberIndex, importKey('vault-key', vaultKey), { ...coordinates, entryId: 'bbbbbbbb-cccc-4ddd-8eee-ffffffffffff' }))
        .rejects.toThrow('outer resource scope')
      await expect(openMemberSecret(envelopes.entryKey, envelopes.memberSecret, importKey('vault-key', vaultKey), { ...coordinates, revision: '2' }))
        .rejects.toThrow('outer Entry revision')
    } finally { wipe(vaultKey); wipe(discoveryKey) }
  })

  it('binds update projections to their independent monotonic revisions', async () => {
    const vaultKey = await randomBytes(32)
    const discoveryKey = await randomBytes(32)
    const secret = {
      schema: 'palladin.member-secret.v1' as const, memberLabel: 'Token', agentLabel: null,
      discoverable: false, description: null, icon: null, color: null, entryType: 'key' as const,
      agentFieldAccess: {
        memberLabel: 'never' as const, agentLabel: 'never' as const, description: 'never' as const,
        icon: 'never' as const, color: 'never' as const, entryType: 'never' as const,
        'key.value': 'onGrantValue' as const, notes: 'never' as const,
      },
      content: { value: 'secret', notes: null, customFields: [] },
    }
    try {
      const envelopes = await sealCanonicalEntry({
        organizationId: '00112233-4455-6677-8899-aabbccddeeff',
        vaultId: '11112222-3333-4444-8555-666677778888',
        entryId: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee', revision: '9',
        entryKeyRevision: '4', entryKeyVersion: 3, memberIndexRevision: '6', agentDiscoveryRevision: '8',
        vaultKeyVersion: 2, vdkVersion: 5, memberKeyGeneration: 7,
      }, secret, importKey('vault-key', vaultKey), importKey('vault-discovery-key', discoveryKey), 2)
      expect(envelopes.entryKey.descriptor.resourceRevision).toBe('4')
      expect(envelopes.entryKey.descriptor.keyVersion).toBe(3)
      expect(envelopes.memberSecret.descriptor.resourceRevision).toBe('9')
      expect(envelopes.memberSecret.descriptor.keyVersion).toBe(3)
      expect(envelopes.memberIndex.descriptor.resourceRevision).toBe('6')
      expect(envelopes.memberIndex.descriptor.keyVersion).toBe(3)
      expect(envelopes.agentDiscovery).toBeNull()
      await expect(openMemberSecret(envelopes.entryKey, envelopes.memberSecret, importKey('vault-key', vaultKey), {
        organizationId: envelopes.entryKey.descriptor.scope.organizationId,
        vaultId: envelopes.entryKey.descriptor.scope.vaultId,
        entryId: envelopes.entryKey.descriptor.scope.entryId!,
        revision: '9',
      })).resolves.toMatchObject({ memberLabel: 'Token' })
      await expect(openCurrentMemberSecret(envelopes.entryKey, envelopes.memberSecret, importKey('vault-key', vaultKey), {
        organizationId: envelopes.entryKey.descriptor.scope.organizationId,
        vaultId: envelopes.entryKey.descriptor.scope.vaultId,
        entryId: envelopes.entryKey.descriptor.scope.entryId!,
        revision: '9',
      })).resolves.toMatchObject({ entryType: 'key', content: { value: 'secret', url: null } })
    } finally { wipe(vaultKey); wipe(discoveryKey) }
  })

  it('seals and opens the canonical credit-card schema without CVV or PIN', async () => {
    const vaultKey = await randomBytes(32)
    const discoveryKey = await randomBytes(32)
    const card = {
      schema: 'palladin.member-secret.v1' as const,
      memberLabel: 'Travel card', agentLabel: 'Travel card', discoverable: true,
      description: null, icon: null, color: null, entryType: 'creditCard' as const,
      agentFieldAccess: {
        memberLabel: 'never' as const, agentLabel: 'discovery' as const,
        description: 'never' as const, icon: 'never' as const, color: 'never' as const,
        entryType: 'discovery' as const,
        'creditCard.cardholderName': 'onGrantRuntime' as const,
        'creditCard.cardNumber': 'onGrantRuntime' as const,
        'creditCard.expiryMonth': 'onGrantRuntime' as const,
        'creditCard.expiryYear': 'onGrantRuntime' as const,
        'creditCard.billingAddress': 'never' as const,
        notes: 'never' as const,
      },
      content: {
        cardholderName: 'Ada Lovelace', cardNumber: '4242424242424242',
        expiryMonth: '12', expiryYear: '2030', billingAddress: null,
        notes: null, customFields: [],
      },
    }
    const coordinates = {
      organizationId: '00112233-4455-6677-8899-aabbccddeeff',
      vaultId: '11112222-3333-4444-8555-666677778888',
      entryId: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee', revision: '1',
      vaultKeyVersion: 1, vdkVersion: 1, memberKeyGeneration: 1,
    }
    try {
      const envelopes = await sealCanonicalEntry(coordinates, card, importKey('vault-key', vaultKey), importKey('vault-discovery-key', discoveryKey), 1)
      await expect(openMemberSecret(
        envelopes.entryKey, envelopes.memberSecret, importKey('vault-key', vaultKey), coordinates,
      )).resolves.toEqual(card)
      expect(envelopes.agentDiscovery).not.toBeNull()
    } finally { wipe(vaultKey); wipe(discoveryKey) }
  })
})

describe('Entry envelopes across Vault-key rotation', () => {
  const scope = {
    organizationId: '00112233-4455-6677-8899-aabbccddeeff',
    vaultId: '11112222-3333-4444-8555-666677778888',
    entryId: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
  }
  const expected = { ...scope, revision: '3' }
  const coordinates = (generation: number) => ({
    ...expected, entryKeyVersion: 2, vaultKeyVersion: generation, vdkVersion: 1, memberKeyGeneration: generation,
  })
  const secret = (value: string): CurrentMemberSecretV1 => ({
    schema: 'palladin.member-secret.v1', entryType: 'key', memberLabel: 'API key', agentLabel: null,
    discoverable: false, description: null, icon: null, color: null,
    agentFieldAccess: { memberLabel: 'never', agentLabel: 'never', description: 'never', icon: 'never', color: 'never',
      entryType: 'never', 'key.value': 'onGrantValue', 'key.url': 'never', notes: 'never' },
    content: { value, url: null, notes: null, customFields: [] },
  })

  it('reseals the current revision under the existing DEK and still opens older revisions', async () => {
    const oldVault = importKey('vault-key', await randomBytes(32))
    const newVault = importKey('vault-key', await randomBytes(32))
    const discovery = importKey('vault-discovery-key', await randomBytes(32))
    const history = await sealCurrentCanonicalEntry(coordinates(1), secret('v1'), oldVault, discovery, 1)
    const dek = openEntryKey(history.entryKey, oldVault, scope)
    const rewrap = (generation: number, keyVersion = 2) => sealEntryKey(newVault, {
      ...history.entryKey.descriptor, keyVersion, memberKeyGeneration: generation,
      binding: { wrappingVaultKeyVersion: generation },
    }, dek)

    const current = await resealCurrentCanonicalEntry(coordinates(2), secret('v1'), dek, newVault, discovery, 2)
    expect(current.memberSecret.descriptor).toMatchObject({ keyVersion: 2, memberKeyGeneration: 2, resourceRevision: '3', binding: { operation: 2 } })
    expect(JSON.stringify(current)).not.toContain('"v1"')
    expect(openEntryKey(current.entryKey, newVault, scope).matches(dek)).toBe(true)
    await expect(openCurrentMemberSecret(current.entryKey, current.memberSecret, newVault, expected))
      .resolves.toMatchObject({ content: { value: 'v1' } })
    await expect(openMemberIndex(current.entryKey, current.memberIndex, newVault, expected))
      .resolves.toMatchObject({ memberLabel: 'API key' })

    await expect(openHistoricalMemberSecret(current.entryKey, history.memberSecret, newVault, expected))
      .resolves.toMatchObject({ content: { value: 'v1' } })
    await expect(openCurrentMemberSecret(current.entryKey, history.memberSecret, newVault, expected)).rejects.toThrow()
    await expect(openHistoricalMemberSecret(rewrap(0), history.memberSecret, newVault, expected)).rejects.toThrow()
    await expect(openHistoricalMemberSecret(rewrap(2, 3), history.memberSecret, newVault, expected)).rejects.toThrow()
    await expect(openHistoricalMemberSecret(current.entryKey, history.memberSecret, oldVault, expected)).rejects.toThrow()
    await expect(openHistoricalMemberSecret(current.entryKey, history.memberSecret, newVault, { ...expected, entryId: 'bbbbbbbb-cccc-4ddd-8eee-ffffffffffff' })).rejects.toThrow()
    const relabelled = { ...history.memberSecret, descriptor: { ...history.memberSecret.descriptor, memberKeyGeneration: 2 } }
    await expect(openHistoricalMemberSecret(current.entryKey, relabelled, newVault, expected)).rejects.toThrow()
  })

  it('refuses a reseal without the existing key version or with another key kind', async () => {
    const vault = importKey('vault-key', await randomBytes(32))
    const discovery = importKey('vault-discovery-key', await randomBytes(32))
    const dek = importKey('entry-key', await randomBytes(32))
    const { entryKeyVersion: _omitted, ...withoutVersion } = coordinates(2)
    await expect(resealCurrentCanonicalEntry(withoutVersion as never, secret('v'), dek, vault, discovery, 1)).rejects.toThrow()
    await expect(resealCurrentCanonicalEntry(coordinates(2), secret('v'), vault, vault, discovery, 1)).rejects.toThrow()
  })
})

