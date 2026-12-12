import { describe, expect, it } from 'vitest'
import { createCapturedCredentialSecret } from './credential-policy'
import { projectCanonicalCredentialDiscovery } from './credential-discovery'
import { projectAgentDiscovery, parseAgentDiscovery } from './current-vault-plaintext'
import { sealCanonicalCredentialEntry, openMemberSecret } from './entry-protocol'
import { randomBytes, wipe } from './sodium'
import { toEnvelopeDescriptor } from './vault-envelope'
import { deriveVaultSubkey } from './testing/legacy/hkdf'
import { openVaultEnvelope } from './testing/legacy/bytes'
import { importKey } from './testing/legacy/bytes'

describe('current Credential discovery contract', () => {
  const secret = createCapturedCredentialSecret({ label: 'Example', username: 'alice', password: 'private-value',
    url: 'https://example.test', urlDomain: 'example.test' })

  it('advertises Inject', () => {
    expect(projectCanonicalCredentialDiscovery(secret)?.capabilities).toEqual(['get', 'exec', 'inject'])
    expect(projectAgentDiscovery(secret)?.capabilities).toEqual(['get', 'exec', 'inject'])
    expect(JSON.stringify(projectCanonicalCredentialDiscovery(secret))).not.toContain(secret.content.password)
  })

  it('omits absent discovery values and honors disabled discovery', () => {
    expect(projectCanonicalCredentialDiscovery({ ...secret, content: { ...secret.content, urlDomain: null } })?.fields)
      .toEqual([{ id: 'credential.username', value: 'alice' }])
    expect(projectCanonicalCredentialDiscovery({ ...secret, discoverable: false, agentLabel: null,
      agentFieldAccess: { ...secret.agentFieldAccess, agentLabel: 'never', entryType: 'never' } })).toBeNull()
  })
  it('preserves explicit empty strings as the current web contract does', () => {
    expect(projectCanonicalCredentialDiscovery({ ...secret,
      content: { ...secret.content, username: '', urlDomain: '' } })?.fields).toEqual([
      { id: 'credential.urlDomain', value: '' }, { id: 'credential.username', value: '' },
    ])
  })

  it('seals the current discovery beside the unchanged MemberSecret', async () => {
    const vk = await randomBytes(32)
    const vdk = await randomBytes(32)
    let discoveryKey: Uint8Array | undefined
    let plaintext: Uint8Array | undefined
    try {
      const coordinates = { organizationId: '00112233-4455-6677-8899-aabbccddeeff',
        vaultId: '11112222-3333-4444-8555-666677778888', entryId: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
        revision: '1', vaultKeyVersion: 1, vdkVersion: 1, memberKeyGeneration: 1 }
      const material = await sealCanonicalCredentialEntry(coordinates, secret, importKey('vault-key', vk), importKey('vault-discovery-key', vdk), 1)
      expect(await openMemberSecret(material.entryKey, material.memberSecret, importKey('vault-key', vk), coordinates)).toEqual(secret)
      if (!material.agentDiscovery) throw new Error('Expected discovery')
      const { resourceRevision, ...kdf } = toEnvelopeDescriptor(material.agentDiscovery.descriptor)
      void resourceRevision
      discoveryKey = await deriveVaultSubkey(vdk, kdf)
      plaintext = await openVaultEnvelope(material.agentDiscovery, discoveryKey)
      expect(parseAgentDiscovery(plaintext)).toEqual(projectCanonicalCredentialDiscovery(secret))
    } finally {
      wipe(vk); wipe(vdk)
      if (discoveryKey) wipe(discoveryKey)
      if (plaintext) wipe(plaintext)
    }
  })
})
