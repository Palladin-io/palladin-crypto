import { describe, expect, it } from 'vitest'
import { encodeMemberSecret, parseMemberSecret, type MemberSecretV1 } from './current-vault-plaintext'
import { sealCurrentCanonicalEntry } from './entry-protocol'
import { parseSecretKey } from './identity-account-secret'
import { deriveIdentityV1, deriveIdentityV2 } from './testing/legacy/identity'
import { importKey } from './testing/legacy/bytes'

const coordinates = {
  organizationId: '00112233-4455-6677-8899-aabbccddeeff',
  vaultId: '11112222-3333-4444-8555-666677778888',
  entryId: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee', revision: '1',
  vaultKeyVersion: 1, vdkVersion: 1, memberKeyGeneration: 1,
}

const secret = (memberLabel: string): MemberSecretV1 => ({
  schema: 'palladin.member-secret.v1', entryType: 'key', memberLabel,
  agentLabel: 'API key', discoverable: true, description: null, icon: null, color: null,
  agentFieldAccess: { memberLabel: 'never', agentLabel: 'discovery', description: 'never',
    icon: 'never', color: 'never', entryType: 'discovery', 'key.value': 'onGrantValue',
    'key.url': 'onGrantValue', notes: 'never' },
  content: { value: 'synthetic-key', url: null, notes: null, customFields: [] },
})

function errorOf(action: () => unknown): Error {
  try {
    action()
  } catch (error) {
    return error as Error
  }
  throw new Error('expected a failure')
}

describe('unpaired UTF-16 surrogates', () => {
  it('TextEncoder would silently replace a lone surrogate with U+FFFD', () => {
    expect(new TextEncoder().encode('\uD800')).toEqual(new Uint8Array([0xef, 0xbf, 0xbd]))
  })

  it('the producer rejects them with the parser error before anything is sealed', async () => {
    const parsed = errorOf(() => parseMemberSecret(new TextEncoder().encode(
      new TextDecoder().decode(encodeMemberSecret(secret('label'))).replace('"label"', '"\\ud800"'),
    )))
    expect(parsed).toBeInstanceOf(TypeError)
    expect(parsed.message).toBe('Text contains an unpaired UTF-16 surrogate')
    for (const label of ['\uD800', '\uDFFF', 'a\uDC00b', '\uD83DA']) {
      const encoded = errorOf(() => encodeMemberSecret(secret(label)))
      expect(encoded).toBeInstanceOf(TypeError)
      expect(encoded.message).toBe(parsed.message)
      await expect(sealCurrentCanonicalEntry(coordinates, secret(label), importKey('vault-key', new Uint8Array(32)), importKey('vault-discovery-key', new Uint8Array(32)), 1))
        .rejects.toThrow(parsed.message)
    }
    const key = errorOf(() => encodeMemberSecret({ ...secret('label'), ['\uDBFF']: 1 } as unknown as MemberSecretV1))
    expect(key.message).toBe(parsed.message)
  })

  it('well-formed surrogate pairs still round-trip', () => {
    const encoded = encodeMemberSecret(secret('🔑 😀'))
    expect(parseMemberSecret(encoded).memberLabel).toBe('🔑 😀')
  })
})

describe('unpaired surrogates in strings passed to the core', () => {
  const salt = new Uint8Array(16)
  const message = 'Text contains an unpaired UTF-16 surrogate'

  it('rejects a password instead of hashing U+FFFD (identity KDF v1 and v2)', async () => {
    await expect(deriveIdentityV1('pass\uD800', '11111111-1111-4111-8111-111111111111', salt)).rejects.toThrow(TypeError)
    await expect(deriveIdentityV1('pass\uD800', '11111111-1111-4111-8111-111111111111', salt)).rejects.toThrow(message)
    await expect(deriveIdentityV2('pass\uDC00', new Uint8Array(32), '11111111-1111-4111-8111-111111111111', salt))
      .rejects.toThrow(message)
  })

  it('rejects any other string argument of a core call', () => {
    expect(() => parseSecretKey('11111111-1111-4111-8111-111111111111', 'PSK2-\uD800')).toThrow(message)
  })
})
