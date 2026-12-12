import { describe, expect, it } from 'vitest'
import vectors from '../vectors/local/account-private-key-v1/vectors.json'
import { fromBase64Url } from './encoding'
import { openAccountPrivateKeyHandle, sealAccountPrivateKey } from './account-private-key'
import { deriveRecipientPublicKey } from './key-wrapper/key-wrapper'
import { SecretKeyHandle } from './key-handle'
import { decryptWithKey, encryptWithKey } from './testing/legacy/sodium'
import { openAccountPrivateKey } from './testing/legacy/bytes'
import { importKey } from './testing/legacy/bytes'

const bytes = (value: string) => fromBase64Url(value)

describe('account private key wrapper', () => {
  it('opens the libsodium vectors and rejects the negative ones', () => {
    for (const vector of vectors.positive) {
      expect(openAccountPrivateKey(bytes(vector.sealed), bytes(vector.wrappingKey))).toEqual(bytes(vector.privateKey))
    }
    for (const vector of vectors.negative) {
      expect(() => openAccountPrivateKey(bytes(vector.sealed), bytes(vector.wrappingKey)))
        .toThrow(vector.expectedError === 'length' ? RangeError : Error)
    }
  })

  it('opens the X-Wing seed and the legacy X25519 key as the Member key of their publication', async () => {
    for (const vector of vectors.positive) {
      const wrappingKind = vector.name.includes('recovery') ? 'recovery-key' : 'master-key'
      const wrapping = importKey(wrappingKind, bytes(vector.wrappingKey))
      const member = openAccountPrivateKeyHandle(bytes(vector.sealed), wrapping, wrappingKind)
      expect(member.kind).toBe('member-private-key')
      expect(await deriveRecipientPublicKey(vector.publicKeySuiteId, member)).toEqual(bytes(vector.publicKey))
      member.free()
      wrapping.free()
    }
  })

  it('is the same format as encryptWithKey in both directions', async () => {
    const key = new Uint8Array(32).fill(3)
    const privateKey = new Uint8Array(32).fill(9)
    expect(await decryptWithKey(sealAccountPrivateKey(importKey('member-private-key', privateKey), importKey('master-key', key)), key)).toEqual(privateKey)
    expect(openAccountPrivateKey(await encryptWithKey(privateKey, key), key)).toEqual(privateKey)
  })
})
