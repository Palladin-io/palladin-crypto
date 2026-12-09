import { describe, expect, it } from 'vitest'
import vectors from '../vectors/local/account-private-key-v1/vectors.json'
import { decryptWithKey, encryptWithKey } from './sodium'
import { fromBase64Url } from './encoding'
import { openAccountPrivateKey, sealAccountPrivateKey } from './account-private-key'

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

  it('is the same format as encryptWithKey in both directions', async () => {
    const key = new Uint8Array(32).fill(3)
    const privateKey = new Uint8Array(32).fill(9)
    expect(await decryptWithKey(sealAccountPrivateKey(privateKey, key), key)).toEqual(privateKey)
    expect(openAccountPrivateKey(await encryptWithKey(privateKey, key), key)).toEqual(privateKey)
  })
})
