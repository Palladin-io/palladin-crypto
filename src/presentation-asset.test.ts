import { describe, expect, it } from 'vitest'
import vectors from '../vectors/local/presentation-asset-v1/vectors.json'
import { fromBase64Url } from './encoding'
import { PresentationAssetError, decryptPresentationAsset, encryptPresentationAsset, type EncryptedAssetMediaType, type EncryptedAssetScope } from './presentation-asset'
import { importKey } from './testing/legacy/bytes'

const baseKey = fromBase64Url(vectors.baseKey)
const scopeOf = (scope: Omit<EncryptedAssetScope, 'target'>): EncryptedAssetScope =>
  ({ ...scope, target: scope.entryId ? 2 : 1 })

describe('encrypted presentation assets', () => {
  it('opens the independent vectors and rejects the negative ones by code', () => {
    for (const vector of vectors.positive) {
      const mediaType = vector.mediaType as EncryptedAssetMediaType
      expect(decryptPresentationAsset(fromBase64Url(vector.container), scopeOf(vector.scope), importKey('vault-key', baseKey), mediaType))
        .toEqual({ bytes: fromBase64Url(vector.plaintext), mediaType })
    }
    for (const vector of vectors.negative) {
      expect(() => decryptPresentationAsset(fromBase64Url(vector.container), scopeOf(vector.scope), importKey('vault-key', baseKey)))
        .toThrow(expect.objectContaining({ code: vector.expectedError }))
    }
  })

  it('round-trips and rejects a media type that disagrees with the header', () => {
    const vector = vectors.positive[0]
    const scope = scopeOf(vector.scope)
    const sealed = encryptPresentationAsset(fromBase64Url(vector.plaintext), 'image/png', scope, importKey('vault-key', baseKey))
    expect(decryptPresentationAsset(sealed.ciphertext, scope, importKey('vault-key', baseKey)).bytes).toEqual(fromBase64Url(vector.plaintext))
    expect(() => decryptPresentationAsset(sealed.ciphertext, scope, importKey('vault-key', baseKey), 'image/webp')).toThrow(PresentationAssetError)
  })

  it('rejects a scope whose target disagrees with the Entry', () => {
    const scope = { ...scopeOf(vectors.positive[1].scope), target: 1 as const }
    expect(() => encryptPresentationAsset(fromBase64Url(vectors.positive[1].plaintext), 'image/jpeg', scope, importKey('vault-key', baseKey)))
      .toThrow(expect.objectContaining({ code: 'invalid-scope' }))
  })
})
