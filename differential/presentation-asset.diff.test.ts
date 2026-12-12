/**
 * Parity gate: encrypted Vault/Entry icons (the web `vault-v2-assets` module) now come from the
 * Rust core. Containers cross in both directions and both sides accept or reject the same
 * tampered containers and scopes. Intended divergences (decision 26): the core also requires the
 * PNG IEND chunk and the WebP RIFF length, and admits containers up to plaintext limit + 100
 * bytes (the web limit + 96 rejected the largest icons).
 */
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import * as current from '../src/index'
import * as reference from './reference/src/vault-v2-assets'
import { HEAVY_RUNS, exact, settings } from './harness'
import { importKey } from '../src/testing/legacy/bytes'

type Media = 'image/jpeg' | 'image/png' | 'image/webp'
const canonicalUuid = fc.uuid({ version: [4, 7] })
const u32 = (value: number) => Uint8Array.of(value >>> 24, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff)
const concat = (...parts: ArrayLike<number>[]) => Uint8Array.from(parts.flatMap((part) => Array.from(part)))

/** A signature-valid icon whose structural end is intact or, sometimes, missing. */
const icon = fc.record({
  media: fc.constantFrom<Media>('image/jpeg', 'image/png', 'image/webp'),
  body: fc.uint8Array({ minLength: 30, maxLength: 200 }),
  complete: fc.oneof({ weight: 4, arbitrary: fc.constant(true) }, { weight: 1, arbitrary: fc.constant(false) }),
}).map(({ media, body, complete }) => {
  if (media === 'image/png') {
    const end = complete ? concat(u32(0), [73, 69, 78, 68], [0xae, 0x42, 0x60, 0x82]) : [1]
    return { media, bytes: concat([137, 80, 78, 71, 13, 10, 26, 10], body, end), complete }
  }
  if (media === 'image/jpeg') return { media, bytes: concat([0xff, 0xd8], body, [0xff, 0xd9]), complete: true }
  const length = body.length + 4 + (complete ? 0 : 1)
  return { media, bytes: concat([82, 73, 70, 70], [length & 0xff, (length >> 8) & 0xff, 0, 0], [87, 69, 66, 80], body), complete }
})

const scope = fc.record({
  organizationId: canonicalUuid, vaultId: canonicalUuid, assetId: canonicalUuid,
  entryId: fc.option(canonicalUuid, { nil: undefined }),
  keyVersion: fc.integer({ min: 1, max: 2 ** 32 - 1 }), memberKeyGeneration: fc.integer({ min: 1, max: 2 ** 32 - 1 }),
}).map(({ entryId, ...rest }) => ({ ...rest, target: (entryId ? 2 : 1) as 1 | 2, ...(entryId ? { entryId } : {}) }))

const fails = async (run: () => unknown) => { try { await run(); return false } catch { return true } }

describe('encrypted presentation assets', () => {
  it('containers cross between the web implementation and the core', async () => {
    await fc.assert(fc.asyncProperty(icon, scope, exact(32), async ({ media, bytes, complete }, value, key) => {
      const theirs = await reference.encryptPresentationAsset(bytes, media, value, key)
      if (!complete) {
        expect(await fails(() => current.encryptPresentationAsset(bytes, media, value, importKey('vault-key', key)))).toBe(true)
        expect(await fails(() => current.decryptPresentationAsset(theirs.ciphertext, value, importKey('vault-key', key)))).toBe(true)
        return
      }
      expect(current.decryptPresentationAsset(theirs.ciphertext, value, importKey('vault-key', key), media)).toEqual({ bytes, mediaType: media })
      const ours = current.encryptPresentationAsset(bytes, media, value, importKey('vault-key', key))
      expect(ours.ciphertext.subarray(0, 60)).toEqual(theirs.ciphertext.subarray(0, 60))
      expect(await reference.decryptPresentationAsset(ours.ciphertext, value, key)).toEqual({ bytes, mediaType: media })
    }), settings(HEAVY_RUNS))
  })

  it('tampered containers and other scopes are rejected by both', async () => {
    const mutation = fc.record({ offset: fc.nat(), xor: fc.integer({ min: 1, max: 255 }) })
    await fc.assert(fc.asyncProperty(icon.filter(({ complete }) => complete), scope, scope, exact(32), mutation, fc.boolean(),
      async ({ media, bytes }, value, other, key, { offset, xor }, rescope) => {
        const sealed = current.encryptPresentationAsset(bytes, media, value, importKey('vault-key', key)).ciphertext
        const expected = rescope ? other : value
        const container = Uint8Array.from(sealed)
        if (!rescope) container[offset % container.length] ^= xor
        const ourFailure = await fails(() => current.decryptPresentationAsset(container, expected, importKey('vault-key', key)))
        expect(ourFailure).toBe(await fails(() => reference.decryptPresentationAsset(container, expected, key)))
        expect(ourFailure).toBe(true)
      }), settings(HEAVY_RUNS))
  })
})
