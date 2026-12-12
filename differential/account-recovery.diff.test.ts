/**
 * Removal gate, step 5: account recovery challenges v1 and v2. Challenges are produced with the
 * reference primitives; tampered challenges, users and keys must give the same outcome.
 */
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import * as current from '../src/account-recovery-challenge'
import * as reference from './reference/src/account-recovery-challenge'
import { sealWithSingleUseKey, xwingEncapsulateWithRandomness, xwingPublicKey } from './reference/src/key-wrapper/suites/xwing-kem'
import { deriveHkdfSha256, sha256Digest } from './reference/src/portable-sha256'
import { concatBytes, decodeUuid } from './reference/src/vault-v2-bytes'
import { toBase64Url } from './reference/src/encoding'
import { LibsodiumProvider } from './reference/src/provider/libsodium-provider'
import { RUNS, exact, outcomeAsync, settings, uuid } from './harness'
import { importKey } from '../src/testing/legacy/bytes'

const magic = new TextEncoder().encode('PLDNRCV2')

function challenge(seed: Uint8Array, randomness: Uint8Array, userId: string, proof: Uint8Array): string {
  const publicKey = xwingPublicKey(seed)
  const { kemCiphertext, sharedSecret } = xwingEncapsulateWithRandomness(publicKey, randomness)
  const user = decodeUuid(userId)
  const key = deriveHkdfSha256(sharedSecret, new Uint8Array(0), concatBytes(magic, user, sha256Digest(publicKey), sha256Digest(kemCiphertext)))
  return toBase64Url(concatBytes(kemCiphertext, sealWithSingleUseKey(key, concatBytes(magic, user), proof)))
}

describe('account recovery challenge v2', () => {
  it('opens identically and rejects the same tampering', async () => {
    const validUser = uuid.filter((id) => /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(id))
    await fc.assert(fc.asyncProperty(exact(32), exact(64), validUser, exact(32),
      fc.constantFrom('none', 'kem', 'tag', 'user', 'key', 'short', 'padding', 'keyLength'), uuid, fc.nat(1199),
      async (seed, randomness, userId, proof, mutation, otherUser, position) => {
        let text = challenge(seed, randomness, userId, proof)
        let user = userId
        let key = seed
        if (mutation === 'kem' || mutation === 'tag') {
          const index = mutation === 'kem' ? position % 1400 : text.length - 1 - (position % 20)
          text = text.slice(0, index) + (text[index] === 'A' ? 'B' : 'A') + text.slice(index + 1)
        }
        if (mutation === 'user') user = otherUser
        if (mutation === 'key') key = seed.map((byte, index) => (index === 0 ? byte ^ 1 : byte))
        if (mutation === 'short') text = text.slice(0, -4)
        if (mutation === 'padding') text = `${text}=`
        if (mutation === 'keyLength') key = seed.subarray(0, 31)
        const left = await outcomeAsync(() => current.openAccountRecoveryChallengeV2(text, user, importKey('member-private-key', key)))
        const right = await outcomeAsync(() => reference.openAccountRecoveryChallengeV2(text, user, key))
        expect(left).toEqual(right)
        if (mutation === 'none') expect(left).toEqual(await outcomeAsync(async () => proof))
      }), settings(Math.min(RUNS, 2_000)))
  })
})

describe('account recovery challenge v1', () => {
  it('opens identically and rejects the same tampering', async () => {
    const sodium = new LibsodiumProvider()
    await sodium.ready()
    const magicV1 = new TextEncoder().encode('PLDNRCV1')
    const validUser = uuid.filter((id) => /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(id))
    await fc.assert(fc.asyncProperty(exact(32), validUser, exact(32),
      fc.constantFrom('none', 'body', 'user', 'key', 'short', 'padding', 'keyLength', 'magic'), uuid, fc.nat(138),
      async (privateKey, userId, proof, mutation, otherUser, position) => {
        const publicKey = sodium.scalarMultBase(privateKey)
        const prefix = mutation === 'magic' ? new TextEncoder().encode('PLDNRCV2') : magicV1
        let text = toBase64Url(sodium.boxSeal(concatBytes(prefix, decodeUuid(userId), proof), publicKey))
        let user = userId
        let key = privateKey
        if (mutation === 'body') {
          const index = position % (text.length - 1)
          text = text.slice(0, index) + (text[index] === 'A' ? 'B' : 'A') + text.slice(index + 1)
        }
        if (mutation === 'user') user = otherUser
        if (mutation === 'key') key = privateKey.map((byte, index) => (index === 0 ? byte ^ 1 : byte))
        if (mutation === 'short') text = text.slice(0, -4)
        if (mutation === 'padding') text = `${text}=`
        if (mutation === 'keyLength') key = privateKey.subarray(0, 31)
        const left = await outcomeAsync(() => current.openAccountRecoveryChallenge(text, user, importKey('member-private-key', key)))
        const right = await outcomeAsync(() => reference.openAccountRecoveryChallenge(text, user, key))
        expect(left).toEqual(right)
        if (mutation === 'none') expect(left).toEqual(await outcomeAsync(async () => proof))
      }), settings(Math.min(RUNS, 2_000)))
  })
})
