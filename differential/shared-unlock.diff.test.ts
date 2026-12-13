/**
 * Removal gate, step 5: shared unlock v2. Context validation and the transcript are deterministic
 * (identical outcomes for mutated contexts); seal/open run in a cross matrix between the two
 * implementations, and mutated envelopes fail with the same code.
 */
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import * as current from '../src/shared-unlock'
import * as reference from './reference/src/shared-unlock'
import fixtures from '../vectors/protocol/shared-unlock/v2/fixtures.json'
import { HEAVY_RUNS, RUNS, outcomeAsync, settings, keyFor, openSharedUnlock } from './harness'

const vector = fixtures.positive[0]
const base = vector.envelope.context as unknown as current.SharedUnlockContext
const policy = { allowHttpOrigins: ['http://dev.example.test:8080'] }

const hostile = fc.oneof(
  fc.string({ maxLength: 40 }), fc.integer(), fc.double(), fc.constantFrom(null, undefined, true, [], {}, 0, -1, 2 ** 53, 1.5),
  fc.constantFrom('http://localhost', 'http://localhost:3000', 'http://127.0.0.1:1', 'http://[::1]', 'https://APP.example.test',
    'https://app.example.test/', 'http://dev.example.test:8080', 'https://xn--n3h.example', 'https://☃.example', 'ftp://a.test',
    'https://user@app.example.test', 'https://app.example.test:443', 'web+x://a', 'https://app.example.test.'),
  fc.constantFrom('11111111-1111-4111-8111-11111111111A', 'MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM', 'a'.repeat(257), ' x', '\u00e9'),
)

const rare = fc.nat(9).map(value => value === 0)

function mutated(field: string, value: unknown, drop: boolean, extra: boolean) {
  const context: Record<string, unknown> = { ...base }
  if (drop) delete context[field]
  else context[field] = value
  if (extra) context.extra = 1
  return context
}

describe('shared unlock', () => {
  it('validates mutated contexts and encodes transcripts identically', async () => {
    await fc.assert(fc.asyncProperty(
      fc.constantFrom(...Object.keys(base)), hostile, rare, rare, fc.boolean(),
      async (field, value, drop, extra, withPolicy) => {
        const context = mutated(field, value, drop, extra)
        const p = withPolicy ? policy : {}
        const args = [context as never, vector.envelope.recipientPublicKey, vector.envelope.kemCiphertext, p] as const
        expect(await outcomeAsync(async () => current.encodeSharedUnlockTranscript(...args)))
          .toEqual(await outcomeAsync(async () => reference.encodeSharedUnlockTranscript(...args)))
        expect(await outcomeAsync(() => current.hashSharedUnlockTranscript(...args)))
          .toEqual(await outcomeAsync(() => reference.hashSharedUnlockTranscript(...args)))
      }), settings(RUNS))
  })

  it('cross matrix: each source seals to each recipient and mutations fail alike', async () => {
    const impls = { current, reference }
    await fc.assert(fc.asyncProperty(
      fc.constantFrom('current', 'reference'), fc.constantFrom('current', 'reference'),
      fc.constantFrom('none', 'nonce', 'ciphertext', 'kemCiphertext', 'context.linkEpoch', 'recipientPublicKey', 'hash', 'suite', 'extra'),
      fc.uint8Array({ minLength: 32, maxLength: 32 }),
      async (sourceImpl, recipientImpl, mutation, masterKey) => {
        const options = { assertCurrent: () => {}, now: () => vector.nowMs }
        const recipientOffer = await impls[recipientImpl].createSharedUnlockRecipientOffer(options)
        const sourceOffer = await impls[sourceImpl].createSharedUnlockSourceOffer({ ...options, recipientPublicKey: recipientOffer.publicKey })
        const hash = await reference.hashSharedUnlockTranscript(base, recipientOffer.publicKey, sourceOffer.kemCiphertext)
        const envelope = await sourceOffer.bind(base, hash).seal(keyFor(sourceImpl === 'current', 'master-key', masterKey)) as Record<string, any>
        const flip = (value: string) => (value[0] === 'A' ? 'B' : 'A') + value.slice(1)
        let authorized = hash
        if (mutation === 'nonce') envelope.nonce = flip(envelope.nonce)
        if (mutation === 'ciphertext') envelope.ciphertext = flip(envelope.ciphertext)
        if (mutation === 'kemCiphertext') envelope.kemCiphertext = flip(envelope.kemCiphertext)
        if (mutation === 'context.linkEpoch') envelope.context = { ...envelope.context, linkEpoch: 9 }
        if (mutation === 'recipientPublicKey') envelope.recipientPublicKey = flip(envelope.recipientPublicKey)
        if (mutation === 'hash') authorized = flip(hash)
        if (mutation === 'suite') envelope.suite = 'other'
        if (mutation === 'extra') envelope.extra = 1
        const result = await outcomeAsync(() => openSharedUnlock(recipientImpl === 'current', recipientOffer.bind(base, authorized), envelope))
        if (mutation === 'none') expect(result).toEqual(await outcomeAsync(async () => masterKey))
        else expect(result.ok).toBe(false)
        const twin = await impls[recipientImpl === 'current' ? 'reference' : 'current'].createSharedUnlockRecipientOffer(options)
        const twinResult = await outcomeAsync(() => openSharedUnlock(recipientImpl !== 'current', twin.bind(base, authorized), envelope))
        // A different recipient never opens it; both implementations agree on why.
        expect((await outcomeAsync(async () => {
          const other = await impls[recipientImpl].createSharedUnlockRecipientOffer(options)
          return openSharedUnlock(recipientImpl === 'current', other.bind(base, authorized), envelope)
        }))).toEqual(twinResult)
      }), settings(Math.min(HEAVY_RUNS, 500)))
  })
})
