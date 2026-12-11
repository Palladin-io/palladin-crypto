/**
 * Removal gate, step 5: inject provider session v2. With the vector's handshake material,
 * both implementations accept the same ready frames, reject the same mutations, and produce
 * byte-identical secure frames for generated plaintexts.
 */
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import * as currentChannel from '../src/inject-provider-channel'
import { createInjectClientSessionWithMaterial } from '../src/testing/protocol-vectors'

const current = { ...currentChannel, createInjectClientSessionWithMaterial }
import * as reference from './reference/src/inject-provider-channel'
import vectors from '../vectors/protocol/inject-provider/v2/vectors.json'
import { RUNS, outcomeAsync, settings } from './harness'

const hex = (value: string) => Uint8Array.from(value.match(/../g) ?? [], (pair) => parseInt(pair, 16))
const vector = vectors.extensionSession.positive[0]

async function channel(impl: typeof current | typeof reference, ready: unknown) {
  const client = await impl.createInjectClientSessionWithMaterial(
    { extensionOrigin: vector.extensionOrigin, offer: vector.offer },
    hex(vector.synthetic.extensionKemSeedHex), hex(vector.synthetic.extensionNonceHex),
  )
  return client.acceptReady(ready as never)
}

describe('inject provider session', () => {
  it('secure frames agree byte for byte and mutated ready frames fail alike', async () => {
    await fc.assert(fc.asyncProperty(
      fc.array(fc.uint8Array({ minLength: 1, maxLength: 200 }), { minLength: 1, maxLength: 4 }),
      fc.constantFrom('hostNonce', 'kemCiphertext', 'signature', 'sessionId', 'extensionNonce'), fc.nat(40), fc.boolean(),
      async (plaintexts, field, position, mutate) => {
        const ready = { ...vector.ready } as Record<string, string>
        if (mutate) {
          const value = ready[field]
          const index = position % value.length
          ready[field] = value.slice(0, index) + (value[index] === 'A' ? 'B' : 'A') + value.slice(index + 1)
        }
        const left = await outcomeAsync(() => channel(current, ready))
        const right = await outcomeAsync(() => channel(reference, ready))
        expect(left.ok).toBe(right.ok)
        if (!left.ok || !right.ok) {
          expect(left).toEqual(right)
          return
        }
        const now = await channel(current, ready)
        const old = await channel(reference, ready)
        for (const plaintext of plaintexts) expect(await now.seal(plaintext)).toEqual(await old.seal(plaintext))
        const host = vector.firstHostFrame as never
        expect(await now.open(host)).toEqual(await old.open(host))
      },
    ), settings(Math.min(RUNS, 1_000)))
  })
})
