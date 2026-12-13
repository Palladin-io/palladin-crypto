import { describe, expect, it } from 'vitest'
import vectors from '../vectors/protocol/inject-provider/v2/vectors.json'
import contract from '../vectors/protocol/inject-provider/v2/contract.json'
import { fromBase64Url } from './encoding'
import { InjectChannelError, createInjectClientSession, parseInjectSessionOffer, type InjectSecureFrame, type InjectSessionReady } from './inject-provider-channel'
import { createInjectClientSessionWithMaterial } from './testing/protocol-vectors'

const hex = (value: string) => Uint8Array.from(value.match(/../g) ?? [], (pair) => parseInt(pair, 16))
const utf8 = (value: unknown) => new TextEncoder().encode(JSON.stringify(value))
const decode = (value: Uint8Array) => JSON.parse(new TextDecoder().decode(value)) as unknown
type Positive = (typeof vectors.extensionSession.positive)[number]

function session(vector: Positive, overrides: { extensionOrigin?: string, offer?: unknown, nonce?: Uint8Array } = {}) {
  return createInjectClientSessionWithMaterial(
    { extensionOrigin: overrides.extensionOrigin ?? vector.extensionOrigin, offer: overrides.offer ?? vector.offer },
    hex(vector.synthetic.extensionKemSeedHex),
    overrides.nonce ?? hex(vector.synthetic.extensionNonceHex),
  )
}

async function rejectsWith(action: () => Promise<unknown>, code: string) {
  await expect(action()).rejects.toSatisfy((error: unknown) => error instanceof InjectChannelError && error.code === code)
}

describe.each(vectors.extensionSession.positive)('inject-provider v2 $name', (vector) => {
  it('reproduces session.open and both first frames byte for byte', async () => {
    const client = await session(vector)
    expect(client.openFrame).toEqual(vector.open)
    const channel = await client.acceptReady(vector.ready as InjectSessionReady)
    expect(decode(await channel.open(vector.firstHostFrame as InjectSecureFrame))).toEqual(vector.firstHostPlaintext)
    expect(await channel.seal(utf8(vector.firstExtensionPlaintext))).toEqual(vector.firstExtensionFrame)
    await rejectsWith(() => channel.open(vector.firstHostFrame as InjectSecureFrame), 'frame')
    channel.dispose()
    await rejectsWith(() => channel.seal(utf8({})), 'disposed')
  })
})

const base = vectors.extensionSession.positive[0]

describe.each(vectors.extensionSession.extensionNegative)('rejects $name', (item) => {
  it(`with ${item.expectedError}`, async () => {
    await rejectsWith(async () => {
      const client = await session(base, { extensionOrigin: item.extensionOrigin, offer: item.offer, nonce: fromBase64Url(item.open.extensionNonce) })
      await client.acceptReady(item.ready as unknown as InjectSessionReady)
    }, item.expectedError)
  })
})

describe.each(vectors.frameNegative.filter(({ channel }) => channel === 'extension'))('rejects frame $name', (item) => {
  it(`with ${item.expectedError}`, async () => {
    const channel = await (await session(base)).acceptReady(base.ready as InjectSessionReady)
    await rejectsWith(() => channel.open(item.frame as unknown as InjectSecureFrame), item.expectedError)
  })
})

describe('inject-provider v2 session lifecycle', () => {
  it('reports a v1 offer as an unsupported protocol', () => {
    expect(() => parseInjectSessionOffer({ protocol: 'palladin.inject-provider.v1', type: 'session.offer', hostSigningPublicKey: 'A'.repeat(43) }))
      .toThrowError(expect.objectContaining({ code: 'unsupported-protocol' }))
  })

  it('generates a fresh X-Wing key and nonce for every session', async () => {
    const options = { extensionOrigin: base.extensionOrigin, offer: base.offer }
    const [first, second] = await Promise.all([createInjectClientSession(options), createInjectClientSession(options)])
    expect(first.openFrame.extensionKemPublicKey).not.toBe(second.openFrame.extensionKemPublicKey)
    expect(first.openFrame.extensionNonce).not.toBe(second.openFrame.extensionNonce)
    await rejectsWith(() => first.acceptReady(base.ready as InjectSessionReady), 'binding')
  })

  it('accepts one ready frame per session and fails once disposed', async () => {
    const client = await session(base)
    const accepted = client.acceptReady(base.ready as InjectSessionReady)
    await rejectsWith(() => client.acceptReady(base.ready as InjectSessionReady), 'binding')
    ;(await accepted).dispose()
    await rejectsWith(() => client.acceptReady(base.ready as InjectSessionReady), 'disposed')
    const disposed = await session(base)
    disposed.dispose()
    await rejectsWith(() => disposed.acceptReady(base.ready as InjectSessionReady), 'disposed')
  })

  it('rejects malformed options', async () => {
    await expect(createInjectClientSession({ extensionOrigin: 'https://example.com/', offer: base.offer })).rejects.toThrow(TypeError)
  })
})

describe('inject-provider v2 secure frame size', () => {
  const [vector] = vectors.extensionSession.positive
  const { maximumPlaintextBytes: maximum, maximumFrameBytes } = contract.secureFrames

  it('seals the largest plaintext whose frame fits 1 MB and refuses one more byte', async () => {
    const channel = await (await session(vector)).acceptReady(vector.ready as InjectSessionReady)
    const frame = await channel.seal(new Uint8Array(maximum).fill(0x61))
    expect(new TextEncoder().encode(JSON.stringify({ ...frame, sequence: '18446744073709551615' })).length).toBeLessThanOrEqual(maximumFrameBytes)
    await expect(channel.seal(new Uint8Array(maximum + 1).fill(0x61))).rejects.toThrow(TypeError)
  })

  it('refuses an inbound ciphertext longer than the bound before opening it', async () => {
    const channel = await (await session(vector)).acceptReady(vector.ready as InjectSessionReady)
    const oversized = { ...(vector.firstHostFrame as InjectSecureFrame), ciphertext: 'A'.repeat(Math.ceil(((maximum + 17) * 4) / 3)) }
    await rejectsWith(() => channel.open(oversized), 'frame')
  })
})
