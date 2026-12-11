import { SecretKeyHandle } from './key-handle'
import { afterEach, describe, expect, it, vi } from 'vitest'
import rawFixture from '../vectors/protocol/shared-unlock/v2/fixtures.json'
import rawNegative from '../vectors/protocol/shared-unlock/v2/negative-fixtures.json'
import { sharedUnlockSealWithNonce } from './test-vectors'
import { loadSodium } from './testing/libsodium'
import { fromBase64Url, toBase64Url } from './encoding'
import { createSharedUnlockRecipientOffer, createSharedUnlockSourceOffer, encodeSharedUnlockTranscript, hashSharedUnlockTranscript, SharedUnlockError } from './shared-unlock'
import type { SharedUnlockContext, SharedUnlockEnvelope } from './shared-unlock'
import { exportKey, importKey } from './testing/legacy/bytes'

type Tracked = { freed: boolean }
const kem = vi.hoisted(() => ({
  seed: null as Uint8Array | null,
  randomness: null as Uint8Array | null,
  lastRecipient: null as { freed: boolean } | null,
  lastSource: null as { freed: boolean } | null,
}))
function track<T extends { free(): void }>(keys: T): T & Tracked {
  const tracked = keys as T & Tracked
  const free = keys.free.bind(keys)
  tracked.freed = false
  tracked.free = () => { tracked.freed = true; free() }
  return tracked
}
// Test-only deterministic X-Wing inputs reproduce the protocol fixtures; production keys come from the core.
vi.mock('./shared-unlock-keys', async (importOriginal) => {
  const { sharedUnlockKeys: actual } = await importOriginal<typeof import('./shared-unlock-keys')>()
  const vectors = await import('./testing/protocol-vectors')
  return {
    sharedUnlockKeys: {
      recipient: () => {
        const seed = kem.seed
        kem.seed = null
        const keys = track(seed ? vectors.sharedUnlockRecipientKeysFromSeed(seed) : actual.recipient())
        kem.lastRecipient = keys
        return keys
      },
      source: (publicKey: Uint8Array) => {
        const randomness = kem.randomness
        kem.randomness = null
        const keys = track(randomness ? vectors.sharedUnlockSourceKeysWithRandomness(publicKey, randomness) : actual.source(publicKey))
        kem.lastSource = keys
        return keys
      },
    },
  }
})

interface Vector {
  name: string
  nowMs: number
  synthetic: { recipientSeed: string; encapsulationRandomness: string; masterKey: string }
  sharedSecret: string
  transcript: string
  transcriptHash: string
  envelope: SharedUnlockEnvelope
}
interface TransportCase {
  name: string
  expectedContext: SharedUnlockContext
  authorizedTranscriptHash: string
  localPublicKey: string
  syntheticRecipientSeed: string
  envelope: unknown
  nowMs: number
  role: 'source' | 'recipient'
  priorState: { stage: 'ready' | 'used'; authorityCurrent: boolean }
  cancelAfterDerive: boolean
  expected: { error: string }
}
interface SealCase {
  name: string
  role: 'source' | 'recipient'
  recipientPublicKey: string
  nowMs: number
  expected: { error: string }
}
const fixture = rawFixture as unknown as { positive: Vector[] }
const negative = rawNegative as unknown as { transport: TransportCase[]; seal: SealCase[] }
afterEach(() => { vi.restoreAllMocks(); vi.unstubAllGlobals(); kem.seed = null; kem.randomness = null })
const bytes = fromBase64Url
const codeOf = async (action: () => unknown): Promise<string> => {
  try { await action(); return 'accepted' } catch (error) {
    if (!(error instanceof SharedUnlockError)) throw error
    return error.code
  }
}

for (const vector of fixture.positive) {
  const expected = vector.envelope.context
  const recipientOffer = (extra: Partial<Parameters<typeof createSharedUnlockRecipientOffer>[0]> = {}) => {
    kem.seed = bytes(vector.synthetic.recipientSeed)
    return createSharedUnlockRecipientOffer({ assertCurrent: () => {}, now: () => vector.nowMs, ...extra })
  }
  const recipient = async (extra: Partial<Parameters<typeof createSharedUnlockRecipientOffer>[0]> & { expected?: SharedUnlockContext } = {}) =>
    (await recipientOffer(extra)).bind(extra.expected ?? expected, vector.transcriptHash)
  const sourceOffer = (extra: Partial<Parameters<typeof createSharedUnlockSourceOffer>[0]> = {}) => {
    kem.randomness = bytes(vector.synthetic.encapsulationRandomness)
    return createSharedUnlockSourceOffer({ recipientPublicKey: vector.envelope.recipientPublicKey,
      assertCurrent: () => {}, now: () => vector.nowMs, ...extra })
  }
  describe(vector.name, () => {
    it('matches the protocol transcript and opens the golden envelope', async () => {
      const { recipientPublicKey, kemCiphertext } = vector.envelope
      expect(toBase64Url(encodeSharedUnlockTranscript(expected, recipientPublicKey, kemCiphertext))).toBe(vector.transcript)
      expect(await hashSharedUnlockTranscript(expected, recipientPublicKey, kemCiphertext)).toBe(vector.transcriptHash)
      const offer = await recipientOffer()
      expect(offer.publicKey).toBe(recipientPublicKey)
      const masterKey = exportKey(await offer.bind(expected, vector.transcriptHash).openHandle(vector.envelope))
      expect(toBase64Url(masterKey)).toBe(vector.synthetic.masterKey)
      expect(kem.lastRecipient!.freed).toBe(true)
      masterKey.fill(0)
    })
    it('seals the golden envelope under a fresh nonce and wipes its shared secret without changing the caller MK', async () => {
      const offer = await sourceOffer()
      expect(offer.kemCiphertext).toBe(vector.envelope.kemCiphertext)
      const source = offer.bind(expected, vector.transcriptHash)
      const masterKey = bytes(vector.synthetic.masterKey)
      const { nonce, ciphertext, ...envelope } = await source.seal(importKey('master-key', masterKey))
      const { nonce: goldenNonce, ciphertext: goldenCiphertext, ...golden } = vector.envelope
      expect(envelope).toEqual(golden)
      expect(nonce).not.toBe(goldenNonce)
      expect(exportKey(await (await recipient()).openHandle({ ...envelope, nonce, ciphertext }))).toEqual(masterKey)
      const resealed = sharedUnlockSealWithNonce(bytes(vector.sharedSecret), bytes(vector.transcript), expected.direction, masterKey, bytes(goldenNonce))
      expect(toBase64Url(resealed.subarray(24))).toBe(goldenCiphertext)
      expect(masterKey).toEqual(bytes(vector.synthetic.masterKey))
      expect(kem.lastSource!.freed).toBe(true)
      expect(await codeOf(() => source.seal(importKey('master-key', masterKey)))).toBe('state')
    })
    it('source refuses a transcript hash Identity did not compute for its KEM ciphertext', async () => {
      const other = fixture.positive.find(item => item.name !== vector.name)!
      const offer = await sourceOffer()
      expect(await codeOf(() => offer.bind(expected, other.transcriptHash))).toBe('binding')
      expect(kem.lastSource!.freed).toBe(true)
      expect(await codeOf(() => offer.bind(expected, vector.transcriptHash))).toBe('cancelled')
    })
    it('round-trips with fresh randomness', async () => {
      const offer = await createSharedUnlockRecipientOffer({ assertCurrent: () => {}, now: () => vector.nowMs })
      expect(bytes(offer.publicKey)).toHaveLength(1216)
      const source = await createSharedUnlockSourceOffer({ recipientPublicKey: offer.publicKey, assertCurrent: () => {}, now: () => vector.nowMs })
      expect(bytes(source.kemCiphertext)).toHaveLength(1120)
      const transcriptHash = await hashSharedUnlockTranscript(expected, offer.publicKey, source.kemCiphertext)
      const masterKey = bytes(vector.synthetic.masterKey)
      const envelope = await source.bind(expected, transcriptHash).seal(importKey('master-key', masterKey))
      expect(exportKey(await offer.bind(expected, transcriptHash).openHandle(envelope))).toEqual(masterKey)
    })
    it('round-trips a Master Key handle without bytes and refuses another key kind', async () => {
      const offer = await createSharedUnlockRecipientOffer({ assertCurrent: () => {}, now: () => vector.nowMs })
      const source = await createSharedUnlockSourceOffer({ recipientPublicKey: offer.publicKey, assertCurrent: () => {}, now: () => vector.nowMs })
      const transcriptHash = await hashSharedUnlockTranscript(expected, offer.publicKey, source.kemCiphertext)
      const masterKey = importKey('master-key', bytes(vector.synthetic.masterKey))
      const envelope = await source.bind(expected, transcriptHash).seal(masterKey)
      const opened = await offer.bind(expected, transcriptHash).openHandle(envelope)
      expect(opened.kind).toBe('master-key')
      expect(opened.matches(masterKey)).toBe(true)
      const other = await createSharedUnlockSourceOffer({ recipientPublicKey: offer.publicKey, assertCurrent: () => {}, now: () => vector.nowMs })
      const vaultKey = importKey('vault-key', bytes(vector.synthetic.masterKey))
      const otherHash = await hashSharedUnlockTranscript(expected, offer.publicKey, other.kemCiphertext)
      expect(await codeOf(() => other.bind(expected, otherHash).seal(vaultKey))).toBe('shape')
      for (const handle of [masterKey, opened, vaultKey]) handle.free()
    })
    it('rejects replay, including concurrent consume', async () => {
      const participant = await recipient()
      const results = await Promise.allSettled([participant.openHandle(vector.envelope), participant.openHandle(vector.envelope)])
      expect(results.map(result => result.status)).toEqual(['rejected', 'rejected'])
      expect(await codeOf(() => participant.openHandle(vector.envelope))).toBe('state')
    })
    for (const role of ['source', 'recipient'] as const) {
      it(`rejects ${role} disposal from the final authority callback`, async () => {
        let checks = 0
        let cancel = () => {}
        const assertCurrent = () => { if (++checks === (role === 'source' ? 3 : 4)) cancel() }
        const pending = role === 'source'
          ? sourceOffer({ assertCurrent }).then(offer => {
            const participant = offer.bind(expected, vector.transcriptHash)
            cancel = () => participant.dispose()
            return participant.seal(importKey('master-key', bytes(vector.synthetic.masterKey)))
          })
          : recipient({ assertCurrent }).then(participant => {
            cancel = () => participant.dispose()
            return participant.openHandle(vector.envelope)
          })
        expect(await codeOf(() => pending)).toBe('cancelled')
      })
    }
    it('rejects authority-revoked during async key derivation', async () => {
      let revoked = false
      const participant = await recipient({ assertCurrent: () => { if (revoked) throw new Error('synthetic revocation') } })
      const opening = participant.openHandle(vector.envelope)
      revoked = true
      expect(await codeOf(() => opening)).toBe('authority')
    })
    it('rejects expiry while deriving', async () => {
      let time = vector.nowMs
      const participant = await recipient({ now: () => time })
      const opening = participant.openHandle(vector.envelope)
      time = expected.expiresAtMs
      expect(await codeOf(() => opening)).toBe('time')
    })
    it('snapshots authority and untrusted input before yielding', async () => {
      const authority = structuredClone(expected)
      const participant = await recipient({ expected: authority })
      const envelope = structuredClone(vector.envelope)
      const opening = participant.openHandle(envelope)
      authority.accountId = fixture.positive[0].envelope.context.organizationId
      envelope.ciphertext = ''
      expect(toBase64Url(exportKey(await opening))).toBe(vector.synthetic.masterKey)
    })
    it('rejects excessive TTL, expired inherited deadline and noncanonical fields', async () => {
      const patches: [Partial<SharedUnlockContext>, string][] = [
        [{ expiresAtMs: expected.issuedAtMs + 30_001 }, 'time'], [{ idleDeadlineMs: expected.issuedAtMs }, 'time'],
        [{ absoluteDeadlineMs: expected.issuedAtMs }, 'time'], [{ offlineDeadlineMs: expected.issuedAtMs }, 'time'],
        [{ webOrigin: 'http://example.test' }, 'shape'], [{ apiOrigin: `${expected.apiOrigin}/` }, 'shape'],
        [{ linkEpoch: Number.MAX_SAFE_INTEGER + 1 }, 'shape'], [{ webGeneration: `${expected.webGeneration}=` }, 'encoding'],
        [{ protocol: 'palladin.shared-unlock.v1' as never }, 'protocol'],
      ]
      for (const [patch, code] of patches) expect(await codeOf(() => recipient({ expected: { ...expected, ...patch } }))).toBe(code)
    })
    it('requires the final authority check after decryption', async () => {
      let checks = 0
      const participant = await recipient({ assertCurrent: () => { if (++checks === 4) throw new Error('synthetic final revocation') } })
      expect(await codeOf(() => participant.openHandle(vector.envelope))).toBe('authority')
      expect(checks).toBe(4)
    })
  })
}

describe('protocol negative conformance', () => {
  // A seed-derived offer cannot hold a mismatched private key, so its public key no longer matches the envelope.
  const implementationOutcome: Record<string, string> = { 'wrong-key': 'binding' }
  const genuine = (name: string) => fixture.positive.find(vector => name.startsWith(`${vector.name}/`))!.envelope
  for (const input of negative.transport.filter(item => item.role === 'recipient')) {
    it(`open ${input.name}`, async () => {
      kem.seed = bytes(input.syntheticRecipientSeed)
      const revoked = !input.priorState.authorityCurrent
      const code = await codeOf(async () => {
        const offer = await createSharedUnlockRecipientOffer({ now: () => input.nowMs,
          assertCurrent: () => { if (revoked) throw new Error('synthetic revocation') } })
        const participant = offer.bind(structuredClone(input.expectedContext), input.authorizedTranscriptHash)
        if (input.priorState.stage === 'used') (await participant.openHandle(genuine(input.name))).free()
        const opening = participant.openHandle(structuredClone(input.envelope))
        if (input.cancelAfterDerive) participant.dispose()
        return opening
      })
      const suffix = input.name.slice(input.name.indexOf('/') + 1)
      expect(code).toBe(implementationOutcome[suffix] ?? input.expected.error)
    })
  }
  it('has no seal operation on a recipient (reflection)', async () => {
    const offer = await createSharedUnlockRecipientOffer({ assertCurrent: () => {} })
    expect('seal' in offer).toBe(false)
    offer.dispose()
  })
  for (const input of negative.seal.filter(item => item.role === 'source')) {
    it(`seal ${input.name}`, async () => {
      expect(await codeOf(() => createSharedUnlockSourceOffer({ recipientPublicKey: input.recipientPublicKey,
        assertCurrent: () => {}, now: () => input.nowMs }))).toBe(input.expected.error)
    })
  }
})

describe('offers before Identity authorization', () => {
  const vector = fixture.positive[0]
  const expected = vector.envelope.context
  const clock = () => expected.issuedAtMs
  it('requires exact independent HTTP opt-in and transfers without SubtleCrypto', async () => {
    await loadSodium()
    vi.stubGlobal('crypto', { getRandomValues: globalThis.crypto.getRandomValues.bind(globalThis.crypto) })
    const context = { ...expected, webOrigin: 'http://panel.example.test:8080' }
    const denied = await createSharedUnlockRecipientOffer({ assertCurrent: () => {}, now: clock })
    expect(await codeOf(() => denied.bind(context, vector.transcriptHash))).toBe('shape')
    const wrongPort = await createSharedUnlockRecipientOffer({ assertCurrent: () => {}, now: clock,
      transportPolicy: { allowHttpOrigins: ['http://panel.example.test'] } })
    expect(await codeOf(() => wrongPort.bind(context, vector.transcriptHash))).toBe('shape')
    const approved = ['http://panel.example.test:8080']
    const transportPolicy = { allowHttpOrigins: approved }
    const recipientOffer = await createSharedUnlockRecipientOffer({ assertCurrent: () => {}, now: clock, transportPolicy })
    const sourceOffer = await createSharedUnlockSourceOffer({ recipientPublicKey: recipientOffer.publicKey,
      assertCurrent: () => {}, now: clock, transportPolicy })
    const transcriptHash = await hashSharedUnlockTranscript(context, recipientOffer.publicKey, sourceOffer.kemCiphertext, transportPolicy)
    approved[0] = 'http://attacker.example.test'
    const source = sourceOffer.bind(context, transcriptHash), recipient = recipientOffer.bind(context, transcriptHash)
    const masterKey = bytes(vector.synthetic.masterKey)
    expect(exportKey(await recipient.openHandle(await source.seal(importKey('master-key', masterKey))))).toEqual(masterKey)
    masterKey.fill(0)
  })
  it('rejects rebinding an offer and cancels its original participant', async () => {
    kem.randomness = bytes(vector.synthetic.encapsulationRandomness)
    const offer = await createSharedUnlockSourceOffer({ recipientPublicKey: vector.envelope.recipientPublicKey, assertCurrent: () => {}, now: clock })
    const source = offer.bind(expected, vector.transcriptHash)
    expect(await codeOf(() => offer.bind(expected, vector.transcriptHash))).toBe('state')
    expect(await codeOf(() => source.seal(importKey('master-key', bytes(vector.synthetic.masterKey))))).toBe('cancelled')
  })
  it('rejects disposed or expired offers, even with a freshly issued operation', async () => {
    let time = expected.issuedAtMs
    const expired = await createSharedUnlockRecipientOffer({ assertCurrent: () => {}, now: () => time })
    time += 30_000
    expect(await codeOf(() => expired.bind({ ...expected, issuedAtMs: time, expiresAtMs: time + 30_000 }, vector.transcriptHash))).toBe('time')
    const disposed = await createSharedUnlockRecipientOffer({ assertCurrent: () => {}, now: clock })
    disposed.dispose()
    expect(await codeOf(() => disposed.bind(expected, vector.transcriptHash))).toBe('cancelled')
    expect(kem.lastRecipient!.freed).toBe(true)
  })
})
