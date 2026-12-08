import { call } from './core/wasm'
import { getCryptoProvider } from './provider/active-provider'
import { fromBase64Url, toBase64Url } from './encoding'
import {
  generateXWingSeed, XWING_CIPHERTEXT_BYTES, XWING_PUBLIC_KEY_BYTES, xwingDecapsulate, xwingEncapsulate, xwingPublicKey,
} from './key-wrapper/suites/xwing-kem'
import { deriveHkdfSha256, sha256Digest } from './portable-sha256'
import { wipe } from './sodium'

export const SHARED_UNLOCK_PROTOCOL = 'palladin.shared-unlock.v2' as const
export const SHARED_UNLOCK_SUITE = 'XWING-HKDF-SHA256-XCHACHA20POLY1305' as const
export type SharedUnlockDirection = 'web-to-extension' | 'extension-to-web'

/** Error codes of palladin-protocol `contracts/shared-unlock/v2/contract.json`. */
export type SharedUnlockErrorCode =
  | 'shape' | 'protocol' | 'public-key' | 'kem-ciphertext' | 'encoding' | 'binding'
  | 'time' | 'state' | 'authority' | 'cancelled' | 'authentication'

/** Carries only a contract error code; never key material. */
export class SharedUnlockError extends Error {
  readonly code: SharedUnlockErrorCode
  constructor(code: SharedUnlockErrorCode) {
    super(`Shared unlock operation rejected: ${code}`)
    this.name = 'SharedUnlockError'
    this.code = code
  }
}

/** Expected values come from Identity, the browser route and local lifecycle state,
 * never from the envelope being opened. No durable key material belongs here. */
export interface SharedUnlockContext {
  protocol: typeof SHARED_UNLOCK_PROTOCOL
  direction: SharedUnlockDirection
  operationId: string
  accountId: string
  organizationId: string
  apiOrigin: string
  webOrigin: string
  extensionId: string
  documentBinding: string
  webGeneration: string
  extensionGeneration: string
  linkId: string
  linkEpoch: number
  preferenceRevision: number
  authorizationVersion: number
  keyContextDigest: string
  issuedAtMs: number
  expiresAtMs: number
  unlockedAtMs: number
  idleDeadlineMs: number
  absoluteDeadlineMs: number
  offlineDeadlineMs: number
}
export interface SharedUnlockEnvelope {
  protocol: typeof SHARED_UNLOCK_PROTOCOL
  suite: typeof SHARED_UNLOCK_SUITE
  context: SharedUnlockContext
  recipientPublicKey: string
  kemCiphertext: string
  nonce: string
  ciphertext: string
}

const fields = [
  'protocol', 'direction', 'operationId', 'accountId', 'organizationId',
  'apiOrigin', 'webOrigin', 'extensionId', 'documentBinding',
  'webGeneration', 'extensionGeneration', 'linkId', 'linkEpoch',
  'preferenceRevision', 'authorizationVersion', 'keyContextDigest',
  'issuedAtMs', 'expiresAtMs', 'unlockedAtMs', 'idleDeadlineMs',
  'absoluteDeadlineMs', 'offlineDeadlineMs',
] as const
const envelopeFields = ['protocol', 'suite', 'context', 'recipientPublicKey', 'kemCiphertext', 'nonce', 'ciphertext']
const encoder = new TextEncoder()
function invalid(code: SharedUnlockErrorCode): never { throw new SharedUnlockError(code) }
function object(value: unknown): asserts value is Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) invalid('shape')
}
function exact(value: unknown, keys: readonly string[]): asserts value is Record<string, unknown> {
  object(value)
  const own = Object.keys(value)
  if (own.length !== keys.length || own.some(key => !keys.includes(key))) invalid('shape')
}
function bytes(value: unknown, length: number, code: SharedUnlockErrorCode = 'encoding'): Uint8Array {
  if (typeof value !== 'string') invalid(code)
  try {
    const decoded = fromBase64Url(value, length)
    if (decoded.length !== length) invalid(code)
    return decoded
  } catch { return invalid(code) }
}
export interface SharedUnlockTransportPolicy {
  /** Exact origins approved outside the peer message or encrypted envelope.
   * Omission retains HTTPS/loopback compatibility. Never populate from received context. */
  readonly allowHttpOrigins?: readonly string[]
}

function context(value: unknown, policy: SharedUnlockTransportPolicy = {}): SharedUnlockContext {
  exact(value, fields)
  if (value.protocol !== SHARED_UNLOCK_PROTOCOL) invalid('protocol')
  if (!['web-to-extension', 'extension-to-web'].includes(value.direction as string)) invalid('shape')
  for (const name of ['operationId', 'accountId', 'organizationId', 'linkId']) {
    if (typeof value[name] !== 'string' || !/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(value[name] as string)) invalid('shape')
  }
  for (const name of ['apiOrigin', 'webOrigin']) {
    if (typeof value[name] !== 'string' || (value[name] as string).length > 256) invalid('shape')
    let url: URL
    try { url = new URL(value[name] as string) } catch { return invalid('shape') }
    if (url.origin !== value[name] || (url.protocol !== 'https:' &&
        !(url.protocol === 'http:' && (['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)
          || policy.allowHttpOrigins?.includes(url.origin))))) invalid('shape')
  }
  for (const name of ['extensionId', 'documentBinding']) {
    if (typeof value[name] !== 'string' || !/^[\x21-\x7e]{1,256}$/.test(value[name] as string)) invalid('shape')
  }
  for (const name of ['webGeneration', 'extensionGeneration', 'keyContextDigest']) bytes(value[name], 32)
  for (const name of ['linkEpoch', 'preferenceRevision', 'authorizationVersion', 'issuedAtMs',
    'expiresAtMs', 'unlockedAtMs', 'idleDeadlineMs', 'absoluteDeadlineMs', 'offlineDeadlineMs']) {
    if (!Number.isSafeInteger(value[name]) || (value[name] as number) <= 0) invalid('shape')
  }
  const c = value as unknown as SharedUnlockContext
  if (c.expiresAtMs <= c.issuedAtMs || c.expiresAtMs - c.issuedAtMs > 30_000 ||
    c.unlockedAtMs > c.issuedAtMs || c.expiresAtMs > Math.min(c.idleDeadlineMs, c.absoluteDeadlineMs, c.offlineDeadlineMs)) invalid('time')
  return Object.freeze({ ...c })
}
function encode(values: readonly (string | number)[]): Uint8Array {
  const parts = values.map(value => encoder.encode(String(value)))
  const output = new Uint8Array(parts.reduce((n, part) => n + part.length + 4, 0))
  const view = new DataView(output.buffer)
  let offset = 0
  for (const part of parts) {
    view.setUint32(offset, part.length, false)
    output.set(part, offset + 4)
    offset += 4 + part.length
  }
  return output
}
function transcriptOf(c: SharedUnlockContext, recipientPublicKey: string, kemCiphertext: string): Uint8Array {
  bytes(recipientPublicKey, XWING_PUBLIC_KEY_BYTES, 'public-key')
  bytes(kemCiphertext, XWING_CIPHERTEXT_BYTES, 'kem-ciphertext')
  return encode([SHARED_UNLOCK_PROTOCOL, SHARED_UNLOCK_SUITE, ...fields.map(field => c[field]), recipientPublicKey, kemCiphertext])
}
export function encodeSharedUnlockTranscript(expected: SharedUnlockContext, recipientPublicKey: string, kemCiphertext: string, policy: SharedUnlockTransportPolicy = {}): Uint8Array {
  return transcriptOf(context(expected, policy), recipientPublicKey, kemCiphertext)
}
/** Hash the complete MK transcript; Identity's operation must return exactly this value. */
export async function hashSharedUnlockTranscript(expected: SharedUnlockContext, recipientPublicKey: string, kemCiphertext: string, policy: SharedUnlockTransportPolicy = {}): Promise<string> {
  return toBase64Url(sha256Digest(transcriptOf(context(expected, policy), recipientPublicKey, kemCiphertext)))
}
function authorizedTranscript(c: SharedUnlockContext, recipientPublicKey: string, kemCiphertext: string, authorizedTranscriptHash: string) {
  const transcript = transcriptOf(c, recipientPublicKey, kemCiphertext)
  if (typeof authorizedTranscriptHash !== 'string' || toBase64Url(sha256Digest(transcript)) !== authorizedTranscriptHash) invalid('binding')
  return transcript
}

async function derive(shared: Uint8Array, transcript: Uint8Array, direction: SharedUnlockDirection): Promise<Uint8Array> {
  try {
    return deriveHkdfSha256(shared, sha256Digest(transcript), encoder.encode(`${SHARED_UNLOCK_PROTOCOL}/mk/${direction}`))
  } finally { wipe(shared) }
}

interface OfferOptions {
  assertCurrent: (expected: Readonly<SharedUnlockContext>) => void
  now?: () => number
  transportPolicy?: SharedUnlockTransportPolicy
}

/** One-shot lifecycle shared by both roles: the 30-second offer window, the operation
 * window, single bind and single attempt. assertCurrent MUST synchronously reject
 * changed account/environment/document/generation, lock/logout/off/revoke or stale
 * Identity authorization; it runs before and after every asynchronous step. */
function lifecycle(options: OfferOptions, onDispose: () => void) {
  const { assertCurrent } = options
  if (typeof assertCurrent !== 'function') invalid('authority')
  const now = options.now ?? Date.now
  const policy = { allowHttpOrigins: options.transportPolicy?.allowHttpOrigins?.slice() }
  const createdAt = now()
  if (!Number.isSafeInteger(createdAt) || createdAt <= 0) invalid('time')
  let bound = false
  let disposed = false
  function dispose() { if (!disposed) { disposed = true; onDispose() } }
  function bind<T>(expectedInput: unknown, participant: (expected: SharedUnlockContext, check: () => void, take: () => void) => T): T {
    try {
      if (disposed) invalid('cancelled')
      if (bound) invalid('state')
      bound = true
      const expected = context(expectedInput, policy)
      let used = false
      const check = () => {
        if (disposed) invalid('cancelled')
        const time = now()
        if (!Number.isSafeInteger(time) || time < createdAt || time - createdAt >= 30_000 ||
          time < expected.issuedAtMs || time >= expected.expiresAtMs) invalid('time')
        try { assertCurrent(expected) } catch { invalid('authority') }
        if (disposed) invalid('cancelled')
      }
      const take = () => {
        if (used) invalid('state')
        used = true
        check()
      }
      const result = participant(expected, check, take)
      check()
      return result
    } catch (error) { dispose(); throw error }
  }
  return { policy, bind, dispose, isDisposed: () => disposed }
}
function rethrow(error: unknown): never {
  if (error instanceof SharedUnlockError) throw error
  return invalid('authentication')
}

export interface SharedUnlockRecipientParticipant {
  readonly publicKey: string
  open(envelope: unknown): Promise<Uint8Array>
  dispose(): void
}
/** The recipient's RAM-only X-Wing key pair, created before Identity authorization. */
export interface SharedUnlockRecipientOffer {
  readonly publicKey: string
  /** `authorizedTranscriptHash` comes only from the receiver's own Identity consume response. */
  bind(expected: SharedUnlockContext, authorizedTranscriptHash: string): SharedUnlockRecipientParticipant
  dispose(): void
}

/** The caller must recheck current authority after awaiting open, immediately before
 * installing the MK, and wipe the returned buffer when installation is cancelled.
 * This primitive neither authenticates a browser nor issues an Identity session. */
export async function createSharedUnlockRecipientOffer(options: OfferOptions): Promise<SharedUnlockRecipientOffer> {
  await getCryptoProvider().ready()
  const seed = await generateXWingSeed()
  let state: ReturnType<typeof lifecycle>
  try {
    state = lifecycle(options, () => wipe(seed))
  } catch (error) { wipe(seed); throw error }
  const publicKey = toBase64Url(xwingPublicKey(seed))
  return {
    publicKey,
    dispose: state.dispose,
    bind(expectedInput, authorizedTranscriptHash) {
      return state.bind(expectedInput, (expected, check, take) => ({
        publicKey,
        dispose: state.dispose,
        async open(envelope) {
          let key: Uint8Array | undefined
          let plain: Uint8Array | undefined
          try {
            take()
            object(envelope)
            if (envelope.protocol !== SHARED_UNLOCK_PROTOCOL || envelope.suite !== SHARED_UNLOCK_SUITE) invalid('protocol')
            exact(envelope, envelopeFields)
            exact(envelope.context, fields)
            const received = envelope.context as Record<string, unknown>
            if (received.protocol !== SHARED_UNLOCK_PROTOCOL) invalid('protocol')
            bytes(envelope.recipientPublicKey, XWING_PUBLIC_KEY_BYTES, 'public-key')
            // Decode/copy attacker-controlled inputs before awaiting derivation.
            const kemCiphertext = bytes(envelope.kemCiphertext, XWING_CIPHERTEXT_BYTES, 'kem-ciphertext')
            if (fields.some(field => received[field] !== expected[field]) || envelope.recipientPublicKey !== publicKey) invalid('binding')
            const transcript = authorizedTranscript(expected, publicKey, envelope.kemCiphertext as string, authorizedTranscriptHash)
            const nonce = bytes(envelope.nonce, 24)
            const ciphertext = bytes(envelope.ciphertext, 48)
            if (state.isDisposed()) invalid('cancelled')
            key = await derive(xwingDecapsulate(kemCiphertext, seed), transcript, expected.direction)
            check()
            try { plain = call((core) => core.xchachaOpen(ciphertext, transcript, nonce, key!)) }
            catch { invalid('authentication') }
            if (plain.length !== 32) invalid('authentication')
            check()
            const result = plain
            plain = undefined
            return result
          } catch (error) { return rethrow(error) }
          finally { if (plain) wipe(plain); if (key) wipe(key); state.dispose() }
        },
      }))
    },
  }
}

export interface SharedUnlockSourceParticipant {
  readonly kemCiphertext: string
  seal(masterKey: Uint8Array): Promise<SharedUnlockEnvelope>
  dispose(): void
}
/** One encapsulation to the recipient key received over the verified browser route,
 * created before the source registers `kemCiphertext` with Identity. */
export interface SharedUnlockSourceOffer {
  readonly recipientPublicKey: string
  readonly kemCiphertext: string
  /** `authorizedTranscriptHash` comes only from the source's own Identity operation response. */
  bind(expected: SharedUnlockContext, authorizedTranscriptHash: string): SharedUnlockSourceParticipant
  dispose(): void
}

/** Rejects a recipient key with another length or failing the FIPS 203 modulus check
 * (`public-key`). The shared secret stays in RAM until seal or disposal. */
export async function createSharedUnlockSourceOffer(options: OfferOptions & { recipientPublicKey: string }): Promise<SharedUnlockSourceOffer> {
  await getCryptoProvider().ready()
  const recipientPublicKey = options.recipientPublicKey
  const recipientKey = bytes(recipientPublicKey, XWING_PUBLIC_KEY_BYTES, 'public-key')
  let encapsulated: Awaited<ReturnType<typeof xwingEncapsulate>>
  try { encapsulated = await xwingEncapsulate(recipientKey) } catch { return invalid('public-key') }
  const { sharedSecret } = encapsulated
  let state: ReturnType<typeof lifecycle>
  try {
    state = lifecycle(options, () => wipe(sharedSecret))
  } catch (error) { wipe(sharedSecret); throw error }
  const kemCiphertext = toBase64Url(encapsulated.kemCiphertext)
  return {
    recipientPublicKey, kemCiphertext,
    dispose: state.dispose,
    bind(expectedInput, authorizedTranscriptHash) {
      return state.bind(expectedInput, (expected, check, take) => {
        const transcript = authorizedTranscript(expected, recipientPublicKey, kemCiphertext, authorizedTranscriptHash)
        return {
          kemCiphertext,
          dispose: state.dispose,
          async seal(masterKey) {
            // Copy before any await so caller mutation cannot change the encrypted MK.
            let plain: Uint8Array | undefined
            let key: Uint8Array | undefined
            try {
              take()
              if (!(masterKey instanceof Uint8Array) || masterKey.length !== 32) invalid('shape')
              plain = new Uint8Array(masterKey)
              key = await derive(new Uint8Array(sharedSecret), transcript, expected.direction)
              check()
              const nonce = getCryptoProvider().randomBytes(24)
              const ciphertext = call((core) => core.xchachaSeal(plain!, transcript, nonce, key!))
              return { protocol: SHARED_UNLOCK_PROTOCOL, suite: SHARED_UNLOCK_SUITE,
                context: { ...expected }, recipientPublicKey, kemCiphertext,
                nonce: toBase64Url(nonce), ciphertext: toBase64Url(ciphertext) }
            } catch (error) { return rethrow(error) }
            finally { if (plain) wipe(plain); if (key) wipe(key); state.dispose() }
          },
        }
      })
    },
  }
}
