import { toCoreJson } from './core/json'
import { call, coreReady } from './core/wasm'
import { SecretKeyHandle } from './key-handle'
import { fromBase64Url, toBase64Url } from './encoding'
import { XWING_PUBLIC_KEY_BYTES } from './key-wrapper/suites/xwing-kem'
import { sharedUnlockKeys, type SharedUnlockSourceKeys } from './shared-unlock-keys'
import { sha256Digest } from './portable-sha256'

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

function invalid(code: SharedUnlockErrorCode): never { throw new SharedUnlockError(code) }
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

const sharedUnlockError = (kind: string, detail: string): Error | undefined =>
  kind === 'SharedUnlockError' ? new SharedUnlockError(detail as SharedUnlockErrorCode) : undefined
const origins = (policy: SharedUnlockTransportPolicy) => JSON.stringify(policy.allowHttpOrigins ?? [])

function context(value: unknown, policy: SharedUnlockTransportPolicy = {}): SharedUnlockContext {
  call((core) => core.sharedUnlockContext(toCoreJson(value), origins(policy)), sharedUnlockError)
  return Object.freeze({ ...(value as SharedUnlockContext) })
}
function transcriptOf(c: SharedUnlockContext, policy: SharedUnlockTransportPolicy, recipientPublicKey: string, kemCiphertext: string, authorized?: { hash: unknown }): Uint8Array {
  return call((core) => core.sharedUnlockTranscript(toCoreJson(c), origins(policy), toCoreJson(recipientPublicKey),
    toCoreJson(kemCiphertext), authorized && toCoreJson(authorized.hash ?? null)), sharedUnlockError)
}
export function encodeSharedUnlockTranscript(expected: SharedUnlockContext, recipientPublicKey: string, kemCiphertext: string, policy: SharedUnlockTransportPolicy = {}): Uint8Array {
  return transcriptOf(context(expected, policy), policy, recipientPublicKey, kemCiphertext)
}
/** Hash the complete MK transcript; Identity's operation must return exactly this value. */
export async function hashSharedUnlockTranscript(expected: SharedUnlockContext, recipientPublicKey: string, kemCiphertext: string, policy: SharedUnlockTransportPolicy = {}): Promise<string> {
  return toBase64Url(sha256Digest(transcriptOf(context(expected, policy), policy, recipientPublicKey, kemCiphertext)))
}
interface OfferOptions {
  /** Opt into the one-time extension-to-web continuation. Dispose on every exit. */
  deviceTransfer?: boolean
  assertCurrent: (expected: Readonly<SharedUnlockContext>) => void
  now?: () => number
  transportPolicy?: SharedUnlockTransportPolicy
}

function deviceAllowed(options: OfferOptions, expected: SharedUnlockContext): boolean {
  return options.deviceTransfer === true && expected.direction === 'extension-to-web'
    && expected.apiOrigin.startsWith('https://') && expected.webOrigin.startsWith('https://')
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
  const timer = options.deviceTransfer ? setTimeout(dispose, 30_000) : undefined
  function dispose() { if (!disposed) { disposed = true; clearTimeout(timer); onDispose() } }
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
  /** The Master Key as a handle. */
  /** Call only after verified Identity commit and local installation. */
  deviceReceipt(): string
  openDevice(packet: string): Uint8Array
  openHandle(envelope: unknown): Promise<SecretKeyHandle>
  dispose(): void
}
/** The recipient's one-time X-Wing key pair, held in the core, created before Identity authorization. */
export interface SharedUnlockRecipientOffer {
  readonly publicKey: string
  /** `authorizedTranscriptHash` comes only from the receiver's own Identity consume response. */
  bind(expected: SharedUnlockContext, authorizedTranscriptHash: string): SharedUnlockRecipientParticipant
  dispose(): void
}

/** The caller must recheck current authority after awaiting open, immediately before
 * installing the MK, and free the returned handle when installation is cancelled.
 * This primitive neither authenticates a browser nor issues an Identity session. */
export async function createSharedUnlockRecipientOffer(options: OfferOptions): Promise<SharedUnlockRecipientOffer> {
  await coreReady()
  const keys = call(() => sharedUnlockKeys.recipient(), sharedUnlockError)
  let state: ReturnType<typeof lifecycle>
  try {
    state = lifecycle(options, () => keys.free())
  } catch (error) { keys.free(); throw error }
  const publicKey = keys.publicKey
  return {
    publicKey,
    dispose: state.dispose,
    bind(expectedInput, authorizedTranscriptHash) {
      return state.bind(expectedInput, (expected, check, take) => {
        let opened = false, requested = false
        async function openHandle(envelope: unknown): Promise<SecretKeyHandle> {
          let plain: SecretKeyHandle | undefined
          try {
            take()
            const received = toCoreJson(envelope)
            const expectedJson = toCoreJson(expected)
            const hash = toCoreJson(authorizedTranscriptHash)
            call((core) => core.sharedUnlockCheckEnvelope(received, expectedJson, publicKey, hash), sharedUnlockError)
            if (state.isDisposed()) invalid('cancelled')
            await coreReady()
            check()
            plain = call(() => keys.open(received, expectedJson, hash), sharedUnlockError) as SecretKeyHandle
            check()
            const result = plain
            opened = deviceAllowed(options, expected)
            plain = undefined
            return result
          } catch (error) { return rethrow(error) }
          finally { if (plain) plain.free(); if (!opened) state.dispose() }
        }
        return {
          publicKey,
          dispose: state.dispose,
          openHandle,
          deviceReceipt() {
            try {
              check()
              if (!opened || requested) invalid('state')
              requested = true
              return toBase64Url(call(() => keys.receipt(), sharedUnlockError))
            } catch (error) { state.dispose(); return rethrow(error) }
          },
          openDevice(packet) {
            try {
              check()
              if (!requested) invalid('state')
              return call(() => keys.openDevice(bytes(packet, 72)), sharedUnlockError)
            } finally { state.dispose() }
          },
        }
      })
    },
  }
}

export interface SharedUnlockSourceParticipant {
  readonly kemCiphertext: string
  sealDevice(receipt: string, secret: Uint8Array): string
  seal(masterKey: SecretKeyHandle): Promise<SharedUnlockEnvelope>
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
 * (`public-key`). The shared secret stays in the core until seal or disposal. */
export async function createSharedUnlockSourceOffer(options: OfferOptions & { recipientPublicKey: string }): Promise<SharedUnlockSourceOffer> {
  await coreReady()
  const recipientPublicKey = options.recipientPublicKey
  const recipientKey = bytes(recipientPublicKey, XWING_PUBLIC_KEY_BYTES, 'public-key')
  let keys: SharedUnlockSourceKeys
  try { keys = call(() => sharedUnlockKeys.source(recipientKey), sharedUnlockError) } catch { return invalid('public-key') }
  let state: ReturnType<typeof lifecycle>
  try {
    state = lifecycle(options, () => keys.free())
  } catch (error) { keys.free(); throw error }
  const kemCiphertext = keys.kemCiphertext
  return {
    recipientPublicKey, kemCiphertext,
    dispose: state.dispose,
    bind(expectedInput, authorizedTranscriptHash) {
      return state.bind(expectedInput, (expected, check, take) => {
        let sealedDeviceReady = false
        const transcript = transcriptOf(expected, state.policy, recipientPublicKey, kemCiphertext, { hash: authorizedTranscriptHash })
        return {
          kemCiphertext,
          dispose: state.dispose,
          sealDevice(receipt, secret) {
            try {
              check()
              if (!sealedDeviceReady || secret.length !== 32) invalid('state')
              return toBase64Url(call(() => keys.sealDevice(bytes(receipt, 32), secret), sharedUnlockError))
            } finally { state.dispose() }
          },
          async seal(masterKey) {
            try {
              take()
              if (!(masterKey instanceof SecretKeyHandle) || masterKey.kind !== 'master-key') invalid('shape')
              await coreReady()
              check()
              const key = masterKey
              const sealed = call(() => keys.seal(transcript, expected.direction, key), sharedUnlockError)
              sealedDeviceReady = deviceAllowed(options, expected)
              return { protocol: SHARED_UNLOCK_PROTOCOL, suite: SHARED_UNLOCK_SUITE,
                context: { ...expected }, recipientPublicKey, kemCiphertext,
                nonce: toBase64Url(sealed.subarray(0, 24)), ciphertext: toBase64Url(sealed.subarray(24)) }
            } catch (error) { return rethrow(error) }
            finally { if (!sealedDeviceReady) state.dispose() }
          },
        }
      })
    },
  }
}
