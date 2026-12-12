import { fromBase64Url, toBase64Url } from './encoding'
import { coreReady, rethrow } from './core/wasm'
import { SIGNATURE_SUITE } from './signature-suite/registry'

/**
 * palladin-protocol `contracts/inject-provider/v2/contract.json`. The session protocol is v2;
 * the application messages inside secure frames keep their own schema identifier
 * {@link INJECT_PROVIDER_PROTOCOL}.
 */
export const INJECT_PROVIDER_SESSION_PROTOCOL = 'palladin.inject-provider.v2' as const
export const INJECT_PROVIDER_PROTOCOL = 'palladin.inject-provider.v1' as const

const SIGNATURE_SUITE_ID = SIGNATURE_SUITE.ed25519MlDsa65
const HOST_PUBLIC_KEY_BYTES = 1984
const HOST_SIGNATURE_BYTES = 3373
const KEM_CIPHERTEXT_BYTES = 1120
const NONCE_BYTES = 32
const EXTENSION_ORIGIN = /^(?:chrome-extension:\/\/[a-p]{32}|moz-extension:\/\/[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}|safari-web-extension:\/\/[A-Za-z0-9.-]+)\/$/
// contract secureFrames.maximumPlaintextBytes: the largest plaintext whose secure frame fits the
// 1 MB Chrome Native Messaging limit for a message from the host.
const MAX_PLAINTEXT_BYTES = 786_291
const MAX_SEQUENCE = 0xffff_ffff_ffff_ffffn

export type InjectChannelErrorCode =
  | 'unsupported-protocol' | 'shape' | 'suite' | 'encoding' | 'kem-ciphertext' | 'binding'
  | 'signature' | 'session-id' | 'frame' | 'authentication' | 'disposed'

/** Carries only a contract error code; never key material or frame content. */
export class InjectChannelError extends Error {
  constructor(readonly code: InjectChannelErrorCode) {
    super(`Inject provider session rejected: ${code}`)
    this.name = 'InjectChannelError'
  }
}
const fail = (code: InjectChannelErrorCode): never => { throw new InjectChannelError(code) }
const injectError = (kind: string, detail: string): Error | undefined =>
  kind === 'InjectChannelError' ? new InjectChannelError(detail as InjectChannelErrorCode) : undefined

export interface InjectSessionOffer {
  readonly protocol: typeof INJECT_PROVIDER_SESSION_PROTOCOL
  readonly type: 'session.offer'
  readonly signatureSuiteId: typeof SIGNATURE_SUITE_ID
  readonly hostSigningPublicKey: string
}

export interface InjectSessionOpen {
  readonly protocol: typeof INJECT_PROVIDER_SESSION_PROTOCOL
  readonly type: 'session.open'
  readonly extensionNonce: string
  readonly extensionKemPublicKey: string
}

export interface InjectSessionReady {
  readonly protocol: typeof INJECT_PROVIDER_SESSION_PROTOCOL
  readonly type: 'session.ready'
  readonly extensionNonce: string
  readonly hostNonce: string
  readonly kemCiphertext: string
  readonly signature: string
  readonly sessionId: string
}

export interface InjectSecureFrame {
  readonly protocol: typeof INJECT_PROVIDER_SESSION_PROTOCOL
  readonly type: 'secure'
  readonly sessionId: string
  readonly sequence: string
  readonly ciphertext: string
}

export interface InjectSecureChannel {
  seal(plaintext: Uint8Array): Promise<InjectSecureFrame>
  open(frame: InjectSecureFrame): Promise<Uint8Array>
  dispose(): void
}

export interface InjectClientSession {
  readonly openFrame: InjectSessionOpen
  acceptReady(frame: InjectSessionReady): Promise<InjectSecureChannel>
  dispose(): void
}

export interface CreateInjectClientSessionOptions {
  readonly extensionOrigin: string
  /** The session.offer received on the same browser-authenticated Native Messaging port. */
  readonly offer: unknown
}





function message(value: unknown, type: string, keys: readonly string[]): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return fail('shape')
  const record = value as Record<string, unknown>
  if (record.protocol !== INJECT_PROVIDER_SESSION_PROTOCOL) return fail('unsupported-protocol')
  if (record.type !== type) return fail('shape')
  const actual = Object.keys(record).sort()
  const expected = [...keys].sort()
  if (actual.length !== expected.length || actual.some((key, index) => key !== expected[index])) return fail('shape')
  return record
}

function exactBytes(value: unknown, length: number, code: InjectChannelErrorCode = 'encoding'): Uint8Array {
  if (typeof value !== 'string') return fail(code)
  try {
    const decoded = fromBase64Url(value, length)
    if (decoded.length !== length) return fail(code)
    return decoded
  } catch (error) {
    if (error instanceof InjectChannelError) throw error
    return fail(code)
  }
}

function canonicalSequence(value: unknown): bigint {
  if (typeof value !== 'string' || !/^(?:0|[1-9][0-9]{0,19})$/.test(value)) return fail('frame')
  const parsed = BigInt(value)
  if (parsed > MAX_SEQUENCE) return fail('frame')
  return parsed
}

/**
 * Validates a session.offer. A v1 offer (X25519 + Ed25519) or any other protocol fails with
 * `unsupported-protocol` so the caller can report an outdated native host.
 */
export function parseInjectSessionOffer(value: unknown): InjectSessionOffer {
  const offer = message(value, 'session.offer', ['protocol', 'type', 'signatureSuiteId', 'hostSigningPublicKey'])
  if (offer.signatureSuiteId !== SIGNATURE_SUITE_ID) fail('suite')
  exactBytes(offer.hostSigningPublicKey, HOST_PUBLIC_KEY_BYTES)
  return offer as unknown as InjectSessionOffer
}



/** The core's session objects; the extension KEM seed and the session keys never leave them. */
export interface InjectChannelKeysObject {
  sealFrame(sequence: string, plaintext: Uint8Array): Uint8Array
  openFrame(sequence: string, ciphertext: Uint8Array): Uint8Array
  free(): void
}
export interface InjectClientKeysObject {
  readonly publicKey: Uint8Array
  acceptReady(
    extensionOrigin: string, extensionNonce: Uint8Array, hostNonce: Uint8Array, kemCiphertext: Uint8Array,
    hostSigningPublicKey: Uint8Array, signature: Uint8Array, sessionId: string,
  ): InjectChannelKeysObject
  free(): void
}

function guarded<T>(operation: () => T): T {
  try {
    return operation()
  } catch (error) {
    return rethrow(error, injectError)
  }
}

class SecureChannel implements InjectSecureChannel {
  private outboundSequence = 0n
  private inboundSequence = 0n
  private disposed = false

  constructor(
    private readonly sessionId: string,
    private readonly keys: InjectChannelKeysObject,
  ) {}

  async seal(plaintext: Uint8Array): Promise<InjectSecureFrame> {
    this.assertActive()
    if (!(plaintext instanceof Uint8Array) || plaintext.length < 1 || plaintext.length > MAX_PLAINTEXT_BYTES) {
      throw new TypeError('Secure-frame plaintext exceeds the permitted size')
    }
    await Promise.resolve()
    this.assertActive()
    const sequence = this.outboundSequence
    const ciphertext = guarded(() => this.keys.sealFrame(sequence.toString(10), plaintext))
    this.outboundSequence += 1n
    return {
      protocol: INJECT_PROVIDER_SESSION_PROTOCOL,
      type: 'secure',
      sessionId: this.sessionId,
      sequence: sequence.toString(10),
      ciphertext: toBase64Url(ciphertext),
    }
  }

  async open(frame: InjectSecureFrame): Promise<Uint8Array> {
    this.assertActive()
    message(frame, 'secure', ['protocol', 'type', 'sessionId', 'sequence', 'ciphertext'])
    if (frame.sessionId !== this.sessionId) fail('frame')
    const sequence = canonicalSequence(frame.sequence)
    let ciphertext: Uint8Array
    try {
      ciphertext = fromBase64Url(frame.ciphertext, MAX_PLAINTEXT_BYTES + 16)
    } catch {
      return fail('frame')
    }
    if (ciphertext.length <= 16) {
      ciphertext.fill(0)
      fail('frame')
    }
    try {
      await Promise.resolve()
      this.assertActive()
      if (sequence !== this.inboundSequence) fail('frame')
      const plaintext = guarded(() => this.keys.openFrame(sequence.toString(10), ciphertext))
      this.inboundSequence += 1n
      return plaintext
    } finally {
      ciphertext.fill(0)
    }
  }

  dispose(): void {
    if (this.disposed) return
    this.disposed = true
    this.keys.free()
  }

  private assertActive(): void {
    if (this.disposed) fail('disposed')
    if (this.outboundSequence > MAX_SEQUENCE || this.inboundSequence > MAX_SEQUENCE) {
      this.dispose()
      fail('frame')
    }
  }
}

/**
 * Creates the browser side of the authenticated native-host session. The extension's X-Wing seed
 * is generated and kept in the core until acceptReady or dispose.
 */
export async function createInjectClientSession(options: CreateInjectClientSessionOptions): Promise<InjectClientSession> {
  const core = await coreReady()
  return createInjectClientSessionFromKeys(options, guarded(() => core.InjectClientKeys.generate()), core.randomBytes(NONCE_BYTES))
}

/** The session over core-held keys; fixed keys exist only in the test-vectors build. */
export async function createInjectClientSessionFromKeys(
  options: CreateInjectClientSessionOptions,
  keys: InjectClientKeysObject,
  extensionNonce: Uint8Array,
): Promise<InjectClientSession> {
  let disposed = false
  let accepting = false
  const dispose = (): void => {
    if (disposed) return
    disposed = true
    keys.free()
    extensionNonce.fill(0)
  }
  let openFrame: InjectSessionOpen
  let hostSigningPublicKey: Uint8Array
  try {
    if (typeof options !== 'object' || options === null || Object.keys(options).sort().join(',') !== 'extensionOrigin,offer') {
      throw new TypeError('Invalid inject client options')
    }
    if (!EXTENSION_ORIGIN.test(options.extensionOrigin)) throw new TypeError('Invalid browser extension origin')
    const offer = parseInjectSessionOffer(options.offer)
    hostSigningPublicKey = exactBytes(offer.hostSigningPublicKey, HOST_PUBLIC_KEY_BYTES)
    await Promise.resolve()
    openFrame = {
      protocol: INJECT_PROVIDER_SESSION_PROTOCOL,
      type: 'session.open',
      extensionNonce: toBase64Url(extensionNonce),
      extensionKemPublicKey: toBase64Url(keys.publicKey),
    }
  } catch (error) {
    dispose()
    throw error
  }

  return {
    openFrame,
    async acceptReady(frame: InjectSessionReady): Promise<InjectSecureChannel> {
      if (disposed) fail('disposed')
      if (accepting) fail('binding')
      accepting = true
      try {
        const ready = message(frame, 'session.ready', [
          'protocol', 'type', 'extensionNonce', 'hostNonce', 'kemCiphertext', 'signature', 'sessionId',
        ])
        if (ready.extensionNonce !== openFrame.extensionNonce) fail('binding')
        const hostNonce = exactBytes(ready.hostNonce, NONCE_BYTES)
        const kemCiphertext = exactBytes(ready.kemCiphertext, KEM_CIPHERTEXT_BYTES, 'kem-ciphertext')
        const signature = exactBytes(ready.signature, HOST_SIGNATURE_BYTES)
        exactBytes(ready.sessionId, 32)
        try {
          // Signature verification was asynchronous; a concurrent second ready frame must still see `accepting`.
          await Promise.resolve()
          if (disposed) fail('disposed')
          const channelKeys = guarded(() => keys.acceptReady(
            options.extensionOrigin, extensionNonce, hostNonce, kemCiphertext, hostSigningPublicKey, signature,
            ready.sessionId as string,
          ))
          dispose()
          return new SecureChannel(ready.sessionId as string, channelKeys)
        } finally {
          hostNonce.fill(0)
          kemCiphertext.fill(0)
          signature.fill(0)
        }
      } catch (error) {
        dispose()
        throw error
      }
    },
    dispose,
  }
}
