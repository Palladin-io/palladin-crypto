import { deriveHkdfSha256, sha256Digest } from './portable-sha256'
import { fromBase64Url, toBase64Url } from './encoding'
import { loadSodium } from './sodium-loader'
import { generateXWingSeed, xwingDecapsulate, xwingPublicKey } from './key-wrapper/suites/xwing-kem'
import { SIGNATURE_SUITE, SIGNING_KEY_KIND } from './signature-suite/registry'
import { signingKeyFingerprint, verifyWithSuite, type PinnedSigningKey, type SigningKeyPublication } from './signature-suite/signature-suite'

/**
 * palladin-protocol `contracts/inject-provider/v2/contract.json`. The session protocol is v2;
 * the application messages inside secure frames keep their own schema identifier
 * {@link INJECT_PROVIDER_PROTOCOL}.
 */
export const INJECT_PROVIDER_SESSION_PROTOCOL = 'palladin.inject-provider.v2' as const
export const INJECT_PROVIDER_PROTOCOL = 'palladin.inject-provider.v1' as const

const SESSION_SUITE = 'XWING-HKDF-SHA256-XCHACHA20POLY1305'
const SIGNATURE_SUITE_ID = SIGNATURE_SUITE.ed25519MlDsa65
const SIGNATURE_CONTEXT = 'PLDNV2SIG:INJECT-PROVIDER-SESSION:'
const SESSION_ID_PREFIX = `${INJECT_PROVIDER_SESSION_PROTOCOL}\0session-id\0`
const SESSION_KEYS_INFO = `${INJECT_PROVIDER_SESSION_PROTOCOL}\0session-keys\0`
const SECURE_FRAME_PREFIX = `${INJECT_PROVIDER_SESSION_PROTOCOL}\0secure-frame\0`
const HOST_KEY_VERSION = 1
const HOST_PUBLIC_KEY_BYTES = 1984
const HOST_SIGNATURE_BYTES = 3373
const KEM_CIPHERTEXT_BYTES = 1120
const NONCE_BYTES = 32
const EXTENSION_ORIGIN = /^(?:chrome-extension:\/\/[a-p]{32}|moz-extension:\/\/[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}|safari-web-extension:\/\/[A-Za-z0-9.-]+)\/$/
const MAX_PLAINTEXT_BYTES = 768 * 1024
const MAX_SEQUENCE = 0xffff_ffff_ffff_ffffn
const textEncoder = new TextEncoder()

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

function concat(...parts: readonly Uint8Array[]): Uint8Array {
  const output = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0))
  let offset = 0
  for (const part of parts) {
    output.set(part, offset)
    offset += part.length
  }
  return output
}

function item(value: Uint8Array): Uint8Array {
  const length = new Uint8Array(4)
  new DataView(length.buffer).setUint32(0, value.length, false)
  return concat(length, value)
}

function u64be(value: bigint): Uint8Array {
  if (value < 0n || value > MAX_SEQUENCE) throw new TypeError('Sequence is outside uint64')
  const output = new Uint8Array(8)
  new DataView(output.buffer).setBigUint64(0, value, false)
  return output
}

function transcript(parts: {
  extensionOrigin: string
  extensionNonce: Uint8Array
  extensionKemPublicKey: Uint8Array
  hostNonce: Uint8Array
  kemCiphertext: Uint8Array
  hostSigningPublicKey: Uint8Array
}): Uint8Array {
  return concat(
    textEncoder.encode(SIGNATURE_CONTEXT),
    item(textEncoder.encode(INJECT_PROVIDER_SESSION_PROTOCOL)),
    item(textEncoder.encode(SESSION_SUITE)),
    item(textEncoder.encode(SIGNATURE_SUITE_ID)),
    item(textEncoder.encode(parts.extensionOrigin)),
    item(parts.extensionNonce),
    item(parts.extensionKemPublicKey),
    item(parts.hostNonce),
    item(parts.kemCiphertext),
    item(parts.hostSigningPublicKey),
  )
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

function frameNonce(base: Uint8Array, sequence: bigint): Uint8Array {
  const output = new Uint8Array(base)
  const encoded = u64be(sequence)
  for (let index = 0; index < encoded.length; index++) {
    output[output.length - encoded.length + index] ^= encoded[index]
  }
  return output
}

function frameAad(sessionId: string, direction: 'host-to-extension' | 'extension-to-host', sequence: bigint): Uint8Array {
  return concat(
    textEncoder.encode(SECURE_FRAME_PREFIX),
    textEncoder.encode(sessionId),
    new Uint8Array([0]),
    textEncoder.encode(direction),
    new Uint8Array([0]),
    u64be(sequence),
  )
}

class SecureChannel implements InjectSecureChannel {
  private outboundSequence = 0n
  private inboundSequence = 0n
  private disposed = false

  constructor(
    private readonly sessionId: string,
    private readonly outboundKey: Uint8Array,
    private readonly inboundKey: Uint8Array,
    private readonly outboundNonceBase: Uint8Array,
    private readonly inboundNonceBase: Uint8Array,
  ) {}

  async seal(plaintext: Uint8Array): Promise<InjectSecureFrame> {
    this.assertActive()
    if (!(plaintext instanceof Uint8Array) || plaintext.length < 1 || plaintext.length > MAX_PLAINTEXT_BYTES) {
      throw new TypeError('Secure-frame plaintext exceeds the permitted size')
    }
    const sodium = await loadSodium()
    this.assertActive()
    const sequence = this.outboundSequence
    const nonce = frameNonce(this.outboundNonceBase, sequence)
    const aad = frameAad(this.sessionId, 'extension-to-host', sequence)
    try {
      const ciphertext = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(plaintext, aad, null, nonce, this.outboundKey)
      this.outboundSequence += 1n
      return {
        protocol: INJECT_PROVIDER_SESSION_PROTOCOL,
        type: 'secure',
        sessionId: this.sessionId,
        sequence: sequence.toString(10),
        ciphertext: toBase64Url(ciphertext),
      }
    } finally {
      sodium.memzero(nonce)
      sodium.memzero(aad)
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
      const sodium = await loadSodium()
      this.assertActive()
      if (sequence !== this.inboundSequence) fail('frame')
      const nonce = frameNonce(this.inboundNonceBase, sequence)
      const aad = frameAad(this.sessionId, 'host-to-extension', sequence)
      try {
        let plaintext: Uint8Array
        try {
          plaintext = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(null, ciphertext, aad, nonce, this.inboundKey)
        } catch {
          return fail('authentication')
        }
        this.inboundSequence += 1n
        return plaintext
      } finally {
        sodium.memzero(nonce)
        sodium.memzero(aad)
      }
    } finally {
      ciphertext.fill(0)
    }
  }

  dispose(): void {
    if (this.disposed) return
    this.disposed = true
    this.outboundKey.fill(0)
    this.inboundKey.fill(0)
    this.outboundNonceBase.fill(0)
    this.inboundNonceBase.fill(0)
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
 * lives in RAM until acceptReady or dispose.
 */
export async function createInjectClientSession(options: CreateInjectClientSessionOptions): Promise<InjectClientSession> {
  const sodium = await loadSodium()
  return createInjectClientSessionWithMaterial(options, await generateXWingSeed(), sodium.randombytes_buf(NONCE_BYTES))
}

/** Fixed material exists only to reproduce the shared protocol vectors; production uses {@link createInjectClientSession}. */
export async function createInjectClientSessionWithMaterial(
  options: CreateInjectClientSessionOptions,
  kemSeed: Uint8Array,
  extensionNonce: Uint8Array,
): Promise<InjectClientSession> {
  if (typeof options !== 'object' || options === null || Object.keys(options).sort().join(',') !== 'extensionOrigin,offer') {
    throw new TypeError('Invalid inject client options')
  }
  if (!EXTENSION_ORIGIN.test(options.extensionOrigin)) throw new TypeError('Invalid browser extension origin')
  const offer = parseInjectSessionOffer(options.offer)
  const hostSigningPublicKey = exactBytes(offer.hostSigningPublicKey, HOST_PUBLIC_KEY_BYTES)
  const sodium = await loadSodium()
  const extensionKemPublicKey = xwingPublicKey(kemSeed)
  const openFrame: InjectSessionOpen = {
    protocol: INJECT_PROVIDER_SESSION_PROTOCOL,
    type: 'session.open',
    extensionNonce: toBase64Url(extensionNonce),
    extensionKemPublicKey: toBase64Url(extensionKemPublicKey),
  }
  const publication: SigningKeyPublication = {
    signatureSuiteId: SIGNATURE_SUITE_ID,
    keyKind: SIGNING_KEY_KIND.browserHostSigning,
    keyVersion: HOST_KEY_VERSION,
    publicKey: offer.hostSigningPublicKey,
  }
  // The port-scoped offer key is the pin; the browser allowlist, not this key, admits the extension.
  const pinned: PinnedSigningKey = {
    signatureSuiteId: SIGNATURE_SUITE_ID,
    keyKind: SIGNING_KEY_KIND.browserHostSigning,
    keyVersion: HOST_KEY_VERSION,
    fingerprint: toBase64Url(signingKeyFingerprint(publication)),
  }
  let disposed = false
  let accepting = false

  const dispose = (): void => {
    if (disposed) return
    disposed = true
    sodium.memzero(kemSeed)
    sodium.memzero(extensionNonce)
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
        const signedTranscript = transcript({
          extensionOrigin: options.extensionOrigin,
          extensionNonce,
          extensionKemPublicKey,
          hostNonce,
          kemCiphertext,
          hostSigningPublicKey,
        })
        try {
          try {
            await verifyWithSuite({
              pinned,
              publication,
              envelope: { signatureSuiteId: SIGNATURE_SUITE_ID, signature: ready.signature as string },
              context: SIGNATURE_CONTEXT,
              message: signedTranscript,
            })
          } catch {
            fail('signature')
          }
          const sessionIdBytes = sha256Digest(concat(textEncoder.encode(SESSION_ID_PREFIX), signedTranscript, signature))
          const expectedSessionId = toBase64Url(sessionIdBytes)
          sodium.memzero(sessionIdBytes)
          if (ready.sessionId !== expectedSessionId) fail('session-id')
          if (disposed) fail('disposed')
          const shared = xwingDecapsulate(kemCiphertext, kemSeed)
          const salt = sha256Digest(signedTranscript)
          const material = deriveHkdfSha256(shared, salt, textEncoder.encode(SESSION_KEYS_INFO), 112)
          sodium.memzero(shared)
          sodium.memzero(salt)
          try {
            const channel = new SecureChannel(
              expectedSessionId,
              material.slice(32, 64),
              material.slice(0, 32),
              material.slice(88, 112),
              material.slice(64, 88),
            )
            dispose()
            return channel
          } finally {
            sodium.memzero(material)
          }
        } finally {
          sodium.memzero(signedTranscript)
          sodium.memzero(hostNonce)
          sodium.memzero(kemCiphertext)
          sodium.memzero(signature)
        }
      } catch (error) {
        dispose()
        throw error
      }
    },
    dispose,
  }
}
