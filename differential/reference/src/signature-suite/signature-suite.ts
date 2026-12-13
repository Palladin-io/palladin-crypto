import { getCryptoProvider } from '../provider/active-provider'
import { decodeBase64Url, encodeBase64Url } from '../vault-v2-bytes'
import {
  SIGNATURE_SUITE_LIFECYCLE,
  SIGNATURE_SUITE_PROTOCOL_VERSION,
  SIGNATURE_SUITES,
  SIGNING_KEY_KIND,
  SignatureSuiteError,
  isSignatureSuiteId,
  type SignatureSuiteErrorCode,
  type SignatureSuiteId,
} from './registry'
import { ed25519MlDsa65V1 } from './suites/ed25519-mldsa65-v1'
import { ed25519V1 } from './suites/ed25519-v1'
import type { SignatureSuiteImplementation } from './suites/suite'

const IMPLEMENTATIONS: Readonly<Record<SignatureSuiteId, SignatureSuiteImplementation>> = Object.freeze({
  'palladin-ed25519-v1': ed25519V1,
  'palladin-ed25519-mldsa65-v1': ed25519MlDsa65V1,
})

/** A signing public key as published by its owner (`publication` in signature-suite v1). */
export interface SigningKeyPublication {
  signatureSuiteId: string
  keyKind: number
  keyVersion: number
  /** Canonical unpadded base64url of the exact suite public key. */
  publicKey: string
}

/**
 * Trust anchor the verifier already holds independently of the signed object:
 * pinned Vault or approver trust, a local Agent profile anchor, or a
 * continuity-signed predecessor.
 */
export interface PinnedSigningKey {
  signatureSuiteId: string
  keyKind: number
  keyVersion: number
  /** Canonical unpadded base64url of the 32-byte suite fingerprint. */
  fingerprint: string
}

export interface SignatureEnvelope {
  /** The suite id carried inside the signed object; never used to select the algorithm. */
  signatureSuiteId: string
  /** Canonical unpadded base64url of the exact suite signature. */
  signature: string
}

export interface SigningKeyPair {
  signatureSuiteId: SignatureSuiteId
  publicKey: Uint8Array
  /** Seed form (suite privateKeyBytes). Keep in memory only and `wipe` after use. */
  privateKey: Uint8Array
}

const PUBLICATION_FIELDS = ['keyKind', 'keyVersion', 'publicKey', 'signatureSuiteId']
const SIGNING_KEY_KINDS = new Set<number>(Object.values(SIGNING_KEY_KIND))
const CONTEXT = /^[\x21-\x7e]{1,255}$/
const U32_MAX = 0xffffffff

const fail = (code: SignatureSuiteErrorCode): never => {
  throw new SignatureSuiteError(code)
}

function suiteFor(id: unknown, operation: 'sign' | 'verify'): SignatureSuiteImplementation {
  if (!isSignatureSuiteId(id)) return fail('unsupported-suite')
  const lifecycle = SIGNATURE_SUITE_LIFECYCLE[SIGNATURE_SUITES[id].status]
  if (!lifecycle.verify) return fail('unsupported-suite')
  if (operation === 'sign' && !lifecycle.sign) return fail('suite-not-writable')
  return IMPLEMENTATIONS[id]
}

function decodeExact(value: unknown, length: number, code: SignatureSuiteErrorCode): Uint8Array {
  if (typeof value !== 'string') return fail(code)
  try {
    const bytes = decodeBase64Url(value, length)
    return bytes.length === length ? bytes : fail(code)
  } catch (error) {
    if (error instanceof SignatureSuiteError) throw error
    return fail(code)
  }
}

function contextBytes(context: string, message: Uint8Array): Uint8Array {
  if (typeof context !== 'string' || !CONTEXT.test(context)) return fail('invalid-context')
  const bytes = Uint8Array.from(context, (character) => character.charCodeAt(0))
  if (message.length < bytes.length || bytes.some((byte, index) => message[index] !== byte)) return fail('invalid-context')
  return bytes
}

function parsePublication(publication: SigningKeyPublication): { implementation: SignatureSuiteImplementation, publicKey: Uint8Array } {
  if (typeof publication !== 'object' || publication === null || Array.isArray(publication)) return fail('malformed-publication')
  const fields = Object.keys(publication).sort()
  if (fields.length !== PUBLICATION_FIELDS.length || fields.some((field, index) => field !== PUBLICATION_FIELDS[index])) {
    return fail('malformed-publication')
  }
  const implementation = suiteFor(publication.signatureSuiteId, 'verify')
  if (!SIGNING_KEY_KINDS.has(publication.keyKind)) return fail('malformed-publication')
  if (!Number.isInteger(publication.keyVersion) || publication.keyVersion < 1 || publication.keyVersion > U32_MAX) {
    return fail('malformed-publication')
  }
  return { implementation, publicKey: decodeExact(publication.publicKey, implementation.publicKeyBytes, 'malformed-publication') }
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false
  let difference = 0
  for (let index = 0; index < left.length; index += 1) difference |= left[index] ^ right[index]
  return difference === 0
}

/** Suite fingerprint of a publication: the value a trust anchor pins. */
export function signingKeyFingerprint(publication: SigningKeyPublication): Uint8Array {
  const { implementation, publicKey } = parsePublication(publication)
  return implementation.fingerprint(publicKey, publication.keyKind, SIGNATURE_SUITE_PROTOCOL_VERSION)
}

/** Fresh, independent component keys; never derived from or reused with another key. */
export async function generateSigningKeyPair(signatureSuiteId: SignatureSuiteId): Promise<SigningKeyPair> {
  const implementation = suiteFor(signatureSuiteId, 'sign')
  const provider = getCryptoProvider()
  await provider.ready()
  const privateKey = provider.randomBytes(implementation.privateKeyBytes)
  return { signatureSuiteId, privateKey, publicKey: await implementation.publicKeyFromPrivateKey(privateKey) }
}

export async function deriveSigningPublicKey(signatureSuiteId: SignatureSuiteId, privateKey: Uint8Array): Promise<Uint8Array> {
  const implementation = suiteFor(signatureSuiteId, 'verify')
  if (privateKey.length !== implementation.privateKeyBytes) return fail('malformed-publication')
  return implementation.publicKeyFromPrivateKey(privateKey)
}

/**
 * Signs a transcript that begins with ASCII(context), the owning structure's
 * signature domain. The transcript must already contain `signatureSuiteId`.
 * Returns canonical unpadded base64url.
 */
export async function signWithSuite(
  signatureSuiteId: string,
  privateKey: Uint8Array,
  context: string,
  message: Uint8Array,
): Promise<string> {
  const implementation = suiteFor(signatureSuiteId, 'sign')
  if (privateKey.length !== implementation.privateKeyBytes) return fail('malformed-publication')
  return encodeBase64Url(await implementation.sign(privateKey, contextBytes(context, message), message))
}

/**
 * Verifies in the order fixed by signature-suite v1. The algorithm comes from
 * the publication matched against the independently pinned anchor, never from
 * the envelope. Throws `SignatureSuiteError`; returns only on success.
 */
export async function verifyWithSuite(input: {
  pinned: PinnedSigningKey
  publication: SigningKeyPublication
  envelope: SignatureEnvelope
  context: string
  message: Uint8Array
}): Promise<void> {
  const { pinned, publication, envelope, context, message } = input
  suiteFor(envelope.signatureSuiteId, 'verify')
  suiteFor(pinned.signatureSuiteId, 'verify')
  const { implementation, publicKey } = parsePublication(publication)
  let pinnedFingerprint: Uint8Array
  try {
    pinnedFingerprint = decodeBase64Url(pinned.fingerprint, 32)
  } catch {
    pinnedFingerprint = new Uint8Array()
  }
  if (pinned.signatureSuiteId !== publication.signatureSuiteId
    || pinned.keyKind !== publication.keyKind
    || pinned.keyVersion !== publication.keyVersion
    || !equalBytes(pinnedFingerprint, implementation.fingerprint(publicKey, publication.keyKind, SIGNATURE_SUITE_PROTOCOL_VERSION))) {
    fail('signer-mismatch')
  }
  if (envelope.signatureSuiteId !== publication.signatureSuiteId) fail('suite-mismatch')
  const contextValue = contextBytes(context, message)
  const signature = decodeExact(envelope.signature, implementation.signatureBytes, 'malformed-signature')
  if (!await implementation.verify(publicKey, contextValue, message, signature)) fail('verification-failed')
}
