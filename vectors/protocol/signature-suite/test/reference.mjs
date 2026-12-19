import crypto from 'node:crypto'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'

export class SignatureSuiteError extends Error {
  constructor(code) {
    super(code)
    this.code = code
  }
}

const fail = (code) => { throw new SignatureSuiteError(code) }

export const ascii = (value) => new TextEncoder().encode(value)
export const concat = (...parts) => Uint8Array.from(Buffer.concat(parts.map((part) => Buffer.from(part))))
export const sha256 = (bytes) => new Uint8Array(crypto.createHash('sha256').update(bytes).digest())
export const sha512 = (bytes) => new Uint8Array(crypto.createHash('sha512').update(bytes).digest())
export const hex = (bytes) => Buffer.from(bytes).toString('hex')
export const fromHex = (value) => new Uint8Array(Buffer.from(value, 'hex'))
export const b64 = (bytes) => Buffer.from(bytes).toString('base64url')

const BASE64URL = /^[A-Za-z0-9_-]*$/
const CONTEXT = /^[\x21-\x7e]{1,255}$/
const U32_MAX = 0xffffffff
const PUBLICATION_FIELDS = ['keyKind', 'keyVersion', 'publicKey', 'signatureSuiteId']
const ENVELOPE_FIELDS = ['signature', 'signatureSuiteId']

function strictBase64Url(value, length, code) {
  if (typeof value !== 'string' || !BASE64URL.test(value)) fail(code)
  const bytes = new Uint8Array(Buffer.from(value, 'base64url'))
  if (b64(bytes) !== value || bytes.length !== length) fail(code)
  return bytes
}

function u16(value) { const out = new Uint8Array(2); new DataView(out.buffer).setUint16(0, value); return out }
const equal = (left, right) => left.length === right.length && crypto.timingSafeEqual(left, right)
const startsWith = (bytes, prefix) => bytes.length >= prefix.length && equal(bytes.subarray(0, prefix.length), prefix)

const FINGERPRINT_MAGIC = ascii('PLDNV2FP')
const ED25519_PKCS8_PREFIX = fromHex('302e020100300506032b657004220420')
const ED25519_SPKI_PREFIX = fromHex('302a300506032b6570032100')

const ed25519 = {
  publicKey(seed) {
    const key = crypto.createPrivateKey({ key: Buffer.from(concat(ED25519_PKCS8_PREFIX, seed)), format: 'der', type: 'pkcs8' })
    return new Uint8Array(crypto.createPublicKey(key).export({ format: 'der', type: 'spki' }).subarray(ED25519_SPKI_PREFIX.length))
  },
  sign(seed, message) {
    const key = crypto.createPrivateKey({ key: Buffer.from(concat(ED25519_PKCS8_PREFIX, seed)), format: 'der', type: 'pkcs8' })
    return new Uint8Array(crypto.sign(null, message, key))
  },
  verify(publicKey, message, signature) {
    const key = crypto.createPublicKey({ key: Buffer.from(concat(ED25519_SPKI_PREFIX, publicKey)), format: 'der', type: 'spki' })
    return crypto.verify(null, message, key, signature)
  },
}

export const ed25519V1 = {
  id: 'palladin-ed25519-v1',
  publicKeyBytes: 32,
  privateKeyBytes: 32,
  signatureBytes: 64,
  publicKeyFromPrivateKey: (privateKey) => ed25519.publicKey(privateKey),
  fingerprint: (publicKey, keyKind, protocolVersion) => sha256(concat(FINGERPRINT_MAGIC, u16(protocolVersion), u16(keyKind), publicKey)),
  sign: (privateKey, _context, message) => ed25519.sign(privateKey, message),
  verify: (publicKey, _context, message, signature) => ed25519.verify(publicKey, message, signature),
}

// RFC 10073 id-MLDSA65-Ed25519-SHA512.
export const COMPOSITE_PREFIX = ascii('CompositeAlgorithmSignatures2025')
export const COMPOSITE_LABEL = ascii('COMPSIG-MLDSA65-Ed25519-SHA512')
const MLDSA_PUBLIC_KEY_BYTES = 1952
const MLDSA_SIGNATURE_BYTES = 3309

export function compositeMessageRepresentative(message, context) {
  if (context.length > 255) fail('invalid-context')
  return concat(COMPOSITE_PREFIX, COMPOSITE_LABEL, Uint8Array.of(context.length), context, sha512(message))
}

export const composite = {
  publicKey(privateKey) {
    const { publicKey } = ml_dsa65.keygen(privateKey.subarray(0, 32))
    return concat(publicKey, ed25519.publicKey(privateKey.subarray(32)))
  },
  // mldsaRandomness of 32 zero bytes is the FIPS 204 deterministic variant; production omits it to sign hedged.
  sign(privateKey, message, context, mldsaRandomness) {
    const representative = compositeMessageRepresentative(message, context)
    const { secretKey } = ml_dsa65.keygen(privateKey.subarray(0, 32))
    const mldsaSignature = ml_dsa65.sign(representative, secretKey, { context: COMPOSITE_LABEL, extraEntropy: mldsaRandomness })
    return concat(mldsaSignature, ed25519.sign(privateKey.subarray(32), representative))
  },
  verify(publicKey, message, context, signature) {
    if (publicKey.length !== MLDSA_PUBLIC_KEY_BYTES + 32 || signature.length !== MLDSA_SIGNATURE_BYTES + 64) return false
    const representative = compositeMessageRepresentative(message, context)
    const mldsaValid = ml_dsa65.verify(signature.subarray(0, MLDSA_SIGNATURE_BYTES), representative, publicKey.subarray(0, MLDSA_PUBLIC_KEY_BYTES), { context: COMPOSITE_LABEL })
    const ed25519Valid = ed25519.verify(publicKey.subarray(MLDSA_PUBLIC_KEY_BYTES), representative, signature.subarray(MLDSA_SIGNATURE_BYTES))
    return mldsaValid && ed25519Valid
  },
}

export const hybridV1 = {
  id: 'palladin-ed25519-mldsa65-v1',
  publicKeyBytes: 1984,
  privateKeyBytes: 64,
  signatureBytes: 3373,
  publicKeyFromPrivateKey: (privateKey) => composite.publicKey(privateKey),
  fingerprint(publicKey, keyKind, protocolVersion) {
    const suiteId = ascii(this.id)
    return sha256(concat(FINGERPRINT_MAGIC, u16(protocolVersion), u16(keyKind), u16(suiteId.length), suiteId, publicKey))
  },
  sign: (privateKey, context, message, options = {}) => composite.sign(privateKey, message, context, options.mldsaRandomness),
  verify: (publicKey, context, message, signature) => composite.verify(publicKey, message, context, signature),
}

export function createSignatureSuites(registry, implementations) {
  const lifecycle = new Map(registry.suiteLifecycle.map((item) => [item.status, item]))
  const signingKinds = new Set(registry.signingKeyKinds.map(({ id }) => id))

  function suite(id, operation) {
    const entry = typeof id === 'string' ? registry.suites.find((item) => item.id === id) : undefined
    const implementation = entry ? implementations[entry.id] : undefined
    if (!entry || !implementation || !lifecycle.get(entry.status)?.verify) fail('unsupported-suite')
    if (operation === 'sign' && !lifecycle.get(entry.status).sign) fail('suite-not-writable')
    return implementation
  }

  function contextBytes(context, message) {
    if (typeof context !== 'string' || !CONTEXT.test(context)) fail('invalid-context')
    const bytes = ascii(context)
    if (!startsWith(message, bytes)) fail('invalid-context')
    return bytes
  }

  function parsePublication(publication) {
    if (publication === null || typeof publication !== 'object' || Array.isArray(publication)) fail('malformed-publication')
    const fields = Object.keys(publication).sort()
    if (fields.length !== PUBLICATION_FIELDS.length || fields.some((field, index) => field !== PUBLICATION_FIELDS[index])) fail('malformed-publication')
    const implementation = suite(publication.signatureSuiteId)
    if (!signingKinds.has(publication.keyKind)) fail('malformed-publication')
    if (!Number.isInteger(publication.keyVersion) || publication.keyVersion < 1 || publication.keyVersion > U32_MAX) fail('malformed-publication')
    const publicKey = strictBase64Url(publication.publicKey, implementation.publicKeyBytes, 'malformed-publication')
    return { implementation, publicKey }
  }

  function fingerprint(publication) {
    const { implementation, publicKey } = parsePublication(publication)
    return implementation.fingerprint(publicKey, publication.keyKind, registry.protocolVersion)
  }

  return {
    fingerprint,

    sign(signatureSuiteId, privateKey, context, message, options) {
      const implementation = suite(signatureSuiteId, 'sign')
      if (privateKey.length !== implementation.privateKeyBytes) fail('malformed-publication')
      return b64(implementation.sign(privateKey, contextBytes(context, message), message, options))
    },

    verify({ pinned, publication, envelope, context, message }) {
      if (envelope === null || typeof envelope !== 'object' || Array.isArray(envelope)) fail('malformed-signature')
      const envelopeFields = Object.keys(envelope).sort()
      if (envelopeFields.length !== ENVELOPE_FIELDS.length || envelopeFields.some((field, index) => field !== ENVELOPE_FIELDS[index])) fail('malformed-signature')
      suite(envelope.signatureSuiteId)
      suite(pinned.signatureSuiteId)
      const { implementation, publicKey } = parsePublication(publication)
      const pinnedFingerprint = typeof pinned.fingerprint === 'string' && BASE64URL.test(pinned.fingerprint)
        ? new Uint8Array(Buffer.from(pinned.fingerprint, 'base64url'))
        : new Uint8Array()
      if (pinned.signatureSuiteId !== publication.signatureSuiteId
        || pinned.keyKind !== publication.keyKind
        || pinned.keyVersion !== publication.keyVersion
        || !equal(pinnedFingerprint, implementation.fingerprint(publicKey, publication.keyKind, registry.protocolVersion))) {
        fail('signer-mismatch')
      }
      if (envelope.signatureSuiteId !== publication.signatureSuiteId) fail('suite-mismatch')
      const contextValue = contextBytes(context, message)
      const signature = strictBase64Url(envelope.signature, implementation.signatureBytes, 'malformed-signature')
      if (!implementation.verify(publicKey, contextValue, message, signature)) fail('verification-failed')
    },
  }
}
