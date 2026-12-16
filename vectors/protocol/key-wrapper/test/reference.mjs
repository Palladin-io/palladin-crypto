import crypto from 'node:crypto'
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js'
import { hkdf } from '@noble/hashes/hkdf.js'
import { sha256 as nobleSha256 } from '@noble/hashes/sha2.js'
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js'
import sodium from 'libsodium-wrappers'

await sodium.ready

export class WrapperError extends Error {
  constructor(code) {
    super(code)
    this.code = code
  }
}

const fail = (code) => { throw new WrapperError(code) }

const SCOPE_ORDER = [
  ['organization', 'organizationId'],
  ['vault', 'vaultId'],
  ['entry', 'entryId'],
  ['grantOrRequest', 'grantOrRequestId'],
  ['agent', 'agentId'],
  ['member', 'memberId'],
]
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
const BASE64URL = /^[A-Za-z0-9_-]*$/
const DESCRIPTOR_FIELDS = new Set([
  'protocolVersion', 'wrapperSuiteId', 'purpose', 'scope', 'resourceRevision', 'wrappedKeyVersion',
  'memberKeyGeneration', 'recipientKeyKind', 'recipientKeyVersion', 'recipientFingerprint', 'parentDescriptorHash',
])
const U32_MAX = 0xffffffff
const U64_MAX = 0xffffffffffffffffn

export const concat = (...parts) => Uint8Array.from(Buffer.concat(parts.map((part) => Buffer.from(part))))
export const ascii = (value) => new TextEncoder().encode(value)
export const sha256 = (bytes) => new Uint8Array(crypto.createHash('sha256').update(bytes).digest())
export const hex = (bytes) => Buffer.from(bytes).toString('hex')
export const fromHex = (value) => new Uint8Array(Buffer.from(value, 'hex'))
export const b64 = (bytes) => Buffer.from(bytes).toString('base64url')

export function fromB64(value, length) {
  if (typeof value !== 'string' || !BASE64URL.test(value)) fail('malformed-descriptor')
  const bytes = new Uint8Array(Buffer.from(value, 'base64url'))
  if (b64(bytes) !== value || (length !== undefined && bytes.length !== length)) fail('malformed-descriptor')
  return bytes
}

const u8 = (value) => Uint8Array.of(value)
function u16(value) { const out = new Uint8Array(2); new DataView(out.buffer).setUint16(0, value); return out }
function u32(value) { const out = new Uint8Array(4); new DataView(out.buffer).setUint32(0, value); return out }
function u64(value) { const out = new Uint8Array(8); new DataView(out.buffer).setBigUint64(0, value); return out }
const uuidBytes = (value) => fromHex(value.replaceAll('-', ''))
const ascii16 = (value) => concat(u16(value.length), ascii(value))
const equal = (left, right) => left.length === right.length && crypto.timingSafeEqual(left, right)

const positiveU32 = (value) => Number.isInteger(value) && value > 0 && value <= U32_MAX

function positiveU64Decimal(value) {
  if (typeof value !== 'string' || !/^[1-9][0-9]{0,19}$/.test(value)) return undefined
  const parsed = BigInt(value)
  return parsed <= U64_MAX ? parsed : undefined
}

export function encodeContext(context) {
  const scoped = SCOPE_ORDER.filter(([, field]) => context.scope[field] != null).map(([, field]) => uuidBytes(context.scope[field]))
  return concat(
    ascii('PLDNX2W1'),
    u16(context.protocolVersion),
    ascii16(context.wrapperSuiteId),
    u16(context.purpose),
    u16(context.scopeBitmap),
    ...scoped,
    u64(context.resourceRevision),
    u32(context.wrappedKeyVersion),
    context.memberKeyGeneration == null ? u8(0) : concat(u8(1), u32(context.memberKeyGeneration)),
    u16(context.recipientKeyKind),
    u32(context.recipientKeyVersion),
    context.recipientFingerprint,
    context.parentDescriptorHash == null ? u8(0) : concat(u8(1), context.parentDescriptorHash),
  )
}

export const contextHash = (encodedContext) => sha256(concat(ascii('PLDNX2CTX'), encodedContext))

function deterministicSealedBox(message, recipientPublicKey, ephemeralSeed) {
  const ephemeral = sodium.crypto_box_seed_keypair(ephemeralSeed)
  const nonce = sodium.crypto_generichash(24, concat(ephemeral.publicKey, recipientPublicKey))
  return concat(ephemeral.publicKey, sodium.crypto_box_easy(message, nonce, recipientPublicKey, ephemeral.privateKey))
}

const PACKAGE_MAGIC = ascii('PLDNX2K1')

export const x25519SealedBoxV1 = {
  packageBytes: 120,
  publicKeyBytes: 32,
  privateKeyBytes: 32,
  publicKeyFromPrivateKey: (privateKey) => sodium.crypto_scalarmult_base(privateKey),
  fingerprint(publicKey, keyKind, protocolVersion) {
    if (publicKey.length !== 32) fail('recipient-mismatch')
    return sha256(concat(ascii('PLDNV2FP'), u16(protocolVersion), u16(keyKind), publicKey))
  },
  seal(key, recipientPublicKey, hash, ephemeralSeed) {
    if (recipientPublicKey.length !== 32) fail('recipient-mismatch')
    const plaintext = concat(PACKAGE_MAGIC, key, hash)
    return ephemeralSeed
      ? deterministicSealedBox(plaintext, recipientPublicKey, ephemeralSeed)
      : sodium.crypto_box_seal(plaintext, recipientPublicKey)
  },
  open(sealedPackage, recipientPublicKey, recipientPrivateKey, expectedHash) {
    let opened
    try {
      opened = sodium.crypto_box_seal_open(sealedPackage, recipientPublicKey, recipientPrivateKey)
    } catch {
      fail('open-failed')
    }
    if (opened.length !== 72 || !equal(opened.subarray(0, 8), PACKAGE_MAGIC) || !equal(opened.subarray(40), expectedHash)) {
      fail('open-failed')
    }
    return opened.slice(8, 40)
  },
}

const XWING_SUITE = 'palladin-xwing-v1'
const XWING_CIPHERTEXT_BYTES = 1120
const ZERO_NONCE = new Uint8Array(24)

function xwingAeadKey(sharedSecret, expectedHash, recipientPublicKey, kemCiphertext) {
  const info = concat(ascii('PLDNXW1KEY'), expectedHash, sha256(recipientPublicKey), sha256(kemCiphertext))
  return hkdf(nobleSha256, sharedSecret, new Uint8Array(0), info, 32)
}

export const xwingV1 = {
  packageBytes: 1168,
  publicKeyBytes: 1216,
  privateKeyBytes: 32,
  publicKeyFromPrivateKey: (seed) => xwing.keygen(seed).publicKey,
  fingerprint(publicKey, keyKind, protocolVersion) {
    if (publicKey.length !== 1216) fail('recipient-mismatch')
    return sha256(concat(ascii('PLDNV2FP'), u16(protocolVersion), u16(keyKind), ascii16(XWING_SUITE), publicKey))
  },
  seal(key, recipientPublicKey, hash, encapsulationRandomness) {
    let encapsulated
    try {
      // Rejects a key that fails the FIPS 203 encapsulation-key (modulus) check.
      encapsulated = xwing.encapsulate(recipientPublicKey, encapsulationRandomness)
    } catch {
      fail('recipient-mismatch')
    }
    const { cipherText, sharedSecret } = encapsulated
    const aeadKey = xwingAeadKey(sharedSecret, hash, recipientPublicKey, cipherText)
    try {
      const aad = concat(ascii('PLDNXW1AAD'), hash)
      return concat(cipherText, xchacha20poly1305(aeadKey, ZERO_NONCE, aad).encrypt(key))
    } finally {
      sharedSecret.fill(0)
      aeadKey.fill(0)
    }
  },
  open(sealedPackage, recipientPublicKey, recipientPrivateKey, expectedHash) {
    if (recipientPublicKey.length !== 1216 || recipientPrivateKey.length !== 32) fail('recipient-mismatch')
    const kemCiphertext = sealedPackage.subarray(0, XWING_CIPHERTEXT_BYTES)
    const sharedSecret = xwing.decapsulate(kemCiphertext, recipientPrivateKey)
    const aeadKey = xwingAeadKey(sharedSecret, expectedHash, recipientPublicKey, kemCiphertext)
    try {
      const aad = concat(ascii('PLDNXW1AAD'), expectedHash)
      return xchacha20poly1305(aeadKey, ZERO_NONCE, aad).decrypt(sealedPackage.subarray(XWING_CIPHERTEXT_BYTES))
    } catch {
      fail('open-failed')
    } finally {
      sharedSecret.fill(0)
      aeadKey.fill(0)
    }
  },
}

export function createKeyWrapper(registry, implementations) {
  const suites = new Map(registry.suites.map((suite) => [suite.id, suite]))
  const purposes = new Map(registry.purposes.map((purpose) => [purpose.id, purpose]))
  const lifecycle = new Map(registry.suiteLifecycle.map((entry) => [entry.status, entry]))

  function resolveSuite(descriptor, operation) {
    // Presence and JSON type are checked before the discriminator values; an explicit null is present.
    if (!descriptor || typeof descriptor !== 'object' || Array.isArray(descriptor)) fail('malformed-descriptor')
    if (typeof descriptor.wrapperSuiteId !== 'string' || !Number.isSafeInteger(descriptor.purpose)) fail('malformed-descriptor')
    const suite = suites.get(descriptor.wrapperSuiteId)
    const implementation = implementations[descriptor.wrapperSuiteId]
    if (!suite || !implementation || !lifecycle.get(suite.status)?.open) fail('unsupported-suite')
    if (!lifecycle.get(suite.status)[operation]) fail('suite-not-writable')
    const purpose = purposes.get(descriptor.purpose)
    if (!purpose) fail('unsupported-purpose')
    if (!suite.purposes.includes(purpose.id)) fail('suite-not-allowed-for-purpose')
    return { implementation, purpose }
  }

  function validateDescriptor(descriptor, purpose) {
    if (!descriptor || typeof descriptor !== 'object' || Array.isArray(descriptor)) fail('malformed-descriptor')
    for (const field of Object.keys(descriptor)) if (!DESCRIPTOR_FIELDS.has(field)) fail('malformed-descriptor')
    if (descriptor.protocolVersion !== registry.protocolVersion) fail('malformed-descriptor')

    const scope = descriptor.scope
    if (!scope || typeof scope !== 'object' || Array.isArray(scope)) fail('malformed-descriptor')
    const scopeFields = new Set(SCOPE_ORDER.map(([, field]) => field))
    for (const field of Object.keys(scope)) if (!scopeFields.has(field)) fail('malformed-descriptor')
    for (const [bit, field] of SCOPE_ORDER) {
      const required = (purpose.scopeBitmap & registry.scopeBits[bit]) !== 0
      const value = scope[field]
      if (required !== Object.hasOwn(scope, field)) fail('malformed-descriptor')
      if (required && (typeof value !== 'string' || !UUID.test(value))) fail('malformed-descriptor')
    }

    const resourceRevision = positiveU64Decimal(descriptor.resourceRevision)
    if (resourceRevision === undefined || !positiveU32(descriptor.wrappedKeyVersion)
      || !positiveU32(descriptor.recipientKeyVersion)) fail('malformed-descriptor')

    const hasGeneration = Object.hasOwn(descriptor, 'memberKeyGeneration')
    if ((purpose.memberKeyGeneration === 'required' && !hasGeneration)
      || (purpose.memberKeyGeneration === 'forbidden' && hasGeneration)
      || (hasGeneration && !positiveU32(descriptor.memberKeyGeneration))) fail('malformed-descriptor')

    const hasParent = Object.hasOwn(descriptor, 'parentDescriptorHash')
    if ((purpose.parentDescriptorHash === 'required') !== hasParent) fail('malformed-descriptor')
    if (!purpose.recipientKeyKinds.includes(descriptor.recipientKeyKind)) fail('malformed-descriptor')

    return {
      protocolVersion: descriptor.protocolVersion,
      wrapperSuiteId: descriptor.wrapperSuiteId,
      purpose: purpose.id,
      scopeBitmap: purpose.scopeBitmap,
      scope,
      resourceRevision,
      wrappedKeyVersion: descriptor.wrappedKeyVersion,
      memberKeyGeneration: hasGeneration ? descriptor.memberKeyGeneration : undefined,
      recipientKeyKind: descriptor.recipientKeyKind,
      recipientKeyVersion: descriptor.recipientKeyVersion,
      recipientFingerprint: fromB64(descriptor.recipientFingerprint, 32),
      parentDescriptorHash: hasParent ? fromB64(descriptor.parentDescriptorHash, 32) : undefined,
    }
  }

  function bindRecipient(descriptor, context, implementation, recipient) {
    if (recipient.suiteId !== descriptor.wrapperSuiteId
      || recipient.keyKind !== context.recipientKeyKind
      || recipient.keyVersion !== context.recipientKeyVersion) fail('recipient-mismatch')
    const fingerprint = implementation.fingerprint(recipient.publicKey, recipient.keyKind, context.protocolVersion)
    if (!equal(fingerprint, context.recipientFingerprint)) fail('recipient-mismatch')
  }

  return {
    // `descriptor` and `recipient` must come from authenticated state, never from the package being opened.
    open(descriptor, encodedPackage, recipient) {
      const { implementation, purpose } = resolveSuite(descriptor, 'open')
      const context = validateDescriptor(descriptor, purpose)
      bindRecipient(descriptor, context, implementation, recipient)
      if (typeof encodedPackage !== 'string' || !BASE64URL.test(encodedPackage)) fail('malformed-package')
      const sealedPackage = new Uint8Array(Buffer.from(encodedPackage, 'base64url'))
      if (b64(sealedPackage) !== encodedPackage || sealedPackage.length !== implementation.packageBytes) fail('malformed-package')
      return implementation.open(sealedPackage, recipient.publicKey, recipient.privateKey, contextHash(encodeContext(context)))
    },
    seal(descriptor, key, recipient, ephemeralSeed) {
      const { implementation, purpose } = resolveSuite(descriptor, 'seal')
      const context = validateDescriptor(descriptor, purpose)
      bindRecipient(descriptor, context, implementation, recipient)
      if (key.length !== 32) fail('malformed-descriptor')
      return b64(implementation.seal(key, recipient.publicKey, contextHash(encodeContext(context)), ephemeralSeed))
    },
    encodeDescriptorContext(descriptor) {
      const { purpose } = resolveSuite(descriptor, 'open')
      return encodeContext(validateDescriptor(descriptor, purpose))
    },
  }
}
