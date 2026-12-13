import { sha512 } from '@noble/hashes/sha2.js'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { sha256Digest } from '../../portable-sha256'
import { concatBytes, encodeU16, encodeUtf8 } from '../../vault-v2-bytes'
import { ed25519PublicKey, ed25519Sign, ed25519Verify } from './ed25519-v1'
import type { SignatureSuiteImplementation } from './suite'

/**
 * palladin-protocol `contracts/signature-suite/v1/suites/palladin-ed25519-mldsa65-v1.json`:
 * RFC 10073 Composite ML-DSA id-MLDSA65-Ed25519-SHA512.
 */
const SUITE_ID = encodeUtf8('palladin-ed25519-mldsa65-v1')
const FINGERPRINT_MAGIC = encodeUtf8('PLDNV2FP')
const COMPOSITE_PREFIX = encodeUtf8('CompositeAlgorithmSignatures2025')
const COMPOSITE_LABEL = encodeUtf8('COMPSIG-MLDSA65-Ed25519-SHA512')
const MLDSA_SEED_BYTES = 32
const MLDSA_PUBLIC_KEY_BYTES = 1952
const MLDSA_SIGNATURE_BYTES = 3309
const ED25519_PUBLIC_KEY_BYTES = 32
const ED25519_SIGNATURE_BYTES = 64

export function compositeMessageRepresentative(message: Uint8Array, context: Uint8Array): Uint8Array {
  if (context.length > 255) throw new RangeError('Composite context exceeds 255 bytes')
  return concatBytes(COMPOSITE_PREFIX, COMPOSITE_LABEL, Uint8Array.of(context.length), context, sha512(message))
}

export async function compositePublicKey(privateKey: Uint8Array): Promise<Uint8Array> {
  const { publicKey, secretKey } = ml_dsa65.keygen(privateKey.subarray(0, MLDSA_SEED_BYTES))
  secretKey.fill(0)
  return concatBytes(publicKey, await ed25519PublicKey(privateKey.subarray(MLDSA_SEED_BYTES)))
}

/**
 * Omitting `mldsaRandomness` signs hedged with fresh CSPRNG bytes (production).
 * 32 zero bytes is the FIPS 204 deterministic variant used only to reproduce vectors.
 */
export async function compositeSign(
  privateKey: Uint8Array,
  message: Uint8Array,
  context: Uint8Array,
  mldsaRandomness?: Uint8Array,
): Promise<Uint8Array> {
  const representative = compositeMessageRepresentative(message, context)
  const { secretKey } = ml_dsa65.keygen(privateKey.subarray(0, MLDSA_SEED_BYTES))
  try {
    const mldsaSignature = ml_dsa65.sign(representative, secretKey, {
      context: COMPOSITE_LABEL,
      ...(mldsaRandomness === undefined ? {} : { extraEntropy: mldsaRandomness }),
    })
    return concatBytes(mldsaSignature, await ed25519Sign(privateKey.subarray(MLDSA_SEED_BYTES), representative))
  } finally {
    secretKey.fill(0)
  }
}

/** Accepts only when both the ML-DSA-65 and the Ed25519 component verify. */
export async function compositeVerify(publicKey: Uint8Array, message: Uint8Array, context: Uint8Array, signature: Uint8Array): Promise<boolean> {
  if (publicKey.length !== MLDSA_PUBLIC_KEY_BYTES + ED25519_PUBLIC_KEY_BYTES) return false
  if (signature.length !== MLDSA_SIGNATURE_BYTES + ED25519_SIGNATURE_BYTES) return false
  const representative = compositeMessageRepresentative(message, context)
  const mldsaValid = ml_dsa65.verify(
    signature.subarray(0, MLDSA_SIGNATURE_BYTES),
    representative,
    publicKey.subarray(0, MLDSA_PUBLIC_KEY_BYTES),
    { context: COMPOSITE_LABEL },
  )
  const ed25519Valid = await ed25519Verify(publicKey.subarray(MLDSA_PUBLIC_KEY_BYTES), representative, signature.subarray(MLDSA_SIGNATURE_BYTES))
  return mldsaValid && ed25519Valid
}

export const ed25519MlDsa65V1: SignatureSuiteImplementation = {
  publicKeyBytes: MLDSA_PUBLIC_KEY_BYTES + ED25519_PUBLIC_KEY_BYTES,
  privateKeyBytes: MLDSA_SEED_BYTES + 32,
  signatureBytes: MLDSA_SIGNATURE_BYTES + ED25519_SIGNATURE_BYTES,
  fingerprint: (publicKey, keyKind, protocolVersion) => sha256Digest(concatBytes(
    FINGERPRINT_MAGIC, encodeU16(protocolVersion), encodeU16(keyKind), encodeU16(SUITE_ID.length), SUITE_ID, publicKey,
  )),
  publicKeyFromPrivateKey: compositePublicKey,
  sign: (privateKey, context, message) => compositeSign(privateKey, message, context),
  verify: (publicKey, context, message, signature) => compositeVerify(publicKey, message, context, signature),
}
