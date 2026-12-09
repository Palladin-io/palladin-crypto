import { call } from '../../core/wasm'
import { keyHandleError, withKey, type KeyInput } from '../../key-handle'
import { sha256Digest } from '../../portable-sha256'
import { concatBytes, encodeU16, encodeUtf8 } from '../../vault-v2-bytes'
import { SignatureSuiteError, type SignatureSuiteErrorCode } from '../registry'
import type { SignatureSuiteImplementation } from './suite'

/**
 * palladin-protocol `contracts/signature-suite/v1/suites/palladin-ed25519-mldsa65-v1.json`:
 * RFC 10073 Composite ML-DSA id-MLDSA65-Ed25519-SHA512, computed by the Rust core
 * (ML-DSA-65 by the formally verified mldsa-native).
 */
const SUITE_ID = encodeUtf8('palladin-ed25519-mldsa65-v1')
const FINGERPRINT_MAGIC = encodeUtf8('PLDNV2FP')
const MLDSA_PUBLIC_KEY_BYTES = 1952
const MLDSA_SIGNATURE_BYTES = 3309

export const signatureSuiteError = (kind: string, detail: string): Error | undefined =>
  kind === 'SignatureSuiteError' ? new SignatureSuiteError(detail as SignatureSuiteErrorCode) : undefined

const suiteOrHandleError = (kind: string, detail: string): Error | undefined =>
  signatureSuiteError(kind, detail) ?? keyHandleError(kind, detail)

export function compositeMessageRepresentative(message: Uint8Array, context: Uint8Array): Uint8Array {
  return call((core) => core.compositeMessageRepresentative(message, context))
}

export async function compositePublicKey(privateKey: KeyInput): Promise<Uint8Array> {
  return withKey('signing-private-key', privateKey, (key) => call((core) => core.compositePublicKey(key), suiteOrHandleError))
}

/** Hedged composite signature with fresh CSPRNG bytes for the ML-DSA component. */
export async function compositeSign(
  privateKey: KeyInput,
  message: Uint8Array,
  context: Uint8Array,
): Promise<Uint8Array> {
  return withKey('signing-private-key', privateKey, (key) => call((core) => core.compositeSign(key, message, context), suiteOrHandleError))
}

/** Accepts only when both the ML-DSA-65 and the Ed25519 component verify. */
export async function compositeVerify(publicKey: Uint8Array, message: Uint8Array, context: Uint8Array, signature: Uint8Array): Promise<boolean> {
  return call((core) => core.compositeVerify(publicKey, message, context, signature))
}

export const ed25519MlDsa65V1: SignatureSuiteImplementation = {
  publicKeyBytes: MLDSA_PUBLIC_KEY_BYTES + 32,
  privateKeyBytes: 64,
  signatureBytes: MLDSA_SIGNATURE_BYTES + 64,
  fingerprint: (publicKey, keyKind, protocolVersion) => sha256Digest(concatBytes(
    FINGERPRINT_MAGIC, encodeU16(protocolVersion), encodeU16(keyKind), encodeU16(SUITE_ID.length), SUITE_ID, publicKey,
  )),
  publicKeyFromPrivateKey: compositePublicKey,
  sign: (privateKey, context, message) => compositeSign(privateKey, message, context),
  verify: (publicKey, context, message, signature) => compositeVerify(publicKey, message, context, signature),
}
