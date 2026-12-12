import { call } from '../../core/wasm'
import { keyHandleError, withKey, type SecretKeyHandle } from '../../key-handle'
import { SignatureSuiteError, type SignatureSuiteErrorCode } from '../registry'

/**
 * palladin-protocol `contracts/signature-suite/v1/suites/palladin-ed25519-mldsa65-v1.json`:
 * RFC 10073 Composite ML-DSA id-MLDSA65-Ed25519-SHA512, computed by the Rust core
 * (ML-DSA-65 by the formally verified mldsa-native).
 */

export const signatureSuiteError = (kind: string, detail: string): Error | undefined =>
  kind === 'SignatureSuiteError' ? new SignatureSuiteError(detail as SignatureSuiteErrorCode) : undefined

const suiteOrHandleError = (kind: string, detail: string): Error | undefined =>
  signatureSuiteError(kind, detail) ?? keyHandleError(kind, detail)

export function compositeMessageRepresentative(message: Uint8Array, context: Uint8Array): Uint8Array {
  return call((core) => core.compositeMessageRepresentative(message, context))
}

export async function compositePublicKey(privateKey: SecretKeyHandle): Promise<Uint8Array> {
  return withKey(privateKey, (key) => call((core) => core.compositePublicKey(key), suiteOrHandleError))
}

/** Hedged composite signature with fresh CSPRNG bytes for the ML-DSA component. */
export async function compositeSign(
  privateKey: SecretKeyHandle,
  message: Uint8Array,
  context: Uint8Array,
): Promise<Uint8Array> {
  return withKey(privateKey, (key) => call((core) => core.compositeSign(key, message, context), suiteOrHandleError))
}

/** Accepts only when both the ML-DSA-65 and the Ed25519 component verify. */
export async function compositeVerify(publicKey: Uint8Array, message: Uint8Array, context: Uint8Array, signature: Uint8Array): Promise<boolean> {
  return call((core) => core.compositeVerify(publicKey, message, context, signature))
}

