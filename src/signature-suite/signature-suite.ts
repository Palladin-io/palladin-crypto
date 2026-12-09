import { call } from '../core/wasm'
import { exportAndFree, keyHandleError, withKey, type KeyInput, type SecretKeyHandle } from '../key-handle'
import type { SignatureSuiteId } from './registry'
import { signatureSuiteError } from './suites/ed25519-mldsa65-v1'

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

const suiteOrHandleError = (kind: string, detail: string): Error | undefined =>
  signatureSuiteError(kind, detail) ?? keyHandleError(kind, detail)

function json(value: unknown): string {
  return JSON.stringify(value) ?? 'null'
}

/** Suite fingerprint of a publication: the value a trust anchor pins. */
export function signingKeyFingerprint(publication: SigningKeyPublication): Uint8Array {
  return call((core) => core.signingKeyFingerprint(json(publication)), signatureSuiteError)
}

export interface SigningKeyPairHandle {
  signatureSuiteId: SignatureSuiteId
  publicKey: Uint8Array
  privateKey: SecretKeyHandle
}

export async function generateSigningKeyPairHandle(signatureSuiteId: SignatureSuiteId): Promise<SigningKeyPairHandle> {
  const pair = call((core) => core.generateSigningKeyPair(json(signatureSuiteId)), signatureSuiteError)
  try {
    return { signatureSuiteId, publicKey: pair.publicKey, privateKey: pair.takePrivateKey() }
  } finally {
    pair.free()
  }
}

/** Transitional byte form of {@link generateSigningKeyPairHandle}. */
export async function generateSigningKeyPair(signatureSuiteId: SignatureSuiteId): Promise<SigningKeyPair> {
  const { publicKey, privateKey } = await generateSigningKeyPairHandle(signatureSuiteId)
  return { signatureSuiteId, publicKey, privateKey: exportAndFree(privateKey) }
}

export async function deriveSigningPublicKey(signatureSuiteId: SignatureSuiteId, privateKey: KeyInput): Promise<Uint8Array> {
  return withKey('signing-private-key', privateKey, (key) =>
    call((core) => core.deriveSigningPublicKey(json(signatureSuiteId), key), suiteOrHandleError))
}

/**
 * Signs a transcript that begins with ASCII(`context`). Hybrid ML-DSA signing is
 * hedged with fresh randomness.
 */
export async function signWithSuite(
  signatureSuiteId: string,
  privateKey: KeyInput,
  context: string,
  message: Uint8Array,
): Promise<string> {
  return withKey('signing-private-key', privateKey, (key) =>
    call((core) => core.signWithSuite(json(signatureSuiteId), key, json(context), message), suiteOrHandleError))
}

/**
 * Verifies in the signature-suite v1 order. The algorithm comes from the
 * publication matched against the pinned anchor, never from the envelope.
 */
export async function verifyWithSuite(input: {
  pinned: PinnedSigningKey
  publication: SigningKeyPublication
  envelope: SignatureEnvelope
  context: string
  message: Uint8Array
}): Promise<void> {
  const { pinned, publication, envelope, context, message } = input
  const envelopeFields = { signatureSuiteId: envelope.signatureSuiteId, signature: envelope.signature }
  const pinnedFields = {
    signatureSuiteId: pinned.signatureSuiteId, keyKind: pinned.keyKind,
    keyVersion: pinned.keyVersion, fingerprint: pinned.fingerprint,
  }
  call((core) => core.verifyWithSuite(json(pinnedFields), json(publication), json(envelopeFields), json(context), message), signatureSuiteError)
}
