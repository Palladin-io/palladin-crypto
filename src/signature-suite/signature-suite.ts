import { call } from '../core/wasm'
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

function json(value: unknown): string {
  return JSON.stringify(value) ?? 'null'
}

/** Suite fingerprint of a publication: the value a trust anchor pins. */
export function signingKeyFingerprint(publication: SigningKeyPublication): Uint8Array {
  return call((core) => core.signingKeyFingerprint(json(publication)), signatureSuiteError)
}

export async function generateSigningKeyPair(signatureSuiteId: SignatureSuiteId): Promise<SigningKeyPair> {
  const pair = call((core) => core.generateSigningKeyPair(json(signatureSuiteId)), signatureSuiteError)
  const publicKeyBytes = signatureSuiteId === 'palladin-ed25519-v1' ? 32 : 1984
  try {
    return { signatureSuiteId, publicKey: pair.slice(0, publicKeyBytes), privateKey: pair.slice(publicKeyBytes) }
  } finally {
    pair.fill(0)
  }
}

export async function deriveSigningPublicKey(signatureSuiteId: SignatureSuiteId, privateKey: Uint8Array): Promise<Uint8Array> {
  return call((core) => core.deriveSigningPublicKey(json(signatureSuiteId), privateKey), signatureSuiteError)
}

/**
 * Signs a transcript that begins with ASCII(`context`). Hybrid ML-DSA signing is
 * hedged with fresh randomness.
 */
export async function signWithSuite(
  signatureSuiteId: string,
  privateKey: Uint8Array,
  context: string,
  message: Uint8Array,
): Promise<string> {
  return call((core) => core.signWithSuite(json(signatureSuiteId), privateKey, json(context), message, undefined), signatureSuiteError)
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
