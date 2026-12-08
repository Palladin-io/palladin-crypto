import { call } from '../../core/wasm'
import { fingerprint32ByteKey } from '../../signing-key-fingerprint'
import type { SignatureSuiteImplementation } from './suite'

export async function ed25519PublicKey(seed: Uint8Array): Promise<Uint8Array> {
  return call((core) => core.ed25519PublicKey(seed))
}

export async function ed25519Sign(seed: Uint8Array, message: Uint8Array): Promise<Uint8Array> {
  return call((core) => core.ed25519Sign(seed, message))
}

/** Strict RFC 8032 verification (canonical S, no small-order A or R). */
export async function ed25519Verify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): Promise<boolean> {
  return call((core) => core.ed25519Verify(publicKey, message, signature))
}

/** palladin-protocol `contracts/signature-suite/v1/suites/palladin-ed25519-v1.json`. */
export const ed25519V1: SignatureSuiteImplementation = {
  publicKeyBytes: 32,
  privateKeyBytes: 32,
  signatureBytes: 64,
  fingerprint: (publicKey, keyKind, protocolVersion) => fingerprint32ByteKey(publicKey, keyKind, protocolVersion),
  publicKeyFromPrivateKey: ed25519PublicKey,
  sign: (privateKey, _context, message) => ed25519Sign(privateKey, message),
  verify: (publicKey, _context, message, signature) => ed25519Verify(publicKey, message, signature),
}
