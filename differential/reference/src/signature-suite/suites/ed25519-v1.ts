import { fingerprint32ByteKey } from '../../signing-key-fingerprint'
import { loadSodium } from '../../sodium-loader'
import type { SignatureSuiteImplementation } from './suite'

export async function ed25519PublicKey(seed: Uint8Array): Promise<Uint8Array> {
  const sodium = await loadSodium()
  const { publicKey, privateKey } = sodium.crypto_sign_seed_keypair(seed)
  sodium.memzero(privateKey)
  return publicKey
}

export async function ed25519Sign(seed: Uint8Array, message: Uint8Array): Promise<Uint8Array> {
  const sodium = await loadSodium()
  const { privateKey } = sodium.crypto_sign_seed_keypair(seed)
  try {
    return sodium.crypto_sign_detached(message, privateKey)
  } finally {
    sodium.memzero(privateKey)
  }
}

export async function ed25519Verify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): Promise<boolean> {
  const sodium = await loadSodium()
  return sodium.crypto_sign_verify_detached(signature, message, publicKey)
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
