/**
 * Test-only access to the vector-reproducing core build (`--features test-vectors`), which
 * takes caller-supplied randomness. The published package never imports this module and its
 * embedded core has none of these exports.
 */
import * as bindings from './core/generated-test/palladin_crypto_wasm.js'
import { WASM_BASE64 } from './core/generated-test/wasm-bytes'
import { rethrow } from './core/wasm'
import { KeyWrapperError, type KeyWrapperErrorCode } from './key-wrapper/registry'
import { signatureSuiteError } from './signature-suite/suites/ed25519-mldsa65-v1'

// No import of the X-Wing suite modules: tests mock them and load this module from the mock.
const keyWrapperError = (kind: string, detail: string): Error | undefined =>
  kind === 'KeyWrapperError' ? new KeyWrapperError(detail as KeyWrapperErrorCode) : undefined

const XWING_PUBLIC_KEY_BYTES = 1216
const XWING_CIPHERTEXT_BYTES = 1120

let initialized = false

function core(): typeof bindings {
  if (!initialized) {
    bindings.initSync({ module: Uint8Array.from(atob(WASM_BASE64), (character) => character.charCodeAt(0)) })
    initialized = true
  }
  return bindings
}

function call<T>(operation: (vectors: typeof bindings) => T, custom?: (kind: string, detail: string) => Error | undefined): T {
  try {
    return operation(core())
  } catch (error) {
    return rethrow(error, custom)
  }
}

export function xwingEncapsulateWithRandomness(publicKey: Uint8Array, randomness: Uint8Array): { kemCiphertext: Uint8Array, sharedSecret: Uint8Array } {
  if (publicKey.length !== XWING_PUBLIC_KEY_BYTES) throw new RangeError('Invalid X-Wing public key length')
  if (randomness.length !== 64) throw new RangeError('Invalid X-Wing encapsulation randomness length')
  const encapsulated = call((vectors) => vectors.xwingEncapsulateWithRandomness(publicKey, randomness))
  try {
    return {
      kemCiphertext: encapsulated.slice(0, XWING_CIPHERTEXT_BYTES),
      sharedSecret: encapsulated.slice(XWING_CIPHERTEXT_BYTES),
    }
  } finally {
    encapsulated.fill(0)
  }
}

export function sealXWingPackageWithRandomness(
  wrappedKey: Uint8Array,
  publicKey: Uint8Array,
  contextHash: Uint8Array,
  encapsulationRandomness: Uint8Array,
): Uint8Array {
  if (encapsulationRandomness.length !== 64) throw new KeyWrapperError('recipient-mismatch')
  return call((vectors) => vectors.keyWrapperSuiteSealWithRandomness('palladin-xwing-v1', wrappedKey, publicKey, contextHash, encapsulationRandomness), keyWrapperError)
}

/** 32 zero bytes is the FIPS 204 deterministic variant. */
export async function compositeSignWithRandomness(
  privateKey: Uint8Array,
  message: Uint8Array,
  context: Uint8Array,
  mldsaRandomness: Uint8Array,
): Promise<Uint8Array> {
  return call((vectors) => vectors.compositeSignWithRandomness(privateKey, message, context, mldsaRandomness), signatureSuiteError)
}

/** The shared unlock MK envelope `nonce || ciphertext` under an explicit nonce. */
export function sharedUnlockSealWithNonce(
  sharedSecret: Uint8Array,
  transcript: Uint8Array,
  direction: string,
  masterKey: Uint8Array,
  nonce: Uint8Array,
): Uint8Array {
  return call((vectors) => vectors.sharedUnlockSealWithNonce(sharedSecret, transcript, direction, masterKey, nonce))
}

/** `[isNfc, nfc]` of each string, computed by the core's ICU4X normalizer. */
export function nfcNormalizeAll(strings: string[]): Array<[boolean, string]> {
  return JSON.parse(call((vectors) => vectors.nfcNormalizeAll(JSON.stringify(strings)))) as Array<[boolean, string]>
}

/** XChaCha20-Poly1305 IETF `ciphertext || tag` of `message` under `aad` and an explicit nonce. */
export function aeadXChaChaSealWithNonce(message: Uint8Array, aad: Uint8Array, nonce: Uint8Array, key: Uint8Array): Uint8Array {
  return call((vectors) => vectors.vaultXchachaSealWithNonce(key, message, aad, nonce)).slice(24)
}

/** libsodium `crypto_box_seed_keypair`: the X25519 private key is `SHA-512(seed)[0..32]`. */
export function x25519SeedKeyPair(seed: Uint8Array): { publicKey: Uint8Array, privateKey: Uint8Array } {
  const pair = call((vectors) => vectors.x25519SeedKeyPair(seed))
  return { privateKey: pair.slice(0, 32), publicKey: pair.slice(32) }
}
