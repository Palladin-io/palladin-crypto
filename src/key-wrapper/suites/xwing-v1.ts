import { call } from '../../core/wasm'
import { KeyWrapperError, type KeyWrapperErrorCode } from '../registry'
import type { KeyWrapperSuiteImplementation } from './suite'
import { XWING_CIPHERTEXT_BYTES, XWING_SEED_BYTES, xwingPublicKey } from './xwing-kem'

/** palladin-protocol `contracts/key-wrapper/v1/suites/palladin-xwing-v1.json`. */
const SUITE_ID = 'palladin-xwing-v1'

export const keyWrapperError = (kind: string, detail: string): Error | undefined =>
  kind === 'KeyWrapperError' ? new KeyWrapperError(detail as KeyWrapperErrorCode) : undefined

/** Reproduces a shared vector package byte for byte; never used for production sealing. */
export function sealXWingPackageWithRandomness(
  wrappedKey: Uint8Array,
  publicKey: Uint8Array,
  contextHash: Uint8Array,
  encapsulationRandomness: Uint8Array,
): Uint8Array {
  if (encapsulationRandomness.length !== 64) throw new KeyWrapperError('recipient-mismatch')
  return call((core) => core.keyWrapperSuiteSeal(SUITE_ID, wrappedKey, publicKey, contextHash, encapsulationRandomness), keyWrapperError)
}

export const xwingV1: KeyWrapperSuiteImplementation = {
  privateKeyBytes: XWING_SEED_BYTES,
  packageBytes: XWING_CIPHERTEXT_BYTES + 48,

  fingerprint(publicKey, keyKind, protocolVersion) {
    if (protocolVersion !== 2) throw new Error('u16 out of range')
    return call((core) => core.keyWrapperFingerprint(SUITE_ID, keyKind, publicKey), keyWrapperError)
  },

  async publicKeyFromPrivateKey(privateKey) {
    return xwingPublicKey(privateKey)
  },

  async seal(wrappedKey, publicKey, contextHash) {
    return call((core) => core.keyWrapperSuiteSeal(SUITE_ID, wrappedKey, publicKey, contextHash, undefined), keyWrapperError)
  },

  async open(sealedPackage, publicKey, privateKey, contextHash) {
    return call((core) => core.keyWrapperSuiteOpen(SUITE_ID, sealedPackage, publicKey, privateKey, contextHash), keyWrapperError)
  },
}
