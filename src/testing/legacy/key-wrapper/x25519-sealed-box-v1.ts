import { testVectorsCall as call } from '../../test-core'
import type { KeyWrapperSuiteImplementation } from './suite'
import { keyWrapperError } from './xwing-v1'

/**
 * palladin-protocol `contracts/key-wrapper/v1/suites/palladin-x25519-sealed-box-v1.json`.
 * Frozen bytes shared with vault-v2, script-execution/v1 and agent-submission/v1.
 */
const SUITE_ID = 'palladin-x25519-sealed-box-v1'
const KEY_BYTES = 32
const PLAINTEXT_BYTES = 8 + KEY_BYTES + 32

export function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false
  let difference = 0
  for (let index = 0; index < left.length; index++) difference |= left[index] ^ right[index]
  return difference === 0
}

export const x25519SealedBoxV1: KeyWrapperSuiteImplementation = {
  privateKeyBytes: KEY_BYTES,
  packageBytes: PLAINTEXT_BYTES + 48,

  fingerprint(publicKey, keyKind, protocolVersion) {
    if (protocolVersion !== 2) throw new Error('u16 out of range')
    return call((core) => core.keyWrapperFingerprint(SUITE_ID, keyKind, publicKey), keyWrapperError)
  },

  async publicKeyFromPrivateKey(privateKey) {
    if (privateKey.length !== KEY_BYTES) throw new RangeError('Invalid private key length')
    return call((core) => core.scalarMultBase(privateKey))
  },

  async seal(wrappedKey, publicKey, contextHash) {
    return call((core) => core.keyWrapperSuiteSeal(SUITE_ID, wrappedKey, publicKey, contextHash), keyWrapperError)
  },

  async open(sealedPackage, publicKey, privateKey, contextHash) {
    return call((core) => core.keyWrapperSuiteOpen(SUITE_ID, sealedPackage, publicKey, privateKey, contextHash), keyWrapperError)
  },
}
