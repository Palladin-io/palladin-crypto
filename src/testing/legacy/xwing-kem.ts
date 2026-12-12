/** X-Wing encapsulation and decapsulation over raw bytes: test fixtures only. */
import { XWING_CIPHERTEXT_BYTES, XWING_PUBLIC_KEY_BYTES, XWING_SEED_BYTES } from '../../key-wrapper/suites/xwing-kem'
import { testVectorsCall as call } from '../test-core'

function split(encapsulated: Uint8Array): { kemCiphertext: Uint8Array, sharedSecret: Uint8Array } {
  try {
    return {
      kemCiphertext: encapsulated.slice(0, XWING_CIPHERTEXT_BYTES),
      sharedSecret: encapsulated.slice(XWING_CIPHERTEXT_BYTES),
    }
  } finally {
    encapsulated.fill(0)
  }
}

export async function xwingEncapsulate(publicKey: Uint8Array): Promise<{ kemCiphertext: Uint8Array, sharedSecret: Uint8Array }> {
  if (publicKey.length !== XWING_PUBLIC_KEY_BYTES) throw new RangeError('Invalid X-Wing public key length')
  return split(call((core) => core.xwingEncapsulate(publicKey)))
}

// Lengths are checked before the KEM runs so malformed input never reaches
// the decapsulation code path (cf. CVE-2026-28815).
export function xwingDecapsulate(kemCiphertext: Uint8Array, seed: Uint8Array): Uint8Array {
  if (kemCiphertext.length !== XWING_CIPHERTEXT_BYTES || seed.length !== XWING_SEED_BYTES) {
    throw new RangeError('Invalid X-Wing decapsulation input length')
  }
  return call((core) => core.xwingDecapsulate(kemCiphertext, seed))
}
