import { call } from '../../core/wasm'

/** X-Wing per draft-connolly-cfrg-xwing-kem-10 (ML-KEM-768 + X25519, SHA3-256 combiner). */
export const XWING_SEED_BYTES = 32
export const XWING_PUBLIC_KEY_BYTES = 1216
export const XWING_CIPHERTEXT_BYTES = 1120

export async function generateXWingSeed(): Promise<Uint8Array> {
  return call((core) => core.randomBytes(XWING_SEED_BYTES))
}

export function xwingPublicKey(seed: Uint8Array): Uint8Array {
  if (seed.length !== XWING_SEED_BYTES) throw new RangeError('Invalid X-Wing seed length')
  return call((core) => core.xwingPublicKey(seed))
}
