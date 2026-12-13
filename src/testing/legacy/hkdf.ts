import { toCoreJson } from '../../core/json'
import type { KdfContextDescriptor } from '../../envelope'
import { testVectorsCall as call } from '../test-core'

/**
 * Derive a purpose-scoped subkey with HKDF-SHA-256.
 *
 * Salt and info are explicit bytes because their canonical encoding belongs to
 * the cross-client protocol. The temporary secret input copy is wiped in all paths.
 */
export async function deriveVaultSubkey(
  rootKey: Uint8Array,
  context: KdfContextDescriptor,
): Promise<Uint8Array> {
  return call((core) => core.deriveVaultSubkey(rootKey, toCoreJson(context)))
}
