import { SecretKeyHandle } from './core/generated/palladin_crypto_wasm.js'
import { call, rethrow } from './core/wasm'

/**
 * A key held only inside the Rust core (decisions 19, 27 and 34). `free()` zeroes it at once;
 * an unreachable handle is also zeroed by a FinalizationRegistry. Only a Master Key can leave
 * as bytes, through `exportForDeviceEnvelope`, for a native biometric envelope.
 */
export { SecretKeyHandle }

export type SecretKeyKind =
  | 'master-key' | 'recovery-key' | 'vault-key' | 'vault-discovery-key' | 'entry-key'
  | 'member-private-key' | 'signing-private-key'
  | 'vault-agent-message-private-key' | 'reason-key'
  | 'mcp-state-key' | 'mcp-catalog-key' | 'mcp-policy-key'

export class KeyHandleError extends Error {
  readonly code: 'key-kind' | 'key-length'

  constructor(code: 'key-kind' | 'key-length') {
    super(code)
    this.name = 'KeyHandleError'
    this.code = code
  }
}

export const keyHandleError = (kind: string, detail: string): Error | undefined =>
  kind === 'KeyHandleError' ? new KeyHandleError(detail as 'key-kind' | 'key-length') : undefined

/** Runs `operation` with `key`, which must be a core handle; its kind is checked by the core. */
export function withKey<T>(key: unknown, operation: (handle: SecretKeyHandle) => T): T {
  if (!(key instanceof SecretKeyHandle)) throw new KeyHandleError('key-kind')
  return operation(key)
}

/**
 * The Master Key bytes for a native biometric device envelope (decision 27); the only byte
 * export that stays after the consumer migration. Any other key kind is refused.
 */
export function exportMasterKeyForDeviceEnvelope(handle: SecretKeyHandle): Uint8Array {
  try {
    return handle.exportForDeviceEnvelope()
  } catch (error) {
    return rethrow(error, keyHandleError)
  }
}

/** A Master Key handle from bytes opened by the native device envelope; `bytes` is zeroed. */
export function importMasterKeyFromDeviceEnvelope(bytes: Uint8Array): SecretKeyHandle {
  try {
    return call((core) => core.SecretKeyHandle.importFromDeviceEnvelope(bytes), keyHandleError)
  } finally {
    bytes.fill(0)
  }
}
