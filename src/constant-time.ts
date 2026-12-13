import { call } from './core/wasm'

/** Constant-time comparison of two byte strings (lengths are public). Replaces `sodium.memcmp`. */
export function constantTimeEqual(left: Uint8Array, right: Uint8Array): boolean {
  return call((core) => core.constantTimeEqual(left, right))
}
