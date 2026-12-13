import * as bindings from '../core/generated-test/palladin_crypto_wasm.js'
import { WASM_BASE64 } from '../core/generated-test/wasm-bytes'
import { rethrow } from '../core/wasm'

let initialized = false

function core(): typeof bindings {
  if (!initialized) {
    bindings.initSync({ module: Uint8Array.from(atob(WASM_BASE64), (character) => character.charCodeAt(0)) })
    initialized = true
  }
  return bindings
}

/** Runs `operation` on the `test-vectors` core build, embedded and initialized on first use. */
export function testVectorsCall<T>(operation: (vectors: typeof bindings) => T, custom?: (kind: string, detail: string) => Error | undefined): T {
  try {
    return operation(core())
  } catch (error) {
    return rethrow(error, custom)
  }
}
