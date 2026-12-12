import { init } from '../core/wasm'
import { WASM_BASE64 } from '../core/generated-test/wasm-bytes'

// Tests load the test-vectors core build (see vitest-core.mjs) from its embedded bytes.
await init(Uint8Array.from(atob(WASM_BASE64), (character) => character.charCodeAt(0)))
