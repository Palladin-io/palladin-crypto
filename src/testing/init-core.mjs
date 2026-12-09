import { readFileSync } from 'node:fs'
import { init } from '../core/wasm'

// Node has no bundler to resolve the module URL: tests load the built module from disk.
await init(readFileSync(new URL('../core/generated/palladin_crypto_wasm_bg.wasm', import.meta.url)))
