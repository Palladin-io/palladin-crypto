import { copyFileSync } from 'node:fs'
import { defineConfig } from 'tsup'

/**
 * Library build. The Rust core ships as dist/palladin_crypto_wasm_bg.wasm, loaded by `init()`
 * from `new URL(…, import.meta.url)`: a packaged asset, never remote code (MV3 extension CSP).
 * Runtime dependencies stay external for the consumer to bundle.
 */
export default defineConfig({
  entry: ['src/index.ts'],
  format: ['esm', 'cjs'],
  dts: true,
  clean: true,
  sourcemap: true,
  target: 'es2022',
  onSuccess: async () => {
    copyFileSync('src/core/generated/palladin_crypto_wasm_bg.wasm', 'dist/palladin_crypto_wasm_bg.wasm')
  },
})
