import { defineConfig } from 'tsup'

/**
 * Library build. The Rust core is bundled as embedded base64 WASM, so nothing
 * is fetched as remote code (a hard requirement for the MV3 browser
 * extension). Runtime dependencies stay external for the consumer to bundle.
 */
export default defineConfig({
  entry: ['src/index.ts'],
  format: ['esm', 'cjs'],
  dts: true,
  clean: true,
  sourcemap: true,
  target: 'es2022',
})
