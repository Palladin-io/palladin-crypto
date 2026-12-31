import { copyFileSync } from 'node:fs'
import { defineConfig } from 'tsup'

/**
 * Library build. The Rust core ships as dist/palladin_crypto_wasm_bg.wasm, loaded by `init()`
 * from `new URL(…, import.meta.url)`: a packaged asset, never remote code (MV3 extension CSP).
 * Runtime dependencies stay external for the consumer to bundle.
 */
export default defineConfig({
  // `mcp-tunnel` is a separate entry with its own wasm module, loaded only by the MCP connector.
  entry: { index: 'src/index.ts', 'mcp-tunnel': 'src/mcp-tunnel/index.ts' },
  format: ['esm', 'cjs'],
  dts: true,
  clean: true,
  sourcemap: true,
  target: 'es2022',
  onSuccess: async () => {
    copyFileSync('src/core/generated/palladin_crypto_wasm_bg.wasm', 'dist/palladin_crypto_wasm_bg.wasm')
    copyFileSync('src/core/generated-mcp-tunnel/palladin_mcp_tunnel_wasm_bg.wasm', 'dist/palladin_mcp_tunnel_wasm_bg.wasm')
  },
})
