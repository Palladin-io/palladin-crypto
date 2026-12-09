#!/usr/bin/env node
// Builds the embedded Rust core once when it is missing (fresh clone); `npm run build:wasm`
// always rebuilds. CI and releases build it explicitly before every check.
import { existsSync } from 'node:fs'
import { execFileSync } from 'node:child_process'

if (!existsSync(new URL('../src/core/generated/palladin_crypto_wasm_bg.wasm', import.meta.url))
  || !existsSync(new URL('../src/core/generated-test/wasm-bytes.ts', import.meta.url))) {
  execFileSync(process.execPath, [new URL('./build-wasm.mjs', import.meta.url).pathname], { stdio: 'inherit' })
}
