#!/usr/bin/env node
// Builds the embedded Rust core when it is missing or was built from other inputs (Rust sources,
// Cargo.lock, toolchain, wasm-bindgen or binaryen); `npm run build:wasm` always rebuilds. CI and
// releases build it from scratch before every check.
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { needsBuild } from './wasm-inputs.mjs'

if (needsBuild(fileURLToPath(new URL('..', import.meta.url)))) {
  execFileSync(process.execPath, [fileURLToPath(new URL('./build-wasm.mjs', import.meta.url))], { stdio: 'inherit' })
}
