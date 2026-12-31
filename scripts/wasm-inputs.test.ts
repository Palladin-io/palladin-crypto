import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
// @ts-expect-error -- plain ESM build script without declarations
import { STAMP, inputsFingerprint, needsBuild } from './wasm-inputs.mjs'

const TOOLS = ['wasm-bindgen 0.2.200', 'wasm-opt version 133 (version_133)']
let root: string

function write(path: string, content: string) {
  mkdirSync(dirname(join(root, path)), { recursive: true })
  writeFileSync(join(root, path), content)
}

function buildOutputs(tools = TOOLS) {
  write('src/core/generated/palladin_crypto_wasm_bg.wasm', 'wasm')
  write('src/core/generated/palladin_crypto_wasm.js', 'glue')
  write('src/core/generated-test/wasm-bytes.ts', 'bytes')
  write('src/core/generated-mcp-tunnel/palladin_mcp_tunnel_wasm_bg.wasm', 'tunnel wasm')
  write('src/core/generated-mcp-tunnel/palladin_mcp_tunnel_wasm.js', 'tunnel glue')
  write(STAMP, `${inputsFingerprint(root, tools)}\n`)
}

describe('embedded core freshness', () => {
  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), 'wasm-inputs-'))
    write('rust/Cargo.lock', 'lock v1')
    write('rust/crates/palladin-crypto/src/lib.rs', 'pub fn a() {}')
    write('rust/crates/palladin-crypto-wasm/src/lib.rs', 'pub fn b() {}')
    write('rust/crates/palladin-crypto-primitives/src/lib.rs', '')
    write('rust/crates/palladin-mldsa/src/lib.rs', '')
    write('rust/crates/palladin-mcp-tunnel/src/lib.rs', '')
    write('rust/crates/palladin-mcp-tunnel-wasm/src/lib.rs', '')
  })
  afterEach(() => rmSync(root, { recursive: true, force: true }))

  it('keeps a core built from the current inputs', () => {
    buildOutputs()
    expect(needsBuild(root, TOOLS)).toBe(false)
  })

  it('rebuilds a stale core after a Rust source changes', () => {
    buildOutputs()
    write('rust/crates/palladin-crypto/src/lib.rs', 'pub fn a() { changed() }')
    expect(needsBuild(root, TOOLS)).toBe(true)
  })

  it('rebuilds after a new Rust source file, a Cargo.lock change or a toolchain change', () => {
    buildOutputs()
    write('rust/crates/palladin-mldsa/src/new.rs', '')
    expect(needsBuild(root, TOOLS)).toBe(true)
    buildOutputs()
    write('rust/Cargo.lock', 'lock v2')
    expect(needsBuild(root, TOOLS)).toBe(true)
    buildOutputs()
    expect(needsBuild(root, ['wasm-bindgen 0.2.201', TOOLS[1]])).toBe(true)
    expect(needsBuild(root, [TOOLS[0], 'wasm-opt version 134 (version_134)'])).toBe(true)
  })

  it('ignores build artifacts under target/', () => {
    buildOutputs()
    write('rust/crates/palladin-crypto-wasm/target/debug/out.rlib', 'artifact')
    expect(needsBuild(root, TOOLS)).toBe(false)
  })

  it('rebuilds when the stamp or an output is missing', () => {
    buildOutputs()
    rmSync(join(root, STAMP))
    expect(needsBuild(root, TOOLS)).toBe(true)
    buildOutputs()
    rmSync(join(root, 'src/core/generated-test/wasm-bytes.ts'))
    expect(needsBuild(root, TOOLS)).toBe(true)
  })
})
