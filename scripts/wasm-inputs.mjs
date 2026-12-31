// Fingerprint of everything the embedded Rust core is built from. build-wasm.mjs stores it next
// to the generated core and ensure-wasm.mjs rebuilds when it differs, so a checkout switch or a
// toolchain change never leaves stale glue or wasm behind.
import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync, readdirSync } from 'node:fs'
import { join, relative } from 'node:path'

const CRATES = ['palladin-crypto', 'palladin-crypto-primitives', 'palladin-crypto-wasm', 'palladin-mcp-tunnel', 'palladin-mcp-tunnel-wasm', 'palladin-mldsa']
const FILES = ['rust/Cargo.toml', 'rust/Cargo.lock', 'rust/rust-toolchain.toml', 'scripts/build-wasm.mjs', 'scripts/wasm-inputs.mjs']
export const STAMP = 'src/core/generated/inputs.sha256'
const OUTPUTS = [
  'src/core/generated/palladin_crypto_wasm_bg.wasm', 'src/core/generated/palladin_crypto_wasm.js', 'src/core/generated-test/wasm-bytes.ts',
  'src/core/generated-mcp-tunnel/palladin_mcp_tunnel_wasm_bg.wasm', 'src/core/generated-mcp-tunnel/palladin_mcp_tunnel_wasm.js',
]

function walk(dir) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    if (entry.name === 'target') return []
    const path = join(dir, entry.name)
    return entry.isDirectory() ? walk(path) : [path]
  })
}

function version(command) {
  try {
    return execFileSync(command, ['--version'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim()
  } catch {
    return `${command}: missing`
  }
}

export function toolVersions() {
  return [version('wasm-bindgen'), version(process.env.WASM_OPT ?? 'wasm-opt')]
}

export function inputsFingerprint(root, tools = toolVersions()) {
  const files = [...FILES.map((file) => join(root, file)), ...CRATES.flatMap((crate) => walk(join(root, 'rust/crates', crate)))]
    .filter((file) => existsSync(file))
    .map((file) => relative(root, file).split('\\').join('/'))
    .sort()
  const hash = createHash('sha256')
  for (const tool of tools) hash.update(`tool\0${tool}\0`)
  for (const file of files) hash.update(`file\0${file}\0`).update(readFileSync(join(root, file))).update('\0')
  return hash.digest('hex')
}

export function needsBuild(root, tools = toolVersions()) {
  if (OUTPUTS.some((file) => !existsSync(join(root, file)))) return true
  const stamp = join(root, STAMP)
  return !existsSync(stamp) || readFileSync(stamp, 'utf8').trim() !== inputsFingerprint(root, tools)
}
