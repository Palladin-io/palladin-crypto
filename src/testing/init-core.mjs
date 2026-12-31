import { readFile } from 'node:fs/promises'
import { init } from '../core/wasm'
import { WASM_BASE64 } from '../core/generated-test/wasm-bytes'
import { initMcpTunnel } from '../mcp-tunnel/index'

// Tests load the test-vectors core build (see vitest-core.mjs) from its embedded bytes, and the MCP tunnel module
// from the file the build wrote next to its glue.
await init(Uint8Array.from(atob(WASM_BASE64), (character) => character.charCodeAt(0)))
await initMcpTunnel(await readFile(new URL('../core/generated-mcp-tunnel/palladin_mcp_tunnel_wasm_bg.wasm', import.meta.url)))
