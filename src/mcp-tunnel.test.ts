import { describe, expect, it, vi } from 'vitest'
import vectors from '../vectors/local/mcp-tunnel-v1/host-commitment.json'
import { McpTunnelError, createMcpTunnelFetch, type McpTunnelFetchOptions } from './mcp-tunnel/index'
import { mcpTunnelHostCommitment } from './mcp'
import { mcpTunnelHostCommitmentWithNonce } from './test-vectors'

class FakeSocket {
  static readonly CONNECTING = 0
  static readonly OPEN = 1
  static instances: FakeSocket[] = []
  readonly CONNECTING = 0
  readonly OPEN = 1
  readyState = 0
  binaryType = 'blob'
  sent: (string | Uint8Array)[] = []
  closedWith: number | undefined
  onopen: (() => void) | undefined
  onmessage: ((event: { data: unknown }) => void) | undefined
  onclose: ((event: { code: number }) => void) | undefined

  constructor(readonly url: string, readonly protocol: string) {
    FakeSocket.instances.push(this)
  }

  send(data: string | Uint8Array) {
    this.sent.push(typeof data === 'string' ? data : Uint8Array.from(data))
  }

  close(code: number) {
    this.closedWith = code
    this.readyState = 3
  }

  open() {
    this.readyState = 1
    this.onopen?.()
  }

  serverClose(code: number) {
    this.readyState = 3
    this.onclose?.({ code })
  }
}

const TICKET = { ticket: 'header.payload.signature', nonce: 'n'.repeat(43) }

function tunnelFetch(overrides: Partial<McpTunnelFetchOptions> = {}) {
  const requestTicket = vi.fn(async () => TICKET)
  const fetch = createMcpTunnelFetch({ tunnelUrl: 'wss://tunnel.example/v1', requestTicket, WebSocket: FakeSocket as unknown as typeof WebSocket, ...overrides })
  return { fetch, requestTicket }
}

async function openedSocket(): Promise<FakeSocket> {
  await vi.waitFor(() => expect(FakeSocket.instances.length).toBeGreaterThan(0))
  const socket = FakeSocket.instances.at(-1)!
  socket.open()
  return socket
}

async function failure(promise: Promise<unknown>): Promise<string | undefined> {
  const error = await promise.catch((caught: unknown) => caught)
  return error instanceof McpTunnelError ? error.code : String(error)
}

describe('MCP tunnel host commitment', () => {
  it('reproduces the shared vectors and rejects local and malformed hosts', () => {
    for (const vector of vectors.valid) expect(mcpTunnelHostCommitmentWithNonce(vector.host, vector.nonce)).toBe(vector.hostCommitment)
    for (const host of vectors.rejectedHosts) expect(() => mcpTunnelHostCommitment(host)).toThrow(McpTunnelError)
  })

  it('draws a fresh nonce for every commitment', () => {
    const first = mcpTunnelHostCommitment('mcp.posthog.com')
    const second = mcpTunnelHostCommitment('mcp.posthog.com')
    expect(first.hostCommitment).toHaveLength(43)
    expect(first.nonce).toHaveLength(43)
    expect(first.nonce).not.toBe(second.nonce)
    expect(mcpTunnelHostCommitmentWithNonce('mcp.posthog.com', first.nonce)).toBe(first.hostCommitment)
  })
})

describe('createMcpTunnelFetch', () => {
  it('rejects a non-secure tunnel endpoint', () => {
    expect(() => tunnelFetch({ tunnelUrl: 'ws://tunnel.example/v1' })).toThrow(McpTunnelError)
    expect(() => tunnelFetch({ tunnelUrl: 'ws://127.0.0.1:8787/v1' })).not.toThrow()
  })

  it('rejects targets the tunnel would refuse before asking for a ticket', async () => {
    const { fetch, requestTicket } = tunnelFetch()
    expect(await failure(fetch('http://mcp.posthog.com/mcp'))).toBe('request-invalid')
    expect(await failure(fetch('https://user:pass@mcp.posthog.com/mcp'))).toBe('request-invalid')
    expect(await failure(fetch('https://mcp.posthog.com:8443/mcp'))).toBe('host-rejected')
    expect(await failure(fetch('https://127.0.0.1/mcp'))).toBe('host-rejected')
    expect(await failure(fetch('https://[::1]/mcp'))).toBe('host-rejected')
    expect(await failure(fetch('https://printer.local/mcp'))).toBe('host-rejected')
    expect(await failure(fetch('https://mcp.posthog.com/mcp', { headers: { Host: 'evil.example' } }))).toBe('request-invalid')
    expect(requestTicket).not.toHaveBeenCalled()
  })

  it('asks for a ticket for the exact host and opens the tunnel with it', async () => {
    FakeSocket.instances = []
    const { fetch, requestTicket } = tunnelFetch()
    const pending = fetch('https://MCP.PostHog.com/mcp?x=1', { method: 'POST', body: '{}', headers: { 'Content-Type': 'application/json' } })
    const socket = await openedSocket()
    expect(requestTicket).toHaveBeenCalledWith('mcp.posthog.com', undefined)
    expect(socket.url).toBe('wss://tunnel.example/v1')
    expect(socket.protocol).toBe('palladin-mcp-tunnel.v1')
    expect(JSON.parse(socket.sent[0] as string)).toEqual({ ticket: TICKET.ticket, host: 'mcp.posthog.com', nonce: TICKET.nonce })
    expect(socket.sent).toHaveLength(1)

    socket.onmessage?.({ data: JSON.stringify({ ok: true }) })
    const hello = socket.sent[1] as Uint8Array
    expect(hello[0]).toBe(0x16)
    expect(hello[5]).toBe(0x01)
    expect(new TextDecoder().decode(hello)).toContain('mcp.posthog.com')
    expect(new TextDecoder().decode(hello)).not.toContain('/mcp?x=1')

    socket.serverClose(4010)
    expect(await failure(pending)).toBe('upstream-unreachable')
  })

  it('maps tunnel close codes to errors', async () => {
    const expected: [number, string][] = [
      [4001, 'ticket-rejected'], [4003, 'host-rejected'], [4004, 'address-rejected'], [4008, 'limit-exceeded'],
      [4010, 'upstream-unreachable'], [4011, 'tunnel-unavailable'], [4012, 'timeout'], [1006, 'tunnel-unavailable'],
    ]
    for (const [code, error] of expected) {
      FakeSocket.instances = []
      const { fetch } = tunnelFetch()
      const pending = fetch('https://mcp.posthog.com/mcp')
      const socket = await openedSocket()
      socket.serverClose(code)
      expect(await failure(pending), String(code)).toBe(error)
    }
  })

  it('fails the handshake on bytes that are not TLS and on a close mid-handshake', async () => {
    for (const reply of [Uint8Array.from([0x48, 0x54, 0x54, 0x50, 0x2f, 0x31]).buffer, undefined]) {
      FakeSocket.instances = []
      const { fetch } = tunnelFetch()
      const pending = fetch('https://mcp.posthog.com/mcp')
      const socket = await openedSocket()
      socket.onmessage?.({ data: JSON.stringify({ ok: true }) })
      if (reply) socket.onmessage?.({ data: reply })
      else socket.serverClose(1000)
      expect(await failure(pending)).toBe('tls-handshake-failed')
      expect(socket.readyState).toBe(3)
    }
  })

  it('reports a refused ticket and honours abort', async () => {
    const refused = tunnelFetch({ requestTicket: async () => { throw new Error('not in the approved set') } })
    expect(await failure(refused.fetch('https://mcp.posthog.com/mcp'))).toBe('ticket-rejected')

    FakeSocket.instances = []
    const controller = new AbortController()
    const { fetch } = tunnelFetch()
    const pending = fetch('https://mcp.posthog.com/mcp', { signal: controller.signal })
    const socket = await openedSocket()
    controller.abort(new Error('stopped'))
    expect(await failure(pending)).toBe('Error: stopped')
    expect(socket.closedWith).toBe(1000)
  })

  it('does not open the tunnel when the request was aborted while the ticket was pending', async () => {
    FakeSocket.instances = []
    const controller = new AbortController()
    let grant: (ticket: typeof TICKET) => void = () => undefined
    const { fetch } = tunnelFetch({ requestTicket: () => new Promise(resolve => { grant = resolve }) })
    const pending = fetch('https://mcp.posthog.com/mcp', { signal: controller.signal })
    await vi.waitFor(() => expect(grant).not.toBe(undefined))
    controller.abort(new Error('stopped'))
    grant(TICKET)
    expect(await failure(pending)).toBe('Error: stopped')
    expect(FakeSocket.instances).toHaveLength(0)
  })
})
