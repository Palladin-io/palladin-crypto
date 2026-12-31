/**
 * `@palladin/crypto/mcp-tunnel`: the client end of the blind MCP tunnel (contract §14). Only the
 * MCP connector loads it, never the panel. TLS 1.3 ends in this module (X25519MLKEM768, falling
 * back to X25519; Mozilla roots; the page clock), so the tunnel service forwards ciphertext only.
 *
 * The TLS client ships as `palladin_mcp_tunnel_wasm_bg.wasm` next to this bundle and is loaded
 * from `new URL(…, import.meta.url)` or from bytes passed to {@link initMcpTunnel}; never remote.
 */
import initModule, { McpTunnelExchange, mcpTunnelCheckHost } from '../core/generated-mcp-tunnel/palladin_mcp_tunnel_wasm.js'
import { McpTunnelError, mcpTunnelError, type McpTunnelErrorCode } from './error'

export { McpTunnelError, type McpTunnelErrorCode } from './error'

export type McpTunnelModuleSource = URL | string | Request | Response | BufferSource | WebAssembly.Module

let loading: Promise<void> | undefined

/** Loads the TLS module once; later calls return the same promise. */
export function initMcpTunnel(source?: McpTunnelModuleSource): Promise<void> {
  loading ??= initModule({ module_or_path: source ?? new URL('./palladin_mcp_tunnel_wasm_bg.wasm', import.meta.url) })
    .then(() => undefined)
    .catch((error: unknown) => {
      loading = undefined
      throw error
    })
  return loading
}

/** A ticket the panel issued for exactly this host, with the nonce of its host commitment. */
export interface McpTunnelTicket {
  ticket: string
  nonce: string
}

export interface McpTunnelFetchOptions {
  /** `wss://<tunnel>/v1`; `ws:` only on a loopback host for local development. */
  tunnelUrl: string
  /** Asks the panel (over the connector's `MessagePort`) for a ticket for `host`. */
  requestTicket(host: string, signal?: AbortSignal): Promise<McpTunnelTicket>
  /** The WebSocket implementation; tests substitute it. */
  WebSocket?: typeof WebSocket
}

export interface McpTunnelRequestInit {
  method?: 'GET' | 'POST' | 'DELETE'
  headers?: HeadersInit
  body?: string | Uint8Array
  signal?: AbortSignal
}

/**
 * Fetch-like: one request per tunnel connection, a standard `Response` whose body streams (SSE
 * works). Redirects are never followed; a 3xx comes back with a readable `Location`.
 */
export type McpTunnelFetch = (url: string, init?: McpTunnelRequestInit) => Promise<Response>

const SUBPROTOCOL = 'palladin-mcp-tunnel.v1'
const MAX_FRAME = 64 * 1024
const LOOPBACK = new Set(['localhost', '127.0.0.1', '[::1]'])
const NULL_BODY_STATUS = new Set([204, 205, 304])

const CLOSE_CODES: Record<number, McpTunnelErrorCode> = {
  4001: 'ticket-rejected',
  4003: 'host-rejected',
  4004: 'address-rejected',
  4008: 'limit-exceeded',
  4010: 'upstream-unreachable',
  4011: 'tunnel-unavailable',
  4012: 'timeout',
}

function moduleError(error: unknown): Error {
  if (error instanceof Error) {
    const separator = error.message.indexOf('|')
    const mapped = separator > 0 ? mcpTunnelError(error.message.slice(0, separator), error.message.slice(separator + 1)) : undefined
    if (mapped) return mapped
  }
  return new McpTunnelError('response-invalid')
}

function tunnelEndpoint(value: string): string {
  const url = new URL(value)
  const secure = url.protocol === 'wss:' || (url.protocol === 'ws:' && LOOPBACK.has(url.hostname))
  if (!secure || url.username || url.password || url.hash) throw new McpTunnelError('request-invalid')
  return url.href
}

function target(value: string): { host: string, path: string } {
  let url: URL
  try {
    url = new URL(value)
  } catch {
    throw new McpTunnelError('request-invalid')
  }
  if (url.protocol !== 'https:' || url.username || url.password) throw new McpTunnelError('request-invalid')
  if (url.port !== '') throw new McpTunnelError('host-rejected')
  try {
    mcpTunnelCheckHost(url.hostname)
  } catch (error) {
    throw moduleError(error)
  }
  return { host: url.hostname, path: `${url.pathname}${url.search}` }
}

function flatHeaders(headers: HeadersInit | undefined): string[] {
  const flat: string[] = []
  new Headers(headers).forEach((value, name) => flat.push(name, value))
  return flat
}

function responseHeaders(flat: string[]): Headers {
  const headers = new Headers()
  for (let index = 0; index + 1 < flat.length; index += 2) headers.append(flat[index], flat[index + 1])
  return headers
}

export function createMcpTunnelFetch(options: McpTunnelFetchOptions): McpTunnelFetch {
  const endpoint = tunnelEndpoint(options.tunnelUrl)
  const Socket = options.WebSocket ?? globalThis.WebSocket
  return async (url, init = {}) => {
    init.signal?.throwIfAborted()
    // The host check below is a module export, so the module loads first.
    await initMcpTunnel()
    const { host, path } = target(url)
    const body = typeof init.body === 'string' ? new TextEncoder().encode(init.body) : init.body ?? new Uint8Array()
    let exchange: McpTunnelExchange
    try {
      exchange = new McpTunnelExchange(host, init.method ?? 'GET', path, flatHeaders(init.headers), body)
    } catch (error) {
      throw moduleError(error)
    }
    let ticket: McpTunnelTicket
    try {
      ticket = await options.requestTicket(host, init.signal)
    } catch (error) {
      exchange.free()
      init.signal?.throwIfAborted()
      throw error instanceof McpTunnelError ? error : new McpTunnelError('ticket-rejected')
    }
    if (init.signal?.aborted) {
      exchange.free()
      init.signal.throwIfAborted()
    }
    return connect(Socket, endpoint, host, ticket, exchange, init.signal)
  }
}

function connect(
  Socket: typeof WebSocket,
  endpoint: string,
  host: string,
  ticket: McpTunnelTicket,
  exchange: McpTunnelExchange,
  signal: AbortSignal | undefined,
): Promise<Response> {
  return new Promise<Response>((resolve, reject) => {
    const socket = new Socket(endpoint, SUBPROTOCOL)
    socket.binaryType = 'arraybuffer'
    let ready = false
    let settled = false
    let finished = false
    let stream: ReadableStreamDefaultController<Uint8Array> | undefined

    const send = () => {
      const bytes = exchange.outgoing()
      for (let offset = 0; offset < bytes.length; offset += MAX_FRAME) socket.send(bytes.subarray(offset, offset + MAX_FRAME))
    }

    const end = (error?: unknown) => {
      if (finished) return
      finished = true
      signal?.removeEventListener('abort', abort)
      if (error === undefined) {
        exchange.close()
        try {
          send()
        } catch {
          // The response already ended; a lost close_notify changes nothing for the caller.
        }
        stream?.close()
      } else if (settled) {
        stream?.error(error)
      } else {
        reject(error)
      }
      settled = true
      exchange.free()
      if (socket.readyState === socket.CONNECTING || socket.readyState === socket.OPEN) socket.close(1000)
    }

    const abort = () => end(signal?.reason)
    signal?.addEventListener('abort', abort, { once: true })

    const deliver = () => {
      if (!settled && exchange.status !== 0) {
        const status = exchange.status
        const headers = responseHeaders(exchange.takeHeaders())
        const body = NULL_BODY_STATUS.has(status)
          ? null
          : new ReadableStream<Uint8Array>({ start: (controller) => { stream = controller }, cancel: () => {
            stream = undefined
            end(new McpTunnelError('response-invalid'))
          } })
        // Built before the promise counts as settled, so invalid metadata rejects the fetch instead of hanging it.
        const response = new Response(body, { status, headers })
        settled = true
        resolve(response)
      }
      const chunk = exchange.takeBody()
      if (chunk.length > 0) stream?.enqueue(chunk)
      if (exchange.done) end()
    }

    socket.onopen = () => socket.send(JSON.stringify({ ticket: ticket.ticket, host, nonce: ticket.nonce }))

    socket.onmessage = (event: MessageEvent) => {
      if (finished) return
      try {
        if (!ready) {
          if (typeof event.data !== 'string' || (JSON.parse(event.data) as { ok?: unknown }).ok !== true) {
            end(new McpTunnelError('tunnel-unavailable'))
            return
          }
          ready = true
          send()
          return
        }
        if (typeof event.data === 'string') {
          end(new McpTunnelError('tunnel-unavailable'))
          return
        }
        exchange.receive(new Uint8Array(event.data as ArrayBuffer))
        send()
        deliver()
      } catch (error) {
        end(error instanceof McpTunnelError ? error : moduleError(error))
      }
    }

    socket.onclose = (event: CloseEvent) => {
      if (finished) return
      const code = CLOSE_CODES[event.code]
      if (code) return end(new McpTunnelError(code))
      if (!ready) return end(new McpTunnelError('tunnel-unavailable'))
      try {
        exchange.transportClosed()
        deliver()
        end()
      } catch (error) {
        end(moduleError(error))
      }
    }
  })
}
