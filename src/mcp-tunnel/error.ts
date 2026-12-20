/** Error codes of the blind MCP tunnel client (contract §14.6). None carries request or response content. */
export type McpTunnelErrorCode =
  | 'tunnel-unavailable'
  | 'ticket-rejected'
  | 'host-rejected'
  | 'address-rejected'
  | 'limit-exceeded'
  | 'upstream-unreachable'
  | 'tls-handshake-failed'
  | 'tls-certificate-invalid'
  | 'request-invalid'
  | 'response-invalid'
  | 'response-too-large'
  | 'timeout'

export class McpTunnelError extends Error {
  readonly code: McpTunnelErrorCode

  constructor(code: McpTunnelErrorCode) {
    super(code)
    this.name = 'McpTunnelError'
    this.code = code
  }
}

export const mcpTunnelError = (kind: string, detail: string): Error | undefined =>
  kind === 'McpTunnelError' ? new McpTunnelError(detail as McpTunnelErrorCode) : undefined
