import { call } from './core/wasm'

/**
 * The WHATWG URL host (lower case, IDNA, canonical IP) of a credential URL or bare host;
 * `https://` is assumed when there is no scheme. Host matching for autofill, discovery and
 * `urlDomain` compares this value, never the stored text.
 */
export function credentialHost(urlOrHost: string): string | null {
  return call((core) => core.credentialHost(urlOrHost)) ?? null
}

export function isSameCredentialHost(left: string, right: string): boolean {
  const host = credentialHost(left)
  return host !== null && host === credentialHost(right)
}
