import { call } from './core/wasm'

/**
 * The WHATWG URL host (lower case, IDNA, canonical IP) of an http(s) credential URL or bare host;
 * `https://` is assumed when there is no scheme, and any other scheme has no host. Host matching for autofill, discovery and
 * `urlDomain` compares this value, never the stored text.
 */
export function credentialHost(urlOrHost: string): string | null {
  return call((core) => core.credentialHost(urlOrHost)) ?? null
}

export function isSameCredentialHost(left: string, right: string): boolean {
  const host = credentialHost(left)
  return host !== null && host === credentialHost(right)
}
