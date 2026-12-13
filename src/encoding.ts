/**
 * Binary <-> base64 helpers for the zero-knowledge crypto layer.
 *
 * The backend contract exchanges all key material as base64 strings
 * (JSON serialises `byte[]` this way). The codecs run in the Rust core so
 * every client accepts exactly the same encodings.
 */
import { call } from './core/wasm'

export function toBase64(bytes: Uint8Array): string {
  return call((core) => core.toBase64(bytes))
}

/** Forgiving base64 (`atob` rules): ASCII whitespace and omitted padding are accepted. */
export function fromBase64(value: string): Uint8Array {
  return call((core) => core.fromBase64(value))
}

/** Canonical RFC 4648 base64url without padding, used by Vault protocol 2. */
export function toBase64Url(bytes: Uint8Array): string {
  return call((core) => core.toBase64Url(bytes))
}

/**
 * Decode only canonical, unpadded base64url. Legacy padded/base64 fails closed.
 * When supplied, `maximumBytes` is enforced from the encoded length before
 * decoding, and again against the decoded result.
 */
export function fromBase64Url(value: string, maximumBytes?: number): Uint8Array {
  if (maximumBytes !== undefined && (!Number.isSafeInteger(maximumBytes) || maximumBytes < 0)) {
    throw new TypeError('Base64url byte limit must be a non-negative safe integer')
  }
  return call((core) => core.fromBase64Url(value, maximumBytes))
}
