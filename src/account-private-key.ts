import { call } from './core/wasm'

/**
 * The account private key wrapper stored at registration, password change and recovery:
 * `nonce(24) || secretbox(privateKey(32))` under the Master Key or the Recovery Key.
 */
export function sealAccountPrivateKey(privateKey: Uint8Array, wrappingKey: Uint8Array): Uint8Array {
  return call((core) => core.sealAccountPrivateKey(privateKey, wrappingKey))
}

/** The 32-byte account private key (the caller wipes it); fails for any other wrapper. */
export function openAccountPrivateKey(sealed: Uint8Array, wrappingKey: Uint8Array): Uint8Array {
  return call((core) => core.openAccountPrivateKey(sealed, wrappingKey))
}
