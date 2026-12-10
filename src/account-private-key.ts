import { call } from './core/wasm'
import { exportAndFree, keyHandleError, withKey, type KeyInput, type SecretKeyHandle } from './key-handle'

type WrappingKeyKind = 'master-key' | 'recovery-key'

/**
 * The account private key wrapper stored at registration, password change and recovery:
 * `nonce(24) || secretbox(privateKey(32))` under the Master Key or the Recovery Key. The wrapped
 * key is the Member private key (an X-Wing seed, or the X25519 key of a legacy account).
 */
export function sealAccountPrivateKey(privateKey: KeyInput, wrappingKey: KeyInput, wrappingKind: WrappingKeyKind = 'master-key'): Uint8Array {
  return withKey('member-private-key', privateKey, (key) => withKey(wrappingKind, wrappingKey, (wrapping) =>
    call((core) => core.sealAccountPrivateKey(key, wrapping), keyHandleError)))
}

/** The account private key as a Member private key handle; fails for any other wrapper. */
export function openAccountPrivateKeyHandle(sealed: Uint8Array, wrappingKey: KeyInput, wrappingKind: WrappingKeyKind = 'master-key'): SecretKeyHandle {
  return withKey(wrappingKind, wrappingKey, (wrapping) => call((core) => core.openAccountPrivateKey(sealed, wrapping), keyHandleError))
}

/** Transitional byte form of {@link openAccountPrivateKeyHandle} (the caller wipes it). */
export function openAccountPrivateKey(sealed: Uint8Array, wrappingKey: KeyInput, wrappingKind: WrappingKeyKind = 'master-key'): Uint8Array {
  return exportAndFree(openAccountPrivateKeyHandle(sealed, wrappingKey, wrappingKind))
}
