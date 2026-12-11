import { core } from './core/wasm'

/**
 * The core's one-time shared unlock secrets: the recipient's X-Wing seed and the source's KEM
 * shared secret never leave these objects. Each secret is consumed by its one operation, and
 * `free()` zeroes it.
 */
export interface SharedUnlockMasterKey {
  readonly kind: string
  free(): void
}
export interface SharedUnlockRecipientKeys {
  readonly publicKey: string
  open(envelopeJson: string, expectedJson: string, authorizedHashJson: string): SharedUnlockMasterKey
  free(): void
}
export interface SharedUnlockSourceKeys {
  readonly kemCiphertext: string
  seal(transcript: Uint8Array, direction: string, masterKey: SharedUnlockMasterKey): Uint8Array
  free(): void
}

export const sharedUnlockKeys = {
  recipient: (): SharedUnlockRecipientKeys => core().SharedUnlockRecipientKeys.generate(),
  source: (recipientPublicKey: Uint8Array): SharedUnlockSourceKeys => core().SharedUnlockSourceKeys.encapsulate(recipientPublicKey),
  /** A Master Key in the same core as the keys that seal it. */
  importMasterKey: (bytes: Uint8Array): SharedUnlockMasterKey => core().SecretKeyHandle.importBytes('master-key', bytes),
}
