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
  receipt(): Uint8Array
  openDevice(packet: Uint8Array): Uint8Array
  open(envelopeJson: string, expectedJson: string, authorizedHashJson: string): SharedUnlockMasterKey
  free(): void
}
export interface SharedUnlockSourceKeys {
  readonly kemCiphertext: string
  sealDevice(receipt: Uint8Array, secret: Uint8Array): Uint8Array
  seal(transcript: Uint8Array, direction: string, masterKey: SharedUnlockMasterKey): Uint8Array
  free(): void
}

export const sharedUnlockKeys = {
  recipient: (): SharedUnlockRecipientKeys => core().SharedUnlockRecipientKeys.generate(),
  source: (recipientPublicKey: Uint8Array): SharedUnlockSourceKeys => core().SharedUnlockSourceKeys.encapsulate(recipientPublicKey),
}
