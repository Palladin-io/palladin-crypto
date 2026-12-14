/**
 * Repository tests only: protocol sessions over the fixed key material of the shared vectors.
 * Not part of `@palladin/crypto` or `@palladin/crypto-testing`.
 */
import { createInjectClientSessionFromKeys, type CreateInjectClientSessionOptions, type InjectClientSession } from '../inject-provider-channel'
import type { SharedUnlockRecipientKeys, SharedUnlockSourceKeys } from '../shared-unlock-keys'
import { testVectorsCall as call } from './test-core'
import { extensionConnectRecipientFromKeys, type ExtensionConnectRecipient } from '../extension-connect'

/** The inject client session over a fixed extension KEM seed and nonce. */
export async function createInjectClientSessionWithMaterial(
  options: CreateInjectClientSessionOptions,
  kemSeed: Uint8Array,
  extensionNonce: Uint8Array,
): Promise<InjectClientSession> {
  const keys = call((vectors) => vectors.InjectClientKeys.fromSeed(kemSeed))
  return createInjectClientSessionFromKeys(options, keys, new Uint8Array(extensionNonce))
}

export function sharedUnlockRecipientKeysFromSeed(seed: Uint8Array): SharedUnlockRecipientKeys {
  return call((vectors) => vectors.SharedUnlockRecipientKeys.fromSeed(seed))
}

export function sharedUnlockSourceKeysWithRandomness(recipientPublicKey: Uint8Array, randomness: Uint8Array): SharedUnlockSourceKeys {
  return call((vectors) => vectors.SharedUnlockSourceKeys.encapsulateWithRandomness(recipientPublicKey, randomness))
}

export function extensionConnectRecipientFromSeed(seed: Uint8Array, connectNonce: string): ExtensionConnectRecipient {
  return extensionConnectRecipientFromKeys(call((vectors) => vectors.ExtensionConnectRecipientKeys.fromSeed(seed, connectNonce)))
}
