import { getCryptoProvider } from './provider/active-provider'

/** XSalsa20-Poly1305 `nonce(24) || ciphertext` under a raw key: test fixtures only. */
export async function encryptWithKey(plaintext: Uint8Array, key: Uint8Array): Promise<Uint8Array> {
  const provider = getCryptoProvider()
  await provider.ready()
  return provider.secretboxSeal(plaintext, key)
}

export async function decryptWithKey(combined: Uint8Array, key: Uint8Array): Promise<Uint8Array> {
  const provider = getCryptoProvider()
  await provider.ready()
  return provider.secretboxOpenEasy(combined.slice(24), combined.slice(0, 24), key)
}
