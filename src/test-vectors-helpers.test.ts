import { describe, expect, it } from 'vitest'
import { loadSodium } from './testing/libsodium'
import { aeadXChaChaSealWithNonce, x25519SeedKeyPair } from './test-vectors'
import { decodeHex, encodeHex } from './vault-v2-bytes'

describe('test-only vector helpers', () => {
  it('reproduces draft-irtf-cfrg-xchacha A.3.1', () => {
    const message = new TextEncoder().encode("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
    const sealed = aeadXChaChaSealWithNonce(
      message,
      decodeHex('50515253c0c1c2c3c4c5c6c7'),
      decodeHex('404142434445464748494a4b4c4d4e4f5051525354555657'),
      decodeHex('808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f'),
    )
    expect(encodeHex(sealed.subarray(sealed.length - 16))).toBe('c0875924c1c7987947deafd8780acf49')
    expect(encodeHex(sealed.subarray(0, 8))).toBe('bd6d179d3e83d43b')
  })

  it('matches libsodium crypto_box_seed_keypair', async () => {
    const sodium = await loadSodium()
    const seed = Uint8Array.from({ length: 32 }, (_, index) => index * 7)
    const expected = sodium.crypto_box_seed_keypair(seed)
    expect(x25519SeedKeyPair(seed)).toEqual({ publicKey: expected.publicKey, privateKey: expected.privateKey })
  })
})
