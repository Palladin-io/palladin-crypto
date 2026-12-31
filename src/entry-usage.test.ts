import { xchacha20poly1305 } from '@noble/ciphers/chacha.js'
import { hkdf } from '@noble/hashes/hkdf.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { describe, expect, it } from 'vitest'
import { fromBase64Url, toBase64Url } from './encoding'
import { openEntryUsage, sealEntryUsage } from './entry-usage'
import { importKey } from './testing/legacy/bytes'

const context = { accountId: '11111111-1111-4111-8111-111111111111', memberKeyVersion: 3 }
const keyBytes = () => new Uint8Array(32).fill(0x4a)
const key = () => importKey('member-private-key', keyBytes())
const document = new TextEncoder().encode('{"entries":[]}')

/** An independent implementation of docs/entry-usage.md. */
function reference() {
  const text = (value: string) => new TextEncoder().encode(value)
  const bound = (magic: string) => Uint8Array.from([...text(`${magic}palladin/entry-usage/v1\0${context.accountId}`), 0, 0, 0, 3])
  return { key: hkdf(sha256, keyBytes(), new Uint8Array(32), bound('PLDNEUK1'), 32), aad: bound('PLDNEUE1') }
}

describe('Entry usage document', () => {
  it('opens a document sealed by an independent implementation', () => {
    const { key: documentKey, aad } = reference()
    const nonce = new Uint8Array(24).fill(9)
    const padded = new Uint8Array(4_096)
    new DataView(padded.buffer).setUint32(0, document.length)
    padded.set(document, 4)
    const payload = toBase64Url(Uint8Array.from([...nonce, ...xchacha20poly1305(documentKey, nonce, aad).encrypt(padded)]))
    expect(openEntryUsage(payload, key(), context)).toEqual(document)
  })

  it('seals a padded document an independent implementation opens', () => {
    const payload = fromBase64Url(sealEntryUsage(document, key(), context))
    expect(payload).toHaveLength(4_096 + 40)
    const { key: documentKey, aad } = reference()
    const padded = xchacha20poly1305(documentKey, payload.subarray(0, 24), aad).decrypt(payload.subarray(24))
    expect(new DataView(padded.buffer, padded.byteOffset).getUint32(0)).toBe(document.length)
    expect(padded.slice(4, 4 + document.length)).toEqual(document)
  })

  it('refuses another account, key version, key or a corrupted payload', () => {
    const payload = sealEntryUsage(document, key(), context)
    expect(() => openEntryUsage(payload, key(), { ...context, accountId: '22222222-2222-4222-8222-222222222222' })).toThrow()
    expect(() => openEntryUsage(payload, key(), { ...context, memberKeyVersion: 4 })).toThrow()
    expect(() => openEntryUsage(payload, importKey('member-private-key', new Uint8Array(32).fill(1)), context)).toThrow()
    expect(() => openEntryUsage(`${payload.slice(0, 40)}${payload[40] === 'A' ? 'B' : 'A'}${payload.slice(41)}`, key(), context)).toThrow()
  })

  it('refuses another kind of key and an invalid key version', () => {
    expect(() => sealEntryUsage(document, importKey('master-key', keyBytes()), context)).toThrow('key-kind')
    for (const memberKeyVersion of [0, 1.5, -1, 2 ** 32]) {
      expect(() => sealEntryUsage(document, key(), { ...context, memberKeyVersion })).toThrow(RangeError)
    }
  })
})
