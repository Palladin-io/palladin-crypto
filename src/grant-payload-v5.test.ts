import { describe, expect, it } from 'vitest'
import { encodeGrantPayloadV5, parseGrantPayloadV3, parseGrantPayloadV5 } from './current-vault-plaintext'
import fixture from '../vectors/protocol/grant-payload/v5/vectors.json'

describe('GrantPayload v5 (Hermes and Playwright)', () => {
  it('round-trips every public vector and keeps the v5 schema apart from v3', () => {
    expect(fixture.vectors.map(({ approvedMethods }) => approvedMethods)).toEqual([17, 21, 48, 16, 17, 36])
    for (const vector of fixture.vectors) {
      const bytes = new TextEncoder().encode(vector.plaintextCanonical)
      expect(parseGrantPayloadV5(bytes)).toEqual(vector.plaintext)
      expect(encodeGrantPayloadV5(parseGrantPayloadV5(bytes))).toEqual(bytes)
      expect(() => parseGrantPayloadV3(bytes)).toThrow()
    }
  })

  it('carries a passkey in the v4 shape and refuses every invalid passkey payload', () => {
    for (const vector of fixture.passkeyVectors) {
      const bytes = new TextEncoder().encode(vector.plaintextCanonical)
      expect(parseGrantPayloadV5(bytes)).toEqual(vector.plaintext)
      expect(encodeGrantPayloadV5(parseGrantPayloadV5(bytes))).toEqual(bytes)
    }
    const plaintextOnly = fixture.invalidPasskeyPayloads.filter(({ approvedMethods, deliveryPolicy }) => approvedMethods === 4 && deliveryPolicy === 2)
    expect(plaintextOnly.length).toBeGreaterThan(10)
    for (const invalid of plaintextOnly) {
      expect(() => encodeGrantPayloadV5(invalid.plaintext as never), invalid.id).toThrow()
    }
  })
})
