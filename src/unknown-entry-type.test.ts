import { describe, expect, it } from 'vitest'
import fixture from '../vectors/local/unknown-entry-type-v1/vectors.json'
import * as plaintext from './current-vault-plaintext'

const parse: Record<string, (bytes: Uint8Array) => unknown> = {
  memberIndex: plaintext.parseMemberIndex, agentDiscovery: plaintext.parseAgentDiscovery, memberSecret: plaintext.parseMemberSecret,
  grantPayload: plaintext.parseGrantPayload, grantPayloadV2: plaintext.parseGrantPayloadV2, grantPayloadV3: plaintext.parseGrantPayloadV3,
}
const encode: Record<string, (value: never) => Uint8Array> = {
  memberIndex: plaintext.encodeMemberIndex, agentDiscovery: plaintext.encodeAgentDiscovery, memberSecret: plaintext.encodeMemberSecret,
  grantPayload: plaintext.encodeGrantPayload, grantPayloadV2: plaintext.encodeGrantPayloadV2, grantPayloadV3: plaintext.encodeGrantPayloadV3,
}

describe('Entry types this package does not know', () => {
  it.each(fixture.cases)('$id', ({ kind, plaintext: text, expected }) => {
    const bytes = new TextEncoder().encode(text)
    if (expected) expect(parse[kind](bytes)).toEqual(expected)
    else expect(() => parse[kind](bytes)).toThrow()
    expect(() => encode[kind](JSON.parse(text) as never)).toThrow()
    if (expected) expect(() => encode[kind](expected as never)).toThrow()
  })
})
