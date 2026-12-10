import { describe, expect, it } from 'vitest'
import fixtures from '../vectors/protocol/script-execution/v1/fixtures.json'
import {
  encodeScriptReferencePayload,
  parseGrantPayload,
  parseScriptReferencePayload,
  projectScriptReferencePayload,
  type MemberSecretV1,
} from './current-vault-plaintext'

describe('Script reference payload', () => {
  for (const testCase of fixtures.referenceModeCases.filter((item) => !('rejected' in item && item.rejected))) {
    it(`round-trips producer to parser: ${testCase.name}`, async () => {
      const projected = await projectScriptReferencePayload(testCase.memberSecret as unknown as MemberSecretV1, testCase.fieldIds)
      const parsed = parseScriptReferencePayload(encodeScriptReferencePayload(projected))
      expect(parsed).toEqual(projected)
      expect(parsed.fields).toEqual(testCase.fields)
    })
  }

  it('keeps the Grant contract parser strict: a Discovery runtime field is not a Grant field', async () => {
    const testCase = fixtures.referenceModeCases.find((item) => item.name === 'credential-username-discovery-is-runtime')!
    const projected = await projectScriptReferencePayload(testCase.memberSecret as unknown as MemberSecretV1, testCase.fieldIds)
    expect(() => parseGrantPayload(encodeScriptReferencePayload(projected))).toThrow('Unregistered GrantPayload field')
  })
})
