import { describe, expect, it } from 'vitest'
import {
  constantTimeEqual, isSignInMethodId, isSignInMethodValue, parseScriptExecutionMetadata, parseScriptParameterDefinition,
  parseSignInMethodValue,
} from './index'

const ENTRY = { vaultId: '11112222-3333-4444-8555-666677778888', entryId: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee' }

describe('functional replacements for the removed zod schemas and loadSodium', () => {
  it('constantTimeEqual compares length and contents', () => {
    expect(constantTimeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2]))).toBe(true)
    expect(constantTimeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 3]))).toBe(false)
    expect(constantTimeEqual(new Uint8Array([1, 2]), new Uint8Array([1]))).toBe(false)
  })

  it('sign-in method values and ids', () => {
    const value = { provider: 'google', account: 'alice@example.test', entry: ENTRY }
    expect(isSignInMethodValue(value)).toBe(true)
    expect(parseSignInMethodValue(value)).toEqual(value)
    for (const invalid of [
      { ...value, provider: 'gitlab' }, { ...value, account: ' padded ' }, { ...value, account: '' },
      { ...value, extra: true }, { ...value, entry: { ...ENTRY, vaultId: 'not-a-uuid' } }, null, 'google',
    ]) {
      expect(isSignInMethodValue(invalid)).toBe(false)
      expect(parseSignInMethodValue(invalid)).toBeNull()
    }
    expect(isSignInMethodId('custom:A0EEBC99-9C0B-4EF8-BB6D-6BB9BD380A11')).toBe(true)
    expect(isSignInMethodId('CUSTOM:a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11')).toBe(false)
    expect(isSignInMethodId(42)).toBe(false)
  })

  it('script execution metadata trims the description and rejects unknown fields', () => {
    const metadata = { contractVersion: 1, description: '  Rotate keys  ', parameters: [
      { name: 'ratio', description: 'Ratio', type: 'number', required: true, minimum: 0.5 },
    ] }
    expect(parseScriptExecutionMetadata(metadata)?.description).toBe('Rotate keys')
    expect(parseScriptExecutionMetadata({ ...metadata, extra: 1 })).toBeNull()
    expect(parseScriptParameterDefinition({ name: '1bad', description: 'x', type: 'string', required: false })).toBeNull()
  })
})
