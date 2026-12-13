/**
 * Removal gate, step 5: browser durable session envelope v1. Mutated contexts and envelopes are
 * validated identically; sessions sealed by either side open on the other only with the same
 * MK, inside the validity window.
 */
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import * as current from '../src/browser-session-envelope'
import * as reference from './reference/src/browser-session-envelope'
import { RUNS, exact, outcome, outcomeAsync, settings , keyFor } from './harness'
import { importKey } from '../src/testing/legacy/bytes'

const base = {
  apiUrl: 'https://api.example.test/v1', accountId: '11111111-1111-4111-8111-111111111111', clientId: 'abcdefghijklmnop',
  identitySecurityVersion: 3, minimumIdentitySecurityVersion: 2, kdfProfileId: 'argon2id/v2', kdfSalt: 'AAAAAAAAAAAAAAAAAAAAAA',
  encryptedPrivateKey: 'AQID', issuedAt: 1000, expiresAt: 2000,
}
const urls = ['https://api.example.test', 'https://api.example.test/', 'https://api.example.test/v1/', 'https://API.example.test',
  'http://localhost:5000', 'http://127.0.0.1', 'http://[::1]:5000', 'http://dev.example.test', 'https://u:p@api.example.test',
  'https://api.example.test?', 'https://api.example.test/#', 'https://api.example.test:443', 'https://api.example.test/a//',
  'https://xn--n3h.example', 'https://☃.example', 'ftp://api.example.test', 'https://api.example.test/%7e', 'https://api.example.test/a b',
  `https://a.test/${'x'.repeat(2040)}`, 'not a url', '']
const hostile = fc.oneof(fc.constantFrom<unknown>(...urls, null, undefined, -1, 1.5, 2 ** 32, 2 ** 53, 0, 'AAAA', 'AA', '',
  '11111111-1111-4111-8111-11111111111A', 'a'.repeat(129), 'id@gecko', 'é', 'AAAAAAAAAAAAAAAAAAAAAAAA', 5000, 999), fc.string({ maxLength: 8 }), fc.nat())
const policy = { allowHttpApiUrls: ['http://dev.example.test'] }

describe('browser session envelope', () => {
  it('validates mutated contexts and envelopes identically', async () => {
    await fc.assert(fc.asyncProperty(fc.constantFrom(...Object.keys(base), 'extra'), hostile, fc.boolean(),
      fc.constantFrom('none', 'protocolVersion', 'purpose', 'cryptoSuiteId', 'payload', 'extra'), fc.boolean(),
      async (field, value, withPolicy, envelopeMutation, dropField) => {
        const context: Record<string, unknown> = { ...base }
        if (dropField && field !== 'extra') delete context[field]
        else context[field] = value
        const p = withPolicy ? policy : {}
        const plaintext = new Uint8Array([1, 2, 3])
        const masterKey = new Uint8Array(32).fill(7)
        const left = await outcomeAsync(() => current.sealBrowserSessionEnvelope(plaintext, importKey('master-key', masterKey), context as never, p))
        const right = await outcomeAsync(() => reference.sealBrowserSessionEnvelope(plaintext, masterKey, context as never, p))
        expect(left.ok).toBe(right.ok)
        if (!left.ok) {
          expect(left).toEqual(right)
          return
        }
        const sealed = await reference.sealBrowserSessionEnvelope(plaintext, masterKey, context as never, p) as Record<string, unknown>
        const mutated: Record<string, unknown> = { ...sealed }
        if (envelopeMutation === 'protocolVersion') mutated.protocolVersion = 2
        if (envelopeMutation === 'purpose') mutated.purpose = 'other'
        if (envelopeMutation === 'cryptoSuiteId') mutated.cryptoSuiteId = 'other'
        if (envelopeMutation === 'payload') mutated.encodedSuitePayload = 'AAAA'
        if (envelopeMutation === 'extra') mutated.extra = 1
        expect(outcome(() => current.parseBrowserSessionEnvelope(mutated, p))).toEqual(outcome(() => reference.parseBrowserSessionEnvelope(mutated, p)))
      }), settings(RUNS))
  })

  it('cross matrix with keys and clocks', async () => {
    await fc.assert(fc.asyncProperty(fc.constantFrom('current', 'reference'), fc.uint8Array({ minLength: 1, maxLength: 64 }), exact(32),
      fc.boolean(), fc.constantFrom<unknown>(999, 1000, 1999, 2000, -1, 1.5, NaN),
      async (side, plaintext, masterKey, wrongKey, now) => {
        const sealed = await (side === 'current' ? current : reference).sealBrowserSessionEnvelope(plaintext, keyFor(side === 'current', 'master-key', masterKey), base)
        const key = wrongKey ? masterKey.map((byte, index) => (index === 0 ? byte ^ 1 : byte)) : masterKey
        const options = { now: () => now as number }
        expect(await outcomeAsync(() => current.openBrowserSessionEnvelope(sealed, importKey('master-key', key), options)))
          .toEqual(await outcomeAsync(() => reference.openBrowserSessionEnvelope(sealed, key, options)))
      }), settings(Math.min(RUNS, 2_000)))
  })
})
