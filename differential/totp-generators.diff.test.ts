/**
 * Removal gate, step 5: RFC 6238 TOTP and Base32 (deterministic), and the CSPRNG password
 * and passphrase generators (randomized: identical structural contract and alphabet coverage).
 */
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import * as current from '../src/index'
import * as reference from './reference/src/index'
import { RUNS, outcome, outcomeAsync, settings } from './harness'

const same = (left: unknown, right: unknown) => expect(left).toEqual(right)
const base32 = fc.stringMatching(/^[A-Z2-7]{1,40}$/)

describe('TOTP (deterministic)', () => {
  it('codes agree for every algorithm, digit count, period and time', async () => {
    await fc.assert(fc.asyncProperty(
      fc.oneof({ weight: 8, arbitrary: base32 }, { weight: 1, arbitrary: base32.map((value) => value.toLowerCase().replace(/(.{4})/g, '$1 ')) }, { weight: 1, arbitrary: fc.string({ maxLength: 12 }) }),
      fc.constantFrom('SHA1', 'SHA256', 'SHA512', 'MD5'),
      fc.oneof(fc.integer({ min: 4, max: 12 }), fc.constant(Number.NaN)),
      fc.oneof(fc.integer({ min: -5, max: 300 }), fc.constant(Number.NaN)),
      fc.oneof(fc.integer({ min: 0, max: 4_102_444_800_000 }), fc.double({ min: 0, max: 4e12, noNaN: true })),
      async (secret, algorithm, digits, period, now) => {
        const params = { secret, algorithm: algorithm as never, digits, period }
        same(await outcomeAsync(() => current.generateTotp(params, now)), await outcomeAsync(() => reference.generateTotp(params, now)))
        same(outcome(() => current.base32Decode(secret)), outcome(() => reference.base32Decode(secret)))
      },
    ), settings())
  })

  it('otpauth parsing and formatting agree', () => {
    fc.assert(fc.property(base32, fc.option(fc.string({ maxLength: 12 }), { nil: undefined }), fc.option(fc.string({ maxLength: 12 }), { nil: undefined }), fc.string({ maxLength: 30 }), (secret, issuer, account, noise) => {
      const value = { secret, algorithm: 'SHA256' as const, digits: 8, period: 45, issuer, account }
      same(outcome(() => current.formatOtpauthUri(value)), outcome(() => keyUriFormat(value)))
      const uri = outcome(() => reference.formatOtpauthUri(value))
      for (const candidate of [uri.ok ? uri.value as string : noise, current.formatOtpauthUri(value), noise, `otpauth://totp/${noise}?secret=${secret}`]) {
        same(outcome(() => current.parseOtpauthUri(candidate)), outcome(() => adjustedReferenceParse(candidate)))
      }
      same(outcome(() => current.totpParamsFromSecret(noise)), outcome(() => reference.totpParamsFromSecret(noise)))
    }), settings())
  })
})

/** Decision A: Key URI Format label (`issuer:account`, the one present, else `TOTP`), trimmed. */
function keyUriFormat(value: { secret: string, algorithm: string, digits: number, period: number, issuer?: string, account?: string }): string {
  const issuer = value.issuer?.trim() || undefined
  const account = value.account?.trim() || undefined
  const label = issuer && account ? `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}`
    : issuer ? encodeURIComponent(issuer) : account ? encodeURIComponent(account) : 'TOTP'
  const query = new URLSearchParams({ secret: value.secret, algorithm: value.algorithm, digits: String(value.digits), period: String(value.period) })
  if (issuer) query.set('issuer', issuer)
  return `otpauth://totp/${label}?${query.toString()}`
}

/**
 * The reference parser with the decision A reading of the label: a label equal to the query
 * issuer carries no account, and a query issuer containing `:` is recognized as the prefix.
 */
function adjustedReferenceParse(uri: string) {
  const parsed = reference.parseOtpauthUri(uri)
  if (!parsed) return parsed
  const url = new URL(uri.trim())
  const issuer = url.searchParams.get('issuer')?.trim()
  if (!issuer) return parsed
  const label = decodeURIComponent(url.pathname.replace(/^\//, ''))
  if (label.trim() === issuer) return { ...parsed, account: undefined }
  if (label.startsWith(`${issuer}:`)) return { ...parsed, account: label.slice(issuer.length + 1).trim() || undefined }
  return parsed
}

describe('generators (randomized: same contract)', () => {
  const lower = /[a-z]/
  const upper = /[A-Z]/
  const digit = /[0-9]/
  const symbol = /[!@#$%^&*()\-_=+[\]{};:,.?/]/
  const shape = (password: string) => ({
    length: password.length,
    lower: lower.test(password), upper: upper.test(password), digit: digit.test(password), symbol: symbol.test(password),
    alphabet: /^[A-Za-z0-9!@#$%^&*()\-_=+[\]{};:,.?/]*$/.test(password),
  })

  it('passwords have the same length and class guarantees', () => {
    fc.assert(fc.property(fc.oneof(fc.integer({ min: -5, max: 100 }), fc.double({ noNaN: false })), fc.boolean(), fc.boolean(), (length, digits, symbols) => {
      const options = { length, digits, symbols }
      const now = outcome(() => shape(current.generatePassword(options)))
      const old = outcome(() => shape(reference.generatePassword(options)))
      same(now.ok, old.ok)
      if (now.ok && old.ok) {
        const left = now.value as ReturnType<typeof shape>
        const right = old.value as ReturnType<typeof shape>
        expect(left.length).toBe(right.length)
        expect(left.alphabet && right.alphabet).toBe(true)
        expect(left.lower && left.upper).toBe(true)
        expect(left.digit || !digits).toBe(true)
        expect(left.symbol || !symbols).toBe(true)
        expect(!left.digit || digits).toBe(true)
        expect(!left.symbol || symbols).toBe(true)
      }
    }), settings())
  })

  it('passphrases have the same word count, separators and number rule', () => {
    const words = new Set(reference.generatePassphrase({ words: 10, separator: ' ', capitalize: false, includeNumber: false }).split(' '))
    expect(words.size).toBeGreaterThan(5)
    fc.assert(fc.property(fc.oneof(fc.integer({ min: -2, max: 14 }), fc.constant(Number.NaN)), fc.constantFrom('-', '.', '_', ' ', '+'), fc.boolean(), fc.boolean(), (count, separator, capitalize, includeNumber) => {
      const options = { words: count, separator: separator as never, capitalize, includeNumber }
      const now = outcome(() => current.generatePassphrase(options))
      const old = outcome(() => reference.generatePassphrase(options))
      same(now.ok, old.ok)
      if (!now.ok || !old.ok) {
        same(now, old)
        return
      }
      same(now.value === '', old.value === '')
      if (old.value === '') return
      const left = (now.value as string).split(separator)
      const right = (old.value as string).split(separator)
      expect(left.length).toBe(right.length)
      expect(left.filter((word) => /\d$/.test(word)).length).toBe(right.filter((word) => /\d$/.test(word)).length)
      expect(left.every((word) => /^[A-Za-z]+\d?$/.test(word) && (!capitalize || /^[A-Z]/.test(word)))).toBe(true)
    }), settings())
  })

  it('password character frequencies match the reference distribution', () => {
    const samples = Math.max(1_000, Math.min(RUNS, 10_000))
    const frequencies = (generate: () => string) => {
      const counts = new Map<string, number>()
      for (let index = 0; index < samples; index++) {
        for (const character of generate()) counts.set(character, (counts.get(character) ?? 0) + 1)
      }
      return counts
    }
    const options = { length: 64, digits: true, symbols: true }
    const now = frequencies(() => current.generatePassword(options))
    const old = frequencies(() => reference.generatePassword(options))
    expect([...now.keys()].sort()).toEqual([...old.keys()].sort())
    // Two-sample chi-square over 86 characters (85 degrees of freedom; p = 1e-6 at about 160).
    let statistic = 0
    for (const [character, observed] of now) {
      const expected = old.get(character) ?? 0
      statistic += (observed - expected) ** 2 / (observed + expected)
    }
    expect(statistic).toBeLessThan(160)
  })
})
