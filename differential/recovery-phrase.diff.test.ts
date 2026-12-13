/**
 * Removal gate for the web's `@scure/bip39` recovery phrase and `@noble/hashes` SHA-1 HIBP
 * digest, now in the core.
 */
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import { generateMnemonic, mnemonicToEntropy, validateMnemonic } from '@scure/bip39'
import { wordlist } from '@scure/bip39/wordlists/english.js'
import { sha1 } from '@noble/hashes/legacy.js'
import * as current from '../src/index'
import { RUNS, settings } from './harness'
import * as legacy from '../src/testing/legacy/compat'

const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString('hex').toUpperCase()

describe('recovery phrase and HIBP digest', () => {
  it('generated phrases are 24-word, 256-bit phrases the reference accepts', () => {
    const seen = new Set<string>()
    for (let run = 0; run < 200; run += 1) {
      const words = current.generateRecoveryMnemonic()
      expect(words).toHaveLength(24)
      expect(validateMnemonic(words.join(' '), wordlist)).toBe(true)
      expect(mnemonicToEntropy(words.join(' '), wordlist)).toHaveLength(32)
      seen.add(words.join(' '))
    }
    expect(seen.size).toBe(200)
  })

  it('validity agrees with the reference on real, mutated and foreign phrases', () => {
    const word = fc.oneof({ weight: 6, arbitrary: fc.constantFrom(...wordlist) }, { weight: 1, arbitrary: fc.constantFrom('Abandon', 'abandon ', '', 'zzz', 'ábandon') })
    const phrase = fc.oneof(
      fc.constant(null).map(() => generateMnemonic(wordlist, 256).split(' ')),
      fc.array(word, { minLength: 23, maxLength: 25 }),
      fc.tuple(fc.constant(null).map(() => generateMnemonic(wordlist, 256).split(' ')), fc.nat(23), word)
        .map(([words, index, replacement]) => words.map((item, position) => (position === index ? replacement : item))),
    )
    fc.assert(fc.property(phrase, (words) => {
      const theirs = words.length === 24 && words.every((item) => item.length > 0 && !item.includes(' '))
        && validateMnemonic(words.join(' '), wordlist)
      expect(current.isValidRecoveryMnemonic(words)).toBe(theirs)
    }), settings(RUNS))
  })

  it('HIBP SHA-1 agrees on arbitrary text', () => {
    fc.assert(fc.property(fc.string({ unit: 'grapheme', maxLength: 64 }), (text) => {
      expect(current.hibpSha1Hex(text)).toBe(hex(sha1(new TextEncoder().encode(text))))
    }), settings(RUNS))
  })
})
