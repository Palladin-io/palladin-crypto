/**
 * Removal gate for unicode-normalization: the core's NFC (ICU4X data, decision 35.1) must equal
 * V8's `String.prototype.normalize('NFC')` (ICU) on every scalar value, alone and in combining,
 * Hangul and emoji ZWJ contexts.
 *
 * The core carries Unicode 18 data. Node's bundled ICU may lag one version behind (CI's Node has
 * Unicode 17); then strings with a code point the host ICU does not assign are left out, since the
 * host leaves them unnormalized. Normalization stability keeps every assigned code point
 * comparable, and a host with Unicode 18 ICU compares every scalar value.
 */
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import { nfcNormalizeAll } from '../src/test-vectors'
import { RUNS, settings } from './harness'

const scalar = (codePoint: number) => String.fromCodePoint(codePoint)
const isScalar = (codePoint: number) => codePoint < 0xd800 || codePoint > 0xdfff
const CORE_UNICODE = '18.0'
const hostLags = process.versions.unicode !== CORE_UNICODE
const unassignedInHost = /\p{Cn}/u

function agree(all: string[]): void {
  const strings = hostLags ? all.filter((text) => !unassignedInHost.test(text)) : all
  const ours = nfcNormalizeAll(strings)
  strings.forEach((text, index) => {
    const expected = text.normalize('NFC')
    if (ours[index][0] !== (expected === text) || ours[index][1] !== expected) {
      expect({ text: [...text].map((c) => c.codePointAt(0)!.toString(16)), ours: ours[index] })
        .toEqual({ text: [...text].map((c) => c.codePointAt(0)!.toString(16)), ours: [expected === text, expected] })
    }
  })
}

describe('NFC against V8 ICU', () => {
  it('runs on the Unicode version of the core data or one version older', () => {
    expect(['17.0', CORE_UNICODE]).toContain(process.versions.unicode)
  })

  it('agrees on every scalar value alone and with combining marks', () => {
    const contexts = [
      (c: string) => c,
      (c: string) => `${c}́`,
      (c: string) => `${c}̣̂`,
      (c: string) => `a${c}`,
      (c: string) => `${c}${c}`,
      (c: string) => `ᄀ${c}`,
      (c: string) => `${c}ᆨ`,
    ]
    for (let start = 0; start <= 0x10ffff; start += 0x2000) {
      const batch: string[] = []
      for (let codePoint = start; codePoint < Math.min(start + 0x2000, 0x110000); codePoint += 1) {
        if (!isScalar(codePoint)) continue
        for (const context of contexts) batch.push(context(scalar(codePoint)))
      }
      agree(batch)
    }
  })

  it('agrees on random sequences of combining marks, Hangul jamo and emoji', () => {
    const alphabet = [
      0x41, 0x61, 0x65, 0x6f, 0x300, 0x301, 0x302, 0x308, 0x323, 0x327, 0x345, 0x5b0, 0x93c, 0x94d,
      0x1100, 0x1161, 0x11a8, 0xac00, 0x1f469, 0x1f3fd, 0x200d, 0x1f4bb, 0xfe0f, 0x20e3, 0x1f1f5, 0x1f1f1,
      0x11382, 0x113c9, 0x16d67, 0x1611e, 0x0347, 0x3099, 0x309a, 0x304b, 0x1e0a, 0x0f73,
    ].map(scalar)
    fc.assert(fc.property(fc.array(fc.constantFrom(...alphabet), { minLength: 1, maxLength: 12 }), (parts) => {
      agree([parts.join('')])
    }), settings(RUNS))
  })
})
