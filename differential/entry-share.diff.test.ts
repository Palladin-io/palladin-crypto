/**
 * Removal gate, step 5: Entry sharing v1. Snapshot validation and the AAD are deterministic;
 * prepare/open run in a cross matrix with mutated packets and authorities.
 */
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import * as current from '../src/entry-share'
import * as reference from './reference/src/entry-share'
import { HEAVY_RUNS, RUNS, outcome, outcomeAsync, settings, uuid } from './harness'

const native = ['credential.username', 'credential.password', 'credential.totp', 'key.value', 'key.url', 'script.source',
  'creditCard.cvv', 'notes', 'description', 'custom:', 'custom:x', 'custom:abc', 'other']
const types = ['text', 'multiline', 'concealed', 'totp', 'secret']
const text = (max: number) => fc.oneof(fc.string({ maxLength: max }), fc.string({ unit: 'grapheme', maxLength: max }))
const field = fc.record({
  id: fc.oneof(fc.constantFrom(...native), text(10)), label: text(20), type: fc.constantFrom(...types), value: text(40),
}).chain((value) => fc.oneof(
  { weight: 9, arbitrary: fc.constant<Record<string, unknown>>(value) },
  { weight: 1, arbitrary: fc.constantFrom<Record<string, unknown>>({ ...value, extra: 1 }, { ...value, value: 1 }, { ...value, label: undefined }) },
))
const snapshot = fc.record({
  schema: fc.constantFrom('palladin.entry-share.v1', 'palladin.entry-share.v2'),
  title: fc.oneof(text(20), fc.constant(''), fc.constant('x'.repeat(513))),
  entryType: fc.constantFrom('key', 'credential', 'script', 'creditCard', 'other'),
  fields: fc.array(field, { maxLength: 4 }),
})
const revision = fc.oneof(fc.constantFrom('0', '7', '18446744073709551615', '18446744073709551616', '07', '-1', '+1', ' 1', '0x1', '',
  'abc', '1'.repeat(50)), fc.constantFrom(1, 1.5, -1, 2 ** 64, NaN, true, null, undefined, 5n), fc.bigInt().map(String))
const expiresAt = fc.oneof(fc.constantFrom('2030-01-02T03:04:05Z', '2030-01-02T03:04:05.123456789Z', '2030-01-02T03:04:05.1234567891Z',
  '2024-02-29T00:00:00Z', '2023-02-29T00:00:00Z', '2030-13-01T00:00:00Z', '2030-01-01T24:00:00Z', '1969-12-31T23:59:59Z',
  '1970-01-01T00:00:00Z', '9999-12-31T23:59:59.999Z', '2030-01-02T03:04:05+00:00', '2030-01-02 03:04:05Z', '2030-01-02T03:04:60Z'),
fc.date({ min: new Date(0), max: new Date('9999-12-31T23:59:59Z'), noInvalidDate: true }).map((date) => date.toISOString()))
const scope = fc.record({ shareId: uuid, organizationId: uuid, vaultId: uuid, entryId: uuid, sourceRevision: revision, expiresAt })

describe('Entry sharing', () => {
  it('validates snapshots and encodes the AAD identically', () => {
    fc.assert(fc.property(snapshot, scope, (value, s) => {
      expect(outcome(() => current.parseEntryShareSnapshot(value))).toEqual(outcome(() => reference.parseEntryShareSnapshot(value)))
      expect(outcome(() => current.entryShareAad(s as never))).toEqual(outcome(() => reference.entryShareAad(s as never)))
    }), settings(RUNS))
  })

  it('cross matrix: shares prepared by either side open on both, and tampering fails alike', async () => {
    const valid = snapshot.filter((value) => outcome(() => reference.parseEntryShareSnapshot(value)).ok)
    const validScope = scope.filter((value) => outcome(() => reference.entryShareAad(value as never)).ok)
    await fc.assert(fc.asyncProperty(fc.constantFrom('current', 'reference'), valid, validScope,
      fc.constantFrom('none', 'nonce', 'ciphertext', 'shareId', 'revision', 'requested', 'key', 'padding'),
      async (side, value, s, mutation) => {
        const prepared = await (side === 'current' ? current : reference).prepareEntryShare(s as never, value as never)
        const packet = { nonce: prepared.nonce, ciphertext: prepared.ciphertext }
        const flip = (text: string) => (text[0] === 'A' ? 'B' : 'A') + text.slice(1)
        let authority: Record<string, unknown> = { ...s }
        let requested = s.shareId
        let key = prepared.key
        if (mutation === 'nonce') packet.nonce = flip(packet.nonce)
        if (mutation === 'ciphertext') packet.ciphertext = flip(packet.ciphertext)
        if (mutation === 'padding') packet.nonce = packet.nonce.replace(/=*$/, '')
        if (mutation === 'shareId') authority = { ...s, shareId: '99999999-9999-4999-8999-999999999999' }
        if (mutation === 'revision') authority = { ...s, sourceRevision: String(s.sourceRevision) === '12345' ? '12346' : '12345' }
        if (mutation === 'requested') requested = '99999999-9999-4999-8999-999999999999'
        if (mutation === 'key') key = key.map((byte, index) => (index === 0 ? byte ^ 1 : byte))
        const left = await outcomeAsync(() => current.openEntryShare(packet, authority as never, requested, key))
        const right = await outcomeAsync(() => reference.openEntryShare(packet, authority as never, requested, key))
        expect(left).toEqual(right)
        if (mutation === 'none') expect(left).toEqual(outcome(() => reference.parseEntryShareSnapshot(value)))
      }), settings(Math.min(HEAVY_RUNS, 1_000)))
  })
})
