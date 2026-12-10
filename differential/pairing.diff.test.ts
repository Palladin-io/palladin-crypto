/**
 * Removal gate, step 5: device pairing v2 (offer, SAS, Account Secret transfer).
 */
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import * as current from '../src/index'
import * as reference from './reference/src/index'
import { RUNS, exact, outcome, outcomeAsync, settings } from './harness'

const session = fc.record({
  accountId: fc.oneof({ weight: 9, arbitrary: fc.uuid({ version: 4 }) }, { weight: 1, arbitrary: fc.string({ maxLength: 4 }) }),
  transferId: fc.oneof({ weight: 9, arbitrary: exact(16).map((value) => reference.toBase64Url(value)) }, { weight: 1, arbitrary: fc.string({ maxLength: 6 }) }),
  challenge: fc.oneof({ weight: 9, arbitrary: exact(32).map((value) => reference.toBase64Url(value)) }, { weight: 1, arbitrary: fc.string({ maxLength: 6 }) }),
})

describe('device pairing', () => {
  it('offer and SAS agree (deterministic)', async () => {
    const pair = await reference.generatePairingKeyPair()
    fc.assert(fc.property(session, fc.boolean(), (fields, truncate) => {
      const input = { ...fields, recipientPublicKey: truncate ? pair.publicKey.slice(1) : pair.publicKey }
      expect(outcome(() => current.encodePairingOffer(input))).toEqual(outcome(() => reference.encodePairingOffer(input)))
      expect(outcome(() => current.computePairingSas(input))).toEqual(outcome(() => reference.computePairingSas(input)))
    }), settings())
  })

  it('a secret sealed by one implementation opens in the other; tampering fails alike', async () => {
    await fc.assert(fc.asyncProperty(session, exact(32), fc.nat(1119), async (fields, secret, flip) => {
      for (const [sealer, opener] of [[current, reference], [reference, current]] as const) {
        const pair = await opener.generatePairingKeyPair()
        const input = { ...fields, recipientPublicKey: pair.publicKey, sasConfirmed: true as const, flow: 'sender-shows-qr' as const }
        const sealed = await outcomeAsync(() => sealer.sealAccountSecretForPairing(input, secret))
        const other = sealer === current ? reference : current
        expect(sealed.ok).toBe((await outcomeAsync(() => other.sealAccountSecretForPairing(input, secret))).ok)
        if (!sealed.ok) continue
        const envelope = sealed.value as { kemCiphertext: string, ciphertext: string }
        expect(await opener.openPairingEnvelope(fields, pair, envelope)).toEqual(secret)
        const bytes = reference.fromBase64Url(envelope.kemCiphertext)
        bytes[flip] ^= 1
        const tampered = { ...envelope, kemCiphertext: reference.toBase64Url(bytes) }
        expect(await outcomeAsync(() => current.openPairingEnvelope(fields, pair, tampered)))
          .toEqual(await outcomeAsync(() => reference.openPairingEnvelope(fields, pair, tampered)))
      }
    }), settings(Math.min(RUNS, 2_000)))
  })

  it('QR payloads, key digests and the scanned-digest check agree', async () => {
    const pair = await reference.generatePairingKeyPair()
    const part = (length: number) => fc.oneof({ weight: 8, arbitrary: exact(length).map((value) => reference.toBase64Url(value)) },
      { weight: 1, arbitrary: exact(length + 1).map((value) => reference.toBase64Url(value)) }, { weight: 1, arbitrary: fc.string({ maxLength: 4 }) })
    await fc.assert(fc.asyncProperty(part(16), part(32), fc.constantFrom('palladin-pair:v2:r:', 'palladin-pair:v2:s:', 'palladin-qr:v1:', ''),
      fc.constantFrom('recipient-shows-qr', 'sender-shows-qr', 'other'), fc.nat(1300), fc.boolean(), fc.boolean(),
      async (transferId, value, prefix, flow, length, extra, matchingDigest) => {
        const payload = `${prefix}${transferId}.${value}${extra ? '.x' : ''}`
        expect(outcome(() => current.parsePairingQr(payload))).toEqual(outcome(() => reference.parsePairingQr(payload)))
        const qr = flow === 'recipient-shows-qr'
          ? { flow, transferId, recipientPublicKeyDigest: value }
          : { flow, transferId, challenge: value }
        const encoded = outcome(() => current.encodePairingQr(qr as never))
        // Intended divergence: the frozen web module prefixed an unknown flow with "undefined";
        // the core refuses it.
        if (flow === 'other') expect(encoded).toEqual(outcome(() => { throw new reference.PairingError('malformed-qr') }))
        else expect(encoded).toEqual(outcome(() => reference.encodePairingQr(qr as never)))
        const publicKey = pair.publicKey.subarray(0, Math.min(length, pair.publicKey.length))
        expect(outcome(() => current.pairingRecipientKeyDigest(publicKey))).toEqual(outcome(() => reference.pairingRecipientKeyDigest(publicKey)))
        const digest = matchingDigest ? reference.pairingRecipientKeyDigest(pair.publicKey) : value
        const input = {
          accountId: '00112233-4455-4677-8899-aabbccddeeff', transferId, challenge: reference.toBase64Url(new Uint8Array(32)),
          recipientPublicKey: pair.publicKey, sasConfirmed: true as const, flow, scannedRecipientPublicKeyDigest: digest,
        }
        const left = await outcomeAsync(() => current.sealAccountSecretForPairing(input as never, new Uint8Array(32)))
        const right = await outcomeAsync(() => reference.sealAccountSecretForPairing(input as never, new Uint8Array(32)))
        expect(left.ok ? 'ok' : left).toEqual(right.ok ? 'ok' : right)
      }), settings(Math.min(RUNS, 2_000)))
  })
})
