/**
 * Removal gate, step 5: QR sign-in v1 (offer, SAS, material transfer).
 */
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import * as current from '../src/index'
import * as reference from './reference/src/index'
import { RUNS, exact, outcome, outcomeAsync, settings } from './harness'

const b64 = (length: number) => exact(length).map((value) => reference.toBase64Url(value))
const maybe = <T>(arbitrary: fc.Arbitrary<T>) => fc.oneof({ weight: 9, arbitrary }, { weight: 1, arbitrary: fc.string({ maxLength: 6 }) })

describe('QR sign-in', () => {
  it('offer and SAS agree (deterministic)', () => {
    fc.assert(fc.property(maybe(fc.uuid({ version: 4 })), maybe(b64(16)), maybe(b64(32)), maybe(b64(32)), (accountId, signInId, challenge, digest) => {
      const session = { accountId, signInId, challenge, recipientPublicKeyDigest: digest }
      expect(outcome(() => current.encodeQrSignInOffer(session))).toEqual(outcome(() => reference.encodeQrSignInOffer(session)))
      expect(outcome(() => current.computeQrSignInSas(session))).toEqual(outcome(() => reference.computeQrSignInSas(session)))
    }), settings())
  })

  it('material sealed by one implementation opens in the other; bad material fails alike', async () => {
    await fc.assert(fc.asyncProperty(
      fc.uuid({ version: 4 }), b64(16), b64(32), exact(32), exact(32),
      fc.oneof(fc.integer({ min: 1, max: 2 ** 32 - 1 }), fc.constantFrom(0, 2 ** 32, 1.5)),
      fc.constantFrom('palladin-xwing-v1', 'palladin-x25519-sealed-box-v1', 'bad suite'),
      fc.boolean(),
      async (accountId, signInId, challenge, memberPrivateKey, accountSecret, memberKeyVersion, memberKeySuiteId, sameChallenge) => {
        for (const [sealer, opener] of [[current, reference], [reference, current]] as const) {
          const keyPair = await opener.generateQrSignInKeyPair()
          const request = { signInId, challenge, keyPair }
          const scanned = opener.parseQrSignInQr(opener.encodeQrSignInQr(request))
          const input = {
            accountId, scanned, sasConfirmed: true as const,
            served: { challenge: sameChallenge ? challenge : reference.toBase64Url(new Uint8Array(32)), recipientPublicKey: keyPair.publicKey },
          }
          const material = { memberPrivateKey, memberKeyVersion, memberKeySuiteId, accountSecret }
          const other = sealer === current ? reference : current
          const sealed = await outcomeAsync(() => sealer.sealQrSignInEnvelope(input, material))
          expect(sealed.ok ? 'ok' : sealed).toEqual((await outcomeAsync(() => other.sealQrSignInEnvelope(input, material))).ok ? 'ok' : await outcomeAsync(() => other.sealQrSignInEnvelope(input, material)))
          if (!sealed.ok) continue
          const envelope = sealed.value as { kemCiphertext: string, ciphertext: string }
          const approved = { accountId, state: 'approved' as const, ...envelope }
          expect(await opener.openQrSignInEnvelope(request, accountId, approved)).toEqual(material)
          const tampered = { ...approved, ciphertext: approved.ciphertext.replace(/^./, (c) => (c === 'A' ? 'B' : 'A')) }
          expect(await outcomeAsync(() => current.openQrSignInEnvelope(request, accountId, tampered)))
            .toEqual(await outcomeAsync(() => reference.openQrSignInEnvelope(request, accountId, tampered)))
        }
      },
    ), settings(Math.min(RUNS, 2_000)))
  })
})
