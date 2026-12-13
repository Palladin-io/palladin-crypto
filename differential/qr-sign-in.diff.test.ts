/**
 * Removal gate, step 5: QR sign-in v1 (QR payload, offer, SAS, material transfer, Member key check).
 */
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import * as current from '../src/index'
import * as reference from './reference/src/index'
import { xwingPublicKey } from './reference/src/key-wrapper/suites/xwing-kem'
import { assertQrSignInMemberKey, exportKey } from '../src/testing/legacy/bytes'
import { RUNS, exact, outcome, outcomeAsync, settings, keyFor } from './harness'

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
          const materialFor = (impl: typeof current | typeof reference) =>
            ({ ...material, memberPrivateKey: keyFor(impl === current, 'member-private-key', memberPrivateKey) })
          const other = sealer === current ? reference : current
          const seal = (impl: typeof current | typeof reference) => impl.sealQrSignInEnvelope(input, materialFor(impl))
          const sealed = await outcomeAsync(() => seal(sealer))
          const otherSealed = await outcomeAsync(() => seal(other))
          expect(sealed.ok ? 'ok' : sealed).toEqual(otherSealed.ok ? 'ok' : otherSealed)
          if (!sealed.ok) continue
          const envelope = sealed.value as { kemCiphertext: string, ciphertext: string }
          const approved = { accountId, state: 'approved' as const, ...envelope }
          const account = { memberPublicKey: xwingPublicKey(memberPrivateKey), memberKeyVersion, memberKeySuiteId }
          const openCurrent = async (claim: typeof approved) => {
            const opened = await current.openQrSignInMaterialHandle(request, accountId, claim, account)
            return { ...opened, memberPrivateKey: exportKey(opened.memberPrivateKey) }
          }
          expect(opener === current ? await openCurrent(approved) : await reference.openQrSignInEnvelope(request, accountId, approved)).toEqual(material)
          const tampered = { ...approved, ciphertext: approved.ciphertext.replace(/^./, (c) => (c === 'A' ? 'B' : 'A')) }
          expect(await outcomeAsync(() => openCurrent(tampered)))
            .toEqual(await outcomeAsync(() => reference.openQrSignInEnvelope(request, accountId, tampered)))
        }
      },
    ), settings(Math.min(RUNS, 2_000)))
  })

  it('QR payloads and key digests agree', async () => {
    const pair = await reference.generateQrSignInKeyPair()
    const part = (length: number) => fc.oneof({ weight: 8, arbitrary: b64(length) }, { weight: 1, arbitrary: b64(length + 1) }, { weight: 1, arbitrary: fc.string({ maxLength: 4 }) })
    fc.assert(fc.property(part(16), part(32), part(32), fc.constantFrom('palladin-qr:v1:', 'palladin-pair:v2:r:', ''), fc.nat(3), fc.nat(1300),
      (signInId, challenge, digest, prefix, mutation, length) => {
        let payload = `${prefix}${signInId}.${challenge}.${digest}`
        if (mutation === 1) payload = `${reference.QR_SIGN_IN_QR_PREFIX}${signInId}.${challenge}.${digest}`
        if (mutation === 2) payload = `${reference.QR_SIGN_IN_QR_PREFIX}${signInId}.${challenge}`
        if (mutation === 3) payload = `${reference.QR_SIGN_IN_QR_PREFIX}${signInId}.${challenge}.${digest}.x`
        expect(outcome(() => current.parseQrSignInQr(payload))).toEqual(outcome(() => reference.parseQrSignInQr(payload)))
        const publicKey = pair.publicKey.subarray(0, Math.min(length, pair.publicKey.length))
        const request = { signInId, challenge, keyPair: { privateKey: pair.privateKey, publicKey } }
        expect(outcome(() => current.encodeQrSignInQr(request))).toEqual(outcome(() => reference.encodeQrSignInQr(request)))
        expect(outcome(() => current.qrSignInRecipientKeyDigest(publicKey))).toEqual(outcome(() => reference.qrSignInRecipientKeyDigest(publicKey)))
      }), settings())
  })

  it('the opened Member key is checked against the account alike', async () => {
    await fc.assert(fc.asyncProperty(exact(32), exact(32), fc.integer({ min: 1, max: 3 }), fc.constantFrom('palladin-xwing-v1', 'palladin-x25519-sealed-box-v1'),
      fc.constantFrom('none', 'key', 'version', 'suite', 'length'),
      async (seed, accountSecret, memberKeyVersion, memberKeySuiteId, mutation) => {
        const memberPublicKey = (await reference.generateQrSignInKeyPair()).publicKey
        const ownPublicKey = xwingPublicKey(seed)
        const account = {
          memberPublicKey: mutation === 'key' ? memberPublicKey : mutation === 'length' ? ownPublicKey.slice(1) : ownPublicKey,
          memberKeyVersion: mutation === 'version' ? memberKeyVersion + 1 : memberKeyVersion,
          memberKeySuiteId: mutation === 'suite' ? 'palladin-xwing-v2' : memberKeySuiteId,
        }
        const material = () => ({ memberPrivateKey: new Uint8Array(seed), memberKeyVersion, memberKeySuiteId, accountSecret: new Uint8Array(accountSecret) })
        expect(outcome(() => assertQrSignInMemberKey(material(), account)))
          .toEqual(outcome(() => reference.assertQrSignInMemberKey(material(), account)))
      }), settings(Math.min(RUNS, 2_000)))
  })
})
