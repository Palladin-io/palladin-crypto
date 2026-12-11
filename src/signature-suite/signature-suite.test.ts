import { describe, expect, it } from 'vitest'
import registryJson from '../../vectors/protocol/signature-suite/v1/registry.json'
import vectors from '../../vectors/protocol/signature-suite/v1/vectors.json'
import { decodeHex, encodeBase64Url, encodeHex, encodeUtf8 } from '../vault-v2-bytes'
import { SIGNATURE_SUITE_ERROR_CODES, SIGNATURE_SUITE_LIFECYCLE, SIGNATURE_SUITE_PROTOCOL_VERSION, SIGNATURE_SUITES, SIGNING_KEY_KIND, SignatureSuiteError } from './registry'
import { deriveSigningPublicKey, signingKeyFingerprint, signWithSuite, verifyWithSuite, type SigningKeyPublication } from './signature-suite'
import { compositeMessageRepresentative, compositePublicKey, compositeSign, compositeVerify } from './suites/ed25519-mldsa65-v1'
import { compositeSignWithRandomness } from '../test-vectors'
import { generateSigningKeyPair } from '../testing/legacy/bytes'
import { importKey } from '../testing/legacy/bytes'

const HYBRID = 'palladin-ed25519-mldsa65-v1'

async function expectCode(action: () => Promise<unknown>, code: string) {
  await expect(action()).rejects.toSatisfy((error: unknown) => error instanceof SignatureSuiteError && error.code === code)
}

describe('signature-suite v1 registry', () => {
  it('matches the protocol registry', () => {
    expect(SIGNATURE_SUITE_PROTOCOL_VERSION).toBe(registryJson.protocolVersion)
    expect(Object.fromEntries(registryJson.suites.map(({ id, status }) => [id, { status }]))).toEqual(SIGNATURE_SUITES)
    expect(Object.fromEntries(registryJson.suiteLifecycle.map(({ status, sign, verify }) => [status, { sign, verify }]))).toEqual(SIGNATURE_SUITE_LIFECYCLE)
    expect(registryJson.signingKeyKinds.map(({ id }) => id).sort()).toEqual(Object.values(SIGNING_KEY_KIND).sort())
    expect([...SIGNATURE_SUITE_ERROR_CODES]).toEqual(registryJson.errors)
  })
})

describe('RFC 10073 id-MLDSA65-Ed25519-SHA512 known answer', () => {
  const kat = vectors.compositeKnownAnswer

  it('derives the public key and verifies both signatures', async () => {
    const publicKey = decodeHex(kat.publicKeyHex)
    const message = decodeHex(kat.messageHex)
    expect(encodeHex(await compositePublicKey(importKey('signing-private-key', decodeHex(kat.privateKeyHex))))).toBe(kat.publicKeyHex)
    expect(await compositeVerify(publicKey, message, new Uint8Array(), decodeHex(kat.signatureHex))).toBe(true)
    expect(await compositeVerify(publicKey, message, decodeHex(kat.contextHex), decodeHex(kat.signatureWithContextHex))).toBe(true)
    expect(await compositeVerify(publicKey, message, decodeHex(kat.contextHex), decodeHex(kat.signatureHex))).toBe(false)
  })
})

describe.each(vectors.positive)('positive vector $name', (vector) => {
  const message = decodeHex(vector.messageHex)
  const privateKey = decodeHex(vector.privateKeyHex)

  it('reproduces the publication, fingerprint and signature', async () => {
    const suiteId = vector.envelope.signatureSuiteId as 'palladin-ed25519-v1' | 'palladin-ed25519-mldsa65-v1'
    expect(encodeBase64Url(await deriveSigningPublicKey(suiteId, importKey('signing-private-key', privateKey)))).toBe(vector.publication.publicKey)
    expect(encodeBase64Url(signingKeyFingerprint(vector.publication))).toBe(vector.pinned.fingerprint)
    if (vector.mldsaRandomnessHex !== undefined) {
      const context = encodeUtf8(vector.context)
      expect(encodeHex(compositeMessageRepresentative(message, context))).toBe(vector.messageRepresentativeHex)
      const signature = await compositeSignWithRandomness(privateKey, message, context, decodeHex(vector.mldsaRandomnessHex))
      expect(encodeBase64Url(signature)).toBe(vector.envelope.signature)
    } else {
      expect(await signWithSuite(suiteId, importKey('signing-private-key', privateKey), vector.context, message)).toBe(vector.envelope.signature)
    }
  })

  it('verifies', async () => {
    await verifyWithSuite({ pinned: vector.pinned, publication: vector.publication, envelope: vector.envelope, context: vector.context, message })
  })
})

describe.each(vectors.negative)('negative vector $name', (vector) => {
  it(`fails closed with ${vector.expectedError}`, async () => {
    const message = decodeHex(vector.messageHex)
    if (vector.operation === 'sign') {
      await expectCode(() => signWithSuite(vector.signatureSuiteId ?? '', importKey('signing-private-key', decodeHex(vector.privateKeyHex ?? '')), vector.context, message), vector.expectedError)
      return
    }
    await expectCode(() => verifyWithSuite({
      pinned: vector.pinned as never,
      publication: vector.publication as SigningKeyPublication,
      envelope: vector.envelope as never,
      context: vector.context,
      message,
    }), vector.expectedError)
  })
})

describe('production hybrid signing', () => {
  it('signs hedged with a fresh key pair and verifies through the pinned publication', async () => {
    const pair = await generateSigningKeyPair(HYBRID)
    const context = 'PLDNSIGFX1:VAULT-SIGNING:'
    const message = encodeUtf8(`${context}{"signatureSuiteId":"${HYBRID}"}`)
    const publication = { signatureSuiteId: HYBRID, keyKind: SIGNING_KEY_KIND.vaultSigning, keyVersion: 1, publicKey: encodeBase64Url(pair.publicKey) }
    const pinned = { signatureSuiteId: HYBRID, keyKind: 3, keyVersion: 1, fingerprint: encodeBase64Url(signingKeyFingerprint(publication)) }
    const first = await signWithSuite(HYBRID, importKey('signing-private-key', pair.privateKey), context, message)
    const second = await signWithSuite(HYBRID, importKey('signing-private-key', pair.privateKey), context, message)
    expect(first).not.toBe(second)
    await verifyWithSuite({ pinned, publication, envelope: { signatureSuiteId: HYBRID, signature: first }, context, message })
    await verifyWithSuite({ pinned, publication, envelope: { signatureSuiteId: HYBRID, signature: second }, context, message })
  })

  it('rejects a transcript that does not begin with the context before signing', async () => {
    const pair = await generateSigningKeyPair(HYBRID)
    await expectCode(() => signWithSuite(HYBRID, importKey('signing-private-key', pair.privateKey), 'PLDNSIGFX1:VAULT-SIGNING:', encodeUtf8('{}')), 'invalid-context')
  })
})
