import { describe, expect, it, vi } from 'vitest'
import { parsePairingQr } from './device-pairing'
import { fromBase64Url, toBase64Url } from './encoding'
import vectors from '../vectors/protocol/qr-sign-in/v1/vectors.json'
import { computeQrSignInSas, createQrSignInBrowserSession, encodeQrSignInOffer, encodeQrSignInQr, generateQrSignInKeyPair, openQrSignInMaterialHandle, parseQrSignInApprovedClaim, parseQrSignInQr, QR_SIGN_IN_SESSION_LIFETIME_SECONDS, QrSignInError, qrSignInRecipientKeyDigest, sealQrSignInEnvelope, type QrSignInAccountMemberKey, type QrSignInMaterial, type QrSignInRequest, type SealQrSignInInput } from './qr-sign-in'
import { xwingPublicKey } from './key-wrapper/suites/xwing-kem'
import { exportKey, importKey } from './testing/legacy/bytes'
import { decodeHex, encodeHex } from './vault-v2-bytes'

const vector = vectors.qrSignIn
const recipientPrivateKey = decodeHex(vector.recipientSeedHex)
const request: QrSignInRequest = {
  signInId: vector.signInIdBase64url,
  challenge: vector.challengeBase64url,
  keyPair: { privateKey: recipientPrivateKey, publicKey: fromBase64Url(vector.recipientPublicKeyBase64url) },
}
const session = {
  accountId: vector.accountId,
  signInId: vector.signInIdBase64url,
  challenge: vector.challengeBase64url,
  recipientPublicKeyDigest: vector.recipientPublicKeySha256Base64url,
}
const approved = { state: 'approved', accountId: vector.accountId, ...vector.envelope } as const
const account = (value = vector.account): QrSignInAccountMemberKey => ({
  memberPublicKey: fromBase64Url(value.memberPublicKeyBase64url),
  memberKeyVersion: value.memberKeyVersion,
  memberKeySuiteId: value.memberKeySuiteId,
})
const material = (): QrSignInMaterial => ({
  memberPrivateKey: importKey('member-private-key', decodeHex(vector.material.memberPrivateKeyHex)),
  memberKeyVersion: vector.material.memberKeyVersion,
  memberKeySuiteId: vector.material.memberKeySuiteId,
  accountSecret: fromBase64Url(vector.material.accountSecretBase64url),
})

/** The material with the Member key as bytes, to compare two openings. */
const materialBytes = (value: QrSignInMaterial) => ({ ...value, memberPrivateKey: exportKey(value.memberPrivateKey) })

async function errorCode(action: () => unknown): Promise<string | undefined> {
  try {
    await action()
  } catch (error) {
    return error instanceof QrSignInError ? error.code : `unexpected: ${String(error)}`
  }
  return undefined
}

describe('QR sign-in v1 vectors', () => {
  it('encodes and parses the QR payload from the browser key', () => {
    expect(qrSignInRecipientKeyDigest(request.keyPair.publicKey)).toBe(vector.recipientPublicKeySha256Base64url)
    expect(encodeQrSignInQr(request)).toBe(vector.qr)
    expect(parseQrSignInQr(vector.qr)).toEqual({
      signInId: vector.signInIdBase64url,
      challenge: vector.challengeBase64url,
      recipientPublicKeyDigest: vector.recipientPublicKeySha256Base64url,
    })
  })

  it.each(vectors.qrNegative)('rejects QR $name', async ({ payload, error }) => {
    expect(await errorCode(() => parseQrSignInQr(payload))).toBe(error)
  })

  it('keeps QR sign-in and device-pairing codes apart', () => {
    expect(() => parsePairingQr(vector.qr)).toThrow()
  })

  it('matches the offer bytes and SAS, and the SAS changes with every input', () => {
    expect(encodeHex(encodeQrSignInOffer(session))).toBe(vector.offerBytesHex)
    expect(computeQrSignInSas(session)).toBe(vector.sas)
    expect(computeQrSignInSas({ ...parseQrSignInQr(vector.qr), accountId: vector.accountId })).toBe(vector.sas)
    for (const negative of vectors.sasNegative) {
      const changed = {
        accountId: negative.accountId ?? session.accountId,
        signInId: negative.signInIdBase64url ?? session.signInId,
        challenge: negative.challengeBase64url ?? session.challenge,
        recipientPublicKeyDigest: negative.recipientPublicKeySha256Base64url ?? session.recipientPublicKeyDigest,
      }
      expect(computeQrSignInSas(changed), negative.name).toBe(negative.sas)
      expect(negative.sas).not.toBe(vector.sas)
    }
  })

  it('opens the vector envelope with the browser bindings', async () => {
    const opened = await openQrSignInMaterialHandle(request, vector.accountId, approved, account())
    expect(materialBytes(opened)).toEqual(materialBytes(material()))
  })

  it.each(vectors.openNegative)('fails closed on $name', async (negative) => {
    const negativeRequest: QrSignInRequest = {
      signInId: negative.signInIdBase64url ?? request.signInId,
      challenge: negative.challengeBase64url ?? request.challenge,
      keyPair: negative.recipientSeedHex
        ? { privateKey: decodeHex(negative.recipientSeedHex), publicKey: xwingPublicKey(decodeHex(negative.recipientSeedHex)) }
        : request.keyPair,
    }
    const claim: Record<string, unknown> = {
      state: 'approved', accountId: negative.claimAccountId ?? vector.accountId, ...(negative.envelope ?? vector.envelope), ...negative.claimFields,
    }
    for (const field of negative.omitClaimFields ?? []) delete claim[field]
    expect(await errorCode(() => openQrSignInMaterialHandle(negativeRequest, negative.boundAccountId ?? vector.accountId, claim as never, account()))).toBe(negative.error)
  })

  it('separates the approved claim from the session fields of the sign-in response', () => {
    const response = { ...approved, accessToken: 'synthetic-access-token', expiresIn: 900 }
    expect(parseQrSignInApprovedClaim(response, ['accessToken', 'expiresIn'])).toEqual({
      claim: approved,
      session: { accessToken: 'synthetic-access-token', expiresIn: 900 },
    })
  })

  it.each([
    ['an unknown field', { ...approved, accessToken: 'synthetic-access-token', protocolVersion: 2 }],
    ['a missing claim field', { state: 'approved', accountId: vector.accountId, kemCiphertext: vector.envelope.kemCiphertext }],
    ['another state', { ...approved, state: 'bound' }],
    ['a non-object response', null],
  ])('rejects a sign-in response with %s as malformed-envelope', async (_case, response) => {
    expect(await errorCode(() => parseQrSignInApprovedClaim(response, ['accessToken']))).toBe('malformed-envelope')
  })

  it.each(vectors.browserSessionNegative)('rejects approved claims $name and wipes the key', async ({ claimsAtSeconds, error }) => {
    const keyPair = { ...request.keyPair, privateKey: request.keyPair.privateKey.slice() }
    const createdAt = Date.now()
    const browser = createQrSignInBrowserSession({ ...request, keyPair }, createdAt)
    const errors = []
    for (const seconds of claimsAtSeconds) errors.push(await errorCode(() => browser.open(vector.accountId, approved, account(), createdAt + seconds * 1000)))
    expect(errors.at(-1)).toBe(error)
    expect(keyPair.privateKey.every((byte) => byte === 0)).toBe(true)
  })

  it('opens one approved claim at the end of the session lifetime', async () => {
    const keyPair = { ...request.keyPair, privateKey: request.keyPair.privateKey.slice() }
    const createdAt = Date.now()
    const browser = createQrSignInBrowserSession({ ...request, keyPair }, createdAt)
    expect(materialBytes(await browser.open(vector.accountId, approved, account(), createdAt + QR_SIGN_IN_SESSION_LIFETIME_SECONDS * 1000))).toEqual(materialBytes(material()))
  })

  it('wipes the one-time key when the lifetime ends without an approved claim', async () => {
    vi.useFakeTimers()
    const keyPair = { ...request.keyPair, privateKey: request.keyPair.privateKey.slice() }
    const browser = createQrSignInBrowserSession({ ...request, keyPair })
    vi.advanceTimersByTime(QR_SIGN_IN_SESSION_LIFETIME_SECONDS * 1000)
    expect(keyPair.privateKey.every((byte) => byte === 0)).toBe(true)
    expect(await errorCode(() => browser.open(vector.accountId, approved, account()))).toBe('sign-in-expired')
    vi.useRealTimers()
  })

  it('wipes the one-time key when the session is disposed', async () => {
    const keyPair = { ...request.keyPair, privateKey: request.keyPair.privateKey.slice() }
    const browser = createQrSignInBrowserSession({ ...request, keyPair })
    browser.dispose()
    expect(keyPair.privateKey.every((byte) => byte === 0)).toBe(true)
    expect(await errorCode(() => browser.open(vector.accountId, approved, account()))).toBe('sign-in-consumed')
  })

  it.each(vectors.memberKeyNegative)('rejects the opened material on $name', async ({ account: other, error }) => {
    expect(await errorCode(() => openQrSignInMaterialHandle(request, vector.accountId, approved, account(other)))).toBe(error)
  })
})

describe('QR sign-in round trip', () => {
  async function liveRequest(): Promise<QrSignInRequest> {
    return { signInId: vector.signInIdBase64url, challenge: vector.challengeBase64url, keyPair: await generateQrSignInKeyPair() }
  }

  function phoneInput(browser: QrSignInRequest, overrides: Partial<SealQrSignInInput> = {}): SealQrSignInInput {
    return {
      accountId: vector.accountId,
      scanned: parseQrSignInQr(encodeQrSignInQr(browser)),
      served: { challenge: browser.challenge, recipientPublicKey: browser.keyPair.publicKey },
      sasConfirmed: true,
      ...overrides,
    }
  }

  it('delivers the sign-in material and both devices show the same SAS', async () => {
    const browser = await liveRequest()
    const input = phoneInput(browser)
    const phoneSas = computeQrSignInSas({ accountId: input.accountId, ...input.scanned })
    const browserSas = computeQrSignInSas({
      accountId: vector.accountId,
      signInId: browser.signInId,
      challenge: browser.challenge,
      recipientPublicKeyDigest: qrSignInRecipientKeyDigest(browser.keyPair.publicKey),
    })
    expect(phoneSas).toBe(browserSas)

    const envelope = await sealQrSignInEnvelope(input, material())
    expect(fromBase64Url(envelope.kemCiphertext)).toHaveLength(1120)
    expect(fromBase64Url(envelope.ciphertext)).toHaveLength(102)
    const opened = await openQrSignInMaterialHandle(browser, vector.accountId, { state: 'approved', accountId: vector.accountId, ...envelope }, account())
    expect(materialBytes(opened)).toEqual(materialBytes(material()))
  })

  it('opens the material with the Member key as a handle only for the account key', async () => {
    const browser = await liveRequest()
    const envelope = await sealQrSignInEnvelope(phoneInput(browser), material())
    const approved = { state: 'approved' as const, accountId: vector.accountId, ...envelope }
    const opened = await openQrSignInMaterialHandle(browser, vector.accountId, approved, account())
    expect(opened.memberPrivateKey.kind).toBe('member-private-key')
    expect(opened.memberPrivateKey.matches(material().memberPrivateKey)).toBe(true)
    expect({ ...opened, memberPrivateKey: undefined }).toEqual({ ...material(), memberPrivateKey: undefined })
    opened.memberPrivateKey.free()
    expect(await errorCode(() => openQrSignInMaterialHandle(browser, vector.accountId, approved, { ...account(), memberKeyVersion: account().memberKeyVersion + 1 })))
      .toBe('member-key-mismatch')
  })

  it('seals nothing for a substituted key or challenge, or without SAS confirmation', async () => {
    const browser = await liveRequest()
    const attacker = await generateQrSignInKeyPair()
    expect(await errorCode(() => sealQrSignInEnvelope(phoneInput(browser, {
      served: { challenge: browser.challenge, recipientPublicKey: attacker.publicKey },
    }), material()))).toBe('recipient-key-digest-mismatch')
    expect(await errorCode(() => sealQrSignInEnvelope(phoneInput(browser, {
      served: { challenge: toBase64Url(new Uint8Array(32).fill(0x62)), recipientPublicKey: browser.keyPair.publicKey },
    }), material()))).toBe('challenge-mismatch')
    const unconfirmed = { ...phoneInput(browser), sasConfirmed: false } as unknown as SealQrSignInInput
    expect(await errorCode(() => sealQrSignInEnvelope(unconfirmed, material()))).toBe('sas-not-confirmed')
  })

  it('rejects malformed or unsupported material before sealing', async () => {
    const browser = await liveRequest()
    expect(await errorCode(() => sealQrSignInEnvelope(phoneInput(browser), { ...material(), memberKeyVersion: 0 }))).toBe('malformed-material')
    expect(await errorCode(() => sealQrSignInEnvelope(phoneInput(browser), { ...material(), accountSecret: new Uint8Array(31) }))).toBe('malformed-material')
    expect(await errorCode(() => sealQrSignInEnvelope(phoneInput(browser), {
      ...material(), memberKeySuiteId: 'palladin-x25519-sealed-box-v1',
    }))).toBe('unsupported-member-key-suite')
  })

  it('binds the envelope to the account the phone is signed in to', async () => {
    const browser = await liveRequest()
    const envelope = await sealQrSignInEnvelope(phoneInput(browser), material())
    const otherAccount = '00112233-4455-6677-8899-aabbccddeef0'
    expect(await errorCode(() => openQrSignInMaterialHandle(browser, otherAccount, { state: 'approved', accountId: otherAccount, ...envelope }, account()))).toBe('aead-failure')
  })
})
