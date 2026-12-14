import { describe, expect, it } from 'vitest'
import rawVectors from '../vectors/protocol/extension-connect/v1/vectors.json'
import {
  createExtensionConnectRecipient, ExtensionConnectError, parseExtensionConnectMessage, sealExtensionConnectMaterial,
  verifyExtensionConnectRedeem, type ExtensionConnectContext, type ExtensionConnectExpected, type ExtensionConnectMessageType,
  type ExtensionConnectPanelAuthority,
} from './extension-connect'
import { fromBase64Url, toBase64Url } from './encoding'
import { sealAccountPrivateKey } from './account-private-key'
import { hashSharedUnlockKeyContext, type SharedUnlockKeyContext } from './shared-unlock-key-context'
import { xwingPublicKey } from './key-wrapper/suites/xwing-kem'
import { KeyHandleError } from './key-handle'
import { exportKey, importKey } from './testing/legacy/bytes'
import { extensionConnectRecipientFromSeed } from './testing/protocol-vectors'
import { openExtensionConnectOfferWithSeed, sealExtensionConnectGrantWithRandomness, sealExtensionConnectMaterialWithRandomness } from './test-vectors'

interface CaseExpected extends ExtensionConnectExpected { connectNonce: string, recipientSeedHex: string }
const vectors = rawVectors as unknown as {
  positive: {
    synthetic: Record<string, string>
    recipientPublicKey: string
    expected: CaseExpected
    keyContext: SharedUnlockKeyContext
    messages: Record<string, Record<string, unknown> & { envelope?: { context: ExtensionConnectContext } }>
    issue: { request: Record<string, string>, response: { context: ExtensionConnectContext, grantKemCiphertext: string, grantCiphertext: string } }
    redeem: { response: Record<string, unknown> }
  }
  messageNegative: Array<{ type: ExtensionConnectMessageType, name: string, message: unknown, error: string }>
  openNegative: Array<{ name: string, expected: CaseExpected, offer: unknown, error: string }>
  bindingNegative: Array<{ name: string, response: unknown, error: string }>
}
const { positive } = vectors
const offer = positive.messages.offer
const context = positive.issue.response.context
const hex = (value: string) => Uint8Array.from(value.match(/../g)!.map((byte) => parseInt(byte, 16)))
const synthetic = (name: string) => fromBase64Url(positive.synthetic[name])
const expectedOf = ({ apiOrigin, webOrigin, senderOrigin, extensionId, declinedAccountId }: CaseExpected): ExtensionConnectExpected =>
  ({ apiOrigin, webOrigin, senderOrigin, extensionId, declinedAccountId })
const recipientFor = (expected: CaseExpected) => extensionConnectRecipientFromSeed(hex(expected.recipientSeedHex), expected.connectNonce)
const authority: ExtensionConnectPanelAuthority = {
  apiOrigin: context.apiOrigin, webOrigin: context.webOrigin, extensionId: context.extensionId,
  accountId: context.accountId, organizationId: context.organizationId,
}
const codeOf = async (action: () => unknown): Promise<string> => {
  try { await action(); return 'accepted' } catch (error) {
    if (!(error instanceof ExtensionConnectError)) throw error
    return error.code
  }
}

describe('extension connect v1 vectors', () => {
  it('opens the golden offer into a MasterKey handle, the Account Secret and the grant secret', async () => {
    const recipient = recipientFor(positive.expected)
    expect(recipient.request).toEqual(positive.messages.request)
    const opened = await recipient.open(offer, expectedOf(positive.expected))
    expect(opened.masterKey.kind).toBe('master-key')
    expect(exportKey(opened.masterKey)).toEqual(synthetic('masterKeyBase64url'))
    expect(opened.accountSecret).toEqual(synthetic('accountSecretBase64url'))
    expect(opened.grantSecret).toBe(positive.synthetic.grantSecretBase64url)
    expect(opened.context).toEqual(context)
    expect(await codeOf(() => recipient.open(offer, expectedOf(positive.expected)))).toBe('cancelled')
    opened.masterKey.free()
  })

  for (const { name, expected, offer: negativeOffer, error } of vectors.openNegative) {
    it(`rejects ${name} with ${error} and consumes the one-time key`, async () => {
      const recipient = recipientFor(expected)
      expect(await codeOf(() => recipient.open(negativeOffer, expectedOf(expected)))).toBe(error)
      expect(await codeOf(() => recipient.open(offer, expectedOf(positive.expected)))).toBe('cancelled')
    })
  }

  it('validates every message', () => {
    for (const type of ['hello', 'request', 'unavailable', 'ack'] as const) parseExtensionConnectMessage(type, positive.messages[type])
    for (const { type, name, message, error } of vectors.messageNegative) {
      expect(() => parseExtensionConnectMessage(type, message), name).toThrow(expect.objectContaining({ code: error }))
    }
  })

  it('reseals both halves byte for byte', () => {
    expect(sealExtensionConnectGrantWithRandomness(context, positive.recipientPublicKey, synthetic('grantSecretBase64url'),
      hex(positive.synthetic.grantEncapsulationRandomnessHex))).toEqual({
      grantKemCiphertext: positive.issue.response.grantKemCiphertext, grantCiphertext: positive.issue.response.grantCiphertext,
    })
    expect(sealExtensionConnectMaterialWithRandomness({
      authority, request: positive.messages.request, issued: positive.issue.response,
      masterKey: synthetic('masterKeyBase64url'), accountSecret: synthetic('accountSecretBase64url'),
    }, hex(positive.synthetic.materialEncapsulationRandomnessHex))).toEqual(offer.envelope)
    const opened = openExtensionConnectOfferWithSeed(hex(positive.expected.recipientSeedHex), positive.expected.connectNonce, offer, expectedOf(positive.expected))
    expect(opened.masterKey).toEqual(synthetic('masterKeyBase64url'))
  })

  it('rejects every bindingNegative redeem response', () => {
    const masterKey = importKey('master-key', synthetic('masterKeyBase64url'))
    for (const { name, response, error } of vectors.bindingNegative) {
      expect(() => verifyExtensionConnectRedeem(context, response, masterKey), name).toThrow(expect.objectContaining({ code: error }))
    }
    masterKey.free()
  })
})

describe('extension connect panel and extension', () => {
  it('panel seals from a MasterKey handle to a fresh recipient, which redeems and verifies the member key', async () => {
    const recipient = await createExtensionConnectRecipient()
    const { connectNonce, recipientPublicKey } = recipient.request
    expect(fromBase64Url(recipientPublicKey)).toHaveLength(1216)
    parseExtensionConnectMessage('request', recipient.request)

    const masterKeyBytes = synthetic('masterKeyBase64url')
    const memberSeed = new Uint8Array(32).fill(0x77)
    const masterKey = importKey('master-key', masterKeyBytes)
    const memberKey = importKey('member-private-key', memberSeed)
    const keyContext = { ...positive.keyContext, publicKey: toBase64Url(xwingPublicKey(memberSeed)),
      encryptedPrivateKey: toBase64Url(sealAccountPrivateKey(memberKey, masterKey)) }
    const issuedContext = { ...context, connectNonce, keyContextDigest: await hashSharedUnlockKeyContext(keyContext) }
    const grant = sealExtensionConnectGrantWithRandomness(issuedContext, recipientPublicKey, synthetic('grantSecretBase64url'), new Uint8Array(64).fill(1))
    const accountSecret = synthetic('accountSecretBase64url')
    const envelope = await sealExtensionConnectMaterial({
      authority, request: recipient.request, issued: { context: issuedContext, ...grant }, masterKey, accountSecret,
    })
    expect(accountSecret).toEqual(synthetic('accountSecretBase64url'))

    const opened = await recipient.open({ type: 'offer', envelope }, expectedOf(positive.expected))
    expect(opened.masterKey.matches(masterKey)).toBe(true)
    expect(opened.accountSecret).toEqual(accountSecret)
    expect(opened.grantSecret).toBe(positive.synthetic.grantSecretBase64url)

    const response = { ...positive.redeem.response, context: opened.context, keyContext }
    const member = verifyExtensionConnectRedeem(opened.context, response, opened.masterKey)
    expect(member.kind).toBe('member-private-key')
    expect(member.matches(memberKey)).toBe(true)
    const otherMasterKey = importKey('master-key', new Uint8Array(32).fill(0x66))
    expect(() => verifyExtensionConnectRedeem(opened.context, response, otherMasterKey)).toThrow(expect.objectContaining({ code: 'member-key-mismatch' }))
    for (const handle of [masterKey, memberKey, opened.masterKey, member, otherMasterKey]) handle.free()
  })

  it('panel refuses an issue response for another session or request, and a non-MasterKey handle', async () => {
    const request = positive.messages.request
    const issued = positive.issue.response
    const masterKey = importKey('master-key', synthetic('masterKeyBase64url'))
    const accountSecret = synthetic('accountSecretBase64url')
    const seal = (changes: Partial<ExtensionConnectPanelAuthority>, otherRequest: unknown = request) =>
      codeOf(() => sealExtensionConnectMaterial({ authority: { ...authority, ...changes }, request: otherRequest, issued, masterKey, accountSecret }))
    expect(await seal({ apiOrigin: 'https://api.other.example.test' })).toBe('environment-mismatch')
    expect(await seal({ webOrigin: 'https://other.example.test' })).toBe('origin-mismatch')
    expect(await seal({ extensionId: 'ponmlkjihgfedcbaponmlkjihgfedcba' })).toBe('extension-id-mismatch')
    expect(await seal({ organizationId: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb' })).toBe('binding')
    expect(await seal({}, { ...request, connectNonce: toBase64Url(new Uint8Array(32).fill(0x42)) })).toBe('nonce-mismatch')
    expect(await seal({}, vectors.messageNegative.find(({ name }) => name === 'request-key-fails-ml-kem-modulus-check')!.message)).toBe('public-key')
    const vaultKey = importKey('vault-key', synthetic('masterKeyBase64url'))
    await expect(sealExtensionConnectMaterial({ authority, request, issued, masterKey: vaultKey, accountSecret })).rejects.toBeInstanceOf(KeyHandleError)
    masterKey.free()
    vaultKey.free()
  })

  it('a disposed recipient refuses to open', async () => {
    const recipient = recipientFor(positive.expected)
    recipient.dispose()
    expect(await codeOf(() => recipient.open(offer, expectedOf(positive.expected)))).toBe('cancelled')
  })
})
