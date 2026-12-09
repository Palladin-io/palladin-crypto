import { describe, expect, it } from 'vitest'
import vectors from '../vectors/local/account-private-key-v1/vectors.json'
import { fromBase64Url } from './encoding'
import { deriveIdentityV2, deriveIdentityV2Keys } from './identity-account-secret'
import { deriveIdentityV1, deriveIdentityV1Keys } from './identity-kdf'
import { openAccountPrivateKey, openAccountPrivateKeyHandle, sealAccountPrivateKey } from './account-private-key'
import { decryptPresentationAsset, encryptPresentationAsset } from './presentation-asset'
import assetVectors from '../vectors/local/presentation-asset-v1/vectors.json'
import { compositeSign, compositeVerify } from './signature-suite/suites/ed25519-mldsa65-v1'
import { deriveSigningPublicKey, generateSigningKeyPairHandle } from './signature-suite/signature-suite'
import recoveryVectors from '../vectors/local/recovery-key-v1/vectors.json'
import { deriveRecoveryKeyHandle } from './argon2'
import { deriveRecipientPublicKey, generateRecipientKeyPairHandle } from './key-wrapper/key-wrapper'
import { generateAccountKeyPairHandle } from './account-private-key'
import { LibsodiumProvider } from './provider/libsodium-provider'
import { exportMasterKeyForDeviceEnvelope, importMasterKeyFromDeviceEnvelope, KeyHandleError, SecretKeyHandle } from './key-handle'

const accountId = '0190a3c4-1111-7aaa-8bbb-000000000001'
const salt = new Uint8Array(16).fill(3)

describe('secret key handles', () => {
  it('derive the same Master Key as the byte KDFs without exposing it', async () => {
    const v1 = await deriveIdentityV1Keys('correct horse', accountId, salt)
    const legacyV1 = await deriveIdentityV1('correct horse', accountId, salt)
    expect(v1.authCredential).toEqual(legacyV1.authCredential)
    expect(v1.masterKey.kind).toBe('master-key')
    expect(exportMasterKeyForDeviceEnvelope(v1.masterKey)).toEqual(legacyV1.masterKey)

    const secret = new Uint8Array(32).fill(9)
    const v2 = await deriveIdentityV2Keys('correct horse', secret, accountId, salt)
    const legacyV2 = await deriveIdentityV2('correct horse', secret, accountId, salt)
    expect(v2.authCredential).toEqual(legacyV2.authCredential)
    expect(exportMasterKeyForDeviceEnvelope(v2.masterKey)).toEqual(legacyV2.masterKey)
    v1.masterKey.free()
    v2.masterKey.free()
  })

  it('open the account private key into a handle and reseal it under a Master Key handle', () => {
    const vector = vectors.positive[0]
    const opened = fromBase64Url(vector.wrappingKey)
    const master = importMasterKeyFromDeviceEnvelope(opened)
    expect(opened.every((byte) => byte === 0)).toBe(true)
    const privateKey = openAccountPrivateKeyHandle(fromBase64Url(vector.sealed), master)
    expect(privateKey.kind).toBe('account-private-key')
    expect(openAccountPrivateKey(sealAccountPrivateKey(privateKey, master), master)).toEqual(fromBase64Url(vector.privateKey))
    expect(() => exportMasterKeyForDeviceEnvelope(privateKey)).toThrow(KeyHandleError)
    expect(() => sealAccountPrivateKey(master, master)).toThrow(expect.objectContaining({ code: 'key-kind' }))
    privateKey.free()
    master.free()
  })

  it('reject a key of another kind and a freed handle', () => {
    const vector = assetVectors.positive[0]
    const scope = { ...vector.scope, target: 1 as const }
    const vaultKey = SecretKeyHandle.importBytes('vault-key', fromBase64Url(assetVectors.baseKey))
    expect(decryptPresentationAsset(fromBase64Url(vector.container), scope, vaultKey).bytes).toEqual(fromBase64Url(vector.plaintext))
    const masterKey = SecretKeyHandle.importBytes('master-key', fromBase64Url(assetVectors.baseKey))
    expect(() => encryptPresentationAsset(fromBase64Url(vector.plaintext), 'image/png', scope, masterKey))
      .toThrow(expect.objectContaining({ code: 'key-kind' }))
    vaultKey.free()
    expect(() => decryptPresentationAsset(fromBase64Url(vector.container), scope, vaultKey)).toThrow()
    masterKey.free()
  })

  it('sign with a generated signing key handle and refuse other kinds', async () => {
    const pair = await generateSigningKeyPairHandle('palladin-ed25519-mldsa65-v1')
    expect(pair.privateKey.kind).toBe('signing-private-key')
    expect(await deriveSigningPublicKey('palladin-ed25519-mldsa65-v1', pair.privateKey)).toEqual(pair.publicKey)
    const message = new TextEncoder().encode('synthetic')
    const context = new TextEncoder().encode('PLDN-TEST')
    expect(await compositeVerify(pair.publicKey, message, context, await compositeSign(pair.privateKey, message, context))).toBe(true)
    const vaultKey = SecretKeyHandle.importBytes('vault-key', new Uint8Array(64))
    await expect(compositeSign(vaultKey, message, context)).rejects.toThrow(expect.objectContaining({ code: 'key-kind' }))
    vaultKey.free()
    pair.privateKey.free()
  })

  it('derive the Recovery Key into a handle that opens the account private key and compares in constant time', async () => {
    const vector = recoveryVectors.positive[0]
    const recoveryKey = await deriveRecoveryKeyHandle(vector.phrase, fromBase64Url(vector.salt))
    expect(recoveryKey.kind).toBe('recovery-key')
    expect(openAccountPrivateKey(fromBase64Url(vector.sealedPrivateKey), recoveryKey, 'recovery-key')).toEqual(fromBase64Url(vector.privateKey))
    const same = SecretKeyHandle.importBytes('recovery-key', fromBase64Url(vector.recoveryKey))
    const otherKind = SecretKeyHandle.importBytes('master-key', fromBase64Url(vector.recoveryKey))
    expect(recoveryKey.matches(same)).toBe(true)
    expect(recoveryKey.matches(otherKind)).toBe(false)
    for (const handle of [recoveryKey, same, otherKind]) handle.free()
  })

  it('generate Member and account key pairs whose private keys stay in the core', async () => {
    const member = await generateRecipientKeyPairHandle()
    expect(member.privateKey.kind).toBe('member-private-key')
    expect(await deriveRecipientPublicKey(member.keySuiteId, member.privateKey)).toEqual(member.publicKey)
    const account = await generateAccountKeyPairHandle()
    expect(account.privateKey.kind).toBe('account-private-key')
    const master = SecretKeyHandle.importBytes('master-key', new Uint8Array(32).fill(4))
    const privateBytes = openAccountPrivateKey(sealAccountPrivateKey(account.privateKey, master), master)
    const provider = new LibsodiumProvider()
    await provider.ready()
    expect(provider.scalarMultBase(privateBytes)).toEqual(account.publicKey)
    for (const handle of [member.privateKey, account.privateKey, master]) handle.free()
  })
})
