import { p256 } from '@noble/curves/nist.js'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { verifyAuthenticationResponse, verifyRegistrationResponse } from '@simplewebauthn/server'
import { describe, expect, it } from 'vitest'
import fixture from '../vectors/local/passkey-v1/vectors.json'
import * as plaintext from './current-vault-plaintext'
import type { MemberSecretV1, PasskeyContentV1 } from './current-vault-plaintext'
import { fromBase64Url, toBase64, toBase64Url } from './encoding'
import { openEntryShare, parseEntryShareSnapshot, prepareEntryShare } from './entry-share'
import { createEntryShareSnapshot, passkeyFromEntryShare } from './entry-share-selection'
import { buildCanonicalGrantEnvelope, buildCanonicalGrantEnvelopeV2 } from './grant-protocol'
import { createPasskey, normalizePasskeyPrivateKey, PasskeyError, selectPasskeyAlgorithm, signPasskeyAssertion, type CreatedPasskey, type CreatePasskeyInput, type PasskeyAssertion } from './passkey'
import { sha256Digest } from './portable-sha256'
import { createPasskeyWithRandomness, signPasskeyAssertionWithRandomness } from './test-vectors'
import { openCurrentMemberSecret, openHistoricalMemberSecret, openMemberIndex, resealCurrentCanonicalEntry, sealCurrentCanonicalEntry } from './entry-protocol'
import { openEntryKey } from './vault-keys'
import { generateRecipientKeyPair, importKey } from './testing/legacy/bytes'

const code = (operation: () => unknown): string | undefined => {
  try {
    operation()
    return undefined
  } catch (error) {
    expect(error).toBeInstanceOf(PasskeyError)
    return (error as PasskeyError).code
  }
}
const randomBytesSync = () => crypto.getRandomValues(new Uint8Array(32))
const template = fixture.memberSecrets[0].memberSecret as MemberSecretV1
const secretWith = (content: unknown): MemberSecretV1 => ({ ...template, content } as MemberSecretV1)
const encoded = (created: CreatedPasskey) => ({
  content: created.content, attestationObject: toBase64Url(created.attestationObject),
  authenticatorData: toBase64Url(created.authenticatorData), publicKey: toBase64Url(created.publicKey),
  publicKeyAlgorithm: created.publicKeyAlgorithm,
})
const encodedAssertion = (signed: PasskeyAssertion) => ({
  credentialId: toBase64Url(signed.credentialId), authenticatorData: toBase64Url(signed.authenticatorData),
  signature: toBase64Url(signed.signature), userHandle: signed.userHandle && toBase64Url(signed.userHandle),
})

describe('passkey vectors', () => {
  it('selects the algorithm', () => {
    for (const { algorithms, algorithm, error } of fixture.algorithmSelection) {
      if (error) expect(code(() => selectPasskeyAlgorithm(algorithms))).toBe(error)
      else expect(selectPasskeyAlgorithm(algorithms)).toBe(algorithm)
    }
  })

  it.each(fixture.keys)('imports a key: $name', ({ pkcs8, algorithm, privateKey, error }) => {
    const bytes = fromBase64Url(pkcs8)
    if (error) expect(code(() => normalizePasskeyPrivateKey(bytes))).toBe(error)
    else expect(normalizePasskeyPrivateKey(bytes)).toEqual({ algorithm, privateKey })
  })

  it.each(fixture.creations)('creates $name', ({ input, credentialId, privateKey, expected }) => {
    const created = createPasskeyWithRandomness(input, fromBase64Url(credentialId), fromBase64Url(privateKey))
    expect(encoded(created)).toEqual(expected)
  })

  it.each(fixture.rejectedCreations)('refuses to create: $name', ({ input, error }) => {
    expect(code(() => createPasskey(input as CreatePasskeyInput))).toBe(error)
  })

  it.each(fixture.assertions)('signs $name', ({ content, rpId, clientDataHash, deterministic, expected }) => {
    const [secret, hash] = [secretWith(content), fromBase64Url(clientDataHash)]
    expect(encodedAssertion(signPasskeyAssertionWithRandomness(secret, rpId, hash, new Uint8Array(32)))).toEqual(expected)
    if (!deterministic) expect(encodedAssertion(signPasskeyAssertion(secret, rpId, hash))).toEqual(expected)
  })

  it.each(fixture.memberSecrets)('stores and projects $name', ({ memberSecret, stored, memberIndex, agentDiscovery }) => {
    const secret = memberSecret as MemberSecretV1
    expect(plaintext.parseMemberSecret(new TextEncoder().encode(JSON.stringify(secret)))).toEqual(secret)
    expect(plaintext.parseMemberSecret(plaintext.encodeMemberSecret(secret))).toEqual(stored)
    expect(plaintext.projectMemberIndex(secret)).toEqual(memberIndex)
    expect(plaintext.projectAgentDiscovery(secret)).toEqual(agentDiscovery)
  })

  it.each(fixture.rejectedMemberSecrets)('refuses a MemberSecret: $name', ({ memberSecret }) => {
    expect(() => plaintext.encodeMemberSecret(memberSecret as never)).toThrow()
    expect(() => plaintext.parseMemberSecret(new TextEncoder().encode(JSON.stringify(memberSecret)))).toThrow()
  })
})

describe('a passkey is used, never read', () => {
  const secret = fixture.memberSecrets[2].memberSecret as MemberSecretV1
  const granted = Object.entries(secret.agentFieldAccess).filter(([, mode]) => mode.startsWith('onGrant')).map(([id]) => id)

  it('has no grantable field in GrantPayload v1-v3 or a Script reference', async () => {
    expect(granted).toContain('passkey.privateKey')
    // Only the inject-only signing set of GrantPayload v4 is offered.
    expect(plaintext.listGrantableFieldIds(secret)).toEqual(['passkey.algorithm', 'passkey.credentialId', 'passkey.privateKey', 'passkey.rpId', 'passkey.userHandle'])
    const agent = await generateRecipientKeyPair()
    for (const id of granted) {
      for (const project of [plaintext.projectGrantPayload, plaintext.projectGrantPayloadV2, plaintext.projectGrantPayloadV3, plaintext.projectScriptReferencePayload]) {
        await expect(project(secret, [id])).rejects.toThrow('not registered')
      }
      const input = {
        organizationId: '00112233-4455-6677-8899-aabbccddeeff', vaultId: '11112222-3333-4444-8555-666677778888',
        entryId: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee', grantId: 'bbbbbbbb-cccc-4ddd-8eee-ffffffffffff',
        agentId: 'cccccccc-dddd-4eee-8fff-000000000000', entryRevision: '1', memberKeyGeneration: 1,
        agentPublicKey: toBase64(agent.publicKey), agentKeySuiteId: agent.keySuiteId, recipientKeyVersion: 1,
        grantEnvelopeRevision: '1', grantKeyVersion: 1, approvedFieldIds: [id], approvedMethods: 4, secret,
      }
      await expect(buildCanonicalGrantEnvelope(input)).rejects.toThrow('GrantPayload v4')
      await expect(buildCanonicalGrantEnvelopeV2(input)).rejects.toThrow('GrantPayload v4')
    }
  })

  it('shares the whole passkey in palladin.entry-share.v1 and restores it for the recipient', async () => {
    // The imported passkey with FIDO2 extensions, without its TOTP field that has no value.
    const shared = { ...secret, content: { ...secret.content, customFields: secret.content.customFields.slice(0, 1) } } as MemberSecretV1
    const snapshot = createEntryShareSnapshot(shared)
    expect(snapshot.entryType).toBe('passkey')
    expect(snapshot.fields.find((field) => field.id === 'passkey.privateKey')?.type).toBe('concealed')
    const scope = {
      shareId: '11111111-1111-4111-8111-111111111111', organizationId: '22222222-2222-4222-8222-222222222222',
      vaultId: '33333333-3333-4333-8333-333333333333', entryId: '44444444-4444-4444-8444-444444444444',
      sourceRevision: '7', expiresAt: '2030-01-02T03:04:05Z',
    }
    const prepared = await prepareEntryShare(scope, snapshot)
    const received = await openEntryShare(prepared, scope, scope.shareId, prepared.key)
    const { notes: _notes, customFields: _fields, ...passkey } = shared.content as PasskeyContentV1
    expect(passkeyFromEntryShare(received)).toEqual(passkey)
    expect(received.fields.filter((field) => field.id === 'notes' || field.id.startsWith('custom:')).map((field) => field.value))
      .toEqual(['Synthetic note', '0000'])
  })

  it('refuses a passkey share that could not sign', () => {
    const snapshot = createEntryShareSnapshot(fixture.memberSecrets[1].memberSecret as MemberSecretV1)
    const without = (id: string) => ({ ...snapshot, fields: snapshot.fields.filter((field) => field.id !== id) })
    for (const id of ['passkey.credentialId', 'passkey.rpId', 'passkey.privateKey', 'passkey.algorithm', 'passkey.username']) {
      expect(() => parseEntryShareSnapshot(without(id)), id).toThrow()
    }
    const algorithm = (value: string) => ({ ...snapshot, fields: snapshot.fields.map((field) => field.id === 'passkey.algorithm' ? { ...field, value } : field) })
    expect(() => parseEntryShareSnapshot(algorithm('-257'))).toThrow()
    expect(() => parseEntryShareSnapshot({ ...snapshot, entryType: 'key' })).toThrow()
    expect(() => passkeyFromEntryShare({ ...snapshot, fields: [...snapshot.fields.filter((field) => field.id !== 'passkey.fido2Extensions'),
      { id: 'passkey.fido2Extensions', label: '', type: 'multiline', value: '[1]' }] })).toThrow()
  })

  it('signs only for the authorized rpId and a 32-byte hash', () => {
    const sign = (rpId: string, length = 32, from = secret) => code(() => signPasskeyAssertion(from, rpId, new Uint8Array(length)))
    expect(sign('login.example.com')).toBeUndefined()
    for (const rpId of ['example.com', 'evil.login.example.com', '']) expect(sign(rpId)).toBe('rp-id-mismatch')
    for (const length of [0, 31, 33]) expect(sign('login.example.com', length)).toBe('invalid-client-data-hash')
    expect(() => signPasskeyAssertion({ ...secret, unexpected: true } as never, 'login.example.com', new Uint8Array(32)))
      .toThrow(plaintext.PlaintextSchemaError)
  })
})

// ML-DSA reached WebCrypto in Node 24.7; on older versions only the @noble check below covers it.
const serverVerifiesMlDsa = await globalThis.crypto.subtle
  .importKey('jwk', { kty: 'AKP', alg: 'ML-DSA-65', pub: toBase64Url(ml_dsa65.keygen(new Uint8Array(32)).publicKey) } as JsonWebKey, 'ML-DSA-65', true, ['verify'])
  .then(() => true, () => false)

describe.each([
  { name: 'ES256', algorithm: -7, algorithms: [-7, -257], serverVerifies: true },
  { name: 'ML-DSA-65', algorithm: -49, algorithms: [-7, -49], serverVerifies: serverVerifiesMlDsa },
])('a fresh $name passkey', ({ algorithm, algorithms, serverVerifies }) => {
  const [origin, rpId] = ['https://login.example.com', 'example.com']
  const clientData = (type: string, challenge: string) => new TextEncoder().encode(JSON.stringify({ type, challenge, origin, crossOrigin: false }))
  const create = () => createPasskey({
    rpId, rpName: 'Example', userHandle: toBase64Url(new Uint8Array(16).fill(5)), username: 'user@example.com',
    userDisplayName: null, algorithms, createdAt: '2026-12-16T10:20:30Z',
  })
  // As a client does: the content goes through the sealed plaintext before it signs.
  const stored = (content: PasskeyContentV1) => plaintext.parseMemberSecret(plaintext.encodeMemberSecret(secretWith(content)))

  it.runIf(serverVerifies)('registers and signs in with an independent WebAuthn server', async () => {
    const created = create()
    const id = created.content.credentialId
    const registration = await verifyRegistrationResponse({
      response: {
        id, rawId: id, type: 'public-key', clientExtensionResults: {},
        response: { clientDataJSON: toBase64Url(clientData('webauthn.create', 'cmVnaXN0ZXI')), attestationObject: toBase64Url(created.attestationObject) },
      },
      expectedChallenge: 'cmVnaXN0ZXI', expectedOrigin: origin, expectedRPID: rpId, supportedAlgorithmIDs: [-7, -49], requireUserVerification: true,
    })
    expect(registration).toMatchObject({
      verified: true,
      registrationInfo: {
        fmt: 'none', aaguid: fixture.aaguid, credentialDeviceType: 'multiDevice', credentialBackedUp: true, userVerified: true,
        credential: { id, counter: 0 },
      },
    })
    const json = clientData('webauthn.get', 'bG9naW4')
    const signed = signPasskeyAssertion(stored(created.content), rpId, sha256Digest(json))
    const login = (signature: Uint8Array, expectedRPID = rpId) => verifyAuthenticationResponse({
      response: {
        id, rawId: id, type: 'public-key', clientExtensionResults: {},
        response: {
          clientDataJSON: toBase64Url(json), authenticatorData: toBase64Url(signed.authenticatorData),
          signature: toBase64Url(signature), userHandle: toBase64Url(signed.userHandle!),
        },
      },
      expectedChallenge: 'bG9naW4', expectedOrigin: origin, expectedRPID,
      credential: registration.registrationInfo!.credential, requireUserVerification: true,
    })
    await expect(login(signed.signature)).resolves.toMatchObject({
      verified: true, authenticationInfo: { newCounter: 0, userVerified: true, credentialDeviceType: 'multiDevice', credentialBackedUp: true },
    })
    const forged = signPasskeyAssertion(stored(created.content), rpId, new Uint8Array(32)).signature
    await expect(login(forged)).resolves.toMatchObject({ verified: false })
    await expect(login(signed.signature, 'example.org')).rejects.toThrow()
  })

  it('signs authenticatorData || clientDataHash verifiably with @noble', () => {
    const created = create()
    expect(created.publicKeyAlgorithm).toBe(algorithm)
    const hash = sha256Digest(clientData('webauthn.get', 'bG9naW4'))
    const { authenticatorData, signature } = signPasskeyAssertion(stored(created.content), rpId, hash)
    const message = new Uint8Array([...authenticatorData, ...hash])
    const verify = (data: Uint8Array) => algorithm === -7
      ? p256.verify(signature, data, created.publicKey.slice(26), { format: 'der', lowS: false })
      : ml_dsa65.verify(signature, data, created.publicKey.slice(22))
    expect(verify(message)).toBe(true)
    message[0] ^= 1
    expect(verify(message)).toBe(false)
  })
})

describe('a passkey Entry in a Vault-key rotation', () => {
  const coordinates = {
    organizationId: '00112233-4455-4677-8899-aabbccddeeff', vaultId: '11112222-3333-4444-8555-666677778888',
    entryId: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee', revision: '4', entryKeyVersion: 2,
    vaultKeyVersion: 1, vdkVersion: 1, memberKeyGeneration: 1,
  }
  const expected = { ...coordinates, revision: '4' }
  const cases = fixture.memberSecrets.flatMap(({ name, memberSecret, stored }) =>
    ([[1, 'created'], [3, 'archived'], [5, 'deleted']] as const).map(([operation, state]) => ({ name, state, operation, memberSecret, stored })))

  it.each(cases)('$name $state keeps its key and every field', async ({ memberSecret, stored, operation }) => {
    const [vaultKey, vdk, targetKey, targetVdk] = ['vault-key', 'vault-discovery-key', 'vault-key', 'vault-discovery-key']
      .map((kind) => importKey(kind as never, randomBytesSync()))
    const before = await sealCurrentCanonicalEntry(coordinates, memberSecret as MemberSecretV1, vaultKey, vdk, operation)
    const secret = await openCurrentMemberSecret(before.entryKey, before.memberSecret, vaultKey, expected)
    const dek = openEntryKey(before.entryKey, vaultKey, coordinates)
    const after = await resealCurrentCanonicalEntry({
      ...coordinates, entryKeyRevision: '2', vaultKeyVersion: 2, vdkVersion: 2, memberKeyGeneration: 2,
    }, secret, dek, targetKey, targetVdk, before.memberSecret.descriptor.binding.operation)
    dek.free()

    const rotated = await openCurrentMemberSecret(after.entryKey, after.memberSecret, targetKey, expected)
    expect(rotated).toEqual(secret)
    expect(rotated).toEqual(stored)
    expect(after.memberSecret.descriptor.binding.operation).toBe(operation)
    await expect(openMemberIndex(after.entryKey, after.memberIndex, targetKey, expected)).resolves.toMatchObject({ entryType: 'passkey' })
    await expect(openHistoricalMemberSecret(after.entryKey, before.memberSecret, targetKey, expected)).resolves.toEqual(secret)
    const { rpId } = rotated.content as PasskeyContentV1
    const hash = new Uint8Array(32).fill(7)
    expect(signPasskeyAssertionWithRandomness(rotated, rpId, hash, new Uint8Array(32)))
      .toEqual(signPasskeyAssertionWithRandomness(secret, rpId, hash, new Uint8Array(32)))
  })
})
