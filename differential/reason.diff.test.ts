/**
 * Removal gate, step 5: opening an Agent's encrypted reason. Fixtures come from the reference
 * producers (frozen Ed25519 and hybrid signatures); mutations of every bound coordinate, the
 * signature identity and the plaintext must give the same outcome in both implementations.
 */
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import * as current from '../src/reason-protocol'
import * as reference from './reference/src/reason-protocol'
import * as ref from './reference/src/index'
import { deriveVaultSubkey } from './reference/src/hkdf'
import { sealVaultEnvelope, toEnvelopeDescriptor } from './reference/src/vault-envelope'
import { generateSigningKeyPair, signWithSuite } from './reference/src/signature-suite/signature-suite'
import { fingerprint32ByteKey } from './reference/src/signing-key-fingerprint'
import { RUNS, exact, outcomeAsync, settings } from './harness'
import { importKey } from '../src/testing/legacy/bytes'

const expected = {
  organizationId: '00112233-4455-6677-8899-aabbccddeeff', vaultId: '11112222-3333-4444-8555-666677778888',
  entryId: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee', grantId: '12345678-1234-4234-8234-1234567890ab',
  agentId: 'fedcba98-7654-4321-8765-abcdefabcdef', vaultAgentMessageKeySuiteId: 'palladin-xwing-v1',
}

async function fixture(plaintext: string, vaultKey: Uint8Array, dek: Uint8Array, hybrid: boolean) {
  const suite = expected.vaultAgentMessageKeySuiteId
  const recipient = await ref.generateRecipientKeyPair()
  const fingerprint = ref.computeRecipientFingerprint(suite, 4, recipient.publicKey)
  const scope = { organizationId: expected.organizationId, vaultId: expected.vaultId, entryId: expected.entryId,
    grantOrRequestId: expected.grantId, agentId: expected.agentId }
  const descriptor = {
    protocolVersion: 2, cryptoSuiteId: 'palladin-vault-xchacha-v1', purpose: 9, scope,
    resourceRevision: '1', keyVersion: 1, memberKeyGeneration: 1,
    binding: { wrapperSuiteId: suite, recipientKeyVersion: 1, recipientKeyFingerprint: ref.toBase64Url(fingerprint), requestedMethods: 1 },
  }
  const extension = { wrapperSuiteId: suite, recipientKeyVersion: 1, recipientKeyFingerprint: fingerprint, methods: 1 }
  const { resourceRevision: _r, ...kdf } = toEnvelopeDescriptor(descriptor as never)
  const encrypted = await sealVaultEnvelope(descriptor as never, new TextEncoder().encode(plaintext), await deriveVaultSubkey(dek, kdf), extension)
  const aad = ref.encodeCanonicalEnvelopeAad(toEnvelopeDescriptor(descriptor as never), extension)
  const wrapper = { protocolVersion: 2, wrapperSuiteId: suite, purpose: 3, scope, resourceRevision: '1', wrappedKeyVersion: 1,
    memberKeyGeneration: 1, recipientKeyKind: 4, recipientKeyVersion: 1, recipientFingerprint: ref.toBase64Url(fingerprint),
    parentDescriptorHash: ref.toBase64Url(ref.sha256Digest(aad)) }
  const encodedSealedKeyPackage = await ref.sealKey(wrapper, dek, { keySuiteId: suite, keyKind: 4, keyVersion: 1, publicKey: recipient.publicKey })
  const payload = ref.fromBase64Url(encrypted.encodedSuitePayload), sealed = ref.fromBase64Url(encodedSealedKeyPackage)
  let envelope: Record<string, unknown>, identity: Record<string, unknown>
  if (hybrid) {
    const signing = await generateSigningKeyPair('palladin-ed25519-mldsa65-v1')
    const publication = { signatureSuiteId: signing.signatureSuiteId, keyKind: 2, keyVersion: 3, publicKey: ref.toBase64Url(signing.publicKey) }
    const signingKey = { signatureSuiteId: signing.signatureSuiteId, agentSigningKeyVersion: 3 }
    const transcript = reference.encryptedReasonTranscript(aad, payload, suite, sealed, signingKey)
    const signature = await signWithSuite(signing.signatureSuiteId, signing.privateKey, 'PLDNV2SIG:ENCRYPTED-REASON:', transcript)
    envelope = { ...encrypted, agentSignature: signature, ...signingKey, wrappedReasonDek: { descriptor: wrapper, encodedSealedKeyPackage } }
    identity = { publicKey: '', keyVersion: 1, keyFingerprint: '', current: publication }
  } else {
    const sodium = await ref.loadSodium()
    const signing = sodium.crypto_sign_keypair()
    const transcript = reference.encryptedReasonTranscript(aad, payload, suite, sealed)
    envelope = { ...encrypted, agentSignature: ref.toBase64Url(sodium.crypto_sign_detached(transcript, signing.privateKey)), wrappedReasonDek: { descriptor: wrapper, encodedSealedKeyPackage } }
    identity = { publicKey: ref.toBase64(signing.publicKey), keyVersion: 1,
      keyFingerprint: ref.toBase64Url(fingerprint32ByteKey(signing.publicKey, 2)) }
  }
  const privateDescriptor = { protocolVersion: 2, cryptoSuiteId: 'palladin-vault-xchacha-v1', purpose: 3,
    scope: { organizationId: expected.organizationId, vaultId: expected.vaultId }, resourceRevision: '1', keyVersion: 1,
    memberKeyGeneration: 1, binding: { wrappingVaultKeyVersion: 1 } }
  const { resourceRevision: _p, ...privateKdf } = toEnvelopeDescriptor(privateDescriptor as never)
  const privateEnvelope = await sealVaultEnvelope(privateDescriptor as never, recipient.privateKey,
    await deriveVaultSubkey(vaultKey, privateKdf), { wrappingVkVersion: 1 })
  return { envelope, privateEnvelope, identity }
}

const mutations = [
  'none', 'expected.entryId', 'expected.grantId', 'expected.agentId', 'expected.organizationId', 'expected.suite',
  'descriptor.resourceRevision', 'descriptor.keyVersion', 'binding.requestedMethods', 'wrapper.parentDescriptorHash',
  'wrapper.recipientKeyVersion', 'signature', 'signatureSuiteId', 'agentSigningKeyVersion', 'identity.keyVersion',
  'identity.acceptFrozen', 'identity.current', 'privateKeys.empty', 'payload',
] as const

function mutate(f: Awaited<ReturnType<typeof fixture>>, mutation: (typeof mutations)[number]) {
  const envelope = structuredClone(f.envelope) as any
  const identity = structuredClone(f.identity) as any
  let exp: any = { ...expected }
  let keys: unknown[] = [f.privateEnvelope]
  const flip = (value: string) => (value[3] === 'A' ? 'B' : 'A') + value.slice(1)
  switch (mutation) {
    case 'expected.entryId': exp.entryId = '99999999-bbbb-4ccc-8ddd-eeeeeeeeeeee'; break
    case 'expected.grantId': exp = { ...exp, grantId: undefined }; break
    case 'expected.agentId': exp.agentId = 'fedcba98-7654-4321-8765-abcdefabcdea'; break
    case 'expected.organizationId': exp.organizationId = '00112233-4455-6677-8899-aabbccddeefe'; break
    case 'expected.suite': exp.vaultAgentMessageKeySuiteId = 'palladin-x25519-sealed-box-v1'; break
    case 'descriptor.resourceRevision': envelope.descriptor.resourceRevision = '2'; envelope.wrappedReasonDek.descriptor.resourceRevision = '2'; break
    case 'descriptor.keyVersion': envelope.descriptor.keyVersion = 2; break
    case 'binding.requestedMethods': envelope.descriptor.binding.requestedMethods = 3; break
    case 'wrapper.parentDescriptorHash': delete envelope.wrappedReasonDek.descriptor.parentDescriptorHash; break
    case 'wrapper.recipientKeyVersion': envelope.wrappedReasonDek.descriptor.recipientKeyVersion = 2; break
    case 'signature': envelope.agentSignature = flip(envelope.agentSignature); break
    case 'signatureSuiteId': envelope.signatureSuiteId = 'palladin-ed25519-v1'; break
    case 'agentSigningKeyVersion': envelope.agentSigningKeyVersion = 7; break
    case 'identity.keyVersion': identity.keyVersion = 2; break
    case 'identity.acceptFrozen': identity.current = { signatureSuiteId: 'palladin-ed25519-mldsa65-v1', keyKind: 2, keyVersion: 1, publicKey: "AA" }; identity.acceptFrozenAfterRotation = true; break
    case 'identity.current': delete identity.current; break
    case 'privateKeys.empty': keys = []; break
    case 'payload': envelope.encodedSuitePayload = flip(envelope.encodedSuitePayload); break
  }
  return { envelope, identity, exp, keys }
}

describe('encrypted reason', () => {
  it('opens identically and rejects the same mutations', async () => {
    await fc.assert(fc.asyncProperty(
      exact(32), exact(32), fc.boolean(), fc.constantFrom(...mutations),
      fc.oneof(fc.string({ minLength: 1, maxLength: 40 }).map(reason => JSON.stringify({ reason })),
        fc.constantFrom('{}', '{"reason":""}', '{"reason":1}', '{"reason":"a","x":1}', 'not json', '[1]', 'null')),
      async (vaultKey, dek, hybrid, mutation, plaintext) => {
        const f = await fixture(plaintext, vaultKey, dek, hybrid)
        const m = mutate(f, mutation)
        const left = await outcomeAsync(() => current.openEncryptedReason(m.envelope, m.keys as never, importKey('vault-key', vaultKey), m.identity, m.exp))
        const right = await outcomeAsync(() => reference.openEncryptedReason(m.envelope, m.keys as never, vaultKey, m.identity, m.exp))
        expect(left).toEqual(right)
      }), settings(Math.min(RUNS, 1_000)))
  })

  it('transcripts agree byte for byte', () => {
    fc.assert(fc.property(fc.uint8Array({ maxLength: 300 }), fc.uint8Array({ maxLength: 300 }), fc.string({ maxLength: 40 }),
      fc.uint8Array({ maxLength: 200 }), fc.option(fc.record({ signatureSuiteId: fc.string({ maxLength: 40 }), agentSigningKeyVersion: fc.nat() }), { nil: undefined }),
      (descriptor, payload, suite, wrapper, signingKey) => {
        expect(current.encryptedReasonTranscript(descriptor, payload, suite, wrapper, signingKey))
          .toEqual(reference.encryptedReasonTranscript(descriptor, payload, suite, wrapper, signingKey))
      }), settings(RUNS))
  })
})

it('the unmutated fixtures open in both signature formats', async () => {
  for (const hybrid of [false, true]) {
    const vaultKey = new Uint8Array(32).fill(1)
    const f = await fixture('{"reason":"Synthetic"}', vaultKey, new Uint8Array(32).fill(2), hybrid)
    expect(await current.openEncryptedReason(f.envelope as never, [f.privateEnvelope] as never, importKey('vault-key', vaultKey), f.identity as never, expected)).toBe('Synthetic')
  }
})
