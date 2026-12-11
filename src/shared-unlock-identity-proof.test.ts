import { afterEach, expect, it, vi } from 'vitest'
import rawFixture from '../vectors/protocol/shared-unlock/v2/identity-proof-fixtures.json'
import { fromBase64Url, toBase64Url } from './encoding'
import { compositeSignWithRandomness } from './test-vectors'
import { verifyWithSuite, signingKeyFingerprint } from './signature-suite/signature-suite'
import { createSharedUnlockIdentityProofSigner, createSharedUnlockIdentityProofSignerWithKey, encodeSharedUnlockIdentityProof } from './shared-unlock-identity-proof'
import type { SharedUnlockProofPurpose, SharedUnlockIdentityProofContext, SharedUnlockIdentityProofSignerOptions } from './shared-unlock-identity-proof'
import { importKey } from './testing/legacy/bytes'
import type { SecretKeyHandle } from './key-handle'

const fixture = rawFixture as typeof rawFixture & { positive: { purpose: SharedUnlockProofPurpose }[] }
const CONTEXT = 'PLDNV2SIG:SHARED-UNLOCK-PROOF:'
afterEach(() => vi.restoreAllMocks())
function signer(extra: Partial<SharedUnlockIdentityProofSignerOptions> = {}) {
  const privateKey = Uint8Array.from(fixture.syntheticPrivateKeyHex.match(/../g) ?? [], pair => parseInt(pair, 16))
  const handle = importKey('signing-private-key', privateKey)
  const participant = createSharedUnlockIdentityProofSignerWithKey(
    { assertCurrent: () => {}, now: () => fixture.positive[0].context.issuedAtMs, ...extra },
    handle, fixture.positive[0].recipientProofPublicKey)
  return { participant, privateKey, handle }
}
/** A freed handle no longer reaches its key. */
function freed(handle: SecretKeyHandle): boolean {
  try {
    void handle.kind
    return false
  } catch {
    return true
  }
}
async function verify(publicKey: string, message: Uint8Array, signature: string) {
  const publication = { signatureSuiteId: 'palladin-ed25519-mldsa65-v1', keyKind: 9, keyVersion: 1, publicKey }
  await verifyWithSuite({
    pinned: { signatureSuiteId: publication.signatureSuiteId, keyKind: 9, keyVersion: 1, fingerprint: toBase64Url(signingKeyFingerprint(publication)) },
    publication, envelope: { signatureSuiteId: publication.signatureSuiteId, signature }, context: CONTEXT, message,
  })
}
for (const vector of fixture.positive) {
  it(`encodes and signs the protocol hybrid proof: ${vector.name}`, async () => {
    const { participant, privateKey, handle } = signer()
    expect(participant.publicKey).toBe(vector.recipientProofPublicKey)
    const message = encodeSharedUnlockIdentityProof(vector.context, participant.publicKey, vector.purpose)
    expect(toBase64Url(message)).toBe(vector.message)
    const deterministic = await compositeSignWithRandomness(privateKey, message, new TextEncoder().encode(CONTEXT), new Uint8Array(32))
    expect(toBase64Url(deterministic)).toBe(vector.signature)
    await verify(vector.recipientProofPublicKey, message, vector.signature)
    if (vector.purpose === 'commit') await participant.sign(vector.context, 'consume')
    const hedged = await participant.sign(vector.context, vector.purpose)
    expect(fromBase64Url(hedged).length).toBe(3373)
    await verify(vector.recipientProofPublicKey, message, hedged)
    if (vector.purpose === 'commit') expect(freed(handle)).toBe(true)
    participant.dispose()
    expect(freed(handle)).toBe(true)
  })
}
it('generates a fresh 1984-byte hybrid proof key per signer', async () => {
  const [first, second] = await Promise.all([1, 2].map(() => createSharedUnlockIdentityProofSigner({ assertCurrent: () => {} })))
  expect(fromBase64Url(first.publicKey).length).toBe(1984)
  expect(first.publicKey).not.toBe(second.publicKey)
  first.dispose(); second.dispose()
})
it('rejects the withdrawn Ed25519 proof format', async () => {
  const vector = fixture.positive[0]
  await expect(verify(vector.recipientProofPublicKey, fromBase64Url(vector.message), fixture.withdrawnV1Signature)).rejects.toThrow('malformed-signature')
  expect(() => encodeSharedUnlockIdentityProof(vector.context, toBase64Url(new Uint8Array(32).fill(1)), 'consume')).toThrow('Shared unlock Identity proof rejected')
})
const context = fixture.positive[0].context
const rejection = 'Shared unlock Identity proof rejected'
it('rejects commit-before-consume and destroys the attempted signer', async () => {
  const { participant, privateKey, handle } = signer()
  await expect(participant.sign(context, 'commit')).rejects.toThrow(rejection)
  await expect(participant.sign(context, 'consume')).rejects.toThrow(rejection)
  expect(freed(handle)).toBe(true)
})
it('rejects replay of consume or commit', async () => {
  for (const purpose of ['consume', 'commit'] as const) {
    const { participant } = signer()
    await participant.sign(context, 'consume')
    if (purpose === 'commit') await participant.sign(context, 'commit')
    await expect(participant.sign(context, purpose)).rejects.toThrow(rejection)
  }
})
for (const field of ['operationId', 'challenge', 'transcriptHash', 'issuedAtMs', 'expiresAtMs'] as const) {
  it(`rejects ${field} substitution between consume and commit`, async () => {
    const { participant } = signer()
    await participant.sign(context, 'consume')
    const changed = { ...context }
    if (field === 'operationId') changed[field] = `9${changed[field].slice(1)}`
    else if (field === 'issuedAtMs') changed[field] += 1
    else if (field === 'expiresAtMs') changed[field] -= 1
    else changed[field] = toBase64Url(new Uint8Array(32).fill(3))
    await expect(participant.sign(changed, 'commit')).rejects.toThrow(rejection)
  })
}
it('rejects unknown fields, purposes, malformed encodings and excessive lifetime', async () => {
  const changes = [
    { extra: true }, { challenge: `${context.challenge}=` }, { transcriptHash: '' },
    { operationId: '00000000-0000-0000-0000-000000000000' },
    { expiresAtMs: context.issuedAtMs + 30_001 }, { issuedAtMs: 1.5 },
  ]
  for (const change of changes) {
    const { participant } = signer()
    await expect(participant.sign({ ...context, ...change }, 'consume')).rejects.toThrow(rejection)
  }
  const { participant } = signer()
  await expect(participant.sign(context, 'unknown' as SharedUnlockProofPurpose)).rejects.toThrow(rejection)
})
for (const time of [context.issuedAtMs - 1, context.expiresAtMs, Number.NaN]) {
  it(`rejects invalid current time ${time}`, async () => {
    const { participant } = signer({ now: () => time })
    await expect(participant.sign(context, 'consume')).rejects.toThrow(rejection)
  })
}
it('rejects revocation between consume and commit and wipes private key', async () => {
  let revoked = false
  const { participant, privateKey, handle } = signer({ assertCurrent: () => { if (revoked) throw new Error('synthetic revocation') } })
  await participant.sign(context, 'consume')
  revoked = true
  await expect(participant.sign(context, 'commit')).rejects.toThrow(rejection)
  expect(freed(handle)).toBe(true)
})
it('withholds a proof when authority is revoked while signing', async () => {
  let checks = 0
  const { participant, privateKey, handle } = signer({ assertCurrent: () => { checks += 1; if (checks === 2) throw new Error('synthetic revocation') } })
  await expect(participant.sign(context, 'consume')).rejects.toThrow(rejection)
  expect(checks).toBe(2)
  expect(freed(handle)).toBe(true)
})
it('freezes a separate authority snapshot', async () => {
  let received: Readonly<SharedUnlockIdentityProofContext> | undefined
  const { participant } = signer({ assertCurrent: expected => { received = expected } })
  const mutable = { ...context }
  await participant.sign(mutable, 'consume')
  mutable.operationId = `9${mutable.operationId.slice(1)}`
  expect(received!.operationId).toBe(context.operationId)
  expect(Object.isFrozen(received)).toBe(true)
  await expect(participant.sign(mutable, 'commit')).rejects.toThrow(rejection)
})
for (const replacement of [false, true]) {
  it(`burns a reentrant consume attempt with ${replacement ? 'another' : 'the same'} context`, async () => {
    let nested = false
    let invoke = () => {}
    const signatures: string[] = []
    const { participant, privateKey, handle } = signer({ assertCurrent: () => {
      if (nested) return
      nested = true
      try { invoke() } catch { /* An adapter may catch cancellation; the outer attempt must still fail. */ }
    } })
    const other = replacement ? { ...context, operationId: `9${context.operationId.slice(1)}` } : context
    invoke = () => { void participant.sign(other, 'consume').then(signature => signatures.push(signature), () => {}) }
    await expect(participant.sign(context, 'consume')).rejects.toThrow(rejection)
    expect(signatures).toEqual([])
    await expect(participant.sign(context, 'commit')).rejects.toThrow(rejection)
    expect(freed(handle)).toBe(true)
  })
}
