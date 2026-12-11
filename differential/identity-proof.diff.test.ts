/**
 * Removal gate, step 5: shared-unlock Identity proof v2. Mutated contexts, keys and purposes
 * encode identically or fail alike; with a fixed key, the signer lifecycle of both
 * implementations releases proofs that verify against the same transcript.
 */
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import * as current from '../src/shared-unlock-identity-proof'
import * as reference from './reference/src/shared-unlock-identity-proof'
import { deriveSigningPublicKey, verifyWithSuite, signingKeyFingerprint } from './reference/src/signature-suite/signature-suite'
import { toBase64Url } from './reference/src/encoding'
import fixtures from '../vectors/protocol/shared-unlock/v2/identity-proof-fixtures.json'
import { RUNS, outcome, outcomeAsync, settings , keyFor } from './harness'

const vector = fixtures.positive[0]
const base = vector.context as current.SharedUnlockIdentityProofContext
const hostile = fc.oneof(fc.string({ maxLength: 12 }), fc.integer(), fc.constantFrom<unknown>(null, undefined, 1.5, 0, -1, 2 ** 53,
  '00000000-0000-0000-0000-000000000000', '11111111-1111-4111-8111-11111111111A', 'A'.repeat(43), base.challenge, 1800000030001, 1800000000001))

describe('shared unlock Identity proof', () => {
  it('encodes mutated contexts identically', () => {
    fc.assert(fc.property(fc.constantFrom(...Object.keys(base), 'extra'), hostile, fc.boolean(),
      fc.constantFrom<unknown>('consume', 'commit', 'other', undefined), fc.constantFrom(vector.recipientProofPublicKey, 'AA', base.challenge),
      (field, value, drop, purpose, key) => {
        const context: Record<string, unknown> = { ...base }
        if (drop) delete context[field]
        else context[field] = value
        expect(outcome(() => current.encodeSharedUnlockIdentityProof(context as never, key, purpose as never)))
          .toEqual(outcome(() => reference.encodeSharedUnlockIdentityProof(context as never, key, purpose as never)))
      }), settings(RUNS))
  })

  it('signer proofs verify on the shared transcript', async () => {
    const privateKey = () => Uint8Array.from(Buffer.from(fixtures.syntheticPrivateKeyHex, 'hex'))
    const options = { assertCurrent: () => {}, now: () => base.issuedAtMs + 1 }
    for (const impl of [current, reference]) {
      const signer = impl.createSharedUnlockIdentityProofSignerWithKey(options, keyFor(impl === current, 'signing-private-key', privateKey()), vector.recipientProofPublicKey)
      const signerKey = toBase64Url(await deriveSigningPublicKey('palladin-ed25519-mldsa65-v1', privateKey()))
      const publication = { signatureSuiteId: 'palladin-ed25519-mldsa65-v1', keyKind: 2, keyVersion: 1, publicKey: signerKey }
      for (const purpose of ['consume', 'commit'] as const) {
        const signature = await signer.sign(base, purpose)
        const message = reference.encodeSharedUnlockIdentityProof(base, vector.recipientProofPublicKey, purpose)
        expect(await outcomeAsync(() => verifyWithSuite({
          pinned: { signatureSuiteId: publication.signatureSuiteId, keyKind: 2, keyVersion: 1, fingerprint: toBase64Url(signingKeyFingerprint(publication)) },
          publication, envelope: { signatureSuiteId: publication.signatureSuiteId, signature }, context: 'PLDNV2SIG:SHARED-UNLOCK-PROOF:', message,
        }))).toEqual({ ok: true, value: undefined })
      }
      await expect(signer.sign(base, 'commit')).rejects.toThrow('Shared unlock Identity proof rejected')
    }
  })
})
