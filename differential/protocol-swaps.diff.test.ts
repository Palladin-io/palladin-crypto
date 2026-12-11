/**
 * Removal gate, step 5: protocol modules whose primitives moved to the core (Entry sharing,
 * shared unlock, Vault object signatures, encrypted reasons). Randomized operations cross in
 * both directions; deterministic ones agree byte for byte.
 */
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import * as current from '../src/index'
import * as currentSignatures from '../src/vault-v2-signatures'
import * as reference from './reference/src/index'
import * as referenceSignatures from './reference/src/vault-v2-signatures'
import { RUNS, exact, outcomeAsync, settings, keyFor, openSharedUnlock } from './harness'
import fixture from '../vectors/protocol/shared-unlock/v2/fixtures.json'
import * as legacy from '../src/testing/legacy/compat'

const scope = fc.record({
  shareId: fc.uuid({ version: 4 }), organizationId: fc.uuid({ version: 4 }), vaultId: fc.uuid({ version: 4 }), entryId: fc.uuid({ version: 4 }),
  sourceRevision: fc.bigInt({ min: 1n, max: 2n ** 63n }).map(String), expiresAt: fc.constant('2030-01-01T00:00:00.000Z'),
})
const snapshot = fc.record({
  schema: fc.constant('palladin.entry-share.v1' as const),
  title: fc.string({ minLength: 1, maxLength: 20 }),
  entryType: fc.constant('credential' as const),
  fields: fc.uniqueArray(fc.constantFrom(
    { id: 'credential.username', label: 'User', type: 'text' as const },
    { id: 'credential.password', label: 'Password', type: 'concealed' as const },
    { id: 'notes', label: 'Notes', type: 'multiline' as const },
  ), { minLength: 1, selector: (field) => field.id }).chain((fields) => fc.tuple(...fields.map((field) => fc.string({ maxLength: 40 }).map((value) => ({ ...field, value }))))),
})

describe('Entry sharing (randomized cross matrix)', () => {
  it('packets prepared by one implementation open in the other', async () => {
    await fc.assert(fc.asyncProperty(scope, snapshot, async (share, body) => {
      const fromNew = await current.prepareEntryShare(share, body as never)
      expect(await reference.openEntryShare(fromNew, share, share.shareId, fromNew.key)).toEqual(body)
      const fromOld = await reference.prepareEntryShare(share, body as never)
      expect(await current.openEntryShare(fromOld, share, share.shareId, fromOld.key)).toEqual(body)
      const tampered = { ...fromOld, ciphertext: fromOld.ciphertext.replace(/^./, (c) => (c === 'A' ? 'B' : 'A')) }
      const left = await outcomeAsync(() => current.openEntryShare(tampered, share, share.shareId, fromOld.key))
      const right = await outcomeAsync(() => reference.openEntryShare(tampered, share, share.shareId, fromOld.key))
      expect(left).toEqual(right)
    }), settings(Math.min(RUNS, 2_000)))
  })
})

describe('Vault object signatures (deterministic)', () => {
  it('sign and verify agree byte for byte', async () => {
    await fc.assert(fc.asyncProperty(exact(32), fc.string({ maxLength: 20 }), fc.dictionary(fc.string({ maxLength: 6 }), fc.oneof(fc.nat(), fc.string({ maxLength: 6 }), fc.boolean())), async (seed, prefix, object) => {
      const pair = await reference.deriveSigningPublicKey('palladin-ed25519-v1', seed)
      const privateKey = new Uint8Array([...seed, ...pair])
      const signed = await outcomeAsync(() => referenceSignatures.signVaultObject(prefix, object, privateKey))
      expect(await outcomeAsync(() => legacy.signVaultObject(prefix, object, privateKey))).toEqual(signed)
      if (signed.ok) {
        const signature = signed.value as string
        expect(await outcomeAsync(() => currentSignatures.verifyVaultSignature(prefix, object, signature, pair)))
          .toEqual(await outcomeAsync(() => referenceSignatures.verifyVaultSignature(prefix, object, signature, pair)))
      }
    }), settings())
  })
})

describe('shared unlock (randomized cross matrix)', () => {
  it('an MK sealed by one implementation opens in the other', async () => {
    const context = (fixture as { positive: Array<{ envelope: { context: Record<string, unknown> } }> }).positive[0].envelope.context
    const options = { assertCurrent: () => {}, now: () => (context as { issuedAtMs: number }).issuedAtMs }
    for (let round = 0; round < Math.min(RUNS, 200); round++) {
      for (const [sealer, opener] of [[current, reference], [reference, current]] as const) {
        const recipient = await opener.createSharedUnlockRecipientOffer(options)
        const source = await sealer.createSharedUnlockSourceOffer({ ...options, recipientPublicKey: recipient.publicKey })
        const transcriptHash = await opener.hashSharedUnlockTranscript(context as never, recipient.publicKey, source.kemCiphertext)
        const masterKey = reference.sha256Digest(new Uint8Array([round]))
        const envelope = await source.bind(context as never, transcriptHash).seal(keyFor(sealer === current, 'master-key', masterKey))
        expect(await openSharedUnlock(opener === current, recipient.bind(context as never, transcriptHash), envelope)).toEqual(masterKey)
      }
    }
  })
})
