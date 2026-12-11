/**
 * Removal gate, step 5: Vault canonical JSON, signature input, signing-key continuity transcript
 * and approver key derivation agree byte for byte or fail alike.
 */
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import * as currentIndex from '../src/index'
import * as referenceIndex from './reference/src/index'
import * as currentSignatures from '../src/vault-v2-signatures'
import * as referenceSignatures from './reference/src/vault-v2-signatures'
import { RUNS, exact, outcome, settings, uuid } from './harness'
import * as legacy from '../src/testing/legacy/compat'
import { importKey } from '../src/testing/legacy/bytes'

const leaf = fc.oneof(
  { weight: 6, arbitrary: fc.oneof(fc.string({ unit: 'grapheme', maxLength: 8 }), fc.nat(), fc.boolean(), fc.constant(null)) },
  { weight: 1, arbitrary: fc.constantFrom<unknown>(-1, 1.5, -0, 2 ** 53, NaN, Infinity, 'é', 'a\0', undefined, 5n, new Uint8Array([3, 1, 2]), new Uint8Array(12)) },
)
const json = fc.letrec<{ value: unknown }>((tie) => ({
  value: fc.oneof({ depthSize: 'small' }, leaf, fc.array(tie('value'), { maxLength: 4 }),
    fc.dictionary(fc.oneof(fc.string({ unit: 'grapheme', maxLength: 4 }), fc.constantFrom('é', '😀', '￿', '10', '9', 'é')), tie('value'), { maxKeys: 4 })),
})).value

const publication = fc.record({
  signatureSuiteId: fc.constantFrom('palladin-ed25519-v1', 'palladin-ed25519-mldsa65-v1', 'other', 'é'),
  keyKind: fc.constantFrom(1, 2, 3, 9), keyVersion: fc.constantFrom(1, 2, 0, -1, 1.5, 2 ** 32, '1'),
  publicKey: fc.oneof(exact(32).map((key) => reference.toBase64Url(key)), exact(1984).map((key) => reference.toBase64Url(key)), fc.constant('AA')),
})

const current = { ...currentIndex, ...currentSignatures, deriveApproverHybridSigningKey: legacy.deriveApproverHybridSigningKey }
const reference = { ...referenceIndex, ...referenceSignatures }
for (const name of ['canonicalizeVaultJson', 'vaultSignatureInput', 'vaultSigningKeyContinuityTranscript', 'deriveApproverHybridSigningKey'] as const) {
  if (typeof current[name] !== 'function' || typeof reference[name] !== 'function') throw new Error(`${name} is not exported`)
}

describe('Vault signed objects', () => {
  it('canonical JSON and signature input agree', () => {
    fc.assert(fc.property(json, fc.oneof(fc.constantFrom('PLDNV2SIG:VAULT:', 'é', ''), fc.string({ maxLength: 6 })), (value, prefix) => {
      expect(outcome(() => current.canonicalizeVaultJson(value as never))).toEqual(outcome(() => reference.canonicalizeVaultJson(value as never)))
      expect(outcome(() => current.vaultSignatureInput(prefix, value as never))).toEqual(outcome(() => reference.vaultSignatureInput(prefix, value as never)))
    }), settings(RUNS))
  })

  it('continuity transcripts and approver keys agree', () => {
    fc.assert(fc.property(uuid, uuid, publication, publication, fc.oneof(exact(32), exact(31)), fc.constantFrom(0, 1, 2 ** 32 - 1, 2 ** 32, -1, 1.5),
      (organizationId, vaultId, previous, next, root, version) => {
        const scope = { organizationId, vaultId }
        expect(outcome(() => current.vaultSigningKeyContinuityTranscript(scope, previous as never, next as never)))
          .toEqual(outcome(() => reference.vaultSigningKeyContinuityTranscript(scope, previous as never, next as never)))
        expect(outcome(() => current.deriveApproverHybridSigningKey(importKey('signing-private-key', root), organizationId, version)))
          .toEqual(outcome(() => reference.deriveApproverHybridSigningKey(root, organizationId, version)))
      }), settings(RUNS))
  })
})
