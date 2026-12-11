/**
 * Removal gate: the web `vault-signing-key` module (opened-key binding, object and continuity
 * signatures, ProducerSignature check) now comes from the Rust core. Keys stay handles in the
 * core, so agreement is shown by outcomes and by verifying each side's signatures with the other.
 */
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import * as current from '../src/index'
import * as reference from './reference/src/vault-signing-key'
import * as referenceSuite from './reference/src/index'
import { HEAVY_RUNS, outcomeAsync, settings } from './harness'
import * as legacy from '../src/testing/legacy/compat'

const ED25519 = 'palladin-ed25519-v1'
const HYBRID = 'palladin-ed25519-mldsa65-v1'
const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url')
const scope = { organizationId: '00112233-4455-6677-8899-aabbccddeeff', vaultId: '11112222-3333-4444-8555-666677778888' }
const DOMAIN = 'PLDNV2SIG:AGENT-WRAPPED-VAULT-KEY:'
const name = (outcome: { ok: boolean, error?: string }) => (outcome.ok ? 'ok' : outcome.error!.split(':')[0])

async function keyMaterial(suite: string, form: number) {
  const pair = await referenceSuite.generateSigningKeyPair(suite as never)
  const publication = { signatureSuiteId: suite, keyKind: 3, keyVersion: 1, publicKey: b64(pair.publicKey) }
  const plaintext = suite === ED25519 && form === 1 ? new Uint8Array([...pair.privateKey, ...pair.publicKey]) : pair.privateKey
  return { publication, plaintext }
}

describe('Vault signing key', () => {
  it('binds opened keys, signs objects and checks ProducerSignatures like the web implementation', async () => {
    const mutation = fc.constantFrom('none', 'keyKind', 'suite', 'otherKey', 'flipPlaintext', 'shortPlaintext',
      'objectValue', 'objectVersion', 'objectFingerprint', 'objectSuite', 'frozen')
    await fc.assert(fc.asyncProperty(fc.constantFrom(ED25519, HYBRID), fc.nat(1), mutation, async (suite, form, change) => {
      const { publication, plaintext } = await keyMaterial(suite, form)
      const other = await keyMaterial(suite, 0)
      let openedPublication: Record<string, unknown> = { ...publication }
      let openedPlaintext = plaintext
      if (change === 'keyKind') openedPublication = { ...publication, keyKind: 2 }
      if (change === 'suite') openedPublication = { ...publication, signatureSuiteId: suite === ED25519 ? HYBRID : ED25519 }
      if (change === 'otherKey') openedPublication = other.publication
      if (change === 'flipPlaintext') openedPlaintext = plaintext.map((byte, index) => (index === plaintext.length - 1 ? byte ^ 1 : byte))
      if (change === 'shortPlaintext') openedPlaintext = plaintext.subarray(0, 31)
      const theirs = await outcomeAsync(() => reference.openedVaultSigningKey(openedPublication as never, openedPlaintext))
      const ours = await outcomeAsync(() => legacy.openedVaultSigningKey(openedPublication as never, openedPlaintext))
      expect(name(ours)).toBe(name(theirs))
      if (!theirs.ok) return

      const theirKey = await reference.openedVaultSigningKey(openedPublication as never, openedPlaintext)
      const ourKey = await legacy.openedVaultSigningKey(openedPublication as never, openedPlaintext)
      const fingerprint = reference.signingPublicationFingerprint(openedPublication as never)
      const withSuite = suite === HYBRID
      const unsigned = { ...(withSuite ? { signatureSuiteId: suite } : {}), vaultSigningKeyVersion: 1, vaultSigningKeyFingerprint: fingerprint, value: 'synthetic' }
      for (const signer of ['ours', 'theirs'] as const) {
        const producerSignature = signer === 'ours'
          ? await current.signVaultObjectWithKey(ourKey, DOMAIN, unsigned)
          : await reference.signVaultObjectWithKey(theirKey, DOMAIN, unsigned)
        let object: Record<string, unknown> = { ...unsigned, producerSignature }
        if (change === 'objectValue') object = { ...object, value: 'other' }
        if (change === 'objectVersion') object = { ...object, vaultSigningKeyVersion: 2 }
        if (change === 'objectFingerprint') object = { ...object, vaultSigningKeyFingerprint: b64(new Uint8Array(32)) }
        if (change === 'objectSuite') object = { ...object, signatureSuiteId: withSuite ? ED25519 : HYBRID }
        const frozen = change === 'frozen' ? (value: never) => ({ ...(value as object), value: 'frozen' }) as never : undefined
        const theirCheck = await outcomeAsync(() => reference.verifyProducerSignature(openedPublication as never, DOMAIN, object as never, frozen))
        const ourCheck = await outcomeAsync(() => current.verifyProducerSignature(openedPublication as never, DOMAIN, object as never, frozen))
        expect(name(ourCheck)).toBe(name(theirCheck))
      }

      const next = (await current.generateHybridVaultSigningKey(2)).publication
      const ourContinuity = await outcomeAsync(() => current.signVaultSigningKeyContinuity(scope, ourKey, next))
      const theirContinuity = await outcomeAsync(() => reference.signVaultSigningKeyContinuity(scope, theirKey, next))
      expect(name(ourContinuity)).toBe(name(theirContinuity))
      if (suite === ED25519 && ourContinuity.ok) expect(ourContinuity).toEqual(theirContinuity)
      current.wipeVaultSigningKey(ourKey)
    }), settings(Math.min(HEAVY_RUNS, 2_000)))
  })
})
