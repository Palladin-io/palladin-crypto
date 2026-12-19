/**
 * Removal gate, step 4 (leaf modules): encoding, SHA-256/HKDF, the provider
 * primitives, X-Wing, the single-use and Vault XChaCha AEADs, key-wrapper v1,
 * signature-suite v1 and the Identity KDFs.
 */
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import * as current from '../src/index'
import * as currentKem from '../src/key-wrapper/suites/xwing-kem'
import * as currentXWing from '../src/key-wrapper/suites/xwing-v1'
import * as currentComposite from '../src/signature-suite/suites/ed25519-mldsa65-v1'
import * as currentVectors from '../src/test-vectors'
import { requireCryptoSuite as currentSuite } from '../src/testing/legacy/compat'
import { accountSecretPasswordPrehash as currentPrehash, deriveAccountSecretOutputsFromRoot as currentV2Root } from '../src/testing/legacy/compat'
import * as reference from './reference/src/index'
import * as referenceKem from './reference/src/key-wrapper/suites/xwing-kem'
import * as referenceXWing from './reference/src/key-wrapper/suites/xwing-v1'
import * as referenceComposite from './reference/src/signature-suite/suites/ed25519-mldsa65-v1'
import { requireCryptoSuite as referenceSuite } from './reference/src/crypto-suite'
import { accountSecretPasswordPrehash as referencePrehash, deriveAccountSecretOutputsFromRoot as referenceV2Root } from './reference/src/identity-account-secret'
import keyWrapperVectors from '../vectors/protocol/key-wrapper/v1/vectors.json'
import signatureVectors from '../vectors/protocol/signature-suite/v1/vectors.json'
import { HEAVY_RUNS, RUNS, bytes, exact, outcome, outcomeAsync, settings, uuid } from './harness'
import * as legacy from '../src/testing/legacy/compat'
import { importKey } from '../src/testing/legacy/bytes'

const same = (left: unknown, right: unknown) => expect(left).toEqual(right)

describe('encoding (deterministic)', () => {
  it('base64 and base64url agree on bytes and on arbitrary text', () => {
    fc.assert(fc.property(bytes(0, 64), fc.string(), fc.option(fc.integer({ min: -2, max: 70 }), { nil: undefined }), (data, text, limit) => {
      same(outcome(() => current.toBase64(data)), outcome(() => reference.toBase64(data)))
      same(outcome(() => current.toBase64Url(data)), outcome(() => reference.toBase64Url(data)))
      const encoded = reference.toBase64Url(data)
      for (const value of [encoded, text, `${encoded}=`, encoded.slice(1)]) {
        same(outcome(() => current.fromBase64Url(value, limit)), outcome(() => reference.fromBase64Url(value, limit)))
      }
      for (const value of [reference.toBase64(data), text, ` ${reference.toBase64(data)}\n`, reference.toBase64(data).replace(/=+$/, '')]) {
        same(outcome(() => current.fromBase64(value)), outcome(() => reference.fromBase64(value)))
      }
    }), settings())
  })
})

describe('SHA-256 and HKDF (deterministic)', () => {
  it('agrees byte for byte', () => {
    fc.assert(fc.property(bytes(0, 200), bytes(0, 64), bytes(0, 64), fc.integer({ min: 1, max: 255 }), (ikm, salt, info, length) => {
      same(outcome(() => current.sha256Digest(ikm)), outcome(() => reference.sha256Digest(ikm)))
      same(outcome(() => current.deriveHkdfSha256(ikm, salt, info, length)), outcome(() => reference.deriveHkdfSha256(ikm, salt, info, length)))
    }), settings())
  })
})

describe('provider primitives', () => {
  const now = new legacy.LibsodiumProvider()
  const old = new reference.LibsodiumProvider()

  it('secretbox and scalar multiplication agree (deterministic)', async () => {
    await now.ready()
    await old.ready()
    fc.assert(fc.property(bytes(0, 200), exact(24), exact(32), fc.nat(239), (message, nonce, key, flip) => {
      const sealed = old.secretboxEasy(message, nonce, key)
      same(now.secretboxOpenEasy(sealed, nonce, key), message)
      const ours = now.secretboxSeal(message, key)
      same(old.secretboxOpenEasy(ours.subarray(24), ours.subarray(0, 24), key), message)
      const tampered = sealed.slice()
      tampered[flip % tampered.length] ^= 1
      for (const candidate of [sealed, tampered]) {
        same(outcome(() => now.secretboxOpenEasy(candidate, nonce, key)).ok, outcome(() => old.secretboxOpenEasy(candidate, nonce, key)).ok)
      }
      same(outcome(() => now.scalarMultBase(key)), outcome(() => old.scalarMultBase(key)))
    }), settings())
  })

  it('Argon2id agrees (deterministic, small memory)', async () => {
    await fc.assert(fc.asyncProperty(fc.oneof(fc.string({ maxLength: 40 }), bytes(0, 40)), exact(16), fc.integer({ min: 8, max: 64 }), fc.integer({ min: 1, max: 3 }), async (password, salt, memorySize, iterations) => {
      const params = { memorySize, iterations, parallelism: 1, hashLength: 32 }
      same(await outcomeAsync(() => now.deriveKey(password, salt, params)), await outcomeAsync(() => old.deriveKey(password, salt, params)))
    }), settings(HEAVY_RUNS))
  })

  it('sealed boxes and secretbox envelopes cross between implementations (randomized)', async () => {
    await fc.assert(fc.asyncProperty(bytes(1, 120), exact(32), async (message, key) => {
      const pair = old.boxKeypair()
      expect(old.boxSealOpen(now.boxSeal(message, pair.publicKey), pair.publicKey, pair.privateKey)).toEqual(message)
      const fresh = now.boxKeypair()
      expect(now.boxSealOpen(old.boxSeal(message, fresh.publicKey), fresh.publicKey, fresh.privateKey)).toEqual(message)
      expect(await reference.decryptWithKey(await legacy.encryptWithKey(message, key), key)).toEqual(message)
      expect(await legacy.decryptWithKey(await reference.encryptWithKey(message, key), key)).toEqual(message)
    }), settings(1_000))
  })
})

describe('X-Wing and single-use AEAD', () => {
  it('key derivation, encapsulation and decapsulation agree (deterministic)', () => {
    fc.assert(fc.property(exact(32), exact(64), bytes(0, 64), bytes(0, 32), (seed, randomness, plaintext, aad) => {
      const publicKey = referenceKem.xwingPublicKey(seed)
      same(outcome(() => currentKem.xwingPublicKey(seed)), outcome(() => publicKey))
      const encapsulated = referenceKem.xwingEncapsulateWithRandomness(publicKey, randomness)
      same(outcome(() => currentVectors.xwingEncapsulateWithRandomness(publicKey, randomness)), outcome(() => encapsulated))
      same(outcome(() => legacy.xwingDecapsulate(encapsulated.kemCiphertext, seed)), outcome(() => encapsulated.sharedSecret))
    }), settings(HEAVY_RUNS))
  })

  it('rejects malformed X-Wing keys the same way (negative)', () => {
    fc.assert(fc.property(bytes(1200, 1230), exact(64), (publicKey, randomness) => {
      same(outcome(() => currentVectors.xwingEncapsulateWithRandomness(publicKey, randomness)).ok,
        outcome(() => referenceKem.xwingEncapsulateWithRandomness(publicKey, randomness)).ok)
    }), settings(RUNS))
  })

  it('Vault XChaCha envelopes cross between implementations (randomized)', async () => {
    const now = currentSuite('palladin-vault-xchacha-v1')
    const old = referenceSuite('palladin-vault-xchacha-v1')
    await fc.assert(fc.asyncProperty(bytes(0, 200), exact(32), bytes(0, 64), async (plaintext, key, aad) => {
      const fromNew = await now.seal({ plaintext, key, aad: aad as never })
      expect(await old.open({ payload: fromNew, key, aad: aad as never })).toEqual(plaintext)
      const fromOld = await old.seal({ plaintext, key, aad: aad as never })
      expect(await now.open({ payload: fromOld, key, aad: aad as never })).toEqual(plaintext)
      const tampered = fromOld.slice()
      tampered[tampered.length - 1] ^= 1
      same((await outcomeAsync(() => now.open({ payload: tampered as never, key, aad: aad as never }))).ok, false)
    }), settings(2_000))
  })
})

// Registered after the reference was frozen; palladin-protocol's JavaScript reference checks it instead.
const PURPOSES_AFTER_FREEZE: readonly number[] = [11]

const descriptorArbitrary = fc.record({
  protocolVersion: fc.oneof({ weight: 9, arbitrary: fc.constant(2) }, { weight: 1, arbitrary: fc.integer({ min: 0, max: 3 }) }),
  wrapperSuiteId: fc.constantFrom('palladin-xwing-v1', 'palladin-x25519-sealed-box-v1', 'palladin-other-v1'),
  purpose: fc.oneof({ weight: 9, arbitrary: fc.integer({ min: 1, max: 10 }) }, { weight: 1, arbitrary: fc.integer({ min: -1, max: 12 }).filter((purpose) => !PURPOSES_AFTER_FREEZE.includes(purpose)) }),
  scope: fc.record({
    organizationId: uuid, vaultId: uuid, entryId: uuid, grantOrRequestId: uuid, agentId: uuid, memberId: uuid,
  }, { requiredKeys: [] }),
  resourceRevision: fc.oneof(fc.bigInt({ min: 0n, max: 2n ** 65n }).map(String), fc.string({ maxLength: 4 })),
  wrappedKeyVersion: fc.integer({ min: -1, max: 2 ** 32 }),
  memberKeyGeneration: fc.option(fc.integer({ min: 0, max: 3 }), { nil: undefined }),
  recipientKeyKind: fc.constantFrom(1, 4, 5, 6, 2),
  recipientKeyVersion: fc.integer({ min: 0, max: 3 }),
  recipientFingerprint: fc.oneof(exact(32).map((value) => reference.toBase64Url(value)), fc.string({ maxLength: 50 })),
  parentDescriptorHash: fc.option(exact(32).map((value) => reference.toBase64Url(value)), { nil: undefined }),
}, { requiredKeys: ['protocolVersion', 'wrapperSuiteId', 'purpose', 'scope', 'resourceRevision', 'wrappedKeyVersion', 'recipientKeyKind', 'recipientKeyVersion', 'recipientFingerprint'] })

describe('key-wrapper v1', () => {
  it('context encoding and fingerprints agree on generated descriptors (deterministic)', () => {
    fc.assert(fc.property(descriptorArbitrary, exact(32), fc.integer({ min: -1, max: 70_000 }), (descriptor, publicKey, keyKind) => {
      same(outcome(() => current.encodeKeyWrapperContext(descriptor as never)), outcome(() => reference.encodeKeyWrapperContext(descriptor as never)))
      same(outcome(() => current.computeRecipientFingerprint('palladin-x25519-sealed-box-v1', keyKind, publicKey)),
        outcome(() => reference.computeRecipientFingerprint('palladin-x25519-sealed-box-v1', keyKind, publicKey)))
    }), settings())
  })

  it('reproduces packages with fixed randomness and opens under mutated descriptors (deterministic)', async () => {
    const seed = new Uint8Array(32).fill(9)
    const publicKey = referenceKem.xwingPublicKey(seed)
    const fingerprint = reference.toBase64Url(reference.computeRecipientFingerprint('palladin-xwing-v1', 5, publicKey))
    const base = {
      protocolVersion: 2, wrapperSuiteId: 'palladin-xwing-v1', purpose: 1,
      scope: { organizationId: '11111111-1111-4111-8111-111111111111', vaultId: '22222222-2222-4222-8222-222222222222', memberId: '33333333-3333-4333-8333-333333333333' },
      resourceRevision: '1', wrappedKeyVersion: 1, memberKeyGeneration: 1, recipientKeyKind: 5, recipientKeyVersion: 1, recipientFingerprint: fingerprint,
    }
    const recipient = { keySuiteId: 'palladin-xwing-v1', keyKind: 5, keyVersion: 1, publicKey, privateKey: seed }
    await fc.assert(fc.asyncProperty(exact(32), exact(64), descriptorArbitrary, fc.boolean(), async (key, randomness, mutation, mutate) => {
      const contextHash = reference.sha256Digest(new Uint8Array([...new TextEncoder().encode('PLDNX2CTX'), ...reference.encodeKeyWrapperContext(base)]))
      const sealed = referenceXWing.sealXWingPackageWithRandomness(key, publicKey, contextHash, randomness)
      same(outcome(() => currentVectors.sealXWingPackageWithRandomness(key, publicKey, contextHash, randomness)), outcome(() => sealed))
      const descriptor = mutate ? { ...base, ...mutation, scope: base.scope } : base
      const encoded = reference.toBase64Url(sealed)
      same(await outcomeAsync(() => legacy.openKey(descriptor as never, encoded, recipient)), await outcomeAsync(() => reference.openKey(descriptor as never, encoded, recipient)))
    }), settings(HEAVY_RUNS))
  })

  const hex = (value: string | undefined) => value === undefined ? undefined : Uint8Array.from(Buffer.from(value, 'hex'))
  const recipientOf = (recipient: Record<string, any>) => ({
    keySuiteId: recipient.directorySuiteId, keyKind: recipient.keyKind, keyVersion: recipient.keyVersion,
    publicKey: hex(recipient.publicKeyHex), privateKey: hex(recipient.privateKeyHex),
  })
  const vectors = keyWrapperVectors as never as Record<string, Array<Record<string, any>>>

  // Production sealKey takes only a handle of the role the purpose carries (vault-key for purposes
  // 1 and 5); other purposes are sealed through the test-only byte form with the same wrapper rules.
  const sealByPurpose = (descriptor: Record<string, any>, key: Uint8Array, recipient: unknown) =>
    descriptor?.purpose === 1 || descriptor?.purpose === 5
      ? current.sealKey(descriptor as never, importKey('vault-key', key), recipient as never)
      : legacy.sealKeyBytes(descriptor as never, key, recipient as never)

  it('sealKey output opens in the other implementation (randomized)', async () => {
    let crossed = 0
    for (const vector of vectors.positive) {
      if (vector.descriptor.wrapperSuiteId !== 'palladin-xwing-v1' || PURPOSES_AFTER_FREEZE.includes(vector.descriptor.purpose)) continue
      const recipient = recipientOf(vector.recipient)
      const key = hex(vector.wrappedKeyHex)!
      for (let round = 0; round < 10; round++) {
        expect(await reference.openKey(vector.descriptor, await sealByPurpose(vector.descriptor, key, recipient), recipient as never)).toEqual(key)
        expect(await legacy.openKey(vector.descriptor, await reference.sealKey(vector.descriptor, key, recipient as never), recipient as never)).toEqual(key)
        crossed++
      }
    }
    expect(crossed).toBeGreaterThan(100)
  })

  it('every shared vector, positive, legacy and negative, has the same outcome', async () => {
    const all = [...vectors.positive, ...vectors.legacy, ...vectors.negative]
      .filter(({ descriptor }) => !PURPOSES_AFTER_FREEZE.includes(descriptor.purpose))
    for (const vector of all) {
      const recipient = recipientOf(vector.recipient) as never
      const open = await outcomeAsync(() => legacy.openKey(vector.descriptor, vector.encodedSealedKeyPackage, recipient))
      if (discriminatorIsAbsentOrMistyped(vector.descriptor)) {
        // Intended change (decision 21): presence and type are checked before the suite value.
        expect(open).toEqual({ ok: false, error: 'KeyWrapperError:malformed-descriptor' })
        continue
      }
      same(open, await outcomeAsync(() => reference.openKey(vector.descriptor, vector.encodedSealedKeyPackage, recipient)))
      if (vector.operation === 'seal') {
        const key = hex(vector.wrappedKeyHex) ?? new Uint8Array(32)
        same((await outcomeAsync(() => sealByPurpose(vector.descriptor, key, recipient))).ok ? 'sealed' : (await outcomeAsync(() => sealByPurpose(vector.descriptor, key, recipient))),
          (await outcomeAsync(() => reference.sealKey(vector.descriptor, key, recipient))).ok ? 'sealed' : (await outcomeAsync(() => reference.sealKey(vector.descriptor, key, recipient))))
      }
    }
    expect(all.length).toBe(74)
  })
})

const publicationArbitrary = (publicKeys: string[]) => fc.record({
  signatureSuiteId: fc.constantFrom('palladin-ed25519-v1', 'palladin-ed25519-mldsa65-v1', 'palladin-other'),
  keyKind: fc.constantFrom(2, 3, 7, 8, 9, 1, 2.5),
  keyVersion: fc.constantFrom(1, 2, 0, 2 ** 32),
  publicKey: fc.oneof(fc.constantFrom(...publicKeys), fc.string({ maxLength: 20 })),
}, { requiredKeys: ['signatureSuiteId', 'keyKind', 'keyVersion', 'publicKey'] })

function discriminatorIsAbsentOrMistyped(descriptor: Record<string, unknown>): boolean {
  return typeof descriptor.wrapperSuiteId !== 'string' || !Number.isSafeInteger(descriptor.purpose)
}

describe('signature-suite v1', () => {
  it('Ed25519 and composite deterministic signatures agree byte for byte', async () => {
    await fc.assert(fc.asyncProperty(exact(64), bytes(0, 120), fc.stringMatching(/^[\x21-\x7e]{1,12}$/), async (privateKey, body, context) => {
      const message = new Uint8Array([...new TextEncoder().encode(context), ...body])
      const zero = new Uint8Array(32)
      same(await outcomeAsync(() => currentVectors.compositeSignWithRandomness(privateKey, message, new Uint8Array(0), zero)),
        await outcomeAsync(() => referenceComposite.compositeSign(privateKey, message, new Uint8Array(0), zero)))
      same(await outcomeAsync(() => current.signWithSuite('palladin-ed25519-v1', importKey('signing-private-key', privateKey.slice(0, 32)), context, message)),
        await outcomeAsync(() => reference.signWithSuite('palladin-ed25519-v1', privateKey.slice(0, 32), context, message)))
      same(await outcomeAsync(() => current.deriveSigningPublicKey('palladin-ed25519-mldsa65-v1', importKey('signing-private-key', privateKey))),
        await outcomeAsync(() => reference.deriveSigningPublicKey('palladin-ed25519-mldsa65-v1', privateKey)))
    }), settings(HEAVY_RUNS))
  })

  it('publication fingerprints and verification outcomes agree (deterministic and negative)', async () => {
    const ed = await reference.generateSigningKeyPair('palladin-ed25519-v1')
    const hybrid = await reference.generateSigningKeyPair('palladin-ed25519-mldsa65-v1')
    const keys = [reference.toBase64Url(ed.publicKey), reference.toBase64Url(hybrid.publicKey)]
    const context = 'PALLADIN-TEST'
    const message = new TextEncoder().encode(`${context}:message`)
    const signatures = [
      { signatureSuiteId: 'palladin-ed25519-v1', signature: await reference.signWithSuite('palladin-ed25519-v1', ed.privateKey, context, message) },
      { signatureSuiteId: 'palladin-ed25519-mldsa65-v1', signature: await current.signWithSuite('palladin-ed25519-mldsa65-v1', importKey('signing-private-key', hybrid.privateKey), context, message) },
    ]
    await fc.assert(fc.asyncProperty(publicationArbitrary(keys), fc.nat(1), fc.boolean(), fc.constantFrom(context, 'OTHER', ''), async (publication, which, pin, signedContext) => {
      same(outcome(() => current.signingKeyFingerprint(publication as never)), outcome(() => reference.signingKeyFingerprint(publication as never)))
      const fingerprint = outcome(() => reference.toBase64Url(reference.signingKeyFingerprint(publication as never)))
      const pinned = { ...publication, fingerprint: pin && fingerprint.ok ? fingerprint.value as string : 'AAAA' }
      delete (pinned as Record<string, unknown>).publicKey
      const input = { pinned: pinned as never, publication: publication as never, envelope: signatures[which], context: signedContext, message }
      same(await outcomeAsync(() => current.verifyWithSuite(input)), await outcomeAsync(() => reference.verifyWithSuite(input)))
    }), settings())
  })

  it('hedged hybrid signatures verify across implementations (randomized)', async () => {
    const pair = await legacy.generateSigningKeyPair('palladin-ed25519-mldsa65-v1')
    for (let round = 0; round < 200; round++) {
      const message = reference.sha256Digest(new Uint8Array([round]))
      const signature = await currentComposite.compositeSign(importKey('signing-private-key', pair.privateKey), message, new Uint8Array([1]))
      expect(await referenceComposite.compositeVerify(pair.publicKey, message, new Uint8Array([1]), signature)).toBe(true)
      const back = await referenceComposite.compositeSign(pair.privateKey, message, new Uint8Array([1]))
      expect(await currentComposite.compositeVerify(pair.publicKey, message, new Uint8Array([1]), back)).toBe(true)
    }
  })

  it('every shared signature-suite vector has the same outcome', async () => {
    const vectors = signatureVectors as never as Record<string, Array<Record<string, any>>>
    let checked = 0
    for (const list of Object.values(vectors)) {
      if (!Array.isArray(list)) continue
      for (const vector of list) {
        if (!vector.publication || !vector.envelope) continue
        const message = Uint8Array.from(Buffer.from(vector.messageHex ?? '', 'hex'))
        const input = { pinned: vector.pinned, publication: vector.publication, envelope: vector.envelope, context: vector.context, message }
        const fields = Object.keys(vector.envelope).sort().join()
        if (fields !== 'signature,signatureSuiteId') {
          // Intended change (signature-suite v1 envelope.exactFields): the frozen web module read only
          // the two fields; the core refuses a missing or unknown field.
          expect(await outcomeAsync(() => current.verifyWithSuite(input))).toEqual({ ok: false, error: 'SignatureSuiteError:malformed-signature' })
          checked++
          continue
        }
        same(await outcomeAsync(() => current.verifyWithSuite(input)), await outcomeAsync(() => reference.verifyWithSuite(input)))
        checked++
      }
    }
    expect(checked).toBeGreaterThan(0)
  })
})

describe('Identity KDF v1/v2 (deterministic)', () => {
  it('prehash, root outputs and Secret Key codecs agree', async () => {
    await fc.assert(fc.asyncProperty(bytes(0, 80), exact(32), exact(32), exact(16), uuid, fc.string({ maxLength: 70 }), async (password, secret, root, salt, accountId, garbage) => {
      same(outcome(() => currentPrehash(password, secret)), outcome(() => referencePrehash(password, secret)))
      same(outcome(() => currentV2Root(root, accountId, salt)), outcome(() => referenceV2Root(root, accountId, salt)))
      same(await outcomeAsync(() => legacy.deriveIdentityOutputsFromRoot(root, accountId, salt)), await outcomeAsync(() => reference.deriveIdentityOutputsFromRoot(root, accountId, salt)))
      const display = outcome(() => reference.formatSecretKey(accountId, secret))
      same(outcome(() => current.formatSecretKey(accountId, secret)), display)
      const kit = outcome(() => reference.encodeEmergencyKitQr(accountId, secret))
      same(outcome(() => current.encodeEmergencyKitQr(accountId, secret)), kit)
      for (const value of [display.ok ? display.value as string : garbage, garbage, display.ok ? (display.value as string).toLowerCase().replaceAll('-', ' ') : '']) {
        same(outcome(() => current.parseSecretKey(accountId, value)), outcome(() => reference.parseSecretKey(accountId, value)))
      }
      for (const value of [kit.ok ? kit.value as string : garbage, garbage]) {
        same(outcome(() => current.parseEmergencyKitQr(accountId, value)), outcome(() => reference.parseEmergencyKitQr(accountId, value)))
      }
    }), settings())
  })
})

it('runs the configured number of cases', () => {
  expect(RUNS).toBeGreaterThanOrEqual(1)
})
