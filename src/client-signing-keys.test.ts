import { describe, expect, it } from 'vitest'
import contract from '../vectors/protocol/client-signing-keys/v1/contract.json'
import fixture from '../vectors/protocol/client-signing-keys/v1/fixture.json'
import { pinSigningKey, vaultSigningKeyContinuityTranscript, verifyVaultObjectWithSuite } from './client-signing-keys'
import { deriveSigningPublicKey, verifyWithSuite, type SigningKeyPublication } from './signature-suite/signature-suite'
import { SignatureSuiteError } from './signature-suite/registry'
import { encodeBase64Url, encodeUtf8 } from './vault-v2-bytes'
import { canonicalizeVaultJson, vaultSignatureInput, type CanonicalJson } from './vault-v2-signatures'
import { deriveApproverHybridSigningKey, signVaultObjectWithSuite } from './testing/legacy/bytes'
import { importKey } from './testing/legacy/bytes'

// palladin-protocol contracts/client-signing-keys/v1, vendored byte-for-byte.
const hex = (value: string) => Uint8Array.from(value.match(/../g) ?? [], (byte) => Number.parseInt(byte, 16))
const toHex = (bytes: Uint8Array) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('')
type Json = Record<string, CanonicalJson>
interface Vector { name: string, kind: string, [key: string]: unknown }
const vectors = fixture.vectors as unknown as Vector[]
const negative = fixture.negative as unknown as (Vector & { expectedError: string })[]
const vaultKeys = fixture.vaultKeys as unknown as Record<string, SigningKeyPublication>
const approverKeys = fixture.approverKeys as unknown as Record<string, SigningKeyPublication>
const chain = fixture.vaultChain as unknown as (SigningKeyPublication & { continuitySignature?: string })[]
const publicationOf = ({ continuitySignature: _unused, ...publication }: SigningKeyPublication & { continuitySignature?: string }) => publication
const without = (object: Json, ...fields: string[]) => Object.fromEntries(Object.entries(object).filter(([key]) => !fields.includes(key)))

const legacy = contract.producerSignatures.agentWrappedVaultKey.frozenCanonicalization
/** Frozen AgentWrappedVaultKey transcripts write absent wrapper fields as null (client-signing-keys v1 frozenCanonicalization). */
const withLegacyNulls = (object: Json): Json => {
  const wrapped = object.wrappedVaultKey as { descriptor: Json & { scope: Json } } & Json
  return { ...object, wrappedVaultKey: { ...wrapped, descriptor: {
    ...Object.fromEntries(legacy.descriptorFields.map((field) => [field, null])), ...wrapped.descriptor,
    scope: { ...Object.fromEntries(legacy.scopeFields.map((field) => [field, null])), ...wrapped.descriptor.scope },
  } } } as unknown as Json
}

const verifyVaultObject = (vaultKey: SigningKeyPublication, signatureSuiteId: string, domainPrefix: string, object: Json, signatureField: string) =>
  verifyVaultObjectWithSuite({
    pinned: pinSigningKey(vaultKey), publication: vaultKey, signatureSuiteId, domainPrefix,
    unsignedObject: without(object, signatureField), signature: object[signatureField] as string,
  })

describe('Vault signing key continuity (client-signing-keys v1)', () => {
  it('reproduces the continuity transcripts and verifies every proof with the predecessor suite', async () => {
    for (const vector of vectors.filter(({ continuityTranscriptHex }) => continuityTranscriptHex)) {
      const target = vector.targetVersion as number
      const transcript = vaultSigningKeyContinuityTranscript(fixture.scope,
        publicationOf(chain[target - 2]), publicationOf(chain[target - 1]))
      expect(toHex(transcript)).toBe(vector.continuityTranscriptHex)
    }
    for (let index = 1; index < chain.length; index += 1) {
      const previous = publicationOf(chain[index - 1])
      await verifyWithSuite({
        pinned: pinSigningKey(previous), publication: previous,
        envelope: { signatureSuiteId: previous.signatureSuiteId, signature: chain[index].continuitySignature! },
        context: contract.vaultSigningKey.continuity.context,
        message: vaultSigningKeyContinuityTranscript(fixture.scope, previous, publicationOf(chain[index])),
      })
    }
  })

  it('rejects a hybrid proof stripped to its Ed25519 component', async () => {
    const vector = negative.find(({ name }) => name === 'vault-chain-hybrid-continuity-stripped-to-ed25519')!
    const previous = publicationOf(chain[1])
    const signature = (vector.chain as typeof chain)[2].continuitySignature!
    await expect(verifyWithSuite({
      pinned: pinSigningKey(previous), publication: previous, envelope: { signatureSuiteId: previous.signatureSuiteId, signature },
      context: contract.vaultSigningKey.continuity.context,
      message: vaultSigningKeyContinuityTranscript(fixture.scope, previous, publicationOf(chain[2])),
    })).rejects.toMatchObject({ code: 'malformed-signature' })
  })
})

describe('VaultManifest and ProducerSignature (client-signing-keys v1)', () => {
  it('reproduces the hybrid manifest and producer transcripts', () => {
    const manifest = vectors.find(({ name }) => name === 'manifest-hybrid-current-agent-key')!
    expect(toHex(vaultSignatureInput(contract.vaultManifest.context, without(manifest.manifest as Json, 'signature'))))
      .toBe(manifest.transcriptHex)
    for (const kind of ['agentWrappedVaultKey', 'scriptExecutionPackage'] as const) {
      const vector = vectors.find(({ name }) => name === `${kind}-hybrid`)!
      expect(toHex(vaultSignatureInput(contract.producerSignatures[kind].context, without(vector.object as Json, 'producerSignature'))))
        .toBe(vector.transcriptHex)
    }
  })

  it('reproduces the frozen AgentWrappedVaultKey transcript with legacy nulls and the hybrid package transport AAD', () => {
    const frozen = vectors.find(({ name }) => name === 'agentWrappedVaultKey-frozen-before-migration')!
    const withNulls = withLegacyNulls(without(frozen.object as Json, 'producerSignature'))
    expect(toHex(vaultSignatureInput(contract.producerSignatures.agentWrappedVaultKey.context, withNulls))).toBe(frozen.transcriptHex)
    const hybrid = vectors.find(({ name }) => name === 'scriptExecutionPackage-hybrid')!
    const transport = without(hybrid.object as Json, 'encodedPackageCiphertext', 'producerSignature')
    expect(toHex(encodeUtf8(canonicalizeVaultJson(transport)))).toBe(hybrid.transportAadHex)
    expect(transport.signatureSuiteId).toBe('palladin-ed25519-mldsa65-v1')
  })

  it.each(vectors.filter(({ kind }) => kind === 'manifest'))('verifies $name with the pinned Vault key', async (vector) => {
    const manifest = vector.manifest as Json
    await verifyVaultObject(vaultKeys[String(vector.vaultKeyVersion)], manifest.signatureSuiteId as string,
      contract.vaultManifest.context, manifest, 'signature')
  })

  it.each(vectors.filter(({ kind }) => kind === 'agentWrappedVaultKey' || kind === 'scriptExecutionPackage'))(
    'verifies $name with the pinned Vault key', async (vector) => {
      const raw = vector.object as Json
      const object = vector.kind === 'agentWrappedVaultKey' && raw.signatureSuiteId === undefined ? withLegacyNulls(raw) : raw
      const vaultKey = vaultKeys[String(vector.vaultKeyVersion)]
      await verifyVaultObject(vaultKey, (object.signatureSuiteId as string | undefined) ?? vaultKey.signatureSuiteId,
        contract.producerSignatures[vector.kind as 'agentWrappedVaultKey'].context, object, 'producerSignature')
    })

  it.each([
    ['manifest-stripped-ed25519-component', 'malformed-signature'],
    ['manifest-signed-by-previous-ed25519-key', 'malformed-signature'],
    ['manifest-tampered', 'verification-failed'],
  ])('rejects %s', async (name, code) => {
    const vector = negative.find((item) => item.name === name)!
    await expect(verifyVaultObject(vaultKeys[String(vector.vaultKeyVersion)], (vector.manifest as Json).signatureSuiteId as string,
      contract.vaultManifest.context, vector.manifest as Json, 'signature')).rejects.toMatchObject({ code })
  })

  it('takes the suite from the publication, never from the object', async () => {
    const vector = vectors.find(({ name }) => name === 'manifest-hybrid-current-agent-key')!
    await expect(verifyVaultObject(vaultKeys['2'], 'palladin-ed25519-v1', contract.vaultManifest.context, vector.manifest as Json, 'signature'))
      .rejects.toBeInstanceOf(SignatureSuiteError)
  })

  it('signs only with a private key that reproduces the publication', async () => {
    const unsigned = without(vectors.find(({ name }) => name === 'manifest-hybrid-current-agent-key')!.manifest as Json, 'signature')
    const privateKey = hex(fixture.vaultPrivateKeysHex['2'])
    const signature = await signVaultObjectWithSuite(vaultKeys['2'], privateKey, contract.vaultManifest.context, unsigned)
    await verifyVaultObject(vaultKeys['2'], vaultKeys['2'].signatureSuiteId, contract.vaultManifest.context, { ...unsigned, signature }, 'signature')
    await expect(signVaultObjectWithSuite(vaultKeys['3'], privateKey, contract.vaultManifest.context, unsigned))
      .rejects.toThrow('Signing key does not match its publication')
  })
})

describe('approver manifest v3 (client-signing-keys v1)', () => {
  const rotation = vectors.find(({ name }) => name === 'approver-v3-to-v3-rotation')!.manifests as Json[]

  it('reproduces the v3 transcript and verifies self and continuity signatures across suites', async () => {
    const first = vectors.find(({ name }) => name === 'approver-v2-to-v3-rotation')!
    const manifest = (first.manifests as Json[])[0]
    expect(toHex(vaultSignatureInput(contract.approverManifest.signatureContext, without(manifest, 'signature', 'continuitySignature'))))
      .toBe(first.transcriptHex)
    let previous = approverKeys['1']
    for (const item of rotation) {
      const key = approverKeys[String(item.keyVersion)]
      const unsigned = without(item, 'signature', 'continuitySignature')
      await verifyVaultObjectWithSuite({
        pinned: pinSigningKey(key), publication: key, signatureSuiteId: item.signatureSuiteId as string,
        domainPrefix: contract.approverManifest.signatureContext, unsignedObject: unsigned, signature: item.signature as string,
      })
      if (item.continuitySignature !== undefined) {
        await verifyVaultObjectWithSuite({
          pinned: pinSigningKey(previous), publication: previous, signatureSuiteId: previous.signatureSuiteId,
          domainPrefix: contract.approverManifest.continuityContext, unsignedObject: unsigned, signature: item.continuitySignature as string,
        })
      }
      previous = key
    }
  })

  it.each(fixture.approverDerivations)('derives the hybrid key of key version $keyVersion from its root', async (derivation) => {
    const privateKey = deriveApproverHybridSigningKey(importKey('signing-private-key', hex(derivation.rootHex)), derivation.organizationId, derivation.keyVersion)
    expect(toHex(privateKey.subarray(0, 32))).toBe(derivation.mldsaSeedHex)
    expect(toHex(privateKey.subarray(32))).toBe(derivation.ed25519SeedHex)
    expect(encodeBase64Url(await deriveSigningPublicKey('palladin-ed25519-mldsa65-v1', importKey('signing-private-key', privateKey)))).toBe(derivation.publicKey)
  })

  it('rejects a root that is not 32 bytes and leaves the caller root intact', () => {
    expect(() => deriveApproverHybridSigningKey(importKey('signing-private-key', new Uint8Array(64)), fixture.scope.organizationId, 2)).toThrow(RangeError)
    const root = hex(fixture.approverDerivations[0].rootHex)
    deriveApproverHybridSigningKey(importKey('signing-private-key', root), fixture.scope.organizationId, 2)
    expect(toHex(root)).toBe(fixture.approverDerivations[0].rootHex)
  })
})
