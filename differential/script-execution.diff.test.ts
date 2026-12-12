/**
 * Removal gate, step 5: script-execution v1 producer (manifest, binding, sealed package).
 * Deterministic parts agree byte for byte; randomized packages open with the other
 * implementation. Intended changes (decision 28): script source and string parameter values
 * are values kept byte for byte, so generated text is NFC (the reference rejects anything else).
 */
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import * as current from '../src/index'
import * as reference from './reference/src/index'
import { HEAVY_RUNS, RUNS, outcome, outcomeAsync, settings, keyFor } from './harness'
import * as legacy from '../src/testing/legacy/compat'

const ORGANIZATION = '00112233-4455-6677-8899-aabbccddeeff'
const VAULT = '11112222-3333-4444-8555-666677778888'
const AGENT = 'fedcba98-7654-4321-8765-abcdefabcdef'
const SCRIPT = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'
const KEY_ENTRY = '0f0e0d0c-0b0a-4908-8706-050403020100'
const CREDENTIAL_ENTRY = '12345678-1234-4234-8234-1234567890ab'
const GRANT = '22223333-4444-4555-8666-777788889999'

const nfc = (arbitrary: fc.Arbitrary<string>) => arbitrary.map((value) => value.normalize('NFC'))
const text = nfc(fc.oneof(fc.string({ maxLength: 12 }), fc.string({ unit: 'grapheme', maxLength: 6 })))
const name = fc.oneof(
  { weight: 6, arbitrary: fc.stringMatching(/^[A-Za-z_][A-Za-z0-9_]{0,10}$/) },
  { weight: 1, arbitrary: fc.constantFrom('PATH', 'LD_PRELOAD', 'palladin_x', '1bad', '', 'a'.repeat(65)) },
)
const number = fc.oneof(fc.integer({ min: -100, max: 100 }), fc.double({ min: -100, max: 100, noNaN: true, noDefaultInfinity: true }))
const parameter = fc.oneof(
  fc.record({ name, description: text, type: fc.constant('string'), required: fc.boolean(),
    minLength: fc.integer({ min: 0, max: 5 }),
    maxLength: fc.integer({ min: 0, max: 12 }),
    enum: fc.array(text, { minLength: 1, maxLength: 3 }) }, { requiredKeys: ['name', 'description', 'type', 'required'] }),
  fc.record({ name, description: text, type: fc.constant('integer'), required: fc.boolean(),
    minimum: fc.integer({ min: -10, max: 10 }),
    maximum: fc.integer({ min: -10, max: 10 }),
    enum: fc.array(fc.integer({ min: -5, max: 5 }), { minLength: 1, maxLength: 3 }) }, { requiredKeys: ['name', 'description', 'type', 'required'] }),
  fc.record({ name, description: text, type: fc.constant('number'), required: fc.boolean(),
    minimum: number, maximum: number }, { requiredKeys: ['name', 'description', 'type', 'required'] }),
  fc.record({ name, description: text, type: fc.constant('boolean'), required: fc.boolean(),
    enum: fc.array(fc.boolean(), { minLength: 1, maxLength: 2 }) }, { requiredKeys: ['name', 'description', 'type', 'required'] }),
)
const reference_ = fc.record({
  env: name,
  vaultId: fc.oneof({ weight: 9, arbitrary: fc.constant(VAULT) }, { weight: 1, arbitrary: fc.constant(ORGANIZATION) }),
  entryId: fc.constantFrom(KEY_ENTRY, CREDENTIAL_ENTRY, SCRIPT),
  fieldId: fc.constantFrom('key.value', 'key.url', 'credential.username', 'credential.password', 'credential.totp', 'notes'),
})
const execution = fc.option(fc.record({
  contractVersion: fc.constant(1),
  description: nfc(fc.oneof(fc.string({ minLength: 1, maxLength: 20 }), fc.constant('  padded  '))),
  parameters: fc.array(parameter, { maxLength: 4 }),
  returnResultToAgent: fc.boolean(),
}, { requiredKeys: ['contractVersion', 'description', 'parameters'] }), { nil: undefined })

const scriptSecret = fc.record({
  source: text, interpreter: fc.constantFrom('bash', 'sh', 'node', 'python'),
  refs: fc.array(reference_, { maxLength: 4 }), execution, description: fc.option(text, { nil: null }),
}).map(({ source, interpreter, refs, execution: metadata, description }) => ({
  schema: 'palladin.member-secret.v1', memberLabel: 'Script', agentLabel: 'Script', discoverable: true,
  description, icon: null, color: null, entryType: 'script',
  agentFieldAccess: { memberLabel: 'never', agentLabel: 'discovery', description: 'never', icon: 'never', color: 'never',
    entryType: 'discovery', 'script.source': 'onGrantRuntime', 'script.interpreter': 'discovery', 'script.refs': 'onGrantRuntime', notes: 'never' },
  content: { source, interpreter, refs, notes: null, customFields: [], ...(metadata ? { execution: metadata } : {}) },
}))

const manifestInput = fc.record({
  memberSecret: scriptSecret,
  agentAccessEpoch: fc.oneof(fc.integer({ min: 1, max: 1000 }), fc.constant(0)),
  scriptRevision: fc.constantFrom('7', '1', '0', '18446744073709551615'),
}).map(({ memberSecret, agentAccessEpoch, scriptRevision }) => ({
  organizationId: ORGANIZATION, agentId: AGENT, agentAccessEpoch, vaultId: VAULT, scriptEntryId: SCRIPT, scriptRevision,
  memberSecret, referenceRevisions: { [KEY_ENTRY]: '3', [CREDENTIAL_ENTRY]: '5' },
}))

const okOf = (result: { ok: boolean }) => result.ok

function withoutNegativeZero(value: unknown): unknown {
  if (Object.is(value, -0)) return 0
  if (Array.isArray(value)) return value.map(withoutNegativeZero)
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, withoutNegativeZero(item)]))
  }
  return value
}

describe('script-execution v1 (deterministic)', () => {
  it('manifests, encodings, digests, discovery and bindings agree', async () => {
    await fc.assert(fc.asyncProperty(manifestInput, fc.boolean(), async (input, canonical) => {
      const build = canonical ? 'buildCanonicalScriptExecutionManifest' : 'buildScriptExecutionManifest'
      const ours = outcome(() => current[build](input as never))
      // The reference legacy builder returns manifests its own encoder rejects (e.g. revision
      // "0"); the core rejects them when building. Only usable manifests are compared.
      const theirs = outcome(() => reference.encodeScriptExecutionManifest(reference[build](input as never)) && reference[build](input as never))
      expect(okOf(ours), JSON.stringify(input)).toBe(okOf(theirs))
      if (!ours.ok || !theirs.ok) return
      // Intended divergence: the manifest crosses the core as JSON, which has no -0; the
      // canonical encoding writes both as 0, so the encoded bytes below still agree.
      expect(ours.value).toEqual(withoutNegativeZero(theirs.value))
      const manifest = current[build](input as never)
      expect(Buffer.from(current.encodeScriptExecutionManifest(manifest)).toString('hex'))
        .toBe(Buffer.from(reference.encodeScriptExecutionManifest(manifest as never)).toString('hex'))
      expect(await current.scriptExecutionManifestDigest(manifest)).toBe(await reference.scriptExecutionManifestDigest(manifest as never))
      expect(current.scriptExecutionDiscovery(manifest)).toEqual(reference.scriptExecutionDiscovery(manifest as never))
      const authorization = { source: 'scriptExecution' as const, grantId: GRANT }
      expect(await current.buildScriptExecutionPackageBinding(manifest, authorization))
        .toEqual(await reference.buildScriptExecutionPackageBinding(manifest as never, authorization))
      const bytes = current.encodeScriptExecutionManifest(manifest)
      expect(current.parseScriptExecutionManifest(bytes)).toEqual(reference.parseScriptExecutionManifest(bytes))
    }), settings(RUNS))
  })

  it('parameter validation agrees', () => {
    const value = fc.oneof(text, number, fc.boolean(), fc.constant(null), fc.integer())
    fc.assert(fc.property(fc.array(parameter, { maxLength: 4 }), fc.dictionary(name, value, { maxKeys: 4 }), (definitions, values) => {
      const ours = outcome(() => current.validateScriptExecutionParameters(definitions as never, values))
      const theirs = outcome(() => reference.validateScriptExecutionParameters(definitions as never, values))
      expect(okOf(ours)).toBe(okOf(theirs))
      if (ours.ok && theirs.ok) {
        expect(ours.value).toEqual(theirs.value)
        expect(Buffer.from(current.encodeScriptExecutionParameters(definitions as never, values)).toString('hex'))
          .toBe(Buffer.from(reference.encodeScriptExecutionParameters(definitions as never, values)).toString('hex'))
      }
    }), settings(RUNS))
  })
})

describe('script-execution v1 (randomized, cross-implementation)', () => {
  const keySecret = {
    schema: 'palladin.member-secret.v1', memberLabel: 'Key', agentLabel: 'Key', discoverable: true, description: null,
    icon: null, color: null, entryType: 'key',
    agentFieldAccess: { memberLabel: 'never', agentLabel: 'discovery', description: 'never', icon: 'never', color: 'never',
      entryType: 'discovery', 'key.value': 'onGrantValue', notes: 'never' },
    content: { value: 'synthetic-key', notes: null, customFields: [] },
  }

  it('a package sealed by either implementation opens with the other', async () => {
    const recipient = await legacy.generateRecipientKeyPair()
    const pair = await legacy.generateSigningKeyPair('palladin-ed25519-v1')
    const privateKey = new Uint8Array([...pair.privateKey, ...pair.publicKey])
    await fc.assert(fc.asyncProperty(fc.constantFrom(true, false), text, fc.boolean(), async (canonical, source, ours) => {
      const input = {
        organizationId: ORGANIZATION, agentId: AGENT, agentAccessEpoch: 3, vaultId: VAULT, scriptEntryId: SCRIPT, scriptRevision: '7',
        memberSecret: { ...(await fc.sample(scriptSecret, 1))[0]!, content: { source, interpreter: 'sh', notes: null, customFields: [],
          refs: [{ env: 'API_KEY', vaultId: VAULT, entryId: KEY_ENTRY, fieldId: 'key.value' }],
          execution: { contractVersion: 1, description: 'Synthetic', parameters: [] } } },
        referenceRevisions: { [KEY_ENTRY]: '3' },
      }
      const manifest = current.buildCanonicalScriptExecutionManifest(input as never)
      const entries = () => [{ entryId: KEY_ENTRY, entryRevision: '3', encodedMemberSecret: (ours ? current : reference).encodeMemberSecret(keySecret as never) }]
      const seal = {
        manifest, grantId: GRANT, packageRevision: '1', recipientAgentKeyVersion: 2, recipientAgentKey: recipient,
        vaultSigningKeyVersion: 5, vaultSigningPrivateKey: keyFor(ours, 'signing-private-key', privateKey),
      }
      const sealer = ours ? current : reference
      const opener = ours ? reference : current
      const sealFunction = canonical ? 'sealCanonicalScriptExecutionPackage' : 'sealScriptExecutionPackage'
      const sealed = await sealer[sealFunction]({ ...seal, entries: entries() } as never)
      const expected = {
        organizationId: ORGANIZATION, vaultId: VAULT, grantId: GRANT, agentId: AGENT, agentAccessEpoch: 3, scriptEntryId: SCRIPT,
        scriptRevision: '7', packageRevision: '1', recipientAgentKeyVersion: 2, vaultSigningKeyVersion: 5,
        vaultSigningKeyFingerprint: sealed.vaultSigningKeyFingerprint, vaultSigningPublicKey: pair.publicKey,
      }
      const open = (impl: typeof current | typeof reference) => (impl === current ? legacy : reference).openScriptExecutionPackage(sealed as never, recipient, expected)
      const opened = await outcomeAsync(() => open(opener))
      const self = await outcomeAsync(() => open(sealer))
      expect(opened).toEqual(self)
      expect(opened.ok).toBe(true)
    }), settings(Math.min(HEAVY_RUNS, 200)))
  })
})
