/**
 * Removal gate: the approver side of Agent Entry Submission (web `agent-submission.ts`) now comes
 * from the Rust core. The pinned protocol fixtures and v3 key sets built by the web
 * implementation are opened and verified by both, unchanged and under field mutations (re-signed
 * by the Agent so deeper checks run); outcomes and payloads must agree.
 */
import fc from 'fast-check'
import { beforeAll, describe, expect, it } from 'vitest'
import sodium from 'libsodium-wrappers'
import fixtureV1 from '../vectors/protocol/agent-submission/v1/fixture.json'
import fixtureV2 from '../vectors/protocol/agent-submission/v2/fixture.json'
import * as current from '../src/index'
import * as reference from './reference/src/web-agent-submission'
import { signVaultObject } from './reference/src/vault-v2-signatures'
import { HEAVY_RUNS, outcomeAsync, settings, uuid } from './harness'
import * as legacy from '../src/testing/legacy/compat'
import { importKey } from '../src/testing/legacy/bytes'

const own = (key: { keySuiteId: string, privateKey: Uint8Array }) => ({ ...key, privateKey: importKey('member-private-key', key.privateKey) })

const LEGACY = 'palladin-x25519-sealed-box-v1'
const hex = (value: string) => Uint8Array.from(Buffer.from(value, 'hex'))
const b64url = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url')
const name = (outcome: { ok: boolean, error?: string }) => (outcome.ok ? 'ok' : outcome.error!)
type Fixture = typeof fixtureV1

let keys: Record<string, { publicKey: Uint8Array, privateKey: Uint8Array }>
beforeAll(async () => {
  await sodium.ready
  const inputs = fixtureV1.deterministicInputs
  keys = {
    agentSign: sodium.crypto_sign_seed_keypair(hex(inputs.agentEd25519Seed)),
    member: sodium.crypto_box_seed_keypair(hex(inputs.memberX25519Seed)),
    approver1: sodium.crypto_box_seed_keypair(hex(inputs.approverV1X25519Seed)),
    approver2: sodium.crypto_box_seed_keypair(hex(inputs.approverV2X25519Seed)),
  }
})

const jsonValue = fc.oneof(fc.constant(null), fc.boolean(), fc.integer({ min: -2, max: 5 }), fc.constantFrom('', 'x', '1', 'AAAA', '0a0a0a0a-0a0a-4a0a-8a0a-0a0a0a0a0a0a'), fc.constant({}))
const mutation = fc.record({ kind: fc.constantFrom('none', 'set', 'delete', 'add'), index: fc.nat(), value: jsonValue, resign: fc.boolean() })

function mutate(object: Record<string, unknown>, change: { kind: string, index: number, value: unknown }): Record<string, unknown> {
  const keysOf = Object.keys(object)
  const key = keysOf[change.index % keysOf.length]
  if (change.kind === 'set') return { ...object, [key]: change.value }
  if (change.kind === 'delete') { const { [key]: removed, ...rest } = object; void removed; return rest }
  if (change.kind === 'add') return { ...object, extraField: change.value }
  return object
}

async function resign(candidate: Record<string, unknown>): Promise<Record<string, unknown>> {
  const { agentSignature, ...unsigned } = candidate
  void agentSignature
  let signature: string
  try { signature = await signVaultObject('PLDNSUB1SIG:AGENT-SUBMISSION:', unsigned as never, keys.agentSign.privateKey) } catch { return candidate }
  return { ...unsigned, agentSignature: signature }
}

function approverAuthority(fixture: Fixture, submission: Record<string, unknown>, version: number) {
  const box = version === 1 ? keys.approver1 : keys.approver2
  return {
    organizationId: fixture.context.organizationId,
    submissionId: String(submission.submissionId),
    agentId: fixture.context.agentId,
    agentSigningKey: { signatureSuiteId: 'palladin-ed25519-v1', keyKind: 2, keyVersion: 1, publicKey: fixture.context.agentEd25519PublicKey },
    box,
  }
}

async function compareOpen(fixture: Fixture, submission: Record<string, unknown>, version: number) {
  const manifest = fixture.approverManifests.find((candidate) => candidate.keyVersion === version)!
  const { box, ...context } = approverAuthority(fixture, submission, version)
  const approverKeys = { keyVersion: version, messagePublicKey: box.publicKey, messageKeyFingerprint: manifest.messageKeyFingerprint }
  const theirs = await outcomeAsync(() => reference.openSubmissionAsApprover(submission, { ...context, approverKeys: { ...approverKeys, messagePrivateKey: box.privateKey } }))
  const handle = current.SecretKeyHandle.importBytes('approver-message-private-key', box.privateKey)
  try {
    const ours = await outcomeAsync(() => current.openSubmissionAsApprover(submission, { ...context, approverKeys: { ...approverKeys, messagePrivateKey: handle } }))
    expect(name(ours)).toBe(name(theirs))
    if (theirs.ok) expect(ours).toEqual(theirs)
    return theirs.ok
  } finally { handle.free() }
}

describe.each([['v1', fixtureV1], ['v2', fixtureV2 as unknown as Fixture]] as const)('approver side, fixture %s', (_, fixture) => {
  it('verifies the manifest chain and opens the caller\'s approver keys like the web', async () => {
    const manifests = fixture.approverManifests as unknown as Record<string, unknown>[]
    expect(await current.verifyApproverManifestChain(manifests as never, fixture.context.organizationId))
      .toEqual(await reference.verifyApproverManifestChain(manifests as never, fixture.context.organizationId))
    await fc.assert(fc.asyncProperty(fc.nat(1), mutation, async (index, change) => {
      const mutated = manifests.map((manifest, position) => (position === index ? mutate(manifest, change) : manifest))
      const theirs = await outcomeAsync(() => reference.verifyApproverManifestChain(mutated as never, fixture.context.organizationId))
      const ours = await outcomeAsync(() => current.verifyApproverManifestChain(mutated as never, fixture.context.organizationId))
      expect(ours).toEqual(theirs)
    }), settings(HEAVY_RUNS))
    const authority = { organizationId: fixture.context.organizationId, memberId: fixture.context.memberId, memberKeyVersion: fixture.context.memberKeyVersion }
    const manifest = manifests[0]
    await fc.assert(fc.asyncProperty(fc.nat(1), mutation, fc.constantFrom('none', 'memberId', 'memberKeyVersion'), async (index, change, authorityChange) => {
      const wraps = (fixture.approverKeyWraps as unknown as Record<string, unknown>[]).map((wrap, position) =>
        (position === index ? { ...wrap, descriptor: mutate(wrap.descriptor as Record<string, unknown>, change) } : wrap))
      const context = authorityChange === 'memberId' ? { ...authority, memberId: fixture.context.agentId }
        : authorityChange === 'memberKeyVersion' ? { ...authority, memberKeyVersion: 9 } : authority
      const memberKey = { keySuiteId: LEGACY, privateKey: keys.member.privateKey }
      const theirs = await outcomeAsync(() => reference.openOwnApproverKeys(manifest as never, wraps as never, { ...context, memberKey }))
      const ours = await outcomeAsync(async () => {
        const opened = await current.openOwnApproverKeys(manifest as never, wraps as never, { ...context, memberKey: own(memberKey) })
        const { messagePrivateKey, signingSecret, ...summary } = opened
        const result = { ...summary, messagePrivateKey: messagePrivateKey.exportBytes(), signingSecret: signingSecret.exportBytes() }
        current.wipeApproverKeys(opened)
        return result
      })
      expect(name(ours)).toBe(name(theirs))
      if (theirs.ok) expect(ours).toEqual(theirs)
    }), settings(HEAVY_RUNS))
  })

  it('opens submissions like the web, unchanged and mutated', async () => {
    for (const submission of fixture.submissions as unknown as Record<string, unknown>[]) {
      expect(await compareOpen(fixture, submission, Number(submission.approverKeyVersion))).toBe(true)
    }
    await fc.assert(fc.asyncProperty(fc.nat(1), mutation, fc.oneof(fc.constant(null), fc.record({ index: fc.nat(), value: jsonValue })),
      async (which, change, targetChange) => {
        const original = (fixture.submissions as unknown as Record<string, unknown>[])[which % fixture.submissions.length]
        let candidate = mutate(original, change)
        if (targetChange && typeof candidate.target === 'object' && candidate.target) {
          candidate = { ...candidate, target: mutate(candidate.target as Record<string, unknown>, { kind: 'set', ...targetChange }) }
        }
        if (change.resign) candidate = await resign(candidate)
        await compareOpen(fixture, candidate, Number(original.approverKeyVersion))
      }), settings(HEAVY_RUNS))
  })
})

describe('v3 key sets built by the web implementation', () => {
  it('verify and open the same way', async () => {
    const organizationId = fixtureV1.context.organizationId
    const memberId = fixtureV1.context.memberId
    const member = await legacy.generateRecipientKeyPair()
    const memberKey = { keySuiteId: member.keySuiteId, privateKey: member.privateKey }
    const memberKeyFingerprint = b64url(current.computeRecipientFingerprint(member.keySuiteId, 5, member.publicKey))
    const approver = { memberId, memberKeyVersion: 2, memberKeyFingerprint, memberPublicKey: b64url(member.publicKey), memberKeySuiteId: member.keySuiteId, hasWrap: false }
    const change = await reference.buildApproverKeySetChange({
      kind: 'bootstrap', organizationId, memberId, memberKey,
      challenge: { issuedAt: '2026-12-09T06:00:00Z', approverSetRevision: '1', approvers: [approver] },
    } as never)
    await fc.assert(fc.asyncProperty(mutation, async (mutationChange) => {
      const manifest = mutate(change.manifest as unknown as Record<string, unknown>, mutationChange)
      expect(name(await outcomeAsync(() => current.verifyApproverManifest(manifest, organizationId))))
        .toBe(name(await outcomeAsync(() => reference.verifyApproverManifest(manifest, organizationId))))
      const authority = { organizationId, memberId, memberKeyVersion: 2, memberKey }
      const theirs = await outcomeAsync(() => reference.openOwnApproverKeys(manifest as never, change.wraps, authority))
      const ours = await outcomeAsync(async () => {
        const opened = await current.openOwnApproverKeys(manifest as never, change.wraps as never, { ...authority, memberKey: own(authority.memberKey) })
        const { messagePrivateKey, signingSecret, ...summary } = opened
        const result = { ...summary, messagePrivateKey: messagePrivateKey.exportBytes(), signingSecret: signingSecret.exportBytes() }
        current.wipeApproverKeys(opened)
        return result
      })
      expect(name(ours)).toBe(name(theirs))
      if (theirs.ok) expect(ours).toEqual(theirs)
    }), settings(HEAVY_RUNS))
    const chain = [change.manifest]
    expect(await current.verifyApproverManifestChain(chain as never, organizationId)).toEqual(await reference.verifyApproverManifestChain(chain, organizationId))
  })

  it('computes the approver set digest like the web', async () => {
    const approver = fc.record({
      memberId: uuid, memberKeyVersion: fc.oneof(fc.integer({ min: 0, max: 5 }), fc.constantFrom(-1, 1.5, 2 ** 32)),
      memberKeyFingerprint: fc.oneof(fc.uint8Array({ minLength: 32, maxLength: 32 }).map(b64url), fc.constantFrom('', 'AAAA')),
    })
    await fc.assert(fc.asyncProperty(fc.array(approver, { maxLength: 4 }), async (approvers) => {
      expect(await outcomeAsync(() => current.computeApproverSetDigest(approvers))).toEqual(await outcomeAsync(() => reference.computeApproverSetDigest(approvers)))
    }), settings(HEAVY_RUNS))
  })
})


describe('approver key-set changes built by the core', () => {
  const organizationId = fixtureV1.context.organizationId
  const issuedAt = '2026-12-09T06:00:00Z'
  async function member(memberId: string, version = 2) {
    const pair = await legacy.generateRecipientKeyPair()
    const recipient = { memberId, memberKeyVersion: version, memberKeyFingerprint: b64url(current.computeRecipientFingerprint(pair.keySuiteId, 5, pair.publicKey)),
      memberPublicKey: b64url(pair.publicKey), memberKeySuiteId: pair.keySuiteId, hasWrap: false }
    return { pair, recipient, memberKey: { keySuiteId: pair.keySuiteId, privateKey: pair.privateKey } }
  }
  const authorityFor = (who: Awaited<ReturnType<typeof member>>) =>
    ({ organizationId, memberId: who.recipient.memberId, memberKeyVersion: who.recipient.memberKeyVersion, memberKey: who.memberKey })
  const ownAuthorityFor = (who: Awaited<ReturnType<typeof member>>) => ({ ...authorityFor(who), memberKey: own(who.memberKey) })
  const openedBytes = async (manifest: unknown, wraps: unknown, who: Awaited<ReturnType<typeof member>>) => {
    const opened = await reference.openOwnApproverKeys(manifest as never, wraps as never, authorityFor(who))
    return opened
  }

  it('bootstraps, rotates and adds approvers so the web implementation verifies and opens the result', async () => {
    const alice = await member(fixtureV1.context.memberId)
    const bob = await member('0e0e0e0e-0e0e-4e0e-8e0e-0e0e0e0e0e0e', 1)
    const bootstrap = await current.buildApproverKeySetChange({ kind: 'bootstrap', organizationId, memberId: alice.recipient.memberId, memberKey: own(alice.memberKey),
      challenge: { issuedAt, approverSetRevision: '1', approvers: [alice.recipient] } })
    await reference.verifyApproverManifest(bootstrap.manifest, organizationId)
    await openedBytes(bootstrap.manifest, bootstrap.wraps, alice)

    const aliceKeys = await current.openOwnApproverKeys(bootstrap.manifest, bootstrap.wraps, ownAuthorityFor(alice))
    const rotated = await current.buildApproverKeySetChange({ kind: 'rotate', organizationId, memberId: alice.recipient.memberId, memberKey: own(alice.memberKey),
      challenge: { issuedAt, approverSetRevision: '2', approvers: [alice.recipient, bob.recipient] }, currentManifest: bootstrap.manifest, currentKeys: aliceKeys })
    expect(await reference.verifyApproverManifestChain([bootstrap.manifest, rotated.manifest] as never, organizationId)).toMatchObject({ keyVersion: 2 })
    await openedBytes(rotated.manifest, rotated.wraps.filter((wrap) => wrap.descriptor.memberId === bob.recipient.memberId), bob)
    current.wipeApproverKeys(aliceKeys)

    const carol = await member('0f0f0f0f-0f0f-4f0f-8f0f-0f0f0f0f0f0f')
    const rotatedKeys = await current.openOwnApproverKeys(rotated.manifest, rotated.wraps.filter((wrap) => wrap.descriptor.memberId === alice.recipient.memberId), ownAuthorityFor(alice))
    const added = await current.buildApproverKeySetChange({ kind: 'addApprovers', organizationId, memberId: alice.recipient.memberId, memberKey: own(alice.memberKey),
      challenge: { issuedAt, approverSetRevision: '3', approvers: [{ ...alice.recipient, hasWrap: true }, { ...bob.recipient, hasWrap: true }, carol.recipient] },
      currentManifest: rotated.manifest, currentKeys: rotatedKeys })
    expect(added.wraps.every((wrap) => wrap.descriptor.memberId === carol.recipient.memberId)).toBe(true)
    await reference.verifyApproverManifestChain([rotated.manifest, added.manifest] as never, organizationId)
    const carolKeys = await openedBytes(added.manifest, added.wraps, carol)
    expect(b64url(carolKeys.messagePublicKey)).toBe(rotated.manifest.messagePublicKey)
    current.wipeApproverKeys(rotatedKeys)
  })

  it('signs a frozen v1 rotation and refuses a legacy Member recipient like the web', async () => {
    const v1 = fixtureV1.approverManifests[0] as never
    const memberKey = { keySuiteId: LEGACY, privateKey: keys.member.privateKey }
    const authority = { organizationId, memberId: fixtureV1.context.memberId, memberKeyVersion: fixtureV1.context.memberKeyVersion, memberKey }
    const wraps = fixtureV1.approverKeyWraps
    const currentKeys = await current.openOwnApproverKeys(v1, wraps as never, { ...authority, memberKey: own(authority.memberKey) })
    const successor = await member(fixtureV1.context.memberId, 3)
    const recipient = { ...successor.recipient, memberKeyFingerprint: b64url(current.computeRecipientFingerprint(LEGACY, 5, keys.member.publicKey)), memberPublicKey: b64url(keys.member.publicKey), memberKeySuiteId: LEGACY, memberKeyVersion: 2 }
    const ours = await outcomeAsync(() => current.buildApproverKeySetChange({ kind: 'rotate', organizationId, memberId: fixtureV1.context.memberId, memberKey: own(memberKey),
      challenge: { issuedAt, approverSetRevision: '9', approvers: [recipient] }, currentManifest: v1, currentKeys }))
    const theirKeys = await reference.openOwnApproverKeys(v1, wraps as never, authority)
    const theirs = await outcomeAsync(() => reference.buildApproverKeySetChange({ kind: 'rotate', organizationId, memberId: fixtureV1.context.memberId, memberKey,
      challenge: { issuedAt, approverSetRevision: '9', approvers: [recipient] }, currentManifest: v1, currentKeys: theirKeys } as never))
    // The fixture caller holds a legacy Member key, so the successor is signed and chain-checked
    // and then refused at wrapping (key-migration-pending) by both.
    expect(name(ours)).toBe(name(theirs))
    current.wipeApproverKeys(currentKeys)
  })

  it('refuses the same invalid changes as the web implementation', async () => {
    const alice = await member(fixtureV1.context.memberId)
    const bootstrap = await reference.buildApproverKeySetChange({ kind: 'bootstrap', organizationId, memberId: alice.recipient.memberId, memberKey: alice.memberKey,
      challenge: { issuedAt, approverSetRevision: '1', approvers: [alice.recipient] } } as never)
    const theirKeys = await reference.openOwnApproverKeys(bootstrap.manifest, bootstrap.wraps, authorityFor(alice))
    const ourKeys = await current.openOwnApproverKeys(bootstrap.manifest as never, bootstrap.wraps as never, ownAuthorityFor(alice))
    const stranger = await member('0e0e0e0e-0e0e-4e0e-8e0e-0e0e0e0e0e0e')
    const cases: [string, Record<string, unknown>][] = [
      ['not listed', { kind: 'bootstrap', challenge: { issuedAt, approverSetRevision: '1', approvers: [stranger.recipient] } }],
      ['rotate without manifest', { kind: 'rotate', challenge: { issuedAt, approverSetRevision: '2', approvers: [alice.recipient] }, keys: true }],
      ['rotate without keys', { kind: 'rotate', challenge: { issuedAt, approverSetRevision: '2', approvers: [alice.recipient] }, currentManifest: bootstrap.manifest }],
      ['add without new approvers', { kind: 'addApprovers', challenge: { issuedAt, approverSetRevision: '2', approvers: [{ ...alice.recipient, hasWrap: true }] }, currentManifest: bootstrap.manifest, keys: true }],
      ['add to frozen v1', { kind: 'addApprovers', challenge: { issuedAt, approverSetRevision: '2', approvers: [alice.recipient] }, currentManifest: fixtureV1.approverManifests[0], keys: true }],
      ['wrong listed fingerprint', { kind: 'bootstrap', challenge: { issuedAt, approverSetRevision: '1', approvers: [alice.recipient, { ...stranger.recipient, memberKeyFingerprint: alice.recipient.memberKeyFingerprint }] } }],
    ]
    for (const [label, { keys: withKeys, ...change }] of cases) {
      const base = { organizationId, memberId: alice.recipient.memberId, memberKey: alice.memberKey, ...change }
      const theirs = await outcomeAsync(() => reference.buildApproverKeySetChange({ ...base, ...(withKeys ? { currentKeys: theirKeys } : {}) } as never))
      const ours = await outcomeAsync(() => current.buildApproverKeySetChange({ ...base, memberKey: own(base.memberKey), ...(withKeys ? { currentKeys: ourKeys } : {}) } as never))
      expect(name(ours), label).toBe(name(theirs))
    }
    current.wipeApproverKeys(ourKeys)
  })
})
