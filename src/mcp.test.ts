import { describe, expect, it } from 'vitest'
import fixture from '../vectors/protocol/mcp-access/v1/fixture.json'
import submissions from '../vectors/protocol/agent-submission/v3/fixture.json'
import { openSubmissionAsApprover } from './approver-submission'
import {
  encodeAgentDiscovery, encodeMemberIndex, encodeMemberSecret, listGrantableFieldIds, projectAgentDiscovery, projectGrantPayloadV3,
  projectMemberIndex, type MemberSecretV1,
} from './current-vault-plaintext'
import { fromBase64Url, toBase64 } from './encoding'
import { fingerprint32ByteKey, SIGNING_KEY_KIND } from './signing-key-fingerprint'
import { toBase64Url } from './encoding'
import type { SecretKeyHandle } from './key-handle'
import {
  generateMcpKeys, mcpCatalogRef, mcpKeyHandles, mcpScopeIncludes, mcpToolAccess, mcpToolDigest, mcpToolRef, openMcpAccessReason,
  openMcpCatalog, openMcpCatalogProposal, openMcpGrantScope, openMcpTokenState, openMcpToolPolicy, reduceMcpCatalog, refreshMcpAccessPackage,
  resignMcpAccessPackage, sealMcpAccessPackage, sealMcpCatalog, sealMcpCatalogProposal, sealMcpGrantScope, sealMcpTokenState, sealMcpToolPolicy,
  type McpAccessPackageV1, type McpObjectEnvelope, type McpToolDefinition, type McpScope, type McpToolAccess, type SealMcpAccessPackageInput,
} from './mcp'
import { openEncryptedReason, type VaultPrivateKeyEnvelopeContract } from './reason-protocol'
import { openMcpAccessPackageAsAgent, sealMcpAccessReason } from './test-vectors'
import { importKey } from './testing/legacy/bytes'
import { generateAgentMessageKeyPair, sealVaultDerivedKey } from './vault-keys'

const hex = (value: string) => Uint8Array.from(value.match(/../g) ?? [], (byte) => Number.parseInt(byte, 16))
const { ids, keys } = fixture
const entry = { organizationId: ids.organizationId, vaultId: ids.vaultId, entryId: ids.entryId }
const secrets = fixture.entry.memberSecrets as unknown as Record<'oauth' | 'described' | 'header' | 'key', MemberSecretV1>
const issuer = fixture.entry.memberSecrets.oauth.content.auth.issuer
const handles = () => mcpKeyHandles(fixture.entry.memberSecrets.oauth.content)

interface ObjectVector {
  name: string
  purpose: string
  context: { organizationId: string, vaultId: string, entryId: string, grantId?: string, revision: string, keyVersion?: number }
  issuer?: string
  document?: unknown
  envelope: McpObjectEnvelope
}
type Operation = { seal(document: never): McpObjectEnvelope, open(envelope: McpObjectEnvelope): unknown }

function operation({ purpose, context, issuer: expectedIssuer = issuer }: ObjectVector): Operation {
  const { stateKey, catalogKey, policyKey } = handles()
  const scope = { organizationId: context.organizationId, vaultId: context.vaultId, entryId: context.entryId }
  switch (purpose) {
    case 'mcpTokenState': {
      const expected = { ...scope, stateRevision: context.revision, stateKeyVersion: context.keyVersion! }
      return { seal: (state) => sealMcpTokenState(stateKey, expected, state), open: (envelope) => openMcpTokenState(stateKey, { ...expected, issuer: expectedIssuer }, envelope) }
    }
    case 'mcpCatalog': {
      const expected = { ...scope, catalogRevision: context.revision }
      return { seal: (catalog) => sealMcpCatalog(catalogKey, expected, catalog), open: (envelope) => openMcpCatalog(catalogKey, expected, envelope) }
    }
    case 'mcpToolPolicy': {
      const expected = { ...scope, policyRevision: context.revision, stateKeyVersion: context.keyVersion! }
      return { seal: (policy) => sealMcpToolPolicy(policyKey, expected, policy), open: (envelope) => openMcpToolPolicy(policyKey, expected, envelope) }
    }
    case 'mcpCatalogProposal': {
      const expected = { ...scope, baseCatalogRevision: String(BigInt(context.revision) - 1n) }
      return { seal: (proposal) => sealMcpCatalogProposal(catalogKey, expected, proposal), open: (envelope) => openMcpCatalogProposal(catalogKey, expected, envelope) }
    }
    default: {
      const expected = { ...scope, grantId: context.grantId!, packageRevision: context.revision, stateKeyVersion: context.keyVersion! }
      return { seal: (value) => sealMcpGrantScope(policyKey, expected, value), open: (envelope) => openMcpGrantScope(policyKey, expected, envelope) }
    }
  }
}

/** The core's error per vector stage; a failed decryption and a wrong signature are one error. */
const STAGE_ERRORS: Record<string, RegExp> = {
  shape: /^(Invalid MCP input package|cryptographic (input does not match its declared profile|suite is not supported))$/,
  signature: /^cryptographic authentication failed$/,
  context: /^cryptographic envelope descriptor is invalid$/,
  decrypt: /^cryptographic authentication failed$/,
  payload: /^cryptographic input (does not match its declared profile|has an invalid encoding)$/,
  binding: /^cryptographic input does not match its declared profile$/,
}
const KEYED_REFERENCE_VECTORS = ['catalog-ref-of-other-tools', 'digest-of-another-definition', 'reduction-flag-missing']
const errorOf = ({ name, stage }: { name: string, stage: string }) => STAGE_ERRORS[KEYED_REFERENCE_VECTORS.includes(name) ? 'decrypt' : stage]

describe('MCP objects', () => {
  it.each(fixture.objects.positive as ObjectVector[])('opens $name and seals it with a fresh nonce', (vector) => {
    const { open, seal } = operation(vector)
    expect(open(vector.envelope)).toEqual(vector.document)
    const sealed = seal(vector.document as never)
    expect(sealed.descriptor).toEqual(vector.envelope.descriptor)
    expect(sealed.encodedSuitePayload).not.toBe(vector.envelope.encodedSuitePayload)
    expect(open(sealed)).toEqual(vector.document)
  })

  it.each(fixture.objects.negative as (ObjectVector & { stage: string })[])('rejects $name', (vector) => {
    expect(() => operation(vector).open(vector.envelope)).toThrow(errorOf(vector))
  })

  it('creates independent keys and refuses a key of another role', () => {
    const generated = generateMcpKeys()
    expect(generated.stateKey.version).toBe(1)
    expect(new Set([generated.stateKey.value, generated.catalogKey.value, generated.policyKey.value]).size).toBe(3)
    const { stateKey, catalogKey, policyKey } = mcpKeyHandles(generated)
    expect([stateKey.kind, catalogKey.kind, policyKey.kind]).toEqual(['mcp-state-key', 'mcp-catalog-key', 'mcp-policy-key'])
    const policy = fixture.objects.positive.find(({ name }) => name === 'policy')!
    const context = { ...entry, policyRevision: '2', stateKeyVersion: 1 }
    expect(() => sealMcpToolPolicy(catalogKey, context, policy.document as never)).toThrow(expect.objectContaining({ code: 'key-kind' }))
    expect(() => mcpToolRef(stateKey, entry, 'query-run')).toThrow(expect.objectContaining({ code: 'key-kind' }))
    expect(() => mcpKeyHandles({ ...generated, policyKey: { value: 'AA' } })).toThrow()
  })
})

describe('MCP references and tool scope', () => {
  it('matches every reference vector', () => {
    const { catalogKey } = handles()
    for (const { name, toolRef } of fixture.references.toolRefs) expect(mcpToolRef(catalogKey, entry, name)).toBe(toolRef)
    for (const { definitionDigest, toolDigest } of fixture.references.toolDigests) expect(mcpToolDigest(catalogKey, entry, definitionDigest)).toBe(toolDigest)
    for (const { tools, catalogRef } of fixture.references.catalogRefs) expect(mcpCatalogRef(catalogKey, entry, tools)).toBe(catalogRef)
  })

  it('reduces a catalog exactly as every other client', () => {
    for (const { definitions, maxBytes, tools } of fixture.reductions.positive) expect(reduceMcpCatalog(definitions as McpToolDefinition[], maxBytes)).toEqual(tools)
    for (const { definitions, maxBytes, code } of fixture.reductions.negative) {
      expect(() => reduceMcpCatalog(definitions as never, maxBytes)).toThrow(code === 'mcp-catalog-too-large' ? code : undefined)
    }
    expect(reduceMcpCatalog([{ name: 'a', title: undefined }], 1_000)).toEqual(reduceMcpCatalog([{ name: 'a', title: null, description: '' }], 1_000))
    for (const maxBytes of [-1, NaN]) expect(() => reduceMcpCatalog([], maxBytes)).toThrow()
  })

  it('matches the classification and scope tables', () => {
    for (const { annotations, classification, access } of fixture.classification) {
      expect(mcpToolAccess(annotations as Record<string, unknown> | null, classification as McpToolAccess | null)).toBe(access)
    }
    for (const { scope, tool, access, included } of fixture.scopeCases) expect(mcpScopeIncludes(scope as McpScope, tool, access as McpToolAccess)).toBe(included)
  })
})

describe('MCP Entry plaintext', () => {
  it.each(['oauth', 'described', 'header'] as const)('projects the %s Entry and grants no field', async (name) => {
    expect(JSON.parse(new TextDecoder().decode(encodeMemberSecret(secrets[name])))).toEqual(secrets[name])
    const index = projectMemberIndex(secrets[name])
    expect(index).toEqual(fixture.entry.memberIndexes[name])
    encodeMemberIndex(index)
    const discovery = projectAgentDiscovery(secrets[name])
    expect(discovery).toEqual(fixture.entry.agentDiscovery[name])
    if (discovery) encodeAgentDiscovery(discovery)
    expect(listGrantableFieldIds(secrets[name])).toEqual([])
    await expect(projectGrantPayloadV3(secrets[name], ['notes'])).rejects.toThrow()
  })
})

const agentPrivateKey = hex(keys.agentEncryption.privateKeyHex)
const signer = (name: 'current' | 'rotated') => {
  const { publication, privateKeyHex } = keys.vaultSigning[name]
  return { vaultSigningPublication: publication, vaultSigningPrivateKey: importKey('signing-private-key', hex(privateKeyHex)) }
}
const packageVector = (name: string) => fixture.packages.positive.find((vector) => vector.name === name)!
const expectedContext = ({ vaultSigningKey, ...expected }: (typeof fixture.packages.positive)[number]['expected']) =>
  ({ ...expected, vaultSigningPublication: keys.vaultSigning[vaultSigningKey as 'current' | 'rotated'].publication })
const openAsAgent = (accessPackage: unknown, expected: (typeof fixture.packages.positive)[number]['expected']) =>
  openMcpAccessPackageAsAgent(accessPackage as McpAccessPackageV1, agentPrivateKey, expectedContext(expected))

function sealInput(name: string): SealMcpAccessPackageInput {
  const vector = packageVector(name)
  const keyScope = vector.package.scopes.find(({ isMcp }) => !isMcp)
  return {
    ...entry, mcpRevision: vector.package.mcpRevision, encodedMemberSecret: encodeMemberSecret(secrets[vector.memberSecret as 'oauth' | 'header']),
    ...(keyScope ? { keyEntry: { entryId: keyScope.entryId, entryRevision: keyScope.entryRevision, encodedMemberSecret: encodeMemberSecret(secrets.key) } } : {}),
    grantId: ids.grantId, agentId: ids.agentId, agentAccessEpoch: vector.package.agentAccessEpoch, scope: vector.scope as McpScope,
    recipientAgentKey: { keySuiteId: 'palladin-xwing-v1', keyVersion: 2, publicKey: fromBase64Url(keys.agentEncryption.publicKey, 1216) },
    ...signer('current'),
  }
}

describe('McpAccess package', () => {
  it.each(fixture.packages.positive)('opens $name as the granted Agent', (vector) => {
    expect(openAsAgent(vector.package, vector.expected)).toEqual(vector.payload)
  })

  it.each(fixture.packages.negative)('rejects $name', (vector) => {
    expect(() => openAsAgent(vector.package, vector.expected)).toThrow(errorOf(vector))
  })

  it.each(['oauth-all', 'header-selected'])('seals, refreshes and signs %s again', (name) => {
    const vector = packageVector(name)
    const input = sealInput(name)
    const sealed = sealMcpAccessPackage(input)
    expect(openAsAgent(sealed, vector.expected)).toEqual(vector.payload)

    const refreshed = refreshMcpAccessPackage(sealed, { ...input, scope: { kind: 'readOnly' } })
    expect(refreshed).toMatchObject({ packageRevision: '2', scopeKind: 'readOnly', grantId: sealed.grantId })
    expect(refreshed.encodedPackageCiphertext).not.toBe(sealed.encodedPackageCiphertext)
    expect(openAsAgent(refreshed, { ...vector.expected, packageRevision: '2' }).scope).toEqual({ kind: 'readOnly' })
    expect(() => refreshMcpAccessPackage(sealed, { ...input, agentAccessEpoch: 9 })).toThrow()

    const next = signer('rotated')
    const resigned = resignMcpAccessPackage(sealed, input.vaultSigningPublication, next.vaultSigningPublication, next.vaultSigningPrivateKey)
    expect(resigned).toEqual({ ...sealed, vaultSigningKeyVersion: 4, vaultSigningKeyFingerprint: resigned.vaultSigningKeyFingerprint, producerSignature: resigned.producerSignature })
    expect(openAsAgent(resigned, { ...vector.expected, vaultSigningKey: 'rotated' })).toEqual(vector.payload)
    expect(() => resignMcpAccessPackage(sealed, next.vaultSigningPublication, next.vaultSigningPublication, next.vaultSigningPrivateKey)).toThrow()
  })

  it('names the migration a legacy key needs', () => {
    const input = sealInput('oauth-all')
    const legacyAgent = { keySuiteId: 'palladin-x25519-sealed-box-v1', keyVersion: 1, publicKey: new Uint8Array(32).fill(9) }
    expect(() => sealMcpAccessPackage({ ...input, recipientAgentKey: legacyAgent })).toThrow(expect.objectContaining({ code: 'key-migration-pending' }))
    const legacyVault = { signatureSuiteId: 'palladin-ed25519-v1', keyKind: 3, keyVersion: 3, publicKey: toBase64Url(new Uint8Array(32)) }
    expect(() => sealMcpAccessPackage({ ...input, vaultSigningPublication: legacyVault })).toThrow('vault-signing-key-migration-required')
  })

  it('refuses a Key Entry that the server does not name', () => {
    const input = sealInput('header-selected')
    expect(() => sealMcpAccessPackage({ ...input, keyEntry: undefined })).toThrow()
    expect(() => sealMcpAccessPackage({ ...input, keyEntry: { ...input.keyEntry!, entryId: ids.otherId } })).toThrow()
  })
})

describe('MCP access reason', () => {
  async function request(scope: McpScope) {
    const vaultKey: SecretKeyHandle = importKey('vault-key', new Uint8Array(32).fill(5))
    const message = await generateAgentMessageKeyPair()
    const privateEnvelope = sealVaultDerivedKey(vaultKey, {
      protocolVersion: 2, cryptoSuiteId: 'palladin-vault-xchacha-v1', purpose: 3, scope: { organizationId: ids.organizationId, vaultId: ids.vaultId },
      resourceRevision: '1', keyVersion: 4, memberKeyGeneration: 1, binding: { wrappingVaultKeyVersion: 1 },
    } as never, message.privateKey) as VaultPrivateKeyEnvelopeContract
    const { envelope, agentSigningKey } = sealMcpAccessReason('Synthetic reason', scope,
      { ...entry, grantId: ids.grantId, agentId: ids.agentId, memberKeyGeneration: 1, agentMessageKeyVersion: 4 }, message.publicKey)
    const ed25519 = new Uint8Array(32).fill(7)
    const agentSigning = {
      publicKey: toBase64(ed25519), keyVersion: 1, keyFingerprint: toBase64Url(fingerprint32ByteKey(ed25519, SIGNING_KEY_KIND.agentSigning)), current: agentSigningKey,
    }
    const expected = { ...entry, grantId: ids.grantId, agentId: ids.agentId, vaultAgentMessageKeySuiteId: message.keySuiteId }
    return { envelope, privateEnvelope, vaultKey, agentSigning, expected }
  }

  it('carries the requested scope and stays closed to the plain reason reader', async () => {
    const scope: McpScope = { kind: 'selected', tools: ['delete_all', 'query-run'] }
    const { envelope, privateEnvelope, vaultKey, agentSigning, expected } = await request(scope)
    expect(openMcpAccessReason(envelope, [privateEnvelope], vaultKey, agentSigning, expected)).toEqual({ reason: 'Synthetic reason', mcpScope: scope })
    await expect(openEncryptedReason(envelope, [privateEnvelope], vaultKey, agentSigning, expected)).rejects.toThrow('plaintext contract is invalid')
    expect(() => openMcpAccessReason(envelope, [privateEnvelope], vaultKey, agentSigning, { ...expected, entryId: ids.otherId })).toThrow()
    const exec = { ...envelope, descriptor: { ...envelope.descriptor, binding: { ...envelope.descriptor.binding, requestedMethods: 2 } } }
    expect(() => openMcpAccessReason(exec, [privateEnvelope], vaultKey, agentSigning, expected)).toThrow('not an MCP access request')
  })

  it('refuses a scope that does not fit the reason limit', async () => {
    await expect(request({ kind: 'selected', tools: Array.from({ length: 900 }, (_, index) => `tool-${String(index).padStart(4, '0')}`) })).rejects.toThrow()
  })
})

describe('MCP submission payload v3', () => {
  const { approverMessage, agentSigning } = submissions.keys
  const open = (submission: unknown, expected: { organizationId: string, submissionId: string, agentId: string }) => openSubmissionAsApprover(submission, {
    ...expected, agentSigningKey: agentSigning.publication,
    approverKeys: {
      keyVersion: approverMessage.keyVersion, messagePublicKey: fromBase64Url(approverMessage.publicKey, 1216),
      messagePrivateKey: importKey('approver-message-private-key', hex(approverMessage.privateKeyHex)),
      messageKeyFingerprint: approverMessage.fingerprint, messageKeySuiteId: approverMessage.suiteId,
    },
  })
  const identity = ({ organizationId, submissionId, agentId }: { organizationId: string, submissionId: string, agentId: string }) => ({ organizationId, submissionId, agentId })

  it.each(submissions.positive)('opens $name', async ({ submission, payload }) => {
    await expect(open(submission, identity(submission))).resolves.toEqual(payload)
  })
  it.each(submissions.negative)('rejects $name', async ({ submission, expected, code }) => {
    await expect(open(submission, expected)).rejects.toMatchObject({ code })
  })
})
