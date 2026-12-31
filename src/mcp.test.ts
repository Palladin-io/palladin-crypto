import { describe, expect, it } from 'vitest'
import fixture from '../vectors/protocol/mcp-access/v1/fixture.json'
import toolLists from '../vectors/protocol/mcp-access/v1/tools-list.json'
import submissions from '../vectors/protocol/agent-submission/v3/fixture.json'
import { openSubmissionAsApprover } from './approver-submission'
import {
  encodeAgentDiscovery, encodeMemberIndex, encodeMemberSecret, listGrantableFieldIds, parseAgentDiscovery, parseGrantPayloadV3, parseMemberIndex, parseMemberSecret, projectAgentDiscovery, projectGrantPayloadV3,
  projectMemberIndex, type MemberSecretV1,
} from './current-vault-plaintext'
import { fromBase64Url, toBase64 } from './encoding'
import { fingerprint32ByteKey, SIGNING_KEY_KIND } from './signing-key-fingerprint'
import { toBase64Url } from './encoding'
import type { SecretKeyHandle } from './key-handle'
import {
  generateMcpKeys, listMcpTools, mcpCheckMemberSecretSuccessor, mcpResourceMatches, mcpApprovedToolsDigest, mcpCatalogRef, mcpKeyHandles, mcpScopeIncludes, mcpServerOrigin, mcpToolAccess, mcpToolChanged, mcpToolDigest, mcpToolRef, openApprovedMcpCatalog, openMcpAccessReason, openMcpCallDetails,
  openMcpCatalog, openMcpCatalogProposal, openMcpGrantScope, openMcpTokenState, openMcpToolPolicy, reduceMcpCatalog,
  sealMcpAccessPackage, sealMcpCatalog, sealMcpCatalogProposal, sealMcpGrantScope, sealMcpTokenState, sealMcpToolPolicy,
  type McpAccessPackageV1, type McpCatalogV1, type McpObjectEnvelope, type McpListedTool, type McpToolList, type McpScope, type McpToolAccess, type McpAccessPackageInput, type McpReducedTool, type McpGrantScopeV1,
} from './mcp'
import { createEntryShareSnapshot, entryShareFields } from './entry-share-selection'
import { openEncryptedReason, type VaultPrivateKeyEnvelopeContract } from './reason-protocol'
import { openMcpAccessPackageAsAgent, sealMcpAccessReason, sealMcpCallDetails } from './test-vectors'
import { importKey } from './testing/legacy/bytes'
import { generateAgentMessageKeyPair, sealVaultDerivedKey } from './vault-keys'

const hex = (value: string) => Uint8Array.from(value.match(/../g) ?? [], (byte) => Number.parseInt(byte, 16))
const { ids, keys } = fixture
const entry = { organizationId: ids.organizationId, vaultId: ids.vaultId, entryId: ids.entryId }
const secrets = fixture.entry.memberSecrets as unknown as Record<'oauth' | 'described' | 'header' | 'key', MemberSecretV1>
const issuer = fixture.entry.memberSecrets.oauth.content.auth.issuer
const origin = mcpServerOriginOf('oauth')
function mcpServerOriginOf(name: 'oauth' | 'previousServer') { return mcpServerOrigin(fixture.entry.memberSecrets[name].content.server.url) }
const handles = () => mcpKeyHandles(fixture.entry.memberSecrets.oauth.content)

interface Fill { field: string, text: string, count: number }
/** A vector may name a field that is too long to store. */
const expanded = (value: unknown, fill?: Fill): unknown => fill ? { ...value as object, [fill.field]: fill.text.repeat(fill.count) } : value

interface ObjectVector {
  name: string
  purpose: string
  context: { organizationId: string, vaultId: string, entryId: string, grantId?: string, revision: string, keyVersion?: number }
  issuer?: string
  serverOrigin?: string
  approved?: { catalogRef: string, toolsDigest: string }
  stateKeyVersion?: number
  document?: unknown
  envelope: McpObjectEnvelope
}
type Operation = { seal(document: never): McpObjectEnvelope, open(envelope: McpObjectEnvelope): unknown }

function operation({ purpose, context, approved, issuer: expectedIssuer = issuer, serverOrigin = origin, stateKeyVersion }: ObjectVector): Operation {
  const { stateKey, catalogKey, policyKey } = handles()
  const scope = { organizationId: context.organizationId, vaultId: context.vaultId, entryId: context.entryId }
  switch (purpose) {
    case 'mcpTokenState': {
      const expected = { ...scope, stateRevision: context.revision, stateKeyVersion: context.keyVersion! }
      return { seal: (state) => sealMcpTokenState(stateKey, expected, state), open: (envelope) => openMcpTokenState(stateKey, { ...expected, issuer: expectedIssuer, serverOrigin }, envelope) }
    }
    case 'mcpCatalog': {
      const expected = { ...scope, catalogRevision: context.revision }
      return { seal: (catalog) => sealMcpCatalog(catalogKey, expected, catalog), open: (envelope) => approved
        ? openApprovedMcpCatalog(catalogKey, { ...expected, approvedCatalogRef: approved.catalogRef, approvedToolsDigest: approved.toolsDigest }, envelope)
        : openMcpCatalog(catalogKey, expected, envelope) }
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
      const vaultKey = importKey('vault-key', hex(keys.vaultKeyHex))
      const expected = { ...scope, grantId: context.grantId!, packageRevision: context.revision, vaultKeyVersion: context.keyVersion! }
      // The core computes the recipient fingerprint from the Agent key it seals for.
      const input = ({ kind, tools, recipient, expiresAt, stateKeyVersion }: McpGrantScopeV1 & { tools?: string[] }) => ({
        scope: (tools ? { kind, tools } : { kind }) as McpScope, expiresAt, stateKeyVersion,
        recipient: { agentId: recipient.agentId, agentAccessEpoch: recipient.agentAccessEpoch, agentKeyVersion: recipient.agentKeyVersion, keySuiteId: 'palladin-xwing-v1', publicKey: keys.agentEncryption.publicKey },
      })
      return {
        seal: (value) => sealMcpGrantScope(vaultKey, expected, input(value)),
        open: (envelope) => openMcpGrantScope(vaultKey, { ...expected, stateKeyVersion: stateKeyVersion! }, envelope),
      }
    }
  }
}

/** The core's error per vector stage; a failed decryption and a wrong signature are one error. */
const STAGE_ERRORS: Record<string, RegExp> = {
  shape: /^(Invalid MCP input package|cryptographic (input does not match its declared profile|suite is not supported))$/,
  signature: /^cryptographic authentication failed$/,
  context: /^(Invalid MCP input envelope|cryptographic envelope descriptor is invalid)$/,
  size: /^cryptographic input has an invalid length$/,
  decrypt: /^cryptographic (authentication failed|input has an invalid length)$/,
  payload: /^cryptographic input (does not match its declared profile|has an invalid encoding)$/,
  reference: /^cryptographic authentication failed$/,
  approval: /^cryptographic authentication failed$/,
  binding: /^cryptographic input does not match its declared profile$/,
  'mcp-resource-mismatch': /^mcp-resource-mismatch$/,
}
const errorOf = ({ stage }: { stage: string }) => STAGE_ERRORS[stage]

describe('MCP objects', () => {
  it.each(fixture.objects.positive as ObjectVector[])('opens $name and seals it with a fresh nonce', (vector) => {
    const { open, seal } = operation(vector)
    expect(open(vector.envelope)).toEqual(vector.document)
    // A copy after revision 1 comes only from the package producer.
    if (vector.purpose === 'mcpGrantScope' && vector.context.revision !== '1') {
      expect(() => seal(vector.document as never)).toThrow(STAGE_ERRORS.context)
      return
    }
    const sealed = seal(vector.document as never)
    expect(sealed.descriptor).toEqual(vector.envelope.descriptor)
    expect(sealed.encodedSuitePayload).not.toBe(vector.envelope.encodedSuitePayload)
    expect(open(sealed)).toEqual(vector.document)
  })

  it.each(fixture.objects.negative as (ObjectVector & { stage: string })[])('rejects $name', (vector) => {
    expect(() => operation(vector).open(vector.envelope)).toThrow(errorOf(vector))
  })

  it('never skips an incomplete approval', () => {
    const vector = (fixture.objects.positive as ObjectVector[]).find(({ name }) => name === 'approved-catalog')!
    const { catalogKey } = handles()
    const { catalogRef, toolsDigest } = vector.approved!
    const context = { ...entry, catalogRevision: vector.context.revision, approvedCatalogRef: catalogRef, approvedToolsDigest: toolsDigest }
    expect(openApprovedMcpCatalog(catalogKey, context, vector.envelope)).toEqual(vector.document)
    for (const missing of [undefined, null]) for (const field of ['approvedCatalogRef', 'approvedToolsDigest']) {
      expect(() => openApprovedMcpCatalog(catalogKey, { ...context, [field]: missing }, vector.envelope)).toThrow(`Invalid MCP input ${field}`)
    }
  })

  it('never sends the current tokens to the server of an old package', () => {
    const vector = (fixture.objects.negative as (ObjectVector & { withPackage?: string })[]).find(({ withPackage }) => withPackage)!
    const old = packageVector(vector.withPackage!)
    expect(openAsAgent(old.package, old.expected).server.url).toBe(old.payload.server.url)
    const { stateKey } = handles()
    const context = { ...entry, stateRevision: vector.context.revision, stateKeyVersion: 1, issuer }
    expect(() => openMcpTokenState(stateKey, { ...context, serverOrigin: mcpServerOrigin(old.payload.server.url) }, vector.envelope)).toThrow(STAGE_ERRORS.payload)
    expect(openMcpTokenState(stateKey, { ...context, serverOrigin: origin }, vector.envelope).serverOrigin).toBe(origin)
    for (const field of ['issuer', 'serverOrigin']) {
      expect(() => openMcpTokenState(stateKey, { ...context, serverOrigin: origin, [field]: undefined }, vector.envelope)).toThrow(`Invalid MCP input ${field}`)
    }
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
    for (const { tool, toolDigest } of fixture.references.toolDigests) expect(mcpToolDigest(catalogKey, entry, tool as McpReducedTool)).toBe(toolDigest)
    for (const { tools, catalogRef } of fixture.references.catalogRefs) expect(mcpCatalogRef(catalogKey, entry, tools)).toBe(catalogRef)
  })

  it('reduces a catalog exactly as every other client', () => {
    const inputs = fixture.reductions.inputs as unknown as Record<string, McpToolList>
    for (const { input, maxBytes, tools } of fixture.reductions.positive) expect(reduceMcpCatalog(inputs[input], maxBytes)).toEqual(tools)
    for (const { input, maxBytes, code } of fixture.reductions.negative) {
      expect(() => reduceMcpCatalog(inputs[input], maxBytes)).toThrow(code === 'mcp-catalog-too-large' ? code : undefined)
    }
    for (const maxBytes of [-1, NaN]) expect(() => reduceMcpCatalog(inputs.empty, maxBytes)).toThrow()
  })

  it('finds a changed tool also behind a shortened text', () => {
    for (const { name, stored, definition, changed } of fixture.changeCases) {
      expect(mcpToolChanged(stored as McpReducedTool, definition as McpListedTool), name).toBe(changed)
    }
    const { document, approved } = fixture.objects.positive.find(({ name }) => name === 'approved-catalog') as unknown as { document: McpCatalogV1, approved: { toolsDigest: string } }
    expect(mcpApprovedToolsDigest(document.tools)).toBe(approved.toolsDigest)
  })

  it.each(toolLists.cases)('lists the tools of $name', ({ messages: templates, expected, error, fill }) => {
    const messages = fill ? templates.map((message) => message.replaceAll(fill.marker, fill.text.repeat(fill.count))) : templates
    if (error) {
      expect(() => listMcpTools(messages)).toThrow(error === 'list' ? STAGE_ERRORS.binding : error)
      return
    }
    const listed = listMcpTools(messages)
    const { toolNames, tools, toolCount, skippedToolCount } = expected as { toolNames?: string[], tools?: unknown[], toolCount?: number, skippedToolCount: number }
    expect(listed.skippedToolCount).toBe(skippedToolCount)
    expect(listed.tools).toHaveLength(toolNames?.length ?? toolCount!)
    if (toolNames) expect(listed.tools.map(({ name }) => name)).toEqual(toolNames)
    if (tools) expect(listed.tools).toEqual(tools)
    // Whatever the listing returns, the reduction and the change check accept.
    const reduced = reduceMcpCatalog(listed, 1_000_000)
    for (const tool of reduced) expect(mcpToolChanged(tool, listed.tools.find(({ name }) => name === tool.name)!)).toBe(false)
  })

  it('skips a tool of any depth and stays usable', () => {
    const nested = '['.repeat(130_000) + ']'.repeat(130_000)
    for (let round = 0; round < 5; round += 1) {
      const { tools, skippedToolCount } = listMcpTools([`{"result":{"tools":[{"name":"deep","inputSchema":{"a":${nested}}},{"name":"good"}]}}`])
      expect([tools.map(({ name }) => name), skippedToolCount]).toEqual([['good'], 1])
    }
  })

  it('keeps every catalog it reduced sealable', () => {
    const schema = `${'{"a":'.repeat(123)}{}${'}'.repeat(123)}`
    const { catalogKey } = handles()
    const listed = listMcpTools([`{"result":{"tools":[{"name":"deep","inputSchema":${schema}}]}}`])
    const tools = reduceMcpCatalog(listed, 10_000)
      .map((tool) => ({ ...tool, toolDigest: mcpToolDigest(catalogKey, entry, tool), change: null }))
    expect(tools[0]).toMatchObject({ inputSchema: null, reduced: { inputSchema: expect.any(String) } })
    const catalog: McpCatalogV1 = { schema: 'palladin.mcp-catalog.v1', catalogRef: mcpCatalogRef(catalogKey, entry, tools), protocolVersion: '2026-07-28', tools, skippedToolCount: listed.skippedToolCount, removedTools: [] }
    const context = { ...entry, catalogRevision: '1' }
    expect(openMcpCatalog(catalogKey, context, sealMcpCatalog(catalogKey, context, catalog))).toEqual(catalog)
  })

  it.each(fixture.classificationNegative)('refuses $name', ({ annotations, classification }) => {
    expect(() => mcpToolAccess(JSON.parse(annotations) as Record<string, unknown>, classification as never)).toThrow()
  })

  it('compares a resource with the server as every reader does', () => {
    const server = { url: 'https://mcp.example.com:443/mcp', host: 'mcp.example.com' }
    expect(mcpResourceMatches(server, 'https://mcp.example.com')).toBe(true)
    expect(mcpResourceMatches(server, 'HTTPS://MCP.example.com:443/mcp')).toBe(true)
    expect(mcpResourceMatches(server, 'https://mcp.example.com/mcp')).toBe(false)
    expect(mcpResourceMatches(server, 'https://evil.example\\@mcp.example.com/mcp')).toBe(false)
  })

  // A client that checks only the resource before an OAuth request must never ask for a token that every reader refuses.
  it('matches a resource only for a server every reader accepts', () => {
    const urls = ['https://mcp.example.com/mcp', 'https://mcp.example.com:8443/', 'https://bücher.example/mcp', 'https://evil.example/mcp', 'http://mcp.example.com/mcp', 'https://localhost/mcp']
    const hosts = ['mcp.example.com', 'evil.example', 'xn--bcher-kva.example', 'MCP.example.com', 'localhost']
    const resources = ['https://mcp.example.com/mcp', 'https://mcp.example.com', 'https://mcp.example.com:8443', 'https://evil.example/mcp', 'https://evil.example', 'https://xn--bcher-kva.example/mcp', 'https://localhost/mcp']
    let matched = 0
    for (const url of urls) for (const host of hosts) for (const resource of resources) {
      const content = { ...secrets.oauth.content, server: { url, host }, auth: { ...(secrets.oauth.content as { auth: object }).auth, resource } }
      let accepted = true
      try { encodeMemberSecret({ ...secrets.oauth, content } as MemberSecretV1) } catch { accepted = false }
      const matches = mcpResourceMatches({ url, host }, resource)
      expect(matches, `${url} ${host} ${resource}`).toBe(accepted)
      if (matches) matched += 1
    }
    expect(matched).toBeGreaterThan(3)
    expect(mcpResourceMatches({ url: 'https://mcp.example.com/mcp', host: 'evil.example' }, 'https://evil.example/mcp')).toBe(false)
  })

  describe('a new revision keeps the keys or rotates the state key once', () => {
    const key = (byte: number) => toBase64Url(new Uint8Array(32).fill(byte))
    const content = secrets.oauth.content as { stateKey: object, policyKey: object, catalogKey: object }
    const encoded = (version: number, state: number, policy: number, catalog = 7) => encodeMemberSecret({
      ...secrets.oauth,
      content: { ...content, stateKey: { version, value: key(state) }, policyKey: { value: key(policy) }, catalogKey: { value: key(catalog) } },
    } as MemberSecretV1)
    const previous = encoded(2, 1, 2)
    it.each([
      ['unchanged keys', encoded(2, 1, 2), true], ['rotation to the next version', encoded(3, 3, 4), true],
      ['two versions ahead', encoded(4, 3, 4), false], ['same version, another state key', encoded(2, 3, 2), false],
      ['rotation with the old state key', encoded(3, 1, 4), false], ['rotation with the old policy key', encoded(3, 3, 2), false],
      ['another catalog key', encoded(2, 1, 2, 9), false], ['rotation with another catalog key', encoded(3, 3, 4, 9), false],
      ['lower version', encoded(1, 3, 4), false], ['another policy key without rotation', encoded(2, 1, 5), false],
      // A rotation draws two fresh keys: neither equals the other nor a key of the previous revision.
      ['rotation to two equal new keys', encoded(3, 3, 3), false], ['rotation to the old policy key as state key', encoded(3, 2, 4), false],
      ['rotation to the old state key as policy key', encoded(3, 3, 1), false], ['rotation to the catalog key as state key', encoded(3, 7, 4), false],
      ['rotation to the catalog key as policy key', encoded(3, 3, 7), false],
    ] as const)('%s', (_name, next, accepted) => {
      if (accepted) expect(() => mcpCheckMemberSecretSuccessor(previous, next)).not.toThrow()
      else expect(() => mcpCheckMemberSecretSuccessor(previous, next)).toThrow('mcp-keys-changed')
    })
  })

  it.each(['oauth', 'header'] as const)('never shares the %s MCP Entry', (name) => {
    expect(entryShareFields(secrets[name])).toEqual({ fields: [], unsupported: [] })
    expect(() => createEntryShareSnapshot(secrets[name])).toThrow()
  })

  it('names the origin of a server in one way', () => {
    for (const { url, origin: expected } of fixture.serverOrigins) {
      if (expected) expect(mcpServerOrigin(url)).toBe(expected)
      else expect(() => mcpServerOrigin(url), url).toThrow()
    }
  })

  it('matches the classification and scope tables', () => {
    for (const { annotations, classification, access } of fixture.classification) {
      expect(mcpToolAccess(annotations as Record<string, unknown> | null, classification as 'read' | null)).toBe(access)
    }
    for (const { scope, tool, access, included } of fixture.scopeCases) expect(mcpScopeIncludes(scope as McpScope, tool, access as McpToolAccess)).toBe(included)
  })
})

describe('MCP Entry plaintext', () => {
  // A client released before this type runs the same reader with one name fewer in its list.
  it.each(['oauth', 'described', 'header'] as const)('lets a client without the type list the %s Entry but open nothing', (name) => {
    const unknown = (value: object) => new TextEncoder().encode(JSON.stringify({ ...value, entryType: 'mcpOfALaterRelease' }))
    const index = fixture.entry.memberIndexes[name]
    expect(parseMemberIndex(unknown(index))).toEqual({ ...index, entryType: 'unsupported' })
    const discovery = fixture.entry.agentDiscovery[name]
    if (discovery) expect(parseAgentDiscovery(unknown(discovery))).toEqual({ ...discovery, entryType: 'unsupported' })
    expect(() => parseMemberSecret(unknown(secrets[name]))).toThrow()
    expect(() => parseGrantPayloadV3(unknown({ schema: 'palladin.grant-payload.v3', fields: [] }))).toThrow()
  })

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

function sealInput(name: string): McpAccessPackageInput {
  const vector = packageVector(name)
  const keyScope = vector.package.scopes.find(({ isMcp }) => !isMcp)
  return {
    ...entry, mcpRevision: vector.package.mcpRevision, encodedMemberSecret: encodeMemberSecret(secrets[vector.memberSecret as 'oauth' | 'header']),
    ...(keyScope ? { keyEntry: { entryId: keyScope.entryId, entryRevision: keyScope.entryRevision, encodedMemberSecret: encodeMemberSecret(secrets.key) } } : {}),
    grantId: ids.grantId, agentId: ids.agentId, agentAccessEpoch: vector.package.agentAccessEpoch,
    recipientAgentKey: { keySuiteId: 'palladin-xwing-v1', keyVersion: 2, publicKey: fromBase64Url(keys.agentEncryption.publicKey, 1216) },
    ...signer('current'),
    basis: { kind: 'newDecision', scope: vector.scope as McpScope },
  }
}

describe('McpAccess package', () => {
  it.each(fixture.packages.positive)('opens $name as the granted Agent', (vector) => {
    expect(openAsAgent(vector.package, vector.expected)).toEqual(vector.payload)
  })

  it.each(fixture.packages.negative)('rejects $name', (vector) => {
    expect(() => openAsAgent(expanded(vector.package, (vector as { fill?: Fill }).fill), vector.expected)).toThrow(errorOf(vector))
  })

  it.each(['oauth-all', 'header-selected'])('seals %s, its next revision and one after a key rotation', (name) => {
    const vector = packageVector(name)
    const input = sealInput(name)
    const { package: sealed, memberScope } = sealMcpAccessPackage({ ...input, packageRevision: '1' })
    expect(memberScope).toBeNull()
    expect(openAsAgent(sealed, vector.expected)).toEqual(vector.payload)

    const { copy, now } = fixture.reseals[0]
    const basis = { kind: 'openedScope', copy: sealedCopy(copy as McpGrantScopeV1), vaultKey: copyKey(), vaultKeyVersion, now } as const
    expect(() => sealMcpAccessPackage({ ...input, packageRevision: '2' })).toThrow(STAGE_ERRORS.context)
    // A plain reseal keeps the copy's scope; only a member's scope change names another one.
    const kept = sealMcpAccessPackage({ ...input, basis, packageRevision: '2' }).package
    expect(openAsAgent(kept, { ...vector.expected, packageRevision: '2' }).scope).toEqual({ kind: copy.kind, tools: copy.tools })
    const next = sealMcpAccessPackage({ ...input, basis: { ...basis, kind: 'scopeChange', scope: { kind: 'readOnly' } }, packageRevision: '2' }).package
    expect(next).toMatchObject({ packageRevision: '2', scopeKind: 'readOnly', grantId: sealed.grantId })
    expect(next.encodedPackageCiphertext).not.toBe(sealed.encodedPackageCiphertext)
    expect(openAsAgent(next, { ...vector.expected, packageRevision: '2' }).scope).toEqual({ kind: 'readOnly' })
    expect(() => openAsAgent(sealed, { ...vector.expected, packageRevision: '2' })).toThrow(STAGE_ERRORS.context)

    const rotated = sealMcpAccessPackage({ ...input, ...signer('rotated'), basis, packageRevision: '2' }).package
    expect(rotated).toMatchObject({ packageRevision: '2', vaultSigningKeyVersion: 4 })
    expect(openAsAgent(rotated, { ...vector.expected, packageRevision: '2', vaultSigningKey: 'rotated' }).server).toEqual(vector.payload.server)
    for (const packageRevision of ['0', undefined]) expect(() => sealMcpAccessPackage({ ...input, packageRevision: packageRevision as never })).toThrow('packageRevision')
  })

  const vaultKeyVersion = keys.vaultKeyVersion
  const copyKey = () => importKey('vault-key', hex(keys.vaultKeyHex))
  /** The members' copy at package revision 1, as a member writes it; the core computes the fingerprint. */
  function sealedCopy(copy: McpGrantScopeV1 & { tools?: string[] }, publicKey = keys.agentEncryption.publicKey) {
    const { kind, tools, recipient, expiresAt, stateKeyVersion } = copy
    return sealMcpGrantScope(copyKey(), { ...entry, grantId: ids.grantId, packageRevision: '1', vaultKeyVersion }, {
      scope: (tools ? { kind, tools } : { kind }) as McpScope, expiresAt, stateKeyVersion,
      recipient: { agentId: recipient.agentId, agentAccessEpoch: recipient.agentAccessEpoch, agentKeyVersion: recipient.agentKeyVersion, keySuiteId: 'palladin-xwing-v1', publicKey },
    })
  }

  // A copy without a recipient cannot be written, so the Rust tests cover it.
  it.each(fixture.reseals.filter(({ code }) => code !== 'payload'))('seals from a scope copy only for its recipient: $name', ({ copy, sealedTo, stateKeyVersion, now, code }) => {
    const input = sealInput('oauth-all')
    const content = secrets.oauth.content as { stateKey: { version: number, value: string } }
    const encodedMemberSecret = encodeMemberSecret({ ...secrets.oauth, content: { ...content, stateKey: { ...content.stateKey, version: stateKeyVersion } } } as MemberSecretV1)
    const seal = () => sealMcpAccessPackage({
      ...input, encodedMemberSecret, packageRevision: '2', agentId: sealedTo.agentId, agentAccessEpoch: sealedTo.agentAccessEpoch,
      recipientAgentKey: { keySuiteId: 'palladin-xwing-v1', keyVersion: sealedTo.keyVersion, publicKey: fromBase64Url(sealedTo.publicKey, 1216) },
      basis: { kind: 'openedScope', copy: sealedCopy(copy as McpGrantScopeV1), vaultKey: copyKey(), vaultKeyVersion, now },
    })
    if (code !== null) {
      expect(seal).toThrow(code === 'context' ? STAGE_ERRORS.context : code)
      return
    }
    const { package: sealed, memberScope } = seal()
    expect(sealed.packageRevision).toBe('2')
    const opened = openMcpGrantScope(copyKey(), { ...entry, grantId: ids.grantId, packageRevision: '2', vaultKeyVersion, stateKeyVersion }, memberScope!)
    expect(opened).toMatchObject({ kind: copy.kind, tools: copy.tools, recipient: copy.recipient, expiresAt: copy.expiresAt, stateKeyVersion })
  })

  it('refuses every copy a client could bring', () => {
    const { copy, now } = fixture.reseals[0]
    const input = { ...sealInput('oauth-all'), packageRevision: '2' }
    const envelope = sealedCopy(copy as McpGrantScopeV1)
    const reseal = (from: McpObjectEnvelope, version = vaultKeyVersion) => () => sealMcpAccessPackage({ ...input, basis: { kind: 'openedScope', copy: from, vaultKey: copyKey(), vaultKeyVersion: version, now } })
    expect(reseal(envelope)().memberScope).not.toBeNull()
    const payload = fromBase64Url(envelope.encodedSuitePayload)
    payload[payload.length - 1] ^= 1
    expect(reseal({ ...envelope, encodedSuitePayload: toBase64Url(payload) })).toThrow(STAGE_ERRORS.decrypt)
    expect(reseal(envelope, vaultKeyVersion + 1)).toThrow(STAGE_ERRORS.context)
    const another = fixture.reseals.find(({ name }) => name === 'another-agent')!
    const fresh = sealedCopy({ ...(copy as McpGrantScopeV1), recipient: { ...(copy as McpGrantScopeV1).recipient, agentId: another.sealedTo.agentId } })
    expect(reseal(fresh)).toThrow('mcp-recipient-changed')
    // The copy of one grant never reseals another grant of the same Entry and Agent.
    expect(() => sealMcpAccessPackage({ ...input, grantId: ids.otherId, basis: { kind: 'openedScope', copy: envelope, vaultKey: copyKey(), vaultKeyVersion, now } })).toThrow(STAGE_ERRORS.context)
    // Only a new decision writes a copy directly, at package revision 1.
    expect(() => sealMcpGrantScope(copyKey(), { ...entry, grantId: ids.grantId, packageRevision: '2', vaultKeyVersion }, {
      scope: { kind: 'all' }, expiresAt: null, stateKeyVersion: 1,
      recipient: { agentId: ids.agentId, agentAccessEpoch: 2, agentKeyVersion: 2, keySuiteId: 'palladin-xwing-v1', publicKey: keys.agentEncryption.publicKey },
    })).toThrow(STAGE_ERRORS.context)
  })

  it('reseals in a state key rotation only from the copy of the replaced revision', () => {
    const key = (byte: number) => toBase64Url(new Uint8Array(32).fill(byte))
    const content = secrets.oauth.content as { stateKey: object, policyKey: object }
    const previous = encodeMemberSecret(secrets.oauth)
    const next = encodeMemberSecret({ ...secrets.oauth, content: { ...content, stateKey: { version: 2, value: key(3) }, policyKey: { value: key(4) } } } as MemberSecretV1)
    const { copy, now } = fixture.reseals[0]
    const input = { ...sealInput('oauth-all'), encodedMemberSecret: next, packageRevision: '2' }
    const envelope = sealedCopy(copy as McpGrantScopeV1)
    const rotation = { kind: 'rotatedScope', copy: envelope, vaultKey: copyKey(), vaultKeyVersion, previous, now } as const
    expect(sealMcpAccessPackage({ ...input, basis: rotation }).package.packageRevision).toBe('2')
    expect(() => sealMcpAccessPackage({ ...input, basis: { ...rotation, previous: next } })).toThrow('mcp-keys-changed')
    expect(() => sealMcpAccessPackage({ ...input, basis: { ...rotation, previous: undefined as never } })).toThrow('Invalid MCP input previousMemberSecret')
    expect(() => sealMcpAccessPackage({ ...input, basis: { kind: 'openedScope', copy: envelope, vaultKey: copyKey(), vaultKeyVersion, now } })).toThrow(STAGE_ERRORS.context)
  })

  it('takes a scope only with a member decision', () => {
    const { copy, now } = fixture.reseals[0]
    const input = { ...sealInput('oauth-all'), packageRevision: '2' }
    const copyBasis = { copy: sealedCopy(copy as McpGrantScopeV1), vaultKey: copyKey(), vaultKeyVersion, now }
    const scope = { kind: 'readOnly' } as const
    for (const basis of [{ ...copyBasis, kind: 'openedScope', scope }, { ...copyBasis, kind: 'rotatedScope', previous: input.encodedMemberSecret, scope }]) {
      expect(() => sealMcpAccessPackage({ ...input, basis: basis as never })).toThrow('Invalid MCP input scope')
    }
    // The previous top-level field is refused too, so a client on the old shape cannot reseal.
    expect(() => sealMcpAccessPackage({ ...input, basis: { ...copyBasis, kind: 'openedScope' }, scope } as never)).toThrow('Invalid MCP input scope')
    expect(() => sealMcpAccessPackage({ ...input, basis: { ...copyBasis, kind: 'scopeChange' } as never })).toThrow('Invalid MCP input scope')
  })

  it('needs a choice of the basis', () => {
    const { basis: _basis, ...input } = sealInput('oauth-all')
    expect(() => sealMcpAccessPackage({ ...input, packageRevision: '1' } as never)).toThrow('Invalid MCP input basis')
  })

  it('names the migration a legacy key needs', () => {
    const input = { ...sealInput('oauth-all'), packageRevision: '1' }
    const legacyAgent = { keySuiteId: 'palladin-x25519-sealed-box-v1', keyVersion: 1, publicKey: new Uint8Array(32).fill(9) }
    expect(() => sealMcpAccessPackage({ ...input, recipientAgentKey: legacyAgent })).toThrow(expect.objectContaining({ code: 'key-migration-pending' }))
    const legacyVault = { signatureSuiteId: 'palladin-ed25519-v1', keyKind: 3, keyVersion: 3, publicKey: toBase64Url(new Uint8Array(32)) }
    expect(() => sealMcpAccessPackage({ ...input, vaultSigningPublication: legacyVault })).toThrow('vault-signing-key-migration-required')
  })

  it('refuses a Key Entry that the server does not name', () => {
    const input = { ...sealInput('header-selected'), packageRevision: '1' }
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

describe('MCP call details', () => {
  const eventId = '0194b2c8-7a1e-7c3d-9e2f-0a1b2c3d4e5f'
  const toolRef = 'AAECAwQFBgcICQoLDA0ODw'

  async function call(args: Record<string, unknown>) {
    const vaultKey: SecretKeyHandle = importKey('vault-key', new Uint8Array(32).fill(5))
    const message = await generateAgentMessageKeyPair()
    const privateEnvelope = sealVaultDerivedKey(vaultKey, {
      protocolVersion: 2, cryptoSuiteId: 'palladin-vault-xchacha-v1', purpose: 3, scope: { organizationId: ids.organizationId, vaultId: ids.vaultId },
      resourceRevision: '1', keyVersion: 4, memberKeyGeneration: 1, binding: { wrappingVaultKeyVersion: 1 },
    } as never, message.privateKey) as VaultPrivateKeyEnvelopeContract
    const { envelope, agentSigningKey } = sealMcpCallDetails('exec', args,
      { ...entry, grantId: ids.grantId, agentId: ids.agentId, eventId, toolRef, memberKeyGeneration: 1, agentMessageKeyVersion: 4 }, message.publicKey)
    const expected = { ...entry, grantId: ids.grantId, agentId: ids.agentId, eventId, toolRef, vaultAgentMessageKeySuiteId: message.keySuiteId }
    return { envelope, privateEnvelope, vaultKey, agentSigningKey, expected }
  }

  it('opens the tool and arguments only for the audit row they were sealed for', async () => {
    const args = { command: 'posthog query run' }
    const { envelope, privateEnvelope, vaultKey, agentSigningKey, expected } = await call(args)
    expect(openMcpCallDetails(envelope, [privateEnvelope], vaultKey, agentSigningKey, expected)).toEqual({ tool: 'exec', arguments: args, truncated: false })
    for (const field of ['entryId', 'grantId', 'agentId', 'eventId'] as const) {
      expect(() => openMcpCallDetails(envelope, [privateEnvelope], vaultKey, agentSigningKey, { ...expected, [field]: ids.otherId })).toThrow()
    }
    expect(() => openMcpCallDetails(envelope, [privateEnvelope], vaultKey, agentSigningKey, { ...expected, toolRef: 'DwAAAAAAAAAAAAAAAAAAAA' })).toThrow()
    await expect(openEncryptedReason(envelope as never, [privateEnvelope], vaultKey, { publicKey: '', keyVersion: 1, keyFingerprint: '', current: agentSigningKey }, expected)).rejects.toThrow()
  })

  it('carries a prefix of arguments that do not fit', async () => {
    const { envelope, privateEnvelope, vaultKey, agentSigningKey, expected } = await call({ query: 'x'.repeat(5000) })
    const opened = openMcpCallDetails(envelope, [privateEnvelope], vaultKey, agentSigningKey, expected)
    expect(opened.truncated).toBe(true)
    expect(typeof opened.arguments === 'string' && '{"query":"xxx'.startsWith(opened.arguments.slice(0, 13))).toBe(true)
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
  it('reports a false shortened description at the first full publication', () => {
    const { payload, firstPublication } = submissions.positive.find(({ name }) => name === 'false-shortened-description')!
    expect(mcpToolChanged(payload.content.catalog.tools[0] as McpReducedTool, firstPublication!.definition as McpListedTool)).toBe(true)
  })
  it.each(submissions.negative)('rejects $name', async ({ submission, expected, code, ...vector }) => {
    await expect(open(expanded(submission, (vector as { fill?: Fill }).fill), expected)).rejects.toMatchObject({ code })
  })
})
