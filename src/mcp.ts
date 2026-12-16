/**
 * mcp-access v1 for Member clients: the encrypted MCP objects, the keyed references the server
 * stores instead of names, the tool scope rules and the McpAccess package. A thin facade over
 * the Rust core (`mcp_json`). No validation or cryptography runs here.
 *
 * Every context comes from authenticated state (the session, the route and the fields next to an
 * envelope), never from the envelope or package itself.
 */
import { call } from './core/wasm'
import { SecretKeyHandle, keyHandleError, withKey } from './key-handle'
import { keyWrapperError } from './key-wrapper/registry'
import { toCoreJson } from './core/json'
import type { SigningKeyPublication } from './signature-suite/signature-suite'
import type {
  AgentSigningIdentity, EncryptedReasonContract, ExpectedReasonCoordinates, VaultPrivateKeyEnvelopeContract,
} from './reason-protocol'
import { signatureSuiteError } from './signature-suite/suites/ed25519-mldsa65-v1'

export type McpToolAccess = 'read' | 'write' | 'destructive' | 'unknown'
export type McpScope = { kind: 'all' | 'readOnly' | 'readWrite' } | { kind: 'selected', tools: string[] }

export type McpAuth =
  | {
    kind: 'oauth'
    issuer: string
    resource: string
    scopes: string[]
    preRegisteredClient: { clientId: string, clientSecret: string | null, tokenEndpointAuthMethod: string } | null
    subject: string | null
    accountLabel: string | null
  }
  | { kind: 'header', headerName: string, prefix: string, keyEntryId: string }

/** The key values of an opened MemberSecret. Turn them into handles with {@link mcpKeyHandles} at once; never show or log them. */
export interface McpKeyValues {
  stateKey: { version: number, value: string }
  catalogKey: { value: string }
  /** Its version is `stateKey.version`: both are always rotated together. */
  policyKey: { value: string }
}

export interface McpTokenStateV1 {
  schema: 'palladin.mcp-token-state.v1'
  issuer: string
  clientId: string
  clientSecret: string | null
  accessToken: string
  accessTokenExpiresAt: string | null
  refreshToken: string | null
  refreshTokenExpiresAt: string | null
  obtainedAt: string
  scopes: string[]
  subject: string | null
}

/** The definition an MCP server sends, limited to these members. An absent one counts as null, an absent description as empty. */
export interface McpToolDefinition {
  name: string
  title?: string | null
  description?: string | null
  inputSchema?: Record<string, unknown> | null
  outputSchema?: Record<string, unknown> | null
  annotations?: Record<string, unknown> | null
}

interface McpStoredTool {
  name: string
  title: string | null
  description: string
  inputSchema: Record<string, unknown> | null
  outputSchema: Record<string, unknown> | null
  annotations: Record<string, unknown> | null
  /** The reduction removed the input or output schema. */
  schemaOmitted: boolean
  /** The reduction shortened the title or the description. */
  textTruncated: boolean
}

/** A tool of {@link reduceMcpCatalog} and of a submission. `definitionDigest` covers the full definition and is not keyed: never send it outside an encrypted payload. */
export interface McpReducedTool extends McpStoredTool { definitionDigest: string }

export interface McpCatalogTool extends McpStoredTool {
  /** {@link mcpToolDigest} of the reduced tool's `definitionDigest`. */
  toolDigest: string
  change: { kind: 'added' | 'changed', at: string } | null
}

export interface McpCatalogV1 {
  schema: 'palladin.mcp-catalog.v1'
  catalogRef: string
  protocolVersion: string
  tools: McpCatalogTool[]
  removedTools: { name: string, at: string }[]
}

export interface McpToolPolicyV1 {
  schema: 'palladin.mcp-tool-policy.v1'
  autoApproveToolChanges: boolean
  agentsCanReconnect: boolean
  approvedCatalogRef: string | null
  classifications: { tool: string, access: Exclude<McpToolAccess, 'unknown'> }[]
}

export type McpGrantScopeV1 = { schema: 'palladin.mcp-grant-scope.v1' } & McpScope

export interface McpEntryScope {
  organizationId: string
  vaultId: string
  entryId: string
}
export interface McpTokenStateContext extends McpEntryScope {
  stateRevision: string
  /** `stateKey.version` of the opened MemberSecret. */
  stateKeyVersion: number
}
export interface McpCatalogContext extends McpEntryScope { catalogRevision: string }
export interface McpToolPolicyContext extends McpEntryScope {
  policyRevision: string
  /** `stateKey.version` of the opened MemberSecret. */
  stateKeyVersion: number
}
export interface McpCatalogProposalContext extends McpEntryScope { baseCatalogRevision: string }
export interface McpGrantScopeContext extends McpEntryScope {
  grantId: string
  packageRevision: string
  /** `stateKey.version` of the opened MemberSecret. */
  stateKeyVersion: number
}

/** The HTTP envelope of every MCP object. */
export interface McpObjectEnvelope {
  descriptor: {
    protocolVersion: number
    cryptoSuiteId: string
    purpose: string | number
    scope: McpEntryScope & { grantOrRequestId?: string | null, agentId?: string | null, memberId?: string | null }
    resourceRevision: string
    keyVersion: number
    memberKeyGeneration?: number | null
    binding: Record<string, never>
  }
  encodedSuitePayload: string
}

export interface McpAccessPackageV1 {
  contractVersion: number
  organizationId: string
  vaultId: string
  mcpEntryId: string
  grantId: string
  agentId: string
  agentAccessEpoch: number
  mcpRevision: string
  packageRevision: string
  scopeKind: McpScope['kind']
  scopes: { entryId: string, entryRevision: string, isMcp: boolean }[]
  recipientAgentKeyVersion: number
  recipientAgentKeyFingerprint: string
  wrapperSuiteId: string
  encodedPackageCiphertext: string
  vaultSigningKeyVersion: number
  vaultSigningKeyFingerprint: string
  signatureSuiteId: string
  producerSignature: string
}

export interface SealMcpAccessPackageInput extends McpEntryScope {
  /** Current revision of the MCP Entry and its exact opened MemberSecret. */
  mcpRevision: string
  encodedMemberSecret: Uint8Array
  /** Exactly for `auth.kind: 'header'`: the Key Entry that `auth.keyEntryId` names. */
  keyEntry?: { entryId: string, entryRevision: string, encodedMemberSecret: Uint8Array }
  grantId: string
  agentId: string
  agentAccessEpoch: number
  scope: McpScope
  /** The Agent's published encryption key. */
  recipientAgentKey: { keySuiteId: string, keyVersion: number, publicKey: Uint8Array }
  vaultSigningPublication: SigningKeyPublication
  vaultSigningPrivateKey: SecretKeyHandle
}

const mcpError = (kind: string, detail: string): Error | undefined =>
  keyHandleError(kind, detail) ?? keyWrapperError(kind, detail) ?? signatureSuiteError(kind, detail)

/** Plain JSON: catalog text belongs to the MCP server, so facade markers must not enter digests. */
const json = (value: unknown): string => JSON.stringify(value) ?? 'null'

function seal(kind: string, key: SecretKeyHandle, context: McpEntryScope, document: unknown): McpObjectEnvelope {
  return JSON.parse(withKey(key, (handle) => call((core) => core.mcpSealObject(kind, handle, json(context), json(document)), mcpError))) as McpObjectEnvelope
}
function open<T>(kind: string, key: SecretKeyHandle, expected: McpEntryScope, envelope: McpObjectEnvelope): T {
  return JSON.parse(withKey(key, (handle) => call((core) => core.mcpOpenObject(kind, handle, json(expected), json(envelope)), mcpError))) as T
}

/** Fresh, independent key values for the content of a new, imported or approved MCP Entry; `stateKey.version` is 1. */
export function generateMcpKeys(): McpKeyValues {
  return JSON.parse(call((core) => core.mcpGenerateKeys(), mcpError)) as McpKeyValues
}

export function mcpKeyHandles({ stateKey, catalogKey, policyKey }: McpKeyValues): { stateKey: SecretKeyHandle, catalogKey: SecretKeyHandle, policyKey: SecretKeyHandle } {
  const created: SecretKeyHandle[] = []
  const handle = (kind: string, { value }: { value: string }): SecretKeyHandle => {
    const key = call((core) => core.mcpKeyFromValue(kind, value), mcpError)
    created.push(key)
    return key
  }
  try {
    return { stateKey: handle('mcp-state-key', stateKey), catalogKey: handle('mcp-catalog-key', catalogKey), policyKey: handle('mcp-policy-key', policyKey) }
  } catch (error) {
    for (const key of created) key.free()
    throw error
  }
}

export const sealMcpTokenState = (stateKey: SecretKeyHandle, context: McpTokenStateContext, state: McpTokenStateV1): McpObjectEnvelope =>
  seal('mcpTokenState', stateKey, context, state)
/** `issuer` is `auth.issuer` of the opened MemberSecret; a state of another issuer is refused. */
export const openMcpTokenState = (stateKey: SecretKeyHandle, expected: McpTokenStateContext & { issuer: string }, envelope: McpObjectEnvelope): McpTokenStateV1 =>
  open('mcpTokenState', stateKey, expected, envelope)

/** `catalogRef` must be the {@link mcpCatalogRef} of `tools`, and the digest of an unreduced tool the one of its definition; opening recomputes both. */
export const sealMcpCatalog = (catalogKey: SecretKeyHandle, context: McpCatalogContext, catalog: McpCatalogV1): McpObjectEnvelope =>
  seal('mcpCatalog', catalogKey, context, catalog)
export const openMcpCatalog = (catalogKey: SecretKeyHandle, expected: McpCatalogContext, envelope: McpObjectEnvelope): McpCatalogV1 =>
  open('mcpCatalog', catalogKey, expected, envelope)

export const sealMcpToolPolicy = (policyKey: SecretKeyHandle, context: McpToolPolicyContext, policy: McpToolPolicyV1): McpObjectEnvelope =>
  seal('mcpToolPolicy', policyKey, context, policy)
export const openMcpToolPolicy = (policyKey: SecretKeyHandle, expected: McpToolPolicyContext, envelope: McpObjectEnvelope): McpToolPolicyV1 =>
  open('mcpToolPolicy', policyKey, expected, envelope)

export const sealMcpCatalogProposal = (catalogKey: SecretKeyHandle, context: McpCatalogProposalContext, proposal: McpCatalogV1): McpObjectEnvelope =>
  seal('mcpCatalogProposal', catalogKey, context, proposal)
export const openMcpCatalogProposal = (catalogKey: SecretKeyHandle, expected: McpCatalogProposalContext, envelope: McpObjectEnvelope): McpCatalogV1 =>
  open('mcpCatalogProposal', catalogKey, expected, envelope)

export const sealMcpGrantScope = (policyKey: SecretKeyHandle, context: McpGrantScopeContext, scope: McpGrantScopeV1): McpObjectEnvelope =>
  seal('mcpGrantScope', policyKey, context, scope)
export const openMcpGrantScope = (policyKey: SecretKeyHandle, expected: McpGrantScopeContext, envelope: McpObjectEnvelope): McpGrantScopeV1 =>
  open('mcpGrantScope', policyKey, expected, envelope)

export function mcpToolRef(catalogKey: SecretKeyHandle, scope: McpEntryScope, name: string): string {
  return withKey(catalogKey, (key) => call((core) => core.mcpToolRef(key, json(scope), name), mcpError))
}

/** `definitionDigest` comes from {@link reduceMcpCatalog} or an opened submission. */
export function mcpToolDigest(catalogKey: SecretKeyHandle, scope: McpEntryScope, definitionDigest: string): string {
  return withKey(catalogKey, (key) => call((core) => core.mcpToolDigest(key, json(scope), definitionDigest), mcpError))
}

/**
 * The one catalog reduction of every producer. Pass the full definitions an MCP server sent; a
 * name outside the contract is skipped. `maxBytes` limits the canonical JSON of the returned
 * array, so subtract the rest of the document. In a catalog a tool has `toolDigest` and `change`
 * in place of `definitionDigest`, which takes up to 64 bytes more. Throws
 * `mcp-catalog-too-large` when even the last step does not fit.
 */
export function reduceMcpCatalog(definitions: readonly McpToolDefinition[], maxBytes: number): McpReducedTool[] {
  return JSON.parse(call((core) => core.mcpReduceCatalog(json(definitions), maxBytes), mcpError)) as McpReducedTool[]
}

/** `tools` ascending by the UTF-8 bytes of `name`. */
export function mcpCatalogRef(catalogKey: SecretKeyHandle, scope: McpEntryScope, tools: readonly Pick<McpCatalogTool, 'name' | 'toolDigest'>[]): string {
  return withKey(catalogKey, (key) => call((core) => core.mcpCatalogRef(key, json(scope), json(tools)), mcpError))
}

/** The member's classification, else the server's hints. */
export function mcpToolAccess(annotations: Record<string, unknown> | null, classification?: McpToolAccess | null): McpToolAccess {
  return call((core) => core.mcpToolAccess(json(annotations), classification ?? undefined), mcpError) as McpToolAccess
}

export function mcpScopeIncludes(scope: McpScope, tool: string, access: McpToolAccess): boolean {
  return call((core) => core.mcpScopeIncludes(json(scope), tool, access), mcpError)
}

function sealPackage(input: SealMcpAccessPackageInput, previous?: McpAccessPackageV1): McpAccessPackageV1 {
  const { encodedMemberSecret, keyEntry, recipientAgentKey, vaultSigningPrivateKey, ...context } = input
  const request = {
    ...context,
    recipientKeySuiteId: recipientAgentKey.keySuiteId,
    recipientAgentKeyVersion: recipientAgentKey.keyVersion,
    ...(keyEntry ? { keyEntry: { entryId: keyEntry.entryId, entryRevision: keyEntry.entryRevision } } : {}),
  }
  return JSON.parse(withKey(vaultSigningPrivateKey, (key) => call((core) => core.mcpSealAccessPackage(
    json(request), encodedMemberSecret, keyEntry?.encodedMemberSecret, recipientAgentKey.publicKey, key,
    previous ? json(previous) : undefined,
  ), mcpError))) as McpAccessPackageV1
}

/**
 * The first package of a grant (`packageRevision` 1). An Agent with an X25519 key fails with
 * `key-migration-pending`, a Vault with an Ed25519 signing key with
 * `vault-signing-key-migration-required`.
 */
export const sealMcpAccessPackage = (input: SealMcpAccessPackageInput): McpAccessPackageV1 => sealPackage(input)

/** The next revision of the same grant, after a change of scope, Entry, API key or Agent key. */
export const refreshMcpAccessPackage = (previous: McpAccessPackageV1, input: SealMcpAccessPackageInput): McpAccessPackageV1 =>
  sealPackage(input, previous)

/** Signs a package again after a Vault signing key rotation. The old signature must verify with `previousPublication`, the key pinned until now. */
export function resignMcpAccessPackage(
  accessPackage: McpAccessPackageV1,
  previousPublication: SigningKeyPublication,
  vaultSigningPublication: SigningKeyPublication,
  vaultSigningPrivateKey: SecretKeyHandle,
): McpAccessPackageV1 {
  return JSON.parse(withKey(vaultSigningPrivateKey, (key) => call((core) => core.mcpResignAccessPackage(
    json(accessPackage), json(previousPublication), json(vaultSigningPublication), key,
  ), mcpError))) as McpAccessPackageV1
}

/** `openEncryptedReason` for an MCP access request: the reason and the tool scope the Agent asks for. */
export function openMcpAccessReason(
  envelope: EncryptedReasonContract,
  privateKeys: VaultPrivateKeyEnvelopeContract[],
  vaultKey: SecretKeyHandle,
  agentSigning: AgentSigningIdentity,
  expected: ExpectedReasonCoordinates,
): { reason: string, mcpScope: McpScope } {
  return JSON.parse(withKey(vaultKey, (key) => call((core) => core.mcpOpenAccessReason(
    toCoreJson(envelope), toCoreJson(privateKeys), key, toCoreJson(agentSigning), toCoreJson(expected),
  ), mcpError))) as { reason: string, mcpScope: McpScope }
}
