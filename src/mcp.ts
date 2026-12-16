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

/** A tool of {@link reduceMcpCatalog} and of a submission. */
export interface McpReducedTool {
  name: string
  title: string | null
  description: string
  inputSchema: Record<string, unknown> | null
  outputSchema: Record<string, unknown> | null
  annotations: Record<string, unknown> | null
  /**
   * The digest of every field the reduction removed (a schema, now null) or shortened (a text,
   * now ending with an ellipsis). Nothing proves a shortened text: show it as shortened and
   * unverified. The digests are not keyed: never send them outside an encrypted payload.
   */
  reduced: Partial<Record<'title' | 'description' | 'inputSchema' | 'outputSchema', string>> | null
}

export interface McpCatalogTool extends McpReducedTool {
  /** {@link mcpToolDigest}: the digest of the full definition, also for a reduced tool. */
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
  /** {@link mcpApprovedToolsDigest} of the tools the member saw; set exactly when `approvedCatalogRef` is. */
  approvedToolsDigest: string | null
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
/** What a member approved: `approvedCatalogRef` and `approvedToolsDigest` of the opened tool policy. */
export interface McpApprovedCatalog { catalogRef: string, toolsDigest: string }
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

export interface McpAccessPackageInput extends McpEntryScope {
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

/** `catalogRef` must be the {@link mcpCatalogRef} of `tools` and every `toolDigest` the {@link mcpToolDigest} of its tool; opening recomputes both. */
export const sealMcpCatalog = (catalogKey: SecretKeyHandle, context: McpCatalogContext, catalog: McpCatalogV1): McpObjectEnvelope =>
  seal('mcpCatalog', catalogKey, context, catalog)
/** Pass `approved` whenever the server is in approval mode; a catalog that differs from it in any shown byte is refused. */
export const openMcpCatalog = (catalogKey: SecretKeyHandle, expected: McpCatalogContext & { approved?: McpApprovedCatalog }, envelope: McpObjectEnvelope): McpCatalogV1 =>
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

/** `tool` comes from {@link reduceMcpCatalog} or an opened submission. */
export function mcpToolDigest(catalogKey: SecretKeyHandle, scope: McpEntryScope, tool: McpReducedTool): string {
  return withKey(catalogKey, (key) => call((core) => core.mcpToolDigest(key, json(scope), json(tool)), mcpError))
}

/**
 * The one catalog reduction of every producer. Pass the full definitions an MCP server sent; a
 * tool that cannot be read, or whose name or annotations are outside the contract, is skipped. `maxBytes` limits the
 * canonical JSON of the returned array, so subtract the rest of the document, and for a catalog
 * or proposal 128 bytes per tool for `toolDigest` and `change`. Throws
 * `mcp-catalog-too-large` when even the last step does not fit.
 */
export function reduceMcpCatalog(definitions: readonly McpToolDefinition[], maxBytes: number): McpReducedTool[] {
  return JSON.parse(call((core) => core.mcpReduceCatalog(json(definitions), maxBytes), mcpError)) as McpReducedTool[]
}

/** `tools` ascending by the UTF-8 bytes of `name`. */
export function mcpCatalogRef(catalogKey: SecretKeyHandle, scope: McpEntryScope, tools: readonly Pick<McpCatalogTool, 'name' | 'toolDigest'>[]): string {
  return withKey(catalogKey, (key) => call((core) => core.mcpCatalogRef(key, json(scope), json(tools)), mcpError))
}

/** `approvedToolsDigest` of a tool policy, from the catalog tools the member sees. */
export function mcpApprovedToolsDigest(tools: readonly McpCatalogTool[]): string {
  return call((core) => core.mcpApprovedToolsDigest(json(tools)), mcpError)
}

/**
 * Whether a stored tool differs from the full definition the server sends now, or showed a
 * shortened text the server never sent. The second case keeps `toolDigest` and `catalogRef`.
 */
export function mcpToolChanged(stored: McpReducedTool | McpCatalogTool, definition: McpToolDefinition): boolean {
  return call((core) => core.mcpToolChanged(json(stored), json(definition)), mcpError)
}

/** The member's classification, else the server's hints. Throws for annotations that are not valid JSON data; do not offer such a tool. */
export function mcpToolAccess(annotations: Record<string, unknown> | null, classification?: Exclude<McpToolAccess, 'unknown'> | null): McpToolAccess {
  return call((core) => core.mcpToolAccess(json(annotations), classification ?? undefined), mcpError) as McpToolAccess
}

export function mcpScopeIncludes(scope: McpScope, tool: string, access: McpToolAccess): boolean {
  return call((core) => core.mcpScopeIncludes(json(scope), tool, access), mcpError)
}

function sealPackage(input: McpAccessPackageInput & { packageRevision?: string }, previous?: McpAccessPackageV1): McpAccessPackageV1 {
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
 * Seals a package from the current Entry at `packageRevision`: '1' for a new grant, the current
 * revision + 1 after a Vault signing key rotation. Never read the previous package then: whoever
 * held the old key could have made it. An Agent with an X25519 key fails with
 * `key-migration-pending`, a Vault with an Ed25519 signing key with
 * `vault-signing-key-migration-required`.
 */
export const sealMcpAccessPackage = (input: McpAccessPackageInput & { packageRevision: string }): McpAccessPackageV1 => sealPackage(input)

/**
 * The next revision of the same grant, after a change of scope, Entry, API key or Agent key.
 * `previous` must verify with `vaultSigningPublication`, the pinned current key, and supplies
 * only its revision. An older `mcpRevision` or Key revision is refused.
 */
export const refreshMcpAccessPackage = (previous: McpAccessPackageV1, input: McpAccessPackageInput): McpAccessPackageV1 =>
  sealPackage(input, previous)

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
