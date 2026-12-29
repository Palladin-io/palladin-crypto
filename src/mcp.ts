/**
 * mcp-access v1 for Member clients: the encrypted MCP objects, the keyed references the server
 * stores instead of names, the tool scope rules and the McpAccess package. A thin facade over
 * the Rust core (`mcp_json`). No validation or cryptography runs here.
 *
 * Every context comes from authenticated state (the session, the route and the fields next to an
 * envelope), never from the envelope or package itself.
 */
import { call } from './core/wasm'
import { mcpTunnelError } from './mcp-tunnel/error'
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
  /** {@link mcpServerOrigin} of the `server.url` used at sign-in. A refresh and a key rotation copy it unchanged. */
  serverOrigin: string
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

/** A tool the server may offer, with its full definition. */
export interface McpListedTool {
  name: string
  title: string | null
  description: string
  inputSchema: Record<string, unknown> | null
  outputSchema: Record<string, unknown> | null
  annotations: Record<string, unknown> | null
}

/** The result of {@link listMcpTools}. Show the member `skippedToolCount` when it is not zero. */
export interface McpToolList { tools: McpListedTool[], skippedToolCount: number }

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
  /** Of the {@link McpToolList} the catalog came from. */
  skippedToolCount: number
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

/** The Agent and key a member granted. The core computes the fingerprint when it seals a copy. */
export interface McpGrantRecipient { agentId: string, agentAccessEpoch: number, agentKeyVersion: number, agentKeyFingerprint: string }
/** The members' copy of a grant scope, under the Vault key. */
export type McpGrantScopeV1 = { schema: 'palladin.mcp-grant-scope.v1', recipient: McpGrantRecipient, expiresAt: string | null, stateKeyVersion: number } & McpScope
export interface McpGrantScopeInput {
  scope: McpScope
  recipient: { agentId: string, agentAccessEpoch: number, agentKeyVersion: number, keySuiteId: string, publicKey: string }
  /** An instant, or null when the access does not expire. */
  expiresAt: string | null
  /** `stateKey.version` of the opened MemberSecret. */
  stateKeyVersion: number
}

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
/** Both values from the opened tool policy. */
export interface McpApprovedCatalogContext extends McpCatalogContext { approvedCatalogRef: string, approvedToolsDigest: string }
export interface McpToolPolicyContext extends McpEntryScope {
  policyRevision: string
  /** `stateKey.version` of the opened MemberSecret. */
  stateKeyVersion: number
}
export interface McpCatalogProposalContext extends McpEntryScope { baseCatalogRevision: string }
export interface McpGrantScopeContext extends McpEntryScope {
  grantId: string
  packageRevision: string
  /** From the member's own opened Vault key envelope, never from the copy or the response next to it. */
  vaultKeyVersion: number
}
/** A copy of another `stateKeyVersion` is refused. */
export interface McpGrantScopeExpected extends McpGrantScopeContext {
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
  /** The Agent's published encryption key. */
  recipientAgentKey: { keySuiteId: string, keyVersion: number, publicKey: Uint8Array }
  vaultSigningPublication: SigningKeyPublication
  vaultSigningPrivateKey: SecretKeyHandle
  /**
   * A member's new decision, or any later seal from the opened scope copy: then a copy for another
   * Agent or key fails with `mcp-recipient-changed` and an expired one with `mcp-grant-expired`.
   * `now` is the device clock as an instant, never a time from the server.
   */
  basis: { kind: 'newDecision', scope: McpScope } | McpScopeCopyBasis
}

/**
 * A later seal from the encrypted members' copy at the current package revision; the core opens it
 * with `vaultKey` and never takes a plaintext copy. `vaultKeyVersion` comes from the member's own
 * opened Vault key envelope. `openedScope` (repair, Entry update) and `rotatedScope` keep the
 * copy's tool scope; only `scopeChange`, a member's decision, names another one. In a state key
 * rotation `rotatedScope` also takes `previous`, the verified current MemberSecret that the sealed
 * one replaces by exactly one rotation. A `scope` anywhere else fails with `Invalid MCP input scope`.
 */
export type McpScopeCopyBasis = { copy: McpObjectEnvelope, vaultKey: SecretKeyHandle, vaultKeyVersion: number, now: string }
  & ({ kind: 'openedScope' } | { kind: 'rotatedScope', previous: Uint8Array } | { kind: 'scopeChange', scope: McpScope })

/** `memberScope` is the copy for the new revision, or null after a new decision, whose copy the member seals with {@link sealMcpGrantScope}. */
export interface McpSealedAccess { package: McpAccessPackageV1, memberScope: McpObjectEnvelope | null }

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
/**
 * `issuer` is `auth.issuer` and `serverOrigin` the {@link mcpServerOrigin} of `server.url` of the
 * opened MemberSecret. A state for another issuer or another MCP server is refused.
 */
export const openMcpTokenState = (stateKey: SecretKeyHandle, expected: McpTokenStateContext & { issuer: string, serverOrigin: string }, envelope: McpObjectEnvelope): McpTokenStateV1 =>
  open('mcpTokenState', stateKey, expected, envelope)

/** `catalogRef` must be the {@link mcpCatalogRef} of `tools` and every `toolDigest` the {@link mcpToolDigest} of its tool; opening recomputes both. */
export const sealMcpCatalog = (catalogKey: SecretKeyHandle, context: McpCatalogContext, catalog: McpCatalogV1): McpObjectEnvelope =>
  seal('mcpCatalog', catalogKey, context, catalog)
/** Only for a server in automatic mode. In approval mode use {@link openApprovedMcpCatalog}. */
export const openMcpCatalog = (catalogKey: SecretKeyHandle, expected: McpCatalogContext, envelope: McpObjectEnvelope): McpCatalogV1 =>
  open('mcpCatalog', catalogKey, expected, envelope)

/** The catalog of a server in approval mode. One that differs in any shown byte from what the member approved is refused, and so is a missing approval value. */
export function openApprovedMcpCatalog(catalogKey: SecretKeyHandle, expected: McpApprovedCatalogContext, envelope: McpObjectEnvelope): McpCatalogV1 {
  return JSON.parse(withKey(catalogKey, (key) => call((core) => core.mcpOpenApprovedCatalog(key, json(expected), json(envelope)), mcpError))) as McpCatalogV1
}

export const sealMcpToolPolicy = (policyKey: SecretKeyHandle, context: McpToolPolicyContext, policy: McpToolPolicyV1): McpObjectEnvelope =>
  seal('mcpToolPolicy', policyKey, context, policy)
export const openMcpToolPolicy = (policyKey: SecretKeyHandle, expected: McpToolPolicyContext, envelope: McpObjectEnvelope): McpToolPolicyV1 =>
  open('mcpToolPolicy', policyKey, expected, envelope)

export const sealMcpCatalogProposal = (catalogKey: SecretKeyHandle, context: McpCatalogProposalContext, proposal: McpCatalogV1): McpObjectEnvelope =>
  seal('mcpCatalogProposal', catalogKey, context, proposal)
export const openMcpCatalogProposal = (catalogKey: SecretKeyHandle, expected: McpCatalogProposalContext, envelope: McpObjectEnvelope): McpCatalogV1 =>
  open('mcpCatalogProposal', catalogKey, expected, envelope)

export const sealMcpGrantScope = (vaultKey: SecretKeyHandle, context: McpGrantScopeContext, input: McpGrantScopeInput): McpObjectEnvelope =>
  seal('mcpGrantScope', vaultKey, context, input)
export const openMcpGrantScope = (vaultKey: SecretKeyHandle, expected: McpGrantScopeExpected, envelope: McpObjectEnvelope): McpGrantScopeV1 =>
  open('mcpGrantScope', vaultKey, expected, envelope)

/**
 * Throws `mcp-keys-changed` unless `next` may follow `previous` as a revision of one MCP Entry: all
 * three keys stay, or one state key rotation to the next version renews the state and policy keys.
 * Both are encoded MemberSecrets; call it before sealing every new revision.
 */
export function mcpCheckMemberSecretSuccessor(previous: Uint8Array, next: Uint8Array): void {
  call((core) => core.mcpCheckMemberSecretSuccessor(previous, next), mcpError)
}

/** Whether the OAuth `resource` names the server, as every reader checks it; a mismatch is `mcp-resource-mismatch`. */
export function mcpResourceMatches(server: { url: string, host: string }, resource: string): boolean {
  return call((core) => core.mcpResourceMatches(json(server), resource), mcpError)
}

/** `https://host[:port]` of a `server.url`, as a token state names it. Throws for a URL that is not a public HTTPS server. */
export function mcpServerOrigin(url: string): string {
  return call((core) => core.mcpServerOrigin(url), mcpError)
}

export interface McpTunnelHostCommitment {
  /** Sent to `POST api/mcp-tunnel/tickets`; the backend never learns the host. */
  hostCommitment: string
  /** Handed to the connector with the ticket; never sent to the backend. */
  nonce: string
}

/**
 * A fresh nonce and the blind tunnel commitment to `host` (contract §14.1). The panel calls it only
 * for a host it approved for the current operation. Throws `McpTunnelError` `host-rejected`.
 */
export function mcpTunnelHostCommitment(host: string): McpTunnelHostCommitment {
  return JSON.parse(call((core) => core.mcpTunnelHostCommitment(host), (kind, detail) => mcpTunnelError(kind, detail) ?? mcpError(kind, detail))) as McpTunnelHostCommitment
}

export function mcpToolRef(catalogKey: SecretKeyHandle, scope: McpEntryScope, name: string): string {
  return withKey(catalogKey, (key) => call((core) => core.mcpToolRef(key, json(scope), name), mcpError))
}

/** `tool` comes from {@link reduceMcpCatalog} or an opened submission. */
export function mcpToolDigest(catalogKey: SecretKeyHandle, scope: McpEntryScope, tool: McpReducedTool): string {
  return withKey(catalogKey, (key) => call((core) => core.mcpToolDigest(key, json(scope), json(tool)), mcpError))
}

/**
 * The one decision which tools of a server exist for members and Agents. Pass the raw text of
 * every `tools/list` response, one per page. Never parse and encode it first: JavaScript drops
 * repeated keys and changes numbers, so this client could show a tool another one refuses.
 * Throws when the list is incomplete, contradictory, too large or repeats a name; offer no tool
 * then. Up to 8 MiB of text takes noticeable time: call this and {@link reduceMcpCatalog} outside
 * the interface thread.
 */
export function listMcpTools(messages: string[]): McpToolList {
  return JSON.parse(call((core) => core.mcpListTools(messages), mcpError)) as McpToolList
}

/**
 * The one catalog reduction of every producer. `maxBytes` limits the
 * canonical JSON of the returned array, so subtract the rest of the document, and for a catalog
 * or proposal 128 bytes per tool for `toolDigest` and `change`. Throws
 * `mcp-catalog-too-large` when even the last step does not fit.
 */
export function reduceMcpCatalog(listed: McpToolList, maxBytes: number): McpReducedTool[] {
  return JSON.parse(call((core) => core.mcpReduceCatalog(json(listed), maxBytes), mcpError)) as McpReducedTool[]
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
 * Whether a stored tool differs from the listed one, or showed a shortened text the reduction
 * never makes from it, also a true but shorter start. The second case keeps `toolDigest` and `catalogRef`.
 */
export function mcpToolChanged(stored: McpReducedTool | McpCatalogTool, listed: McpListedTool): boolean {
  return call((core) => core.mcpToolChanged(json(stored), json(listed)), mcpError)
}

/** The member's classification, else the server's hints. Throws for annotations that are not valid JSON data; do not offer such a tool. */
export function mcpToolAccess(annotations: Record<string, unknown> | null, classification?: Exclude<McpToolAccess, 'unknown'> | null): McpToolAccess {
  return call((core) => core.mcpToolAccess(json(annotations), classification ?? undefined), mcpError) as McpToolAccess
}

export function mcpScopeIncludes(scope: McpScope, tool: string, access: McpToolAccess): boolean {
  return call((core) => core.mcpScopeIncludes(json(scope), tool, access), mcpError)
}

type PackageArguments = [input: string, memberSecret: Uint8Array, keyMemberSecret: Uint8Array | undefined, recipientPublicKey: Uint8Array]

function packageArguments({ encodedMemberSecret, keyEntry, recipientAgentKey, vaultSigningPrivateKey: _key, basis, ...context }: McpAccessPackageInput): PackageArguments {
  // Keys and the previous MemberSecret cross as handles and bytes, never inside the JSON input.
  const request = {
    ...context,
    basis: basis && Object.fromEntries(Object.entries(basis).filter(([field]) => field !== 'previous' && field !== 'vaultKey')),
    recipientKeySuiteId: recipientAgentKey.keySuiteId,
    recipientAgentKeyVersion: recipientAgentKey.keyVersion,
    ...(keyEntry ? { keyEntry: { entryId: keyEntry.entryId, entryRevision: keyEntry.entryRevision } } : {}),
  }
  return [json(request), encodedMemberSecret, keyEntry?.encodedMemberSecret, recipientAgentKey.publicKey]
}

/**
 * Seals a package from the current Entry at `packageRevision`: '1' for a new grant, the current
 * revision + 1 after any change. The previous package is never read: whoever held an old Vault
 * signing key could have made it. An Agent with an X25519 key fails with
 * `key-migration-pending`, a Vault with an Ed25519 signing key with
 * `vault-signing-key-migration-required`.
 */
export function sealMcpAccessPackage(input: McpAccessPackageInput & { packageRevision: string }): McpSealedAccess {
  const { basis } = input
  return JSON.parse(withKey(input.vaultSigningPrivateKey, (signingKey) => basis?.kind !== undefined && basis.kind !== 'newDecision'
    ? withKey(basis.vaultKey, (vaultKey) => call((core) => core.mcpResealAccessPackage(
      ...packageArguments(input), signingKey, vaultKey, basis.kind === 'rotatedScope' ? basis.previous : undefined), mcpError))
    : call((core) => core.mcpSealAccessPackage(...packageArguments(input), signingKey), mcpError))) as McpSealedAccess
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

/** One audited MCP call in the wire form the Agent runtime sealed and Palladin returns verbatim. */
export interface McpCallDetailsEnvelope {
  descriptor: {
    protocolVersion: 2
    cryptoSuiteId: string
    purpose: 'mcpCallDetails'
    scope: { organizationId: string, vaultId: string, entryId: string, grantOrRequestId: string, agentId: string }
    resourceRevision: string
    keyVersion: number
    memberKeyGeneration: number
    binding: { wrapperSuiteId: string, recipientKeyVersion: number, recipientKeyFingerprint: string, eventId: string, toolRef: string }
  }
  encodedSuitePayload: string
  wrappedDetailsDek: { descriptor: Record<string, unknown>, encodedSealedKeyPackage: string }
  signatureSuiteId: string
  agentSigningKeyVersion: number
  agentSignature: string
}

/** The audit row the details are shown in and the verified Vault manifest; never the envelope. */
export interface ExpectedMcpCallDetails {
  organizationId: string
  vaultId: string
  entryId: string
  grantId: string
  agentId: string
  eventId: string
  toolRef: string
  /** Suite of the Vault Agent message key from the verified VaultManifest. */
  vaultAgentMessageKeySuiteId: string
}

/** The tool and its arguments; when `truncated`, `arguments` is a prefix of their RFC 8785 text. */
export type McpCallDetails =
  | { tool: string, arguments: Record<string, unknown>, truncated: false }
  | { tool: string, arguments: string, truncated: true }

/**
 * Opens the details of one MCP call after every coordinate, the Vault Agent message key and the
 * Agent's signature verify. `agentSigningKey` is the Agent's current signing key publication from an
 * authenticated Palladin response. Show the result as plain text only.
 */
export function openMcpCallDetails(
  envelope: McpCallDetailsEnvelope,
  privateKeys: VaultPrivateKeyEnvelopeContract[],
  vaultKey: SecretKeyHandle,
  agentSigningKey: SigningKeyPublication,
  expected: ExpectedMcpCallDetails,
): McpCallDetails {
  return JSON.parse(withKey(vaultKey, (key) => call((core) => core.mcpOpenCallDetails(
    toCoreJson(envelope), toCoreJson(privateKeys), key, toCoreJson(agentSigningKey), toCoreJson(expected),
  ), mcpError))) as McpCallDetails
}
