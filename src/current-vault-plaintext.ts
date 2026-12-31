/**
 * The canonical Vault plaintext contract (MemberSecret, MemberVaultMetadata,
 * MemberIndex, AgentDiscovery, GrantPayload v1/v2) and its projections.
 *
 * Validation, canonical encoding and projection run in the Rust core, which is
 * the single MemberSecret parser for every Palladin client: strict schemas,
 * JavaScript string semantics, duplicate-key rejection, fail-closed policy
 * checks, and read-only normalization of authenticated legacy mobile custom
 * fields. Errors never contain field values.
 */
import { toCoreJson } from './core/json'
import { call } from './core/wasm'
import type { McpAuth, McpKeyValues } from './mcp'
import type { ScriptExecutionMetadataV1 } from './script-execution-metadata'

export const AGENT_FIELD_ACCESS = [
  'never',
  'discovery',
  'onGrantValue',
  'onGrantDerived',
  'onGrantRuntime',
] as const
export type AgentFieldAccess = (typeof AGENT_FIELD_ACCESS)[number]
export type VaultEntryTypeName = 'key' | 'credential' | 'script' | 'creditCard' | 'passkey' | 'mcp' | 'bankAccount'
/**
 * A passkey is used, never read: only GrantPayload v4 and v5 carry its signing material for an
 * Inject-only Grant, and no Entry share carries it. An MCP server
 * is granted only by an McpAccess package. A bank account is never granted.
 */
export type GrantEntryTypeName = Exclude<VaultEntryTypeName, 'passkey' | 'mcp' | 'bankAccount'>
/**
 * What `parseMemberIndex`, `openMemberIndex` and `parseAgentDiscovery` report for an Entry type
 * added after this release. Such an Entry can be listed, but its MemberSecret and grants do not
 * open and no encoder accepts this name.
 */
export type ReadVaultEntryTypeName = VaultEntryTypeName | 'unsupported'

export interface PublicAssetVaultIconV1 {
  kind: 'publicAsset'
  assetId: string
  revision: number
  url: string
}
type VaultIconV1 = { kind: 'glyph', value: string } | { kind: 'encryptedAsset', assetId: string } | PublicAssetVaultIconV1 | null

interface CustomFieldV1 {
  id: string
  label: string
  type: string
  value: unknown
}
interface TotpValueV1 {
  secret: string
  algorithm: 'SHA1' | 'SHA256' | 'SHA512'
  digits: 6 | 8
  period: number
  issuer: string | null
  account: string | null
}
/** Bytes are canonical unpadded base64url. */
export interface PasskeyContentV1 {
  credentialId: string
  rpId: string
  rpName: string | null
  userHandle: string | null
  username: string
  userDisplayName: string | null
  /** COSE identifier: ES256 (-7) or ML-DSA-65 (-49). */
  algorithm: -7 | -49
  /** PKCS#8 DER; writers store one canonical encoding. */
  privateKey: string
  /** Kept as imported, never interpreted. */
  fido2Extensions?: Record<string, unknown>
  /** RFC 3339 UTC instant. */
  createdAt: string | null
  notes: string | null
  customFields: CustomFieldV1[]
}
export interface BankAccountContentV1 {
  /** Electronic format: upper case, no spaces, valid checksum. */
  iban: string
  accountHolder: string | null
  bankName: string | null
  /** 8 or 11 upper-case characters. */
  bic: string | null
  notes: string | null
  customFields: CustomFieldV1[]
}
interface ScriptRefV1 {
  env: string
  vaultId: string
  entryId: string
  fieldId: string
}
interface MemberSecretCommonV1 {
  schema: 'palladin.member-secret.v1'
  memberLabel: string
  agentLabel: string | null
  discoverable: boolean
  description: string | null
  icon: VaultIconV1
  color: string | null
  agentFieldAccess: Record<string, AgentFieldAccess>
}

export type MemberSecretV1 = MemberSecretCommonV1 & (
  | { entryType: 'key', content: { value: string, url?: string | null, notes: string | null, customFields: CustomFieldV1[] } }
  | { entryType: 'credential', content: {
    username: string
    password: string
    url: string | null
    urlDomain: string | null
    totp: TotpValueV1 | null
    notes: string | null
    customFields: CustomFieldV1[]
  } }
  | { entryType: 'script', content: {
    source: string
    interpreter: 'bash' | 'sh' | 'node' | 'python'
    refs: ScriptRefV1[]
    execution?: ScriptExecutionMetadataV1
    notes: string | null
    customFields: CustomFieldV1[]
  } }
  | { entryType: 'creditCard', content: {
    cardholderName: string
    cardNumber: string
    cvv?: string
    expiryMonth: string
    expiryYear: string
    billingAddress: string | null
    notes: string | null
    customFields: CustomFieldV1[]
  } }
  | { entryType: 'passkey', content: PasskeyContentV1 }
  | { entryType: 'bankAccount', content: BankAccountContentV1 }
  | { entryType: 'mcp', content: McpKeyValues & {
    server: { url: string, host: string }
    auth: McpAuth
    extraHeaders: { name: string, value: string }[]
    signInEntryId: string | null
    notes: string | null
    customFields: CustomFieldV1[]
  } }
)

export interface MemberVaultMetadataV1 {
  schema: 'palladin.member-vault-metadata.v1'
  name: string
  description: string | null
  icon: VaultIconV1
  color: string | null
  grantMode: 'full' | 'granular'
}

export interface MemberIndexV1 {
  schema: 'palladin.member-index.v1'
  entryType: VaultEntryTypeName
  memberLabel: string
  description: string | null
  icon: VaultIconV1
  color: string | null
  username: string | null
  urlDomain: string | null
  customIndex: { id: string, label: string, value: string }[]
}

/** A MemberIndex as read; a newer Entry type is `unsupported`. */
export interface ReadMemberIndexV1 extends Omit<MemberIndexV1, 'entryType'> {
  entryType: ReadVaultEntryTypeName
}

export interface AgentDiscoveryV1 {
  schema: 'palladin.agent-discovery.v1'
  entryType: VaultEntryTypeName
  agentLabel: string
  capabilities: ('get' | 'exec' | 'inject')[]
  fields: { id: string, value: string }[]
  execution?: ScriptExecutionMetadataV1
}

/** An AgentDiscovery as read; a newer Entry type is `unsupported`. */
export interface ReadAgentDiscoveryV1 extends Omit<AgentDiscoveryV1, 'entryType'> {
  entryType: ReadVaultEntryTypeName
}

interface GrantFieldV1 {
  id: string
  kind: 'text' | 'multiline' | 'concealed' | 'url' | 'totp' | 'script' | 'interpreter' | 'refs'
  mode: 'value' | 'derived' | 'runtime'
  value: unknown
}

export interface GrantPayloadV1 {
  schema: 'palladin.grant-payload.v1'
  entryType: GrantEntryTypeName
  fields: GrantFieldV1[]
}

export interface GrantPayloadV2 {
  schema: 'palladin.grant-payload.v2'
  entryType: GrantEntryTypeName
  fields: GrantFieldV1[]
}

/** v2 plus the Member's label on every granted custom field; a label only selects among granted fields. */
export interface GrantPayloadV3 {
  schema: 'palladin.grant-payload.v3'
  entryType: GrantEntryTypeName
  fields: (GrantFieldV1 & { label?: string })[]
}

/**
 * The v3 plaintext under the schema that registers the Hermes and Playwright methods, or the
 * signing material of one passkey in the GrantPayload v4 shape (Inject only).
 */
export type GrantPayloadV5 =
  | (Omit<GrantPayloadV3, 'schema'> & { schema: 'palladin.grant-payload.v5' })
  | {
    schema: 'palladin.grant-payload.v5'
    entryType: 'passkey'
    passkey: Pick<PasskeyContentV1, 'credentialId' | 'rpId' | 'userHandle' | 'algorithm' | 'privateKey'>
  }

/** A schema violation (the error class that replaced the zod parse error). */
export class PlaintextSchemaError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'PlaintextSchemaError'
  }
}

export const plaintextError = (kind: string, detail: string): Error | undefined =>
  kind === 'PlaintextSchemaError' ? new PlaintextSchemaError(detail) : undefined

/** Caller values cross to the core with `undefined`, bigint and non-finite numbers preserved. */
const json = toCoreJson

const encode = (kind: string) => (value: unknown): Uint8Array =>
  call((core) => core.plaintextEncode(kind, json(value)), plaintextError)

const parse = <T>(kind: string) => (bytes: Uint8Array): T =>
  JSON.parse(call((core) => core.plaintextParse(kind, bytes), plaintextError)) as T

function project<T>(kind: string, secret: MemberSecretV1, fieldIds: readonly string[] = [], now = 0): T {
  return JSON.parse(call((core) => core.plaintextProject(kind, json(secret), json(fieldIds), now), plaintextError)) as T
}

export const encodeMemberVaultMetadata: (value: MemberVaultMetadataV1) => Uint8Array = encode('memberVaultMetadata')
export const encodeMemberIndex: (value: MemberIndexV1) => Uint8Array = encode('memberIndex')
export const encodeMemberSecret: (value: MemberSecretV1) => Uint8Array = encode('memberSecret')
export const encodeAgentDiscovery: (value: AgentDiscoveryV1) => Uint8Array = encode('agentDiscovery')
export const encodeGrantPayload: (value: GrantPayloadV1) => Uint8Array = encode('grantPayload')
export const encodeGrantPayloadV2: (value: GrantPayloadV2) => Uint8Array = encode('grantPayloadV2')
export const encodeGrantPayloadV3: (value: GrantPayloadV3) => Uint8Array = encode('grantPayloadV3')
export const encodeGrantPayloadV5: (value: GrantPayloadV5) => Uint8Array = encode('grantPayloadV5')
// Script packages carry exact reference IDs (including Discovery fields), not public grant field IDs.
export const encodeScriptReferencePayload: (value: GrantPayloadV1) => Uint8Array = encode('scriptReferencePayload')

export const parseMemberVaultMetadata = parse<MemberVaultMetadataV1>('memberVaultMetadata')
export const parseMemberIndex = parse<ReadMemberIndexV1>('memberIndex')
export const parseMemberSecret = parse<MemberSecretV1>('memberSecret')
export const parseAgentDiscovery = parse<ReadAgentDiscoveryV1>('agentDiscovery')
export const parseGrantPayload = parse<GrantPayloadV1>('grantPayload')
export const parseGrantPayloadV2 = parse<GrantPayloadV2>('grantPayloadV2')
export const parseGrantPayloadV3 = parse<GrantPayloadV3>('grantPayloadV3')
export const parseGrantPayloadV5 = parse<GrantPayloadV5>('grantPayloadV5')
/** The `encodedGrantPayload` of a script execution package entry (exact reference IDs, Discovery fields as runtime values). */
export const parseScriptReferencePayload = parse<GrantPayloadV1>('scriptReferencePayload')

export function publicAssetIconReference(asset: Omit<PublicAssetVaultIconV1, 'kind'>): string {
  return `public-asset:${asset.assetId}|${asset.revision}|${encodeURIComponent(asset.url)}`
}

/** Accepts only a reference that round-trips exactly, so one icon has one reference. */
export function parsePublicAssetIconReference(reference: string | null | undefined): PublicAssetVaultIconV1 | null {
  if (typeof reference !== 'string') return null
  return JSON.parse(call((core) => core.plaintextHelper('parsePublicAssetIconReference', json([reference])))) as PublicAssetVaultIconV1 | null
}

export function projectMemberIndex(secret: MemberSecretV1): MemberIndexV1 {
  return project('memberIndex', secret)
}

export function projectAgentDiscovery(secret: MemberSecretV1): AgentDiscoveryV1 | null {
  return project('agentDiscovery', secret)
}

export async function projectGrantPayload(
  secret: MemberSecretV1,
  fieldIds: readonly string[],
  now: number = Date.now(),
): Promise<GrantPayloadV1> {
  return project('grantPayload', secret, fieldIds, now)
}

/** Opt-in v2 producer. Requires a consumer supporting operation-time TOTP sources. */
export async function projectGrantPayloadV2(secret: MemberSecretV1, fieldIds: readonly string[]): Promise<GrantPayloadV2> {
  return project('grantPayloadV2', secret, fieldIds)
}

/** v3 producer: v2 plus custom field labels. Requires a v3-capable Agent runtime. */
export async function projectGrantPayloadV3(secret: MemberSecretV1, fieldIds: readonly string[]): Promise<GrantPayloadV3> {
  return project('grantPayloadV3', secret, fieldIds)
}

/** v5 producer: v3 for a Grant that may approve Hermes or Playwright, or a passkey as in v4. Requires a v5-capable Agent runtime. */
export async function projectGrantPayloadV5(secret: MemberSecretV1, fieldIds: readonly string[]): Promise<GrantPayloadV5> {
  return project('grantPayloadV5', secret, fieldIds)
}

/** Exact Script refs may project discovery fields, but only as runtime-only values. */
export async function projectScriptReferencePayload(
  secret: MemberSecretV1,
  fieldIds: readonly string[],
  now: number = Date.now(),
): Promise<GrantPayloadV1> {
  return project('scriptReferencePayload', secret, fieldIds, now)
}

export function grantPayloadPolicyFieldId(type: VaultEntryTypeName, payloadFieldId: string): string {
  return payloadFieldId === `${type}.notes` ? 'notes' : payloadFieldId
}

export function listGrantableFieldIds(secret: MemberSecretV1): string[] {
  return project('grantableFieldIds', secret)
}

export function memberIndexSearchValues(index: ReadMemberIndexV1): string[] {
  return [index.memberLabel, index.description, index.username, index.urlDomain,
    ...index.customIndex.flatMap((field) => [field.label, field.value])]
    .filter((value): value is string => Boolean(value))
}

export function presentationIconReference(icon: MemberIndexV1['icon'] | MemberVaultMetadataV1['icon']): string | undefined {
  return icon?.kind === 'glyph' ? `builtin:${icon.value}`
    : icon?.kind === 'encryptedAsset' ? `vault-asset:${icon.assetId}`
      : icon?.kind === 'publicAsset' ? publicAssetIconReference(icon) : undefined
}
