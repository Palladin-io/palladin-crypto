/**
 * Script execution v1 (manifest, package binding, sealed package): a thin facade over the
 * Rust core (`script_execution_producer`). No validation or cryptography runs here.
 */
import { toCoreJson } from './core/json'
import { call } from './core/wasm'
import { keyHandleError, withKey, type KeyInput } from './key-handle'
import { toBase64Url } from './encoding'
import { KeyWrapperError, type KeyWrapperErrorCode } from './key-wrapper/registry'
import {
  SCRIPT_EXECUTION_CONTRACT_VERSION,
  SCRIPT_EXECUTION_PARAMETER_MAX_COUNT,
  parseScriptExecutionMetadata,
  parseScriptParameterDefinition,
  type ScriptExecutionMetadataV1,
  type ScriptParameterDefinition,
} from './script-execution-metadata'
import type { MemberSecretV1 } from './current-vault-plaintext'
import type { SigningKeyPublication } from './signature-suite/signature-suite'

export const SCRIPT_EXECUTION_RESULT_MAX_UTF8_BYTES = 65_536
export const SCRIPT_EXECUTION_REFERENCE_MAX_COUNT = 64
export const SCRIPT_EXECUTION_PACKAGE_MAX_BYTES = 2_097_152
export const SCRIPT_EXECUTION_PACKAGE_SIGNATURE_DOMAIN = 'PLDNV2SIG:SCRIPT-EXECUTION-PACKAGE:'
export {
  SCRIPT_EXECUTION_CONTRACT_VERSION,
  SCRIPT_EXECUTION_PARAMETER_MAX_COUNT,
  parseScriptExecutionMetadata,
  parseScriptParameterDefinition,
}
export type { ScriptExecutionMetadataV1, ScriptParameterDefinition }

export interface ScriptExecutionReferenceV1 {
  env: string
  vaultId: string
  entryId: string
  fieldId: string
  entryRevision: string
}

export interface ScriptExecutionManifestV1 {
  schema: 'palladin.script-execution-manifest.v1'
  contractVersion: typeof SCRIPT_EXECUTION_CONTRACT_VERSION
  organizationId: string
  agentId: string
  agentAccessEpoch: number
  vaultId: string
  scriptEntryId: string
  scriptRevision: string
  description: string
  parameters: ScriptParameterDefinition[]
  returnResultToAgent: boolean
  interpreter: 'bash' | 'sh' | 'node' | 'python'
  scriptSource: string
  references: ScriptExecutionReferenceV1[]
}

export type ScriptExecutionAuthorizationV1 =
  | { source: 'scriptExecution', grantId: string }
  | { source: 'full', grantId: string }

export interface ScriptExecutionPackageScopeV1 {
  vaultId: string
  entryId: string
  fieldId: string
  entryRevision: string
}

export interface ScriptExecutionPackageBindingV1 {
  schema: 'palladin.script-execution-package-binding.v1'
  contractVersion: typeof SCRIPT_EXECUTION_CONTRACT_VERSION
  organizationId: string
  agentId: string
  agentAccessEpoch: number
  vaultId: string
  scriptEntryId: string
  scriptRevision: string
  manifestDigest: string
  authorization: ScriptExecutionAuthorizationV1
  scopes: ScriptExecutionPackageScopeV1[]
}

export interface ScriptExecutionPackageTransportScopeV1 {
  entryId: string
  entryRevision: string
  isScript: boolean
}

export interface ScriptExecutionPackageTransportBindingV1 {
  contractVersion: typeof SCRIPT_EXECUTION_CONTRACT_VERSION
  organizationId: string
  vaultId: string
  grantId: string
  agentId: string
  agentAccessEpoch: number
  scriptEntryId: string
  scriptRevision: string
  packageRevision: string
  recipientAgentKeyVersion: number
  recipientAgentKeyFingerprint: string
  /** Absent only on packages written before key-wrapper v1. */
  wrapperSuiteId?: string
  vaultSigningKeyVersion: number
  vaultSigningKeyFingerprint: string
  /** Present exactly on packages signed by a non-Ed25519 Vault signing key. */
  signatureSuiteId?: string
  manifestDigest: string
  scopes: ScriptExecutionPackageTransportScopeV1[]
}

export interface ScriptExecutionPackageExpectedContextV1 {
  organizationId: string
  vaultId: string
  grantId: string
  agentId: string
  agentAccessEpoch: number
  scriptEntryId: string
  scriptRevision: string
  packageRevision: string
  recipientAgentKeyVersion: number
  vaultSigningKeyVersion: number
  vaultSigningKeyFingerprint: string
  /** Raw Ed25519 key of a Vault whose pinned signing key is palladin-ed25519-v1. */
  vaultSigningPublicKey?: Uint8Array
  /** The pinned Vault signing key publication (key kind 3); selects the suite. Required for a hybrid Vault key. */
  vaultSigningPublication?: SigningKeyPublication
}

export type ScriptExecutionParameterValues = Readonly<Record<string, string | number | boolean>>

export interface ScriptExecutionPackageReferenceInput {
  entryId: string
  entryRevision: string
  encodedMemberSecret: Uint8Array
}

export interface ScriptExecutionEncryptedPackageV1 extends ScriptExecutionPackageTransportBindingV1 {
  encodedPackageCiphertext: string
  producerSignature: string
}

export interface OpenedScriptExecutionReferenceV1 {
  entryId: string
  entryRevision: string
  encodedGrantPayload: Uint8Array
}

export interface OpenedScriptExecutionPackageV1 {
  binding: ScriptExecutionPackageBindingV1
  manifest: ScriptExecutionManifestV1
  entries: OpenedScriptExecutionReferenceV1[]
}

export interface SealScriptExecutionPackageInput {
  manifest: ScriptExecutionManifestV1
  grantId: string
  packageRevision: string
  recipientAgentKeyVersion: number
  recipientAgentKey: ScriptExecutionAgentPublicKey
  vaultSigningKeyVersion: number
  vaultSigningPrivateKey: KeyInput
  /** The Vault's authoritative signing key publication; required for a hybrid key, which signs the successor format. */
  vaultSigningPublication?: SigningKeyPublication
  entries: readonly ScriptExecutionPackageReferenceInput[]
}

/** The Agent encryption key and its suite from the authenticated Agent key directory. */
export interface ScriptExecutionAgentPublicKey {
  keySuiteId: string
  publicKey: Uint8Array
}

export interface ScriptExecutionAgentPrivateKey {
  keySuiteId: string
  privateKey: Uint8Array
}

export interface BuildScriptExecutionManifestInput {
  organizationId: string
  agentId: string
  agentAccessEpoch: number
  vaultId: string
  scriptEntryId: string
  scriptRevision: string
  memberSecret: MemberSecretV1
  referenceRevisions: Readonly<Record<string, string>>
}

const scriptError = (kind: string, detail: string): Error | undefined =>
  kind === 'KeyWrapperError' ? new KeyWrapperError(detail as KeyWrapperErrorCode) : undefined

const parse = <T>(text: string): T => JSON.parse(text) as T

export function effectiveReturnResultToAgent(metadata: Pick<ScriptExecutionMetadataV1, 'returnResultToAgent'> | undefined): boolean {
  return metadata?.returnResultToAgent === true
}

export function normalizeScriptExecutionMetadata(value: unknown, legacyDescription?: string | null): ScriptExecutionMetadataV1 {
  return parse(call((core) => core.scriptNormalizeMetadata(toCoreJson(value ?? null), legacyDescription ?? undefined)))
}

export function buildCanonicalScriptExecutionManifest(input: BuildScriptExecutionManifestInput): ScriptExecutionManifestV1 {
  return parse(call((core) => core.scriptBuildManifest(toCoreJson(input), true)))
}

export function buildScriptExecutionManifest(input: BuildScriptExecutionManifestInput): ScriptExecutionManifestV1 {
  return parse(call((core) => core.scriptBuildManifest(toCoreJson(input), false)))
}

export function encodeScriptExecutionManifest(value: ScriptExecutionManifestV1): Uint8Array {
  return call((core) => core.scriptEncodeManifest(toCoreJson(value)))
}

export function parseScriptExecutionManifest(bytes: Uint8Array): ScriptExecutionManifestV1 {
  return parse(call((core) => core.scriptParseManifest(bytes)))
}

export async function scriptExecutionManifestDigest(value: ScriptExecutionManifestV1): Promise<string> {
  return call((core) => core.scriptManifestDigest(toCoreJson(value)))
}

export function scriptExecutionDiscovery(manifest: ScriptExecutionManifestV1): ScriptExecutionMetadataV1 {
  return parse(call((core) => core.scriptDiscovery(toCoreJson(manifest))))
}

export function validateScriptExecutionParameters(
  definitions: readonly ScriptParameterDefinition[],
  values: unknown,
): ScriptExecutionParameterValues {
  return parse(call((core) => core.scriptValidateParameters(toCoreJson(definitions), toCoreJson(values))))
}

export function encodeScriptExecutionParameters(
  definitions: readonly ScriptParameterDefinition[],
  values: unknown,
): Uint8Array {
  const validated = validateScriptExecutionParameters(definitions, values)
  const keys = Object.keys(validated).sort()
  return new TextEncoder().encode(`{${keys.map((key) => `${JSON.stringify(key)}:${JSON.stringify(validated[key])}`).join(',')}}`)
}

export async function buildScriptExecutionPackageBinding(
  manifest: ScriptExecutionManifestV1,
  authorization: ScriptExecutionAuthorizationV1,
): Promise<ScriptExecutionPackageBindingV1> {
  return parse(call((core) => core.scriptBuildBinding(toCoreJson(manifest), toCoreJson(authorization))))
}

export async function assertScriptExecutionPackage(
  binding: ScriptExecutionPackageBindingV1,
  manifest: ScriptExecutionManifestV1,
  openedScopes: readonly ScriptExecutionPackageScopeV1[],
): Promise<void> {
  call((core) => core.scriptAssertPackage(toCoreJson(binding), toCoreJson(manifest), toCoreJson(openedScopes)))
}

export async function refreshScriptExecutionPackageBinding(
  previous: ScriptExecutionPackageBindingV1,
  nextManifest: ScriptExecutionManifestV1,
): Promise<ScriptExecutionPackageBindingV1> {
  return parse(call((core) => core.scriptRefreshBinding(toCoreJson(previous), toCoreJson(nextManifest))))
}

export function isAllowedScriptReferenceEnvName(value: string): boolean {
  return typeof value === 'string' && call((core) => core.isAllowedScriptReferenceEnvName(value))
}

/** MemberSecrets travel as one byte buffer, never as JavaScript strings. */
function referenceSecrets(entries: readonly ScriptExecutionPackageReferenceInput[]): {
  descriptors: { entryId: string, entryRevision: string, length: number }[]
  secrets: Uint8Array
} {
  if (entries.some((entry) => !(entry.encodedMemberSecret instanceof Uint8Array))) {
    throw new RangeError('Encoded referenced MemberSecret is invalid')
  }
  const secrets = new Uint8Array(entries.reduce((total, entry) => total + entry.encodedMemberSecret.length, 0))
  let offset = 0
  const descriptors = entries.map((entry) => {
    secrets.set(entry.encodedMemberSecret, offset)
    offset += entry.encodedMemberSecret.length
    return { entryId: entry.entryId, entryRevision: entry.entryRevision, length: entry.encodedMemberSecret.length }
  })
  return { descriptors, secrets }
}

function sealRequest(input: Omit<SealScriptExecutionPackageInput, 'grantId' | 'packageRevision' | 'recipientAgentKeyVersion'>
  & Partial<SealScriptExecutionPackageInput>, canonicalReferences: boolean) {
  const { descriptors, secrets } = referenceSecrets(input.entries)
  return {
    json: toCoreJson({
      manifest: input.manifest,
      ...(input.grantId === undefined ? {} : { grantId: input.grantId }),
      ...(input.packageRevision === undefined ? {} : { packageRevision: input.packageRevision }),
      ...(input.recipientAgentKeyVersion === undefined ? {} : { recipientAgentKeyVersion: input.recipientAgentKeyVersion }),
      recipientKeySuiteId: input.recipientAgentKey.keySuiteId,
      vaultSigningKeyVersion: input.vaultSigningKeyVersion,
      ...(input.vaultSigningPublication ? { vaultSigningPublication: input.vaultSigningPublication } : {}),
      entries: descriptors,
      nowMs: Date.now(),
      canonicalReferences,
    }),
    secrets,
  }
}

const scriptOrHandleError = (kind: string, detail: string): Error | undefined =>
  scriptError(kind, detail) ?? keyHandleError(kind, detail)

async function sealWith(input: SealScriptExecutionPackageInput, canonicalReferences: boolean): Promise<ScriptExecutionEncryptedPackageV1> {
  const request = sealRequest(input, canonicalReferences)
  try {
    return parse(withKey('signing-private-key', input.vaultSigningPrivateKey, (signingKey) => call((core) => core.scriptSealPackage(
      request.json, input.recipientAgentKey.publicKey, signingKey, request.secrets,
    ), scriptOrHandleError)))
  } finally {
    request.secrets.fill(0)
  }
}

/** Seals with the public grant payload projection of each referenced Entry. */
export async function sealScriptExecutionPackage(
  input: SealScriptExecutionPackageInput,
): Promise<ScriptExecutionEncryptedPackageV1> {
  return sealWith(input, false)
}

/** Seals with the exact reference payloads (including Discovery fields) the agent runtime injects. */
export async function sealCanonicalScriptExecutionPackage(
  input: SealScriptExecutionPackageInput,
): Promise<ScriptExecutionEncryptedPackageV1> {
  return sealWith(input, true)
}

async function refreshWith(
  previous: ScriptExecutionEncryptedPackageV1,
  nextManifest: ScriptExecutionManifestV1,
  entries: readonly ScriptExecutionPackageReferenceInput[],
  recipientAgentKey: ScriptExecutionAgentPublicKey,
  vaultSigningPrivateKey: KeyInput,
  vaultSigningKeyVersion: number,
  vaultSigningPublication: SigningKeyPublication | undefined,
  canonicalReferences: boolean,
): Promise<ScriptExecutionEncryptedPackageV1> {
  const request = sealRequest({
    manifest: nextManifest, entries, recipientAgentKey, vaultSigningKeyVersion, vaultSigningPrivateKey,
    ...(vaultSigningPublication ? { vaultSigningPublication } : {}),
  }, canonicalReferences)
  try {
    return parse(withKey('signing-private-key', vaultSigningPrivateKey, (signingKey) => call((core) => core.scriptRefreshPackage(
      toCoreJson(previous), request.json, recipientAgentKey.publicKey, signingKey, request.secrets,
    ), scriptOrHandleError)))
  } finally {
    request.secrets.fill(0)
  }
}

export async function refreshScriptExecutionPackage(
  previous: ScriptExecutionEncryptedPackageV1,
  nextManifest: ScriptExecutionManifestV1,
  entries: readonly ScriptExecutionPackageReferenceInput[],
  recipientAgentKey: ScriptExecutionAgentPublicKey,
  vaultSigningPrivateKey: KeyInput,
  vaultSigningKeyVersion = previous.vaultSigningKeyVersion,
  vaultSigningPublication?: SigningKeyPublication,
): Promise<ScriptExecutionEncryptedPackageV1> {
  return refreshWith(previous, nextManifest, entries, recipientAgentKey, vaultSigningPrivateKey,
    vaultSigningKeyVersion, vaultSigningPublication, false)
}

export async function refreshCanonicalScriptExecutionPackage(
  previous: ScriptExecutionEncryptedPackageV1,
  nextManifest: ScriptExecutionManifestV1,
  entries: readonly ScriptExecutionPackageReferenceInput[],
  recipientAgentKey: ScriptExecutionAgentPublicKey,
  vaultSigningPrivateKey: KeyInput,
  vaultSigningKeyVersion = previous.vaultSigningKeyVersion,
  vaultSigningPublication?: SigningKeyPublication,
): Promise<ScriptExecutionEncryptedPackageV1> {
  return refreshWith(previous, nextManifest, entries, recipientAgentKey, vaultSigningPrivateKey,
    vaultSigningKeyVersion, vaultSigningPublication, true)
}

export async function openScriptExecutionPackage(
  encryptedPackage: ScriptExecutionEncryptedPackageV1,
  recipientAgentKey: ScriptExecutionAgentPrivateKey,
  expectedContext: ScriptExecutionPackageExpectedContextV1,
): Promise<OpenedScriptExecutionPackageV1> {
  const { vaultSigningPublicKey, ...expected } = expectedContext
  const output = call((core) => core.scriptOpenPackage(
    toCoreJson(encryptedPackage), recipientAgentKey.keySuiteId, recipientAgentKey.privateKey,
    toCoreJson({ ...expected, ...(vaultSigningPublicKey instanceof Uint8Array ? { vaultSigningPublicKey: toBase64Url(vaultSigningPublicKey) } : {}) }),
  ), scriptError)
  try {
    const headerLength = new DataView(output.buffer, output.byteOffset, 4).getUint32(0)
    const header = parse<{
      binding: ScriptExecutionPackageBindingV1
      manifest: ScriptExecutionManifestV1
      entries: { entryId: string, entryRevision: string, length: number }[]
    }>(new TextDecoder().decode(output.subarray(4, 4 + headerLength)))
    let offset = 4 + headerLength
    const entries = header.entries.map((entry) => {
      const encodedGrantPayload = output.slice(offset, offset + entry.length)
      offset += entry.length
      return { entryId: entry.entryId, entryRevision: entry.entryRevision, encodedGrantPayload }
    })
    return { binding: header.binding, manifest: header.manifest, entries }
  } finally {
    output.fill(0)
  }
}
