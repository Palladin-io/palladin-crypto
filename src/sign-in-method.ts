import { toCoreJson } from './core/json'
import { call } from './core/wasm'

/**
 * Federated sign-in method stored as one custom field of a Credential
 * MemberSecret. The member value may name the provider account; the Agent
 * Discovery projection never does — it exposes only the provider and an
 * optional reference to the provider Credential an Agent may request a grant for.
 * Validation and projection run in the Rust core.
 */
export const SIGN_IN_FIELD_TYPE = 'palladin.signin.v1'
export const SIGN_IN_FIELD_TYPE_V2 = 'palladin.signin.v2'
export const SIGN_IN_DISCOVERY_FIELD_ID = 'signIn'
export const SIGN_IN_METHODS_DISCOVERY_FIELD_ID = 'signInMethods'
export const SIGN_IN_PROVIDERS = ['google', 'apple', 'microsoft', 'github', 'facebook'] as const

export type SignInProvider = typeof SIGN_IN_PROVIDERS[number]
export interface SignInEntryReference { vaultId: string; entryId: string }

export interface SignInMethodValue {
  provider: SignInProvider
  /** NFC, trimmed, 1–256 UTF-16 units, or null. */
  account: string | null
  entry: SignInEntryReference | null
}

export interface SignInDiscoveryValue {
  schema: typeof SIGN_IN_FIELD_TYPE
  provider: SignInProvider
  entry: SignInEntryReference | null
}

export interface SignInMethodsDiscoveryValue {
  schema: typeof SIGN_IN_FIELD_TYPE_V2
  /** Non-empty, unique and sorted by id. */
  methods: { id: string; provider: SignInProvider; entry: SignInEntryReference | null }[]
}

interface CustomFieldLike { id: string; type: string; value: unknown }

/** Whether `value` is a well-formed sign-in method value (replaces `signInMethodValueSchema.safeParse`). */
export function isSignInMethodValue(value: unknown): value is SignInMethodValue {
  return call((core) => core.signInMethodValueIsValid(toCoreJson(value)))
}

/** The value when well formed, otherwise null (replaces `signInMethodValueSchema.safeParse(...).data`). */
export function parseSignInMethodValue(value: unknown): SignInMethodValue | null {
  if (!isSignInMethodValue(value)) return null
  const { provider, account, entry } = value
  return { provider, account, entry: entry === null ? null : { vaultId: entry.vaultId, entryId: entry.entryId } }
}

/** `custom:` followed by an RFC 9562 UUID (replaces `signInMethodIdSchema`). */
export function isSignInMethodId(id: unknown): id is string {
  return typeof id === 'string' && call((core) => core.signInMethodIdIsValid(id))
}

/** Discovery may be enabled only on a Credential and only for a well-formed value. */
export function signInAllowedAccess(entryType: string, field: CustomFieldLike): readonly string[] {
  return call((core) => core.signInAllowedAccess(entryType, toCoreJson({ ...field, type: SIGN_IN_FIELD_TYPE })))
}

export function signInV2AllowedAccess(entryType: string, field: CustomFieldLike): readonly string[] {
  return field.type === SIGN_IN_FIELD_TYPE_V2
    ? call((core) => core.signInAllowedAccess(entryType, toCoreJson(field)))
    : ['never']
}

/** Select a wire contract without emitting a competing legacy singleton. */
export function projectSignInDiscoveryField(
  entryType: string,
  customFields: readonly CustomFieldLike[],
  access: Readonly<Record<string, string>>,
): { id: string; value: string } | null {
  const [id, value] = call((core) => core.signInDiscoveryField(entryType, toCoreJson(customFields), toCoreJson(access)))
  return id === undefined || value === undefined ? null : { id, value }
}

/**
 * The single discoverable v1 sign-in method of a Credential, or null when none is
 * discoverable, more than one is (ambiguous methods are never exposed) or v2 is present.
 */
export function projectSignInDiscovery(
  entryType: string,
  customFields: readonly CustomFieldLike[],
  access: Readonly<Record<string, string>>,
): { id: string; value: SignInDiscoveryValue } | null {
  const field = projectSignInDiscoveryField(entryType, customFields, access)
  return field?.id === SIGN_IN_DISCOVERY_FIELD_ID ? { id: field.id, value: JSON.parse(field.value) as SignInDiscoveryValue } : null
}

/** Presence of v2 selects the collection contract, even when that method is hidden. */
export function projectSignInMethodsDiscovery(
  entryType: string,
  customFields: readonly CustomFieldLike[],
  access: Readonly<Record<string, string>>,
): { id: typeof SIGN_IN_METHODS_DISCOVERY_FIELD_ID; value: SignInMethodsDiscoveryValue } | null {
  const field = projectSignInDiscoveryField(entryType, customFields, access)
  return field?.id === SIGN_IN_METHODS_DISCOVERY_FIELD_ID
    ? { id: SIGN_IN_METHODS_DISCOVERY_FIELD_ID, value: JSON.parse(field.value) as SignInMethodsDiscoveryValue }
    : null
}

/** A v2 Discovery value when well formed, otherwise null (replaces `signInMethodsDiscoverySchema.safeParse`). */
export function parseSignInMethodsDiscovery(value: unknown): SignInMethodsDiscoveryValue | null {
  const canonical = call((core) => core.canonicalSignInDiscovery(toCoreJson(value)))
  if (canonical === undefined) return null
  const parsed = JSON.parse(canonical) as SignInMethodsDiscoveryValue | SignInDiscoveryValue
  return parsed.schema === SIGN_IN_FIELD_TYPE_V2 ? parsed : null
}

/** Canonical (sorted-key) JSON string carried in the string-valued Discovery field. */
export function canonicalSignInDiscovery(value: SignInDiscoveryValue): string {
  const canonical = call((core) => core.canonicalSignInDiscovery(toCoreJson(value)))
  if (canonical === undefined || value.schema !== SIGN_IN_FIELD_TYPE) throw new TypeError('Invalid sign-in Discovery value')
  return canonical
}

export function canonicalSignInMethodsDiscovery(value: SignInMethodsDiscoveryValue): string {
  const canonical = call((core) => core.canonicalSignInDiscovery(toCoreJson(value)))
  if (canonical === undefined || value.schema !== SIGN_IN_FIELD_TYPE_V2) throw new TypeError('Invalid sign-in methods Discovery value')
  return canonical
}
