import * as currentPlaintext from './current-vault-plaintext'
import { plaintextError, type ReadMemberIndexV1 } from './current-vault-plaintext'
import { toCoreJson } from './core/json'
import { call } from './core/wasm'
import { keyHandleError, withKey, type SecretKeyHandle } from './key-handle'
import type { CredentialMemberSecret } from './credential-discovery'
import type { VaultEnvelopeContract } from './vault-envelope'

const entryError = (kind: string, detail: string): Error | undefined => plaintextError(kind, detail) ?? keyHandleError(kind, detail)

export type EmptyBinding = Record<string, never>
export type MemberSecretBinding = { operation: 1 | 2 | 3 | 4 | 5 }
export type VaultKeyBinding = { wrappingVaultKeyVersion: number }

export interface EntryCryptoCoordinates {
  organizationId: string
  vaultId: string
  entryId: string
  revision: string
  entryKeyRevision?: string
  entryKeyVersion?: number
  memberIndexRevision?: string
  agentDiscoveryRevision?: string
  vaultKeyVersion: number
  vdkVersion: number
  memberKeyGeneration: number
}

export interface CanonicalEntryEnvelopes {
  entryKey: VaultEnvelopeContract<VaultKeyBinding>
  memberIndex: VaultEnvelopeContract<EmptyBinding>
  memberSecret: VaultEnvelopeContract<MemberSecretBinding>
  agentDiscovery: VaultEnvelopeContract<EmptyBinding> | null
}

export interface ExpectedEntryEnvelopeCoordinates {
  organizationId: string
  vaultId: string
  entryId: string
  revision: string
}

/** Seals the Entry key, MemberIndex, MemberSecret and Agent Discovery envelopes in the core. */
export async function sealCurrentCanonicalEntry(
  coordinates: EntryCryptoCoordinates,
  secret: currentPlaintext.MemberSecretV1,
  vaultKey: SecretKeyHandle,
  vaultDiscoveryKey: SecretKeyHandle,
  operation: 1 | 2 | 3 | 4 | 5,
): Promise<CanonicalEntryEnvelopes> {
  return JSON.parse(withKey(vaultKey, (vault) => withKey(vaultDiscoveryKey, (discovery) =>
    call((core) => core.sealCurrentCanonicalEntry(
      toCoreJson(coordinates), toCoreJson(secret), vault, discovery, toCoreJson(operation),
    ), entryError)))) as CanonicalEntryEnvelopes
}

/**
 * {@link sealCurrentCanonicalEntry} under the caller's existing Entry DEK (`entry-key` handle, e.g.
 * from `openEntryKey`) instead of a fresh one, so older revisions sharing its key version stay
 * readable (Vault-key rotation). `entryKeyVersion` is required and must be that DEK's version.
 */
export async function resealCurrentCanonicalEntry(
  coordinates: EntryCryptoCoordinates & { entryKeyVersion: number },
  secret: currentPlaintext.MemberSecretV1,
  entryKey: SecretKeyHandle,
  vaultKey: SecretKeyHandle,
  vaultDiscoveryKey: SecretKeyHandle,
  operation: 1 | 2 | 3 | 4 | 5,
): Promise<CanonicalEntryEnvelopes> {
  return JSON.parse(withKey(entryKey, (dek) => withKey(vaultKey, (vault) => withKey(vaultDiscoveryKey, (discovery) =>
    call((core) => core.resealCurrentCanonicalEntry(
      toCoreJson(coordinates), toCoreJson(secret), dek, vault, discovery, toCoreJson(operation),
    ), entryError))))) as CanonicalEntryEnvelopes
}

export interface CurrentEntryEnvelopes extends Omit<CanonicalEntryEnvelopes, 'agentDiscovery'> {
  revision: string
  memberIndexRevision: string
}

/**
 * The `deleted` revision of an Entry whose MemberIndex reads as `unsupported`: the core seals the
 * current plaintext again byte for byte under a fresh Entry DEK, so a newer client can restore it.
 * The plaintext is never returned; a known Entry type is refused.
 */
export async function resealUnsupportedEntryForDeletion(
  coordinates: EntryCryptoCoordinates,
  current: CurrentEntryEnvelopes,
  vaultKey: SecretKeyHandle,
): Promise<Omit<CanonicalEntryEnvelopes, 'agentDiscovery'>> {
  return JSON.parse(withKey(vaultKey, (key) => call((core) => core.resealUnsupportedEntryForDeletion(
    toCoreJson(coordinates), toCoreJson(current), key,
  ), entryError))) as Omit<CanonicalEntryEnvelopes, 'agentDiscovery'>
}

export interface CurrentUnsupportedEntryEnvelopes extends CurrentEntryEnvelopes {
  agentDiscovery?: VaultEnvelopeContract<EmptyBinding> | null
  agentDiscoveryRevision?: string
}

export interface EntryRotationKeys {
  vaultKey: SecretKeyHandle
  vaultDiscoveryKey: SecretKeyHandle
}

/**
 * Vault-key rotation of an Entry whose MemberIndex reads as `unsupported`, at its unchanged
 * revision: the core seals the current MemberIndex, MemberSecret and (when given) AgentDiscovery
 * again byte for byte under the target keys, keeping the Entry DEK and the MemberSecret operation
 * like {@link resealCurrentCanonicalEntry}. `entryKeyVersion` must be the current Entry key's
 * version. The plaintext and the DEK are never returned; a known Entry type is refused.
 */
export async function resealUnsupportedEntryForRotation(
  coordinates: EntryCryptoCoordinates & { entryKeyVersion: number },
  current: CurrentUnsupportedEntryEnvelopes,
  keys: { current: EntryRotationKeys, target: EntryRotationKeys },
): Promise<CanonicalEntryEnvelopes> {
  return JSON.parse(withKey(keys.current.vaultKey, (currentVault) => withKey(keys.current.vaultDiscoveryKey, (currentDiscovery) =>
    withKey(keys.target.vaultKey, (targetVault) => withKey(keys.target.vaultDiscoveryKey, (targetDiscovery) =>
      call((core) => core.resealUnsupportedEntryForRotation(
        toCoreJson(coordinates), toCoreJson(current), currentVault, currentDiscovery, targetVault, targetDiscovery,
      ), entryError)))))) as CanonicalEntryEnvelopes
}

/** Same writer as {@link sealCurrentCanonicalEntry}; there is one MemberSecret model. */
export const sealCanonicalEntry = sealCurrentCanonicalEntry

/** Same writer as {@link sealCurrentCanonicalEntry}; Credential discovery already advertises Inject. */
export const sealCanonicalCredentialEntry: (
  coordinates: EntryCryptoCoordinates,
  secret: CredentialMemberSecret,
  vaultKey: SecretKeyHandle,
  vaultDiscoveryKey: SecretKeyHandle,
  operation: 1 | 2 | 3 | 4 | 5,
) => Promise<CanonicalEntryEnvelopes> = sealCurrentCanonicalEntry

export async function openMemberIndex(
  entryKey: VaultEnvelopeContract<VaultKeyBinding>,
  envelope: VaultEnvelopeContract<EmptyBinding>,
  vaultKey: SecretKeyHandle,
  expected: ExpectedEntryEnvelopeCoordinates,
): Promise<ReadMemberIndexV1> {
  return JSON.parse(withKey(vaultKey, (key) => call((core) => core.openMemberIndex(
    toCoreJson(entryKey), toCoreJson(envelope), key, toCoreJson(expected),
  ), entryError))) as ReadMemberIndexV1
}

export async function openCurrentMemberSecret(
  entryKey: VaultEnvelopeContract<VaultKeyBinding>,
  memberSecret: VaultEnvelopeContract<MemberSecretBinding>,
  vaultKey: SecretKeyHandle,
  expected: ExpectedEntryEnvelopeCoordinates,
): Promise<currentPlaintext.MemberSecretV1> {
  return JSON.parse(withKey(vaultKey, (key) => call((core) => core.openCurrentMemberSecret(
    toCoreJson(entryKey), toCoreJson(memberSecret), key, toCoreJson(expected),
  ), entryError))) as currentPlaintext.MemberSecretV1
}

/** Same reader as {@link openCurrentMemberSecret}; there is one MemberSecret parser. */
export const openMemberSecret = openCurrentMemberSecret

/**
 * A MemberSecret of any retained revision. Unlike {@link openCurrentMemberSecret}, the Entry key
 * may carry a newer member-key generation than the envelope (re-wrapped by Vault-key rotation),
 * never an older one; key version and every scope check stay strict.
 */
export async function openHistoricalMemberSecret(
  entryKey: VaultEnvelopeContract<VaultKeyBinding>,
  memberSecret: VaultEnvelopeContract<MemberSecretBinding>,
  vaultKey: SecretKeyHandle,
  expected: ExpectedEntryEnvelopeCoordinates,
): Promise<currentPlaintext.MemberSecretV1> {
  return JSON.parse(withKey(vaultKey, (key) => call((core) => core.openHistoricalMemberSecret(
    toCoreJson(entryKey), toCoreJson(memberSecret), key, toCoreJson(expected),
  ), entryError))) as currentPlaintext.MemberSecretV1
}
