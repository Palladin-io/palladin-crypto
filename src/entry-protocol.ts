import * as currentPlaintext from './current-vault-plaintext'
import { plaintextError, type MemberIndexV1 } from './current-vault-plaintext'
import { toCoreJson } from './core/json'
import { call } from './core/wasm'
import { keyHandleError, withKey, type KeyInput } from './key-handle'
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
  vaultKey: KeyInput,
  vaultDiscoveryKey: KeyInput,
  operation: 1 | 2 | 3 | 4 | 5,
): Promise<CanonicalEntryEnvelopes> {
  return JSON.parse(withKey('vault-key', vaultKey, (vault) => withKey('vault-discovery-key', vaultDiscoveryKey, (discovery) =>
    call((core) => core.sealCurrentCanonicalEntry(
      toCoreJson(coordinates), toCoreJson(secret), vault, discovery, toCoreJson(operation),
    ), entryError)))) as CanonicalEntryEnvelopes
}

/** Same writer as {@link sealCurrentCanonicalEntry}; there is one MemberSecret model. */
export const sealCanonicalEntry = sealCurrentCanonicalEntry

/** Same writer as {@link sealCurrentCanonicalEntry}; Credential discovery already advertises Inject. */
export const sealCanonicalCredentialEntry: (
  coordinates: EntryCryptoCoordinates,
  secret: CredentialMemberSecret,
  vaultKey: KeyInput,
  vaultDiscoveryKey: KeyInput,
  operation: 1 | 2 | 3 | 4 | 5,
) => Promise<CanonicalEntryEnvelopes> = sealCurrentCanonicalEntry

export async function openMemberIndex(
  entryKey: VaultEnvelopeContract<VaultKeyBinding>,
  envelope: VaultEnvelopeContract<EmptyBinding>,
  vaultKey: KeyInput,
  expected: ExpectedEntryEnvelopeCoordinates,
): Promise<MemberIndexV1> {
  return JSON.parse(withKey('vault-key', vaultKey, (key) => call((core) => core.openMemberIndex(
    toCoreJson(entryKey), toCoreJson(envelope), key, toCoreJson(expected),
  ), entryError))) as MemberIndexV1
}

export async function openCurrentMemberSecret(
  entryKey: VaultEnvelopeContract<VaultKeyBinding>,
  memberSecret: VaultEnvelopeContract<MemberSecretBinding>,
  vaultKey: KeyInput,
  expected: ExpectedEntryEnvelopeCoordinates,
): Promise<currentPlaintext.MemberSecretV1> {
  return JSON.parse(withKey('vault-key', vaultKey, (key) => call((core) => core.openCurrentMemberSecret(
    toCoreJson(entryKey), toCoreJson(memberSecret), key, toCoreJson(expected),
  ), entryError))) as currentPlaintext.MemberSecretV1
}

/** Same reader as {@link openCurrentMemberSecret}; there is one MemberSecret parser. */
export const openMemberSecret = openCurrentMemberSecret
