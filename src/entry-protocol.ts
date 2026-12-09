import * as currentPlaintext from './current-vault-plaintext'
import { plaintextError, type MemberIndexV1 } from './current-vault-plaintext'
import { toCoreJson } from './core/json'
import { call } from './core/wasm'
import type { CredentialMemberSecret } from './credential-discovery'
import type { VaultEnvelopeContract } from './vault-envelope'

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
  vaultKey: Uint8Array,
  vaultDiscoveryKey: Uint8Array,
  operation: 1 | 2 | 3 | 4 | 5,
): Promise<CanonicalEntryEnvelopes> {
  return JSON.parse(call((core) => core.sealCurrentCanonicalEntry(
    toCoreJson(coordinates), toCoreJson(secret), vaultKey, vaultDiscoveryKey, toCoreJson(operation),
  ), plaintextError)) as CanonicalEntryEnvelopes
}

/** Same writer as {@link sealCurrentCanonicalEntry}; there is one MemberSecret model. */
export const sealCanonicalEntry = sealCurrentCanonicalEntry

/** Same writer as {@link sealCurrentCanonicalEntry}; Credential discovery already advertises Inject. */
export const sealCanonicalCredentialEntry: (
  coordinates: EntryCryptoCoordinates,
  secret: CredentialMemberSecret,
  vaultKey: Uint8Array,
  vaultDiscoveryKey: Uint8Array,
  operation: 1 | 2 | 3 | 4 | 5,
) => Promise<CanonicalEntryEnvelopes> = sealCurrentCanonicalEntry

export async function openMemberIndex(
  entryKey: VaultEnvelopeContract<VaultKeyBinding>,
  envelope: VaultEnvelopeContract<EmptyBinding>,
  vaultKey: Uint8Array,
  expected: ExpectedEntryEnvelopeCoordinates,
): Promise<MemberIndexV1> {
  return JSON.parse(call((core) => core.openMemberIndex(
    toCoreJson(entryKey), toCoreJson(envelope), vaultKey, toCoreJson(expected),
  ), plaintextError)) as MemberIndexV1
}

export async function openCurrentMemberSecret(
  entryKey: VaultEnvelopeContract<VaultKeyBinding>,
  memberSecret: VaultEnvelopeContract<MemberSecretBinding>,
  vaultKey: Uint8Array,
  expected: ExpectedEntryEnvelopeCoordinates,
): Promise<currentPlaintext.MemberSecretV1> {
  return JSON.parse(call((core) => core.openCurrentMemberSecret(
    toCoreJson(entryKey), toCoreJson(memberSecret), vaultKey, toCoreJson(expected),
  ), plaintextError)) as currentPlaintext.MemberSecretV1
}

/** Same reader as {@link openCurrentMemberSecret}; there is one MemberSecret parser. */
export const openMemberSecret = openCurrentMemberSecret
