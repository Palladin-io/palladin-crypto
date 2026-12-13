import { toCoreJson } from './core/json'
import { call } from './core/wasm'
import { keyHandleError, withKey, type SecretKeyHandle } from './key-handle'
import type { VaultAadContext, VaultAadProfile } from './vault-v2-protocol'

/** A per-envelope Vault protocol 2 ciphertext: the AAD context, `header.nonce` and the ciphertext. */
export interface VaultCiphertextEnvelope extends VaultAadContext {
  header: VaultAadContext['header']
  ciphertext?: string
  wrappedEntryDekByVk?: string
}

/** Built independently of the envelope: the context its AAD must equal and the generation floor. */
export interface VaultEnvelopeExpectations {
  aadContext: VaultAadContext
  minimumMemberKeyGeneration: number
}

/**
 * Opens a per-envelope ciphertext whose AAD equals the AAD of `expected.aadContext`. Key profiles
 * (`entry-key-wrapper`, `vault-private-key`, `vault-discovery-key`) are refused; they open only as
 * handles through `decryptVaultEnvelopeKey`.
 */
export async function decryptVaultEnvelope(
  profile: VaultAadProfile,
  envelope: VaultCiphertextEnvelope,
  key: SecretKeyHandle,
  expected: VaultEnvelopeExpectations,
): Promise<Uint8Array> {
  return withKey(key, (handle) => call((core) => core.decryptVaultEnvelope(
    profile, toCoreJson(envelope), handle, toCoreJson(expected.aadContext), toCoreJson(expected.minimumMemberKeyGeneration),
  ), keyHandleError))
}

/** Seals `plaintext` for `context` under a fresh nonce. */
export async function encryptVaultEnvelope(
  profile: VaultAadProfile,
  context: VaultAadContext,
  plaintext: Uint8Array,
  key: SecretKeyHandle,
): Promise<{ nonce: string; ciphertext: string }> {
  const [nonce, ciphertext] = withKey(key, (handle) =>
    call((core) => core.encryptVaultEnvelope(profile, toCoreJson(context), plaintext, handle), keyHandleError))
  return { nonce, ciphertext }
}

export type VaultKdfPurpose = 'member-vault-metadata' | 'member-index' | 'member-secret' | 'agent-discovery' | 'encrypted-asset'

/** Coordinates of a Vault protocol 2 projection key, from authenticated state. */
export interface VaultProjectionKeyContext {
  purpose: VaultKdfPurpose
  /** 1: a Vault resource (Vault key or Vault Discovery key), 2: an Entry resource (Entry DEK). */
  resourceKind: 1 | 2
  organizationId: string
  vaultId: string
  entryId?: string
  keyVersion: number
  memberKeyGeneration: number
}

/**
 * The projection key a per-envelope ciphertext is sealed under, as a handle of the base key's
 * kind: `member-vault-metadata` from the Vault key, `member-index`/`member-secret` from the Entry
 * DEK, `agent-discovery` from the Vault Discovery key.
 */
export function deriveVaultProjectionKeyHandle(baseKey: SecretKeyHandle, context: VaultProjectionKeyContext): SecretKeyHandle {
  return withKey(baseKey, (handle) => call((core) => core.deriveVaultProjectionKeyHandle(handle, toCoreJson(context)), keyHandleError)) as SecretKeyHandle
}
