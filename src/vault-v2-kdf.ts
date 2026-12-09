import { keyHandleError, withKey, type KeyInput } from './key-handle'
import { toCoreJson } from './core/json'
import { call } from './core/wasm'

export type VaultKdfPurpose = 'member-vault-metadata' | 'member-index' | 'member-secret' | 'agent-discovery' | 'encrypted-asset'

export interface DeriveVaultProjectionKeyParams {
  /** The Vault key (resource kind 1) or Entry DEK (resource kind 2). */
  baseKey: KeyInput
  purpose: VaultKdfPurpose
  resourceKind: 1 | 2
  organizationId: string
  vaultId: string
  entryId?: string
  keyVersion: number
  memberKeyGeneration: number
}

/** HKDF-SHA256 projection key of a Vault (resource kind 1) or Entry (kind 2) resource. */
export async function deriveVaultProjectionKey(params: DeriveVaultProjectionKeyParams): Promise<Uint8Array> {
  const { baseKey, ...context } = params
  return withKey(context.resourceKind === 2 ? 'entry-key' : 'vault-key', baseKey, (key) =>
    call((core) => core.deriveVaultProjectionKey(key, toCoreJson(context)), keyHandleError))
}
