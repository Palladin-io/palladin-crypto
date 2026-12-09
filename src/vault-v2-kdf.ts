import { toCoreJson } from './core/json'
import { call } from './core/wasm'

export type VaultKdfPurpose = 'member-vault-metadata' | 'member-index' | 'member-secret' | 'agent-discovery' | 'encrypted-asset'

export interface DeriveVaultProjectionKeyParams {
  baseKey: Uint8Array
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
  return call((core) => core.deriveVaultProjectionKey(baseKey instanceof Uint8Array ? baseKey : new Uint8Array(0), toCoreJson(context)))
}
