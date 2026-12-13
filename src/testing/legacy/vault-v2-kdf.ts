import type { SecretKeyKind } from '../../key-handle'
import { exportAndFree, withKeyLikeAsync, type KeyLike } from './bytes'
import { deriveVaultProjectionKeyHandle, type VaultProjectionKeyContext } from '../../vault-v2-envelope'

export type { VaultKdfPurpose } from '../../vault-v2-envelope'

export interface DeriveVaultProjectionKeyParams extends VaultProjectionKeyContext {
  /** The Vault key, Vault Discovery key or Entry DEK the purpose derives from. */
  baseKey: KeyLike
}

const baseKind = ({ purpose, resourceKind }: VaultProjectionKeyContext): SecretKeyKind =>
  purpose === 'member-vault-metadata' ? 'vault-key'
    : purpose === 'agent-discovery' ? 'vault-discovery-key'
      : purpose === 'encrypted-asset' && resourceKind === 1 ? 'vault-key' : 'entry-key'

/** HKDF-SHA256 projection key of a Vault (resource kind 1) or Entry (kind 2) resource, as bytes. */
export async function deriveVaultProjectionKey(params: DeriveVaultProjectionKeyParams): Promise<Uint8Array> {
  const { baseKey, ...context } = params
  return withKeyLikeAsync(baseKind(context), baseKey, async (key) => exportAndFree(deriveVaultProjectionKeyHandle(key, context)))
}
