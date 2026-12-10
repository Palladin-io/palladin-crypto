import { toCoreJson } from './core/json'
import { call } from './core/wasm'
import { withKey } from './key-handle'
import type { MemberVaultMetadataV1 } from './current-vault-plaintext'
import type { VaultEnvelopeContract } from './vault-envelope'
import { vaultKeyWrappingError, type RecipientPrivateKey, type WrappedKeyContract } from './vault-key-wrapping'
import { plaintextError } from './current-vault-plaintext'

export interface CreateVaultProtocolInput {
  vaultId: string
  organizationId: string
  memberId: string
  memberKeyVersion: number
  memberKey: RecipientPrivateKey
  metadata: MemberVaultMetadataV1
}

export interface VaultPublicKeyContract {
  protocolVersion: number
  /** Key-wrapper suite id for the agent message key; the signature suite id for the signing key. */
  schemeId: string
  keyKind: 'agentMessage' | 'manifestSigning'
  keyVersion: number
  encodedPublicKey: string
  fingerprint: string
}

export interface CreateVaultProtocolPayload {
  vaultId: string
  memberVaultMetadata: VaultEnvelopeContract<Record<string, never>>
  currentKeyEpoch: { vaultKeyVersion: number; vdkVersion: number; agentMessageKeyVersion: number; manifestSigningKeyVersion: number }
  creatorVaultKey: { wrappedVaultKey: WrappedKeyContract }
  discoveryKey: VaultEnvelopeContract<{ wrappingVaultKeyVersion: number }>
  vaultPrivateKeys: VaultEnvelopeContract<{ wrappingVaultKeyVersion: number }>[]
  vaultAgentMessagePublicKey: VaultPublicKeyContract
  vaultManifestSigningPublicKey: VaultPublicKeyContract
}

/** A new Vault: its keys are generated, wrapped and sealed in the core and never reach JavaScript. */
export async function createVaultProtocolPayload(input: CreateVaultProtocolInput): Promise<CreateVaultProtocolPayload> {
  const { memberKey, ...fields } = input
  return JSON.parse(withKey('member-private-key', memberKey.privateKey, (key) => call((core) => core.createVaultProtocolPayload(
    toCoreJson(fields), memberKey.keySuiteId, key,
  ), (kind, detail) => vaultKeyWrappingError(kind, detail) ?? plaintextError(kind, detail)))) as CreateVaultProtocolPayload
}
