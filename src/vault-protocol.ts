import { toCoreJson } from './core/json'
import { call } from './core/wasm'
import { exportAndFree, keyHandleError, withKey, type KeyInput, type SecretKeyHandle } from './key-handle'
import { plaintextError } from './current-vault-plaintext'
import type { MemberVaultMetadataV1 } from './current-vault-plaintext'
import type { VaultEnvelopeContract } from './vault-envelope'
import type { KeyWrapperDescriptor, KeyWrapperRecipient } from './key-wrapper/key-wrapper'
import { keyWrapperError } from './key-wrapper/suites/xwing-v1'
import { RECIPIENT_KEY_KIND } from './key-wrapper/registry'

export interface MemberVaultKeyEnvelopeContract {
  wrappedVaultKey: {
    descriptor: KeyWrapperDescriptor
    encodedSealedKeyPackage: string
  }
}

export interface EmptyEnvelopeBindingContract { readonly __empty?: never }

export type MemberVaultMetadataEnvelopeContract = VaultEnvelopeContract<EmptyEnvelopeBindingContract>

export interface EncryptedVaultProjection {
  id: string
  organizationId: string
  metadataRevision: string
  memberKeyGeneration: number
  currentKeyEpoch: {
    vaultKeyVersion: number
  }
  memberVaultMetadata: MemberVaultMetadataEnvelopeContract
  memberVaultKey: MemberVaultKeyEnvelopeContract
}

const coreError = (kind: string, detail: string): Error | undefined =>
  keyWrapperError(kind, detail) ?? plaintextError(kind, detail) ?? keyHandleError(kind, detail)

/** Runs `operation` with the recipient publication, public key and private key handle. */
function withRecipient<T>(
  recipient: KeyWrapperRecipient,
  operation: (publication: string, publicKey: Uint8Array | undefined, privateKey: SecretKeyHandle) => T,
): T {
  const isObject = typeof recipient === 'object' && recipient !== null && !Array.isArray(recipient)
  const publication = isObject
    ? toCoreJson({ keySuiteId: recipient.keySuiteId, keyKind: recipient.keyKind, keyVersion: recipient.keyVersion })
    : 'null'
  const publicKey = isObject && recipient.publicKey instanceof Uint8Array ? recipient.publicKey : undefined
  return withKey('member-private-key', isObject ? recipient.privateKey : undefined,
    (privateKey) => operation(publication, publicKey, privateKey))
}

export async function sealMemberVaultMetadata(
  outer: Pick<EncryptedVaultProjection, 'id' | 'organizationId' | 'memberKeyGeneration'>,
  current: MemberVaultMetadataEnvelopeContract,
  metadata: MemberVaultMetadataV1,
  vaultKey: KeyInput,
): Promise<MemberVaultMetadataEnvelopeContract> {
  return JSON.parse(withKey('vault-key', vaultKey, (key) => call((core) => core.sealMemberVaultMetadata(
    toCoreJson(outer), toCoreJson(current), toCoreJson(metadata), key,
  ), coreError))) as MemberVaultMetadataEnvelopeContract
}

export interface OpenVaultProjectionResult {
  metadata: MemberVaultMetadataV1
  vaultKey: Uint8Array
}

export interface OpenVaultProjectionHandleResult {
  metadata: MemberVaultMetadataV1
  vaultKey: SecretKeyHandle
}

/**
 * The caller's own Member key as the recipient. `keyVersion` and `keySuiteId` come from the
 * authenticated account state (`memberKeyVersion`, `memberKeySuiteId`), never from the envelope
 * being opened; the public key is derived from the private key in the core.
 */
export interface MemberKeyAuthority {
  keySuiteId: string
  keyVersion: number
  privateKey: KeyInput
}

const memberRecipient = (memberKey: MemberKeyAuthority | KeyWrapperRecipient): KeyWrapperRecipient =>
  ({ keyKind: RECIPIENT_KEY_KIND.memberEncryption, publicKey: undefined as unknown as Uint8Array, ...memberKey })

export async function openMemberVaultKeyHandle(
  envelope: MemberVaultKeyEnvelopeContract,
  memberKey: MemberKeyAuthority | KeyWrapperRecipient,
): Promise<SecretKeyHandle> {
  return withRecipient(memberRecipient(memberKey), (publication, publicKey, privateKey) =>
    call((core) => core.openMemberVaultKey(toCoreJson(envelope), publication, publicKey, privateKey), coreError))
}

/** Transitional byte form of {@link openMemberVaultKeyHandle}. */
export async function openMemberVaultKey(
  envelope: MemberVaultKeyEnvelopeContract,
  memberKey: KeyWrapperRecipient,
): Promise<Uint8Array> {
  return exportAndFree(await openMemberVaultKeyHandle(envelope, memberKey))
}

export async function openVaultDerivedEnvelope<TBinding extends { wrappingVaultKeyVersion: number }>(
  envelope: VaultEnvelopeContract<TBinding>,
  vaultKey: KeyInput,
): Promise<Uint8Array> {
  return withKey('vault-key', vaultKey, (key) => call((core) => core.openVaultDerivedEnvelope(toCoreJson(envelope), key), coreError))
}

export async function openVaultProjectionHandle(
  vault: EncryptedVaultProjection,
  memberKey: MemberKeyAuthority | KeyWrapperRecipient,
  memberId: string,
): Promise<OpenVaultProjectionHandleResult> {
  const opened = withRecipient(memberRecipient(memberKey), (publication, publicKey, privateKey) =>
    call((core) => core.openVaultProjection(toCoreJson(vault), publication, publicKey, privateKey, toCoreJson(memberId)), coreError))
  try {
    return { metadata: JSON.parse(opened.metadata) as MemberVaultMetadataV1, vaultKey: opened.takeVaultKey() }
  } finally {
    opened.free()
  }
}

/** Transitional byte form of {@link openVaultProjectionHandle}. */
export async function openVaultProjection(
  vault: EncryptedVaultProjection,
  memberKey: KeyWrapperRecipient,
  memberId: string,
): Promise<OpenVaultProjectionResult> {
  const { metadata, vaultKey } = await openVaultProjectionHandle(vault, memberKey, memberId)
  return { metadata, vaultKey: exportAndFree(vaultKey) }
}

export async function openMemberVaultMetadata(
  vault: EncryptedVaultProjection,
  vaultKey: KeyInput,
): Promise<MemberVaultMetadataV1> {
  return JSON.parse(withKey('vault-key', vaultKey, (key) =>
    call((core) => core.openMemberVaultMetadata(toCoreJson(vault), key), coreError))) as MemberVaultMetadataV1
}

/** Seals under the Vault-key subkey of the descriptor, with its VK-version binding if present. */
export async function sealVaultDerivedEnvelope<TBinding>(
  rootKey: KeyInput,
  envelopeDescriptor: VaultEnvelopeContract<TBinding>['descriptor'],
  plaintext: Uint8Array,
): Promise<VaultEnvelopeContract<TBinding>> {
  return JSON.parse(withKey('vault-key', rootKey, (key) =>
    call((core) => core.sealVaultDerivedEnvelope(key, toCoreJson(envelopeDescriptor), plaintext), coreError))) as VaultEnvelopeContract<TBinding>
}
