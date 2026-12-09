import { toCoreJson } from './core/json'
import { call } from './core/wasm'
import { plaintextError } from './current-vault-plaintext'
import type { MemberVaultMetadataV1 } from './current-vault-plaintext'
import type { VaultEnvelopeContract } from './vault-envelope'
import type { KeyWrapperDescriptor, KeyWrapperRecipient } from './key-wrapper/key-wrapper'
import { VAULT_XCHACHA20_POLY1305_V1 } from './crypto-suite'
import { ENVELOPE_PURPOSE } from './envelope'
import { deriveVaultSubkey } from './hkdf'
import { wipe } from './sodium'
import { assertEnvelopeScope, sealVaultEnvelope } from './vault-envelope'
import { encodeMemberVaultMetadata } from './current-vault-plaintext'
import { keyWrapperError } from './key-wrapper/suites/xwing-v1'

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

const coreError = (kind: string, detail: string): Error | undefined => keyWrapperError(kind, detail) ?? plaintextError(kind, detail)

function recipientArguments(recipient: KeyWrapperRecipient): [string, Uint8Array | undefined, Uint8Array | undefined] {
  const isObject = typeof recipient === 'object' && recipient !== null && !Array.isArray(recipient)
  if (!isObject) return ['null', undefined, undefined]
  const bytes = (value: unknown) => (value instanceof Uint8Array ? value : undefined)
  return [toCoreJson({ keySuiteId: recipient.keySuiteId, keyKind: recipient.keyKind, keyVersion: recipient.keyVersion }),
    bytes(recipient.publicKey), bytes(recipient.privateKey)]
}

// The derived key stays in the provider-wiped TypeScript path; every operation runs in the core.
export async function sealMemberVaultMetadata(
  outer: Pick<EncryptedVaultProjection, 'id' | 'organizationId' | 'memberKeyGeneration'>,
  current: MemberVaultMetadataEnvelopeContract,
  metadata: MemberVaultMetadataV1,
  vaultKey: Uint8Array,
): Promise<MemberVaultMetadataEnvelopeContract> {
  assertEnvelopeScope(current.descriptor, {
    purpose: ENVELOPE_PURPOSE.memberVaultMetadata,
    organizationId: outer.organizationId,
    vaultId: outer.id,
  })
  if (current.descriptor.memberKeyGeneration !== outer.memberKeyGeneration) {
    throw new Error('Vault metadata generation does not match the outer Vault')
  }
  const revision = BigInt(current.descriptor.resourceRevision) + 1n
  const descriptor = {
    protocolVersion: 2,
    cryptoSuiteId: VAULT_XCHACHA20_POLY1305_V1,
    purpose: ENVELOPE_PURPOSE.memberVaultMetadata,
    scope: { organizationId: outer.organizationId, vaultId: outer.id },
    resourceRevision: revision.toString(),
    keyVersion: current.descriptor.keyVersion,
    memberKeyGeneration: outer.memberKeyGeneration,
    binding: {},
  } satisfies MemberVaultMetadataEnvelopeContract['descriptor']
  const key = await deriveVaultSubkey(vaultKey, {
    protocolVersion: 2, cryptoSuiteId: VAULT_XCHACHA20_POLY1305_V1,
    purpose: descriptor.purpose, organizationId: outer.organizationId, vaultId: outer.id,
    keyVersion: descriptor.keyVersion, memberKeyGeneration: outer.memberKeyGeneration,
  })
  try {
    const plaintext = encodeMemberVaultMetadata(metadata)
    try { return await sealVaultEnvelope(descriptor, plaintext, key) }
    finally { wipe(plaintext) }
  } finally { wipe(key) }
}

export interface OpenVaultProjectionResult {
  metadata: MemberVaultMetadataV1
  vaultKey: Uint8Array
}

export async function openMemberVaultKey(
  envelope: MemberVaultKeyEnvelopeContract,
  memberKey: KeyWrapperRecipient,
): Promise<Uint8Array> {
  return call((core) => core.openMemberVaultKey(toCoreJson(envelope), ...recipientArguments(memberKey)), coreError)
}

export async function openVaultDerivedEnvelope<TBinding extends { wrappingVaultKeyVersion: number }>(
  envelope: VaultEnvelopeContract<TBinding>,
  vaultKey: Uint8Array,
): Promise<Uint8Array> {
  return call((core) => core.openVaultDerivedEnvelope(toCoreJson(envelope), vaultKey), coreError)
}

export async function openVaultProjection(
  vault: EncryptedVaultProjection,
  memberKey: KeyWrapperRecipient,
  memberId: string,
): Promise<OpenVaultProjectionResult> {
  const opened = call((core) => core.openVaultProjection(toCoreJson(vault), ...recipientArguments(memberKey), toCoreJson(memberId)), coreError)
  try {
    return {
      vaultKey: opened.slice(0, 32),
      metadata: JSON.parse(new TextDecoder().decode(opened.subarray(32))) as MemberVaultMetadataV1,
    }
  } finally {
    opened.fill(0)
  }
}

export async function openMemberVaultMetadata(
  vault: EncryptedVaultProjection,
  vaultKey: Uint8Array,
): Promise<MemberVaultMetadataV1> {
  return JSON.parse(call((core) => core.openMemberVaultMetadata(toCoreJson(vault), vaultKey), coreError)) as MemberVaultMetadataV1
}
