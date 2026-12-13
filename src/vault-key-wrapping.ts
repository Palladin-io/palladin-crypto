import { toCoreJson } from './core/json'
import { call } from './core/wasm'
import { keyHandleError, withKey, type SecretKeyHandle } from './key-handle'
import type { KeyWrapperDescriptor, WrappedKeyKind } from './key-wrapper/key-wrapper'
import { keyWrapperError } from './key-wrapper/registry'
import type { SigningKeyPublication } from './signature-suite/signature-suite'
import { signatureSuiteError } from './signature-suite/suites/ed25519-mldsa65-v1'
import { VaultSigningKeyMismatchError, type VaultSigningKey } from './vault-signing-key'

export const AGENT_WRAPPED_VAULT_KEY_SIGNATURE_DOMAIN = 'PLDNV2SIG:AGENT-WRAPPED-VAULT-KEY:'

export interface WrappedKeyContract {
  descriptor: KeyWrapperDescriptor
  encodedSealedKeyPackage: string
}

export interface AgentWrappedVaultKeyContract {
  wrappedVaultKey: WrappedKeyContract
  vaultSigningKeyVersion: number
  vaultSigningKeyFingerprint: string
  producerSignature: string
  /** Successor format only; absent selects the frozen Ed25519 format. */
  signatureSuiteId?: string
}

/** A recipient key exactly as its authenticated publication states it, never read from an envelope. */
export interface RecipientPublicKey {
  keySuiteId: string
  keyKind: number
  keyVersion: number
  publicKey: Uint8Array
}

/** This client's own decryption key; the suite comes from the authenticated account. */
export interface RecipientPrivateKey {
  keySuiteId: string
  privateKey: SecretKeyHandle
}

export type WrapBinding = Pick<KeyWrapperDescriptor,
  'purpose' | 'scope' | 'resourceRevision' | 'wrappedKeyVersion' | 'memberKeyGeneration' | 'parentDescriptorHash'>

/**
 * What the caller's authenticated state says the wrapper must bind, never read from the wrapper:
 * the purpose, the exact scope, the recipient key version and the resource revision; the optional
 * fields are compared when given. A difference fails with `recipient-mismatch` before opening.
 */
export type ExpectedUnwrapBinding = Pick<KeyWrapperDescriptor, 'purpose' | 'scope' | 'recipientKeyVersion' | 'resourceRevision'>
  & Partial<Pick<KeyWrapperDescriptor, 'wrappedKeyVersion' | 'memberKeyGeneration' | 'parentDescriptorHash'>>

export class AgentSigningKeyUnavailableError extends Error {
  constructor() {
    super('Agent signing key publication is unavailable')
    this.name = 'AgentSigningKeyUnavailableError'
  }
}

export class DiscoveryResignRefusedError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'DiscoveryResignRefusedError'
  }
}

export const vaultKeyWrappingError = (kind: string, detail: string): Error | undefined => {
  if (kind === 'VaultSigningKeyMismatchError') return new VaultSigningKeyMismatchError()
  if (kind === 'AgentSigningKeyUnavailableError') return new AgentSigningKeyUnavailableError()
  if (kind === 'DiscoveryResignRefusedError') return new DiscoveryResignRefusedError(detail)
  return keyWrapperError(kind, detail) ?? signatureSuiteError(kind, detail) ?? keyHandleError(kind, detail)
}

const publicationOf = (recipient: Omit<RecipientPublicKey, 'publicKey'>) =>
  toCoreJson({ keySuiteId: recipient.keySuiteId, keyKind: recipient.keyKind, keyVersion: recipient.keyVersion })

export function recipientFingerprint(recipient: Omit<RecipientPublicKey, 'keyVersion'>): string {
  return call((core) => core.recipientFingerprint(toCoreJson({ keySuiteId: recipient.keySuiteId, keyKind: recipient.keyKind }), recipient.publicKey), vaultKeyWrappingError)
}

/** Seals a 32-byte key with the suite of the recipient's publication; inactive suites fail with `key-migration-pending`. */
export async function wrapKeyForRecipient(key: SecretKeyHandle, recipient: RecipientPublicKey, binding: WrapBinding): Promise<WrappedKeyContract> {
  return JSON.parse(withKey(key, (handle) => call((core) => core.wrapKeyForRecipient(
    handle, publicationOf(recipient), recipient.publicKey, toCoreJson(binding),
  ), vaultKeyWrappingError))) as WrappedKeyContract
}

/** Opens a package addressed to this client's own key into a handle of `kind`, bound to `expected`. */
export async function unwrapKeyForRecipientHandle(
  wrapped: WrappedKeyContract,
  own: RecipientPrivateKey,
  keyKind: number,
  kind: WrappedKeyKind,
  expected: ExpectedUnwrapBinding,
): Promise<SecretKeyHandle> {
  return withKey(own.privateKey, (handle) => call((core) => core.unwrapKeyForRecipient(
    toCoreJson(wrapped), own.keySuiteId, handle, toCoreJson(keyKind), kind, toCoreJson(expected),
  ), vaultKeyWrappingError))
}

export async function buildAgentWrappedVaultKey(input: {
  vaultKey: SecretKeyHandle
  organizationId: string
  vaultId: string
  grantId: string
  agentId: string
  agentAccessEpoch: number
  vaultKeyVersion: number
  recipientAgentKeyVersion: number
  agentPublicKey: string
  agentKeySuiteId: string
  vaultSigning: VaultSigningKey
}): Promise<AgentWrappedVaultKeyContract> {
  const { vaultKey, vaultSigning, ...fields } = input
  return JSON.parse(withKey(vaultKey, (vault) => withKey(vaultSigning.privateKey, (signing) =>
    call((core) => core.buildAgentWrappedVaultKey(toCoreJson(fields), vault, toCoreJson(vaultSigning.publication), signing), vaultKeyWrappingError)))) as AgentWrappedVaultKeyContract
}

/** Successor ProducerSignature; the frozen Ed25519 format is never produced. */
export async function signAgentWrappedVaultKey(wrappedVaultKey: WrappedKeyContract, vaultSigning: VaultSigningKey): Promise<AgentWrappedVaultKeyContract> {
  return JSON.parse(withKey(vaultSigning.privateKey, (signing) => call((core) => core.signAgentWrappedVaultKey(
    toCoreJson(wrappedVaultKey), toCoreJson(vaultSigning.publication), signing,
  ), vaultKeyWrappingError))) as AgentWrappedVaultKeyContract
}

/** Verifies an AgentWrappedVaultKey against the Vault's authenticated signing key publication. */
export async function verifyAgentWrappedVaultKey(publication: SigningKeyPublication, wrapper: AgentWrappedVaultKeyContract): Promise<void> {
  call((core) => core.verifyAgentWrappedVaultKey(toCoreJson(publication), toCoreJson(wrapper)), vaultKeyWrappingError)
}
