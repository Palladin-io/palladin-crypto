import { toCoreJson } from './core/json'
import { call } from './core/wasm'
import { keyHandleError, withKey, type KeyInput, type SecretKeyHandle } from './key-handle'
import type { VaultEnvelopeContract } from './vault-envelope'
import type { KeyWrapperDescriptor } from './key-wrapper/key-wrapper'
import { keyWrapperError } from './key-wrapper/suites/xwing-v1'
import type { SigningKeyPublication } from './signature-suite/signature-suite'
import { signatureSuiteError } from './signature-suite/suites/ed25519-mldsa65-v1'

const coreError = (kind: string, detail: string): Error | undefined => signatureSuiteError(kind, detail) ?? keyWrapperError(kind, detail)


export type VaultPrivateKeyEnvelopeContract = VaultEnvelopeContract<{ wrappingVaultKeyVersion: number }>

export interface EncryptedReasonContract extends VaultEnvelopeContract<{
  wrapperSuiteId: string
  recipientKeyVersion: number
  recipientKeyFingerprint: string
  requestedMethods: number
}> {
  wrappedReasonDek: {
    descriptor: KeyWrapperDescriptor
    encodedSealedKeyPackage: string
  }
  agentSignature: string
  /** Hybrid format (agent-structure-signatures v1): the Agent signing key that signed the reason. */
  signatureSuiteId?: string
  agentSigningKeyVersion?: number
}

export interface ExpectedReasonCoordinates {
  organizationId: string
  vaultId: string
  entryId?: string
  grantId: string
  agentId: string
  /** Suite of the Vault Agent message key from the verified VaultManifest. */
  vaultAgentMessageKeySuiteId: string
}

/**
 * The authoring Agent's signing keys from the authenticated grant response, never from the reason.
 * `publicKey`/`keyVersion`/`keyFingerprint` are its Ed25519 key (keyVersion 1); `current` is its
 * current key publication. A hybrid reason verifies only with `current`. A frozen Ed25519 reason is
 * rejected once `current` is not Ed25519 (no downgrade), unless `acceptFrozenAfterRotation` is set
 * for read-only display of a reason accepted before the rotation; approval never sets it.
 */
export interface AgentSigningIdentity {
  publicKey: string
  keyVersion: number
  keyFingerprint: string
  current?: SigningKeyPublication
  acceptFrozenAfterRotation?: boolean
}

/** The signing key a hybrid reason names inside its signed bytes. */
export interface ReasonSigningKey {
  signatureSuiteId: string
  agentSigningKeyVersion: number
}

export async function verifyEncryptedReasonSignature(
  descriptorBytes: Uint8Array,
  encodedSuitePayload: string,
  wrapperSuiteId: string,
  encodedSealedKeyPackage: string,
  signatureValue: string,
  agentSigning: AgentSigningIdentity,
  signingKey?: ReasonSigningKey,
): Promise<void> {
  call((core) => core.verifyEncryptedReasonSignature(
    descriptorBytes, encodedSuitePayload, wrapperSuiteId, encodedSealedKeyPackage,
    toCoreJson(signatureValue), toCoreJson(agentSigning), signingKey === undefined ? undefined : toCoreJson(signingKey),
  ), coreError)
}

export function encryptedReasonTranscript(
  descriptorBytes: Uint8Array,
  encodedPayload: Uint8Array,
  wrapperSuiteId: string,
  encodedWrapper: Uint8Array,
  signingKey?: ReasonSigningKey,
): Uint8Array {
  return call((core) => core.encryptedReasonTranscript(
    descriptorBytes, encodedPayload, wrapperSuiteId, encodedWrapper,
    signingKey?.signatureSuiteId, signingKey?.agentSigningKeyVersion,
  ))
}

export async function openEncryptedReason(
  envelope: EncryptedReasonContract,
  privateKeys: VaultPrivateKeyEnvelopeContract[],
  vaultKey: KeyInput,
  agentSigning: AgentSigningIdentity,
  expected: ExpectedReasonCoordinates,
): Promise<string> {
  return withKey('vault-key', vaultKey, (key) => call((core) => core.openEncryptedReason(
    toCoreJson(envelope), toCoreJson(privateKeys), key, toCoreJson(agentSigning), toCoreJson(expected),
  ), (kind, detail) => coreError(kind, detail) ?? keyHandleError(kind, detail)))
}

/**
 * The Vault Agent Message private key under the Vault key, as a handle that can open only a
 * ReasonDEK (`openKeyHandle(…, 'reason-key')`). `expected` comes from authenticated state: the
 * reason wrapper's `recipientKeyVersion` and the Vault's organization and ID.
 */
export function openVaultAgentMessagePrivateKeyHandle(
  privateEnvelope: VaultPrivateKeyEnvelopeContract,
  vaultKey: KeyInput,
  expected: { organizationId: string; vaultId: string; keyVersion: number },
): SecretKeyHandle {
  return withKey('vault-key', vaultKey, (key) => call((core) => core.openVaultAgentMessagePrivateKey(
    toCoreJson(privateEnvelope), key, toCoreJson(expected),
  ), (kind, detail) => coreError(kind, detail) ?? keyHandleError(kind, detail)))
}
