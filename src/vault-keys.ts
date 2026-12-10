import { toCoreJson } from './core/json'
import { call, coreReady } from './core/wasm'
import { keyHandleError, withKey, type KeyInput, type SecretKeyHandle, type SecretKeyKind } from './key-handle'
import { KEY_WRAPPER_SUITE } from './key-wrapper/registry'
import { plaintextError } from './current-vault-plaintext'
import type { VaultEnvelopeContract } from './vault-envelope'
import type { SigningKeyPublication } from './signature-suite/signature-suite'
import type { VaultAadContext, VaultAadProfile } from './vault-v2-protocol'
import type { VaultCiphertextEnvelope, VaultEnvelopeExpectations } from './vault-v2-envelope'

const keyError = (kind: string, detail: string): Error | undefined => plaintextError(kind, detail) ?? keyHandleError(kind, detail)

/** Organization, Vault and key version from authenticated state, never from the envelope. */
export interface VaultKeyExpectation { organizationId: string; vaultId: string; keyVersion: number }

/** The Vault Discovery key or Vault Agent Message private key under the Vault key, as a handle. */
export function openVaultDerivedKey(
  envelope: VaultEnvelopeContract<{ wrappingVaultKeyVersion: number }>, vaultKey: KeyInput, expected: VaultKeyExpectation,
  kind: Extract<SecretKeyKind, 'vault-discovery-key' | 'vault-agent-message-private-key'>,
): SecretKeyHandle {
  return withKey('vault-key', vaultKey, (vault) =>
    call((core) => core.openVaultDerivedKey(toCoreJson(envelope), vault, toCoreJson(expected), kind), keyError))
}

/** The Vault signing key under the Vault key, bound to its authenticated publication. */
export function openVaultSigningKey(
  envelope: VaultEnvelopeContract<{ wrappingVaultKeyVersion: number }>, vaultKey: KeyInput, expected: VaultKeyExpectation,
  publication: SigningKeyPublication,
): SecretKeyHandle {
  return withKey('vault-key', vaultKey, (vault) =>
    call((core) => core.openVaultSigningKey(toCoreJson(envelope), vault, toCoreJson(expected), toCoreJson(publication)), keyError))
}

/** A fresh hybrid Vault signing key whose private key stays in the core (Vault creation, rotation). */
export async function generateVaultSigningKey(keyVersion: number): Promise<{ publication: SigningKeyPublication, privateKey: SecretKeyHandle }> {
  await coreReady()
  const generated = call((core) => core.generateVaultSigningKey(toCoreJson(keyVersion)), keyError)
  try {
    return { publication: JSON.parse(generated.publication) as SigningKeyPublication, privateKey: generated.takePrivateKey() }
  } finally {
    generated.free()
  }
}

/** Seals a key handle under the Vault key; its kind must be the one the descriptor's purpose names. */
export function sealVaultDerivedKey<TBinding>(
  vaultKey: KeyInput, descriptor: VaultEnvelopeContract<TBinding>['descriptor'], key: SecretKeyHandle,
): VaultEnvelopeContract<TBinding> {
  return JSON.parse(withKey('vault-key', vaultKey, (vault) =>
    call((core) => core.sealVaultDerivedKey(vault, toCoreJson(descriptor), key), keyError))) as VaultEnvelopeContract<TBinding>
}

/** The Entry DEK of an `entryDekByVk` envelope for the caller's Entry coordinates, as a handle. */
export function openEntryKey(
  entryKey: VaultEnvelopeContract<{ wrappingVaultKeyVersion: number }>, vaultKey: KeyInput,
  expected: { organizationId: string; vaultId: string; entryId: string },
): SecretKeyHandle {
  return withKey('vault-key', vaultKey, (vault) => call((core) => core.openEntryKey(toCoreJson(entryKey), vault, toCoreJson(expected)), keyError))
}

export function sealEntryKey(
  vaultKey: KeyInput, descriptor: VaultEnvelopeContract<{ wrappingVaultKeyVersion: number }>['descriptor'], entryKey: SecretKeyHandle,
): VaultEnvelopeContract<{ wrappingVaultKeyVersion: number }> {
  return JSON.parse(withKey('vault-key', vaultKey, (vault) =>
    call((core) => core.sealEntryKey(vault, toCoreJson(descriptor), entryKey), keyError))) as VaultEnvelopeContract<{ wrappingVaultKeyVersion: number }>
}

/** {@link decryptVaultEnvelope} of a key profile into a handle of `kind`. */
export function decryptVaultEnvelopeKey(
  profile: VaultAadProfile, envelope: VaultCiphertextEnvelope, key: KeyInput, expected: VaultEnvelopeExpectations, kind: SecretKeyKind,
): SecretKeyHandle {
  return withKey('vault-key', key, (wrapping) => call((core) => core.decryptVaultEnvelopeKey(
    profile, toCoreJson(envelope), wrapping, toCoreJson(expected.aadContext), toCoreJson(expected.minimumMemberKeyGeneration), kind,
  ), keyError))
}

/** {@link encryptVaultEnvelope} of a key handle for a key profile. */
export function encryptVaultEnvelopeKey(
  profile: VaultAadProfile, context: VaultAadContext, key: SecretKeyHandle, wrappingKey: KeyInput,
): { nonce: string; ciphertext: string } {
  const [nonce, ciphertext] = withKey('vault-key', wrappingKey, (wrapping) =>
    call((core) => core.encryptVaultEnvelopeKey(profile, toCoreJson(context), key, wrapping), keyError))
  return { nonce, ciphertext }
}

/** A new Vault Agent Message key pair whose private key stays in the core. */
export async function generateAgentMessageKeyPair(keySuiteId: string = KEY_WRAPPER_SUITE.active): Promise<{ keySuiteId: string, publicKey: Uint8Array, privateKey: SecretKeyHandle }> {
  await coreReady()
  const pair = call((core) => core.generateAgentMessageKeyPair(keySuiteId), keyError)
  try {
    return { keySuiteId, publicKey: pair.publicKey, privateKey: pair.takePrivateKey() }
  } finally {
    pair.free()
  }
}
