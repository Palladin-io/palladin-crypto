import { toCoreJson } from './core/json'
import { call } from './core/wasm'
import { keyHandleError, SecretKeyHandle, withKey, type KeyInput } from './key-handle'
import { SIGNATURE_SUITE } from './signature-suite/registry'
import { generateSigningKeyPairHandle, signingKeyFingerprint, type SigningKeyPublication } from './signature-suite/signature-suite'
import { signatureSuiteError } from './signature-suite/suites/ed25519-mldsa65-v1'
import { encodeBase64Url } from './vault-v2-bytes'
import type { CanonicalJson } from './vault-v2-signatures'

export const VAULT_SIGNING_KEY_KIND = 3
export const AGENT_SIGNING_KEY_KIND = 2
export const HYBRID_SIGNATURE_SUITE = SIGNATURE_SUITE.ed25519MlDsa65
export const ED25519_SIGNATURE_SUITE = SIGNATURE_SUITE.ed25519

/** `VaultPublicKeyContract` with keyKind `manifestSigning`: `schemeId` carries the signature suite. */
export interface VaultSigningPublicKeyContract {
  protocolVersion: number
  schemeId: string
  keyKind: 'manifestSigning'
  keyVersion: number
  encodedPublicKey: string
  fingerprint: string
}

/** A Vault signing key with the authenticated publication it belongs to; the key stays in the core. */
export interface VaultSigningKey {
  publication: SigningKeyPublication
  privateKey: KeyInput
}

export class VaultSigningKeyMismatchError extends Error {
  constructor() {
    super('Vault signing key does not match its publication')
    this.name = 'VaultSigningKeyMismatchError'
  }
}

const signingKeyError = (kind: string, detail: string): Error | undefined =>
  kind === 'VaultSigningKeyMismatchError' ? new VaultSigningKeyMismatchError() : signatureSuiteError(kind, detail) ?? keyHandleError(kind, detail)

export function vaultSigningPublication(contract: Pick<VaultSigningPublicKeyContract, 'schemeId' | 'keyVersion' | 'encodedPublicKey'>): SigningKeyPublication {
  return { signatureSuiteId: contract.schemeId, keyKind: VAULT_SIGNING_KEY_KIND, keyVersion: contract.keyVersion, publicKey: contract.encodedPublicKey }
}

export function isHybridVaultSigningKey(publication: Pick<SigningKeyPublication, 'signatureSuiteId'>): boolean {
  return publication.signatureSuiteId === HYBRID_SIGNATURE_SUITE
}

export function signingPublicationFingerprint(publication: SigningKeyPublication): string {
  return encodeBase64Url(signingKeyFingerprint(publication))
}

export function vaultSigningPublicKeyContract(publication: SigningKeyPublication): VaultSigningPublicKeyContract {
  return {
    protocolVersion: 2,
    schemeId: publication.signatureSuiteId,
    keyKind: 'manifestSigning',
    keyVersion: publication.keyVersion,
    encodedPublicKey: publication.publicKey,
    fingerprint: signingPublicationFingerprint(publication),
  }
}

/**
 * Binds an opened `manifestPrivateByVk` plaintext to the Vault's publication of that key version.
 * The suite comes from the publication, never from the plaintext length.
 */
export async function openedVaultSigningKey(publication: SigningKeyPublication, plaintext: Uint8Array): Promise<VaultSigningKey & { privateKey: SecretKeyHandle }> {
  const privateKey = call((core) => core.openedVaultSigningKey(toCoreJson(publication), plaintext), signingKeyError)
  return { publication, privateKey }
}

/** Frees the key's handle (zeroing it) or wipes transitional bytes. */
export function wipeVaultSigningKey(key: VaultSigningKey | undefined): void {
  if (key?.privateKey instanceof SecretKeyHandle) key.privateKey.free()
  else if (key?.privateKey instanceof Uint8Array) key.privateKey.fill(0)
}

/** Signs a vault-v2 object (`domain || u16be(2) || RFC 8785`) in the suite of the key's publication. */
export async function signVaultObjectWithKey(key: VaultSigningKey, domainPrefix: string, unsignedObject: CanonicalJson): Promise<string> {
  return withKey('signing-private-key', key.privateKey, (handle) => call((core) => core.signVaultObjectWithKey(
    toCoreJson(key.publication), handle, toCoreJson(domainPrefix), toCoreJson(unsignedObject),
  ), signingKeyError))
}

/** A fresh hybrid key pair; its Ed25519 component is independent of every earlier key. */
export async function generateHybridVaultSigningKey(keyVersion: number): Promise<VaultSigningKey & { privateKey: SecretKeyHandle }> {
  const pair = await generateSigningKeyPairHandle(HYBRID_SIGNATURE_SUITE)
  const publication: SigningKeyPublication = {
    signatureSuiteId: HYBRID_SIGNATURE_SUITE, keyKind: VAULT_SIGNING_KEY_KIND, keyVersion, publicKey: encodeBase64Url(pair.publicKey),
  }
  return { publication, privateKey: pair.privateKey }
}

/** Continuity proof by the current key (in its own suite) that introduces `next` as keyVersion + 1. */
export async function signVaultSigningKeyContinuity(
  scope: { organizationId: string; vaultId: string },
  previous: VaultSigningKey,
  next: SigningKeyPublication,
): Promise<string> {
  return withKey('signing-private-key', previous.privateKey, (handle) => call((core) => core.signVaultSigningKeyContinuity(
    toCoreJson(scope), toCoreJson(previous.publication), handle, toCoreJson(next),
  ), signingKeyError))
}

/**
 * ProducerSignature check against the Vault's authenticated publication. A frozen object (no
 * `signatureSuiteId`) is accepted only while that publication is Ed25519 and is verified over
 * `frozenTranscriptObject(unsigned)`; a successor object must name the publication's suite.
 */
export async function verifyProducerSignature(
  publication: SigningKeyPublication,
  domainPrefix: string,
  object: { signatureSuiteId?: string; vaultSigningKeyVersion: number; vaultSigningKeyFingerprint: string; producerSignature: string },
  frozenTranscriptObject: (unsigned: CanonicalJson) => CanonicalJson = (unsigned) => unsigned,
): Promise<void> {
  const { producerSignature, ...unsigned } = object
  void producerSignature
  const frozen = object.signatureSuiteId === undefined ? toCoreJson(frozenTranscriptObject(unsigned as unknown as CanonicalJson)) : undefined
  call((core) => core.verifyProducerSignature(toCoreJson(publication), toCoreJson(domainPrefix), toCoreJson(object), frozen), signingKeyError)
}

