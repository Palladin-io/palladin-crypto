import { toCoreJson } from './core/json'
import { call } from './core/wasm'
import { exportAndFree, keyHandleError, withKey, type KeyInput, type SecretKeyHandle } from './key-handle'
import type { SignatureSuiteId } from './signature-suite/registry'
import { signatureSuiteError } from './signature-suite/suites/ed25519-mldsa65-v1'
import {
  deriveSigningPublicKey,
  signWithSuite,
  signingKeyFingerprint,
  verifyWithSuite,
  type PinnedSigningKey,
  type SigningKeyPublication,
} from './signature-suite/signature-suite'
import { wipe } from './sodium'
import { encodeBase64Url } from './vault-v2-bytes'
import { vaultSignatureInput, type CanonicalJson } from './vault-v2-signatures'

/** client-signing-keys v1: hybrid successors of the Vault (key kind 3) and approver (key kind 7) signing keys. */
export const VAULT_SIGNING_KEY_CONTINUITY_CONTEXT = 'PLDNV2SIG:VAULT-SIGNING-KEY-CONTINUITY:'

export function vaultSigningKeyContinuityTranscript(
  scope: { organizationId: string; vaultId: string },
  previous: SigningKeyPublication,
  next: SigningKeyPublication,
): Uint8Array {
  return call((core) => core.vaultSigningKeyContinuityTranscript(toCoreJson(scope), toCoreJson(previous), toCoreJson(next)),
    signatureSuiteError)
}

/** The hybrid approver signing key, derived in the core from the 32-byte approver signing secret. */
export function deriveApproverHybridSigningKeyHandle(root: KeyInput, organizationId: string, keyVersion: number): SecretKeyHandle {
  return withKey('signing-private-key', root, (key) =>
    call((core) => core.deriveApproverHybridSigningKey(key, toCoreJson(organizationId), toCoreJson(keyVersion)), keyHandleError))
}

/** Transitional byte form of {@link deriveApproverHybridSigningKeyHandle}. */
export function deriveApproverHybridSigningKey(root: KeyInput, organizationId: string, keyVersion: number): Uint8Array {
  return exportAndFree(deriveApproverHybridSigningKeyHandle(root, organizationId, keyVersion))
}

export async function signVaultObjectWithSuite(
  publication: SigningKeyPublication,
  privateKey: Uint8Array,
  domainPrefix: string,
  unsignedObject: CanonicalJson,
): Promise<string> {
  const derived = await deriveSigningPublicKey(publication.signatureSuiteId as SignatureSuiteId, privateKey)
  try {
    if (encodeBase64Url(derived) !== publication.publicKey) throw new Error('Signing key does not match its publication')
  } finally {
    wipe(derived)
  }
  return signWithSuite(publication.signatureSuiteId, privateKey, domainPrefix, vaultSignatureInput(domainPrefix, unsignedObject))
}

/** Verifies a vault-v2 style object against an independently pinned signing key. Throws `SignatureSuiteError`. */
export async function verifyVaultObjectWithSuite(input: {
  pinned: PinnedSigningKey
  publication: SigningKeyPublication
  signatureSuiteId: string
  domainPrefix: string
  unsignedObject: CanonicalJson
  signature: string
}): Promise<void> {
  await verifyWithSuite({
    pinned: input.pinned,
    publication: input.publication,
    envelope: { signatureSuiteId: input.signatureSuiteId, signature: input.signature },
    context: input.domainPrefix,
    message: vaultSignatureInput(input.domainPrefix, input.unsignedObject),
  })
}

/** Pins a publication by suite, kind, version and suite fingerprint. */
export function pinSigningKey(publication: SigningKeyPublication): PinnedSigningKey {
  return {
    signatureSuiteId: publication.signatureSuiteId,
    keyKind: publication.keyKind,
    keyVersion: publication.keyVersion,
    fingerprint: encodeBase64Url(signingKeyFingerprint(publication)),
  }
}
