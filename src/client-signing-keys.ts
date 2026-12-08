import { toCoreJson } from './core/json'
import { call } from './core/wasm'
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

export function deriveApproverHybridSigningKey(root: Uint8Array, organizationId: string, keyVersion: number): Uint8Array {
  return call((core) => core.deriveApproverHybridSigningKey(root, toCoreJson(organizationId), toCoreJson(keyVersion)))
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
