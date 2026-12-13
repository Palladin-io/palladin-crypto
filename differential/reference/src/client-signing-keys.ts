import { deriveHkdfSha256 } from './portable-sha256'
import { SIGNATURE_SUITE_PROTOCOL_VERSION, type SignatureSuiteId } from './signature-suite/registry'
import {
  deriveSigningPublicKey,
  signWithSuite,
  signingKeyFingerprint,
  verifyWithSuite,
  type PinnedSigningKey,
  type SigningKeyPublication,
} from './signature-suite/signature-suite'
import { wipe } from './sodium'
import { concatBytes, decodeUuid, encodeBase64Url, encodeU16, encodeU32, encodeUtf8 } from './vault-v2-bytes'
import { vaultSignatureInput, type CanonicalJson } from './vault-v2-signatures'

/** client-signing-keys v1: hybrid successors of the Vault (key kind 3) and approver (key kind 7) signing keys. */
export const VAULT_SIGNING_KEY_CONTINUITY_CONTEXT = 'PLDNV2SIG:VAULT-SIGNING-KEY-CONTINUITY:'
const APPROVER_SIGNING_KEY_INFO = encodeUtf8('PLDNSUB1KDF:APPROVER-HYBRID-SIGNING-KEY:')
const APPROVER_SIGNING_ROOT_BYTES = 32
const HYBRID_PRIVATE_KEY_BYTES = 64

function sizedAscii(value: string): Uint8Array {
  const bytes = encodeUtf8(value)
  return concatBytes(encodeU16(bytes.length), bytes)
}

/**
 * Statement a Vault's previous signing key signs to introduce its successor
 * (keyVersion + 1). Both suites are inside the signed bytes, so a proof is
 * unambiguous across Ed25519 and hybrid predecessors.
 */
export function vaultSigningKeyContinuityTranscript(
  scope: { organizationId: string; vaultId: string },
  previous: SigningKeyPublication,
  next: SigningKeyPublication,
): Uint8Array {
  return concatBytes(
    encodeUtf8(VAULT_SIGNING_KEY_CONTINUITY_CONTEXT), encodeU16(SIGNATURE_SUITE_PROTOCOL_VERSION),
    decodeUuid(scope.organizationId), decodeUuid(scope.vaultId),
    sizedAscii(previous.signatureSuiteId), encodeU32(previous.keyVersion), signingKeyFingerprint(previous),
    sizedAscii(next.signatureSuiteId), encodeU32(next.keyVersion), signingKeyFingerprint(next),
  )
}

/**
 * The 64-byte hybrid approver signing key (ML-DSA-65 seed || Ed25519 seed) of
 * a v3 key set, derived from the 32-byte root wrapped with key-wrapper purpose 10.
 * The caller wipes the result; the root is left untouched.
 */
export function deriveApproverHybridSigningKey(root: Uint8Array, organizationId: string, keyVersion: number): Uint8Array {
  if (root.length !== APPROVER_SIGNING_ROOT_BYTES) throw new RangeError('Approver signing root must be 32 bytes')
  const ikm = new Uint8Array(root)
  const info = concatBytes(APPROVER_SIGNING_KEY_INFO, decodeUuid(organizationId), encodeU32(keyVersion))
  try {
    return deriveHkdfSha256(ikm, new Uint8Array(), info, HYBRID_PRIVATE_KEY_BYTES)
  } finally {
    wipe(ikm)
    wipe(info)
  }
}

/**
 * Signs a vault-v2 style object (`domain || u16be(2) || RFC 8785`) with the
 * suite of the signer's authenticated publication. The private key must
 * reproduce that publication; a mismatch aborts before signing.
 */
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
