// Frozen copy of palladin-react-web-panel src/shared/crypto/vault-signing-key.ts (4e180766), the web
// implementation the core's vault_signing_key module replaces. Only imports are adapted.
import {
  deriveSigningPublicKey, generateSigningKeyPair, pinSigningKey, SIGNATURE_SUITE, signVaultObjectWithSuite,
  signWithSuite, signingKeyFingerprint, VAULT_SIGNING_KEY_CONTINUITY_CONTEXT,
  vaultSigningKeyContinuityTranscript, verifyVaultObjectWithSuite, type SignatureSuiteId,
  type SigningKeyPublication,
} from './index'
import { loadSodium } from './sodium-loader'

const wipe = (bytes: Uint8Array) => bytes.fill(0)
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

/** An opened Vault signing key in the seed form of the suite named by its authenticated publication. */
export interface VaultSigningKey {
  publication: SigningKeyPublication
  privateKey: Uint8Array
}

export class VaultSigningKeyMismatchError extends Error {
  constructor() {
    super('Vault signing key does not match its publication')
    this.name = 'VaultSigningKeyMismatchError'
  }
}

export function vaultSigningPublication(contract: Pick<VaultSigningPublicKeyContract, 'schemeId' | 'keyVersion' | 'encodedPublicKey'>): SigningKeyPublication {
  return {
    signatureSuiteId: contract.schemeId,
    keyKind: VAULT_SIGNING_KEY_KIND,
    keyVersion: contract.keyVersion,
    publicKey: contract.encodedPublicKey,
  }
}

export function isHybridVaultSigningKey(publication: Pick<SigningKeyPublication, 'signatureSuiteId'>): boolean {
  return publication.signatureSuiteId === HYBRID_SIGNATURE_SUITE
}

export function signingPublicationFingerprint(publication: SigningKeyPublication): string {
  const fingerprint = signingKeyFingerprint(publication)
  try {
    return encodeBase64Url(fingerprint)
  } finally {
    wipe(fingerprint)
  }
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
 * Binds an opened `manifestPrivateByVk` plaintext to the Vault's publication of
 * that key version. The suite comes from the publication, never from the
 * plaintext length (Ed25519 and hybrid keys are both 64 bytes). The frozen
 * Ed25519 form may be a 32-byte seed or libsodium's seed || publicKey.
 */
export async function openedVaultSigningKey(
  publication: SigningKeyPublication,
  plaintext: Uint8Array,
): Promise<VaultSigningKey> {
  if (publication.keyKind !== VAULT_SIGNING_KEY_KIND) throw new VaultSigningKeyMismatchError()
  let privateKey: Uint8Array
  if (publication.signatureSuiteId === ED25519_SIGNATURE_SUITE) {
    privateKey = await ed25519Seed(plaintext)
  } else if (isHybridVaultSigningKey(publication) && plaintext.length === 64) {
    privateKey = new Uint8Array(plaintext)
  } else {
    throw new VaultSigningKeyMismatchError()
  }
  let derived: Uint8Array | undefined
  try {
    derived = await deriveSigningPublicKey(publication.signatureSuiteId as SignatureSuiteId, privateKey)
    if (encodeBase64Url(derived) !== publication.publicKey) throw new VaultSigningKeyMismatchError()
  } catch {
    wipe(privateKey)
    throw new VaultSigningKeyMismatchError()
  } finally {
    if (derived) wipe(derived)
  }
  return { publication, privateKey }
}

async function ed25519Seed(plaintext: Uint8Array): Promise<Uint8Array> {
  if (plaintext.length !== 32 && plaintext.length !== 64) throw new VaultSigningKeyMismatchError()
  const seed = new Uint8Array(plaintext.subarray(0, 32))
  if (plaintext.length === 64) {
    const sodium = await loadSodium()
    const pair = sodium.crypto_sign_seed_keypair(seed)
    const canonical = sodium.memcmp(pair.privateKey, plaintext)
    pair.privateKey.fill(0)
    if (!canonical) {
      wipe(seed)
      throw new VaultSigningKeyMismatchError()
    }
  }
  return seed
}

export function wipeVaultSigningKey(key: VaultSigningKey | undefined): void {
  if (key) wipe(key.privateKey)
}

/** Signs a vault-v2 object (`domain || u16be(2) || RFC 8785`) in the suite of the key's publication. */
export async function signVaultObjectWithKey(
  key: VaultSigningKey,
  domainPrefix: string,
  unsignedObject: CanonicalJson,
): Promise<string> {
  return signVaultObjectWithSuite(key.publication, key.privateKey, domainPrefix, unsignedObject)
}

/** A fresh hybrid key pair; its Ed25519 component is independent of every earlier key. */
export async function generateHybridVaultSigningKey(keyVersion: number): Promise<VaultSigningKey> {
  const pair = await generateSigningKeyPair(HYBRID_SIGNATURE_SUITE)
  const publication: SigningKeyPublication = {
    signatureSuiteId: HYBRID_SIGNATURE_SUITE,
    keyKind: VAULT_SIGNING_KEY_KIND,
    keyVersion,
    publicKey: encodeBase64Url(pair.publicKey),
  }
  wipe(pair.publicKey)
  return { publication, privateKey: pair.privateKey }
}

/** Continuity proof by the current key (in its own suite) that introduces `next` as keyVersion + 1. */
export async function signVaultSigningKeyContinuity(
  scope: { organizationId: string; vaultId: string },
  previous: VaultSigningKey,
  next: SigningKeyPublication,
): Promise<string> {
  if (next.keyVersion !== previous.publication.keyVersion + 1 || !isHybridVaultSigningKey(next)) {
    throw new VaultSigningKeyMismatchError()
  }
  const transcript = vaultSigningKeyContinuityTranscript(scope, previous.publication, next)
  try {
    return await signWithSuite(
      previous.publication.signatureSuiteId, previous.privateKey, VAULT_SIGNING_KEY_CONTINUITY_CONTEXT, transcript)
  } finally {
    wipe(transcript)
  }
}

/**
 * ProducerSignature check against the Vault's authenticated publication. A
 * frozen object (no `signatureSuiteId`) is accepted only while that publication
 * is Ed25519; a successor object must name the publication's suite.
 */
export async function verifyProducerSignature(
  publication: SigningKeyPublication,
  domainPrefix: string,
  object: { signatureSuiteId?: string; vaultSigningKeyVersion: number; vaultSigningKeyFingerprint: string; producerSignature: string },
  frozenTranscriptObject: (unsigned: CanonicalJson) => CanonicalJson = (unsigned) => unsigned,
): Promise<void> {
  const { producerSignature, ...fields } = object
  const unsigned = fields as unknown as CanonicalJson
  const frozen = object.signatureSuiteId === undefined
  if (frozen && publication.signatureSuiteId !== ED25519_SIGNATURE_SUITE) throw new VaultSigningKeyMismatchError()
  if (!frozen && object.signatureSuiteId === ED25519_SIGNATURE_SUITE) throw new VaultSigningKeyMismatchError()
  const pinned = pinSigningKey(publication)
  if (object.vaultSigningKeyVersion !== publication.keyVersion
    || object.vaultSigningKeyFingerprint !== pinned.fingerprint) {
    throw new VaultSigningKeyMismatchError()
  }
  await verifyVaultObjectWithSuite({
    pinned,
    publication,
    signatureSuiteId: object.signatureSuiteId ?? ED25519_SIGNATURE_SUITE,
    domainPrefix,
    unsignedObject: frozen ? frozenTranscriptObject(unsigned) : unsigned,
    signature: producerSignature,
  })
}
