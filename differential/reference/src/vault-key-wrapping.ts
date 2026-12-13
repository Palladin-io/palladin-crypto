// Frozen copy of palladin-react-web-panel src/shared/crypto/key-wrapper.ts (4e180766), the web
// implementation the core's vault_key_wrapping module replaces. Only imports are adapted.
import {
  computeRecipientFingerprint, deriveRecipientPublicKey, KEY_WRAPPER_PROTOCOL_VERSION, KEY_WRAPPER_PURPOSE,
  KEY_WRAPPER_SUITE, KeyWrapperError, openKey, RECIPIENT_KEY_KIND, sealingSuiteForRecipientKey, sealKey,
  type KeyWrapperDescriptor, fromBase64, toBase64Url, type SigningKeyPublication,
} from './index'

const wipe = (bytes: Uint8Array) => bytes.fill(0)
import type { CanonicalJson } from './vault-v2-signatures'
import {
  isHybridVaultSigningKey,
  signingPublicationFingerprint,
  signVaultObjectWithKey,
  VaultSigningKeyMismatchError,
  verifyProducerSignature,
  type VaultSigningKey,
} from './vault-signing-key'

export { KEY_WRAPPER_PURPOSE, KEY_WRAPPER_SUITE, KeyWrapperError, RECIPIENT_KEY_KIND }

export const AGENT_WRAPPED_VAULT_KEY_SIGNATURE_DOMAIN = 'PLDNV2SIG:AGENT-WRAPPED-VAULT-KEY:'

export type KeyWrapperDescriptorContract = KeyWrapperDescriptor

export interface WrappedKeyContract {
  descriptor: KeyWrapperDescriptorContract
  encodedSealedKeyPackage: string
}

export interface MemberVaultKeyEnvelopeContract {
  wrappedVaultKey: WrappedKeyContract
}

export interface AgentWrappedVaultKeyContract {
  wrappedVaultKey: WrappedKeyContract
  vaultSigningKeyVersion: number
  vaultSigningKeyFingerprint: string
  producerSignature: string
  /** Successor format only; absent selects the frozen Ed25519 format. */
  signatureSuiteId?: string
}

/**
 * A recipient key exactly as its authenticated publication states it (key
 * directory, Agent record or signed manifest). The suite is the publication's,
 * never a value read from an envelope.
 */
export interface RecipientPublicKey {
  keySuiteId: string
  keyKind: number
  keyVersion: number
  publicKey: Uint8Array
}

/** This client's own decryption key; the suite comes from the authenticated account. */
export interface RecipientPrivateKey {
  keySuiteId: string
  privateKey: Uint8Array
}

export type WrapBinding = Pick<KeyWrapperDescriptor,
  'purpose' | 'scope' | 'resourceRevision' | 'wrappedKeyVersion' | 'memberKeyGeneration' | 'parentDescriptorHash'>

export function isKeyMigrationPending(error: unknown): boolean {
  return error instanceof KeyWrapperError && error.code === 'key-migration-pending'
}

export function recipientFingerprint(recipient: Omit<RecipientPublicKey, 'keyVersion'>): string {
  const fingerprint = computeRecipientFingerprint(recipient.keySuiteId, recipient.keyKind, recipient.publicKey)
  try {
    return toBase64Url(fingerprint)
  } finally {
    wipe(fingerprint)
  }
}

/** Seals a 32-byte key with the suite of the recipient's publication; inactive suites fail with `key-migration-pending`. */
export async function wrapKeyForRecipient(
  key: Uint8Array,
  recipient: RecipientPublicKey,
  binding: WrapBinding,
): Promise<WrappedKeyContract> {
  const wrapperSuiteId = sealingSuiteForRecipientKey(recipient.keySuiteId)
  // key-wrapper v1 descriptor.absentFields: an absent field is omitted; an explicit null is malformed.
  const descriptor: KeyWrapperDescriptorContract = {
    protocolVersion: KEY_WRAPPER_PROTOCOL_VERSION,
    wrapperSuiteId,
    purpose: binding.purpose,
    scope: Object.fromEntries(Object.entries(binding.scope).filter(([, id]) => id != null)) as KeyWrapperDescriptor['scope'],
    resourceRevision: binding.resourceRevision,
    wrappedKeyVersion: binding.wrappedKeyVersion,
    ...(binding.memberKeyGeneration != null && { memberKeyGeneration: binding.memberKeyGeneration }),
    recipientKeyKind: recipient.keyKind,
    recipientKeyVersion: recipient.keyVersion,
    recipientFingerprint: recipientFingerprint(recipient),
    ...(binding.parentDescriptorHash != null && { parentDescriptorHash: binding.parentDescriptorHash }),
  }
  return { descriptor, encodedSealedKeyPackage: await sealKey(descriptor, key, recipient) }
}

/**
 * Opens a package addressed to this client's own key. The fingerprint check
 * binds the package to the public key recomputed from `own.privateKey`.
 */
export async function unwrapKeyForRecipient(
  wrapped: WrappedKeyContract,
  own: RecipientPrivateKey,
  keyKind: number,
): Promise<Uint8Array> {
  const publicKey = await deriveRecipientPublicKey(own.keySuiteId, own.privateKey)
  try {
    return await openKey(wrapped.descriptor, wrapped.encodedSealedKeyPackage, {
      keySuiteId: own.keySuiteId,
      keyKind,
      keyVersion: wrapped.descriptor.recipientKeyVersion,
      publicKey,
      privateKey: own.privateKey,
    })
  } finally {
    wipe(publicKey)
  }
}

export async function derivePublicKeyFor(own: RecipientPrivateKey): Promise<Uint8Array> {
  return deriveRecipientPublicKey(own.keySuiteId, own.privateKey)
}

export async function buildAgentWrappedVaultKey(input: {
  vaultKey: Uint8Array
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
  const publicKey = fromBase64(input.agentPublicKey)
  try {
    const wrappedVaultKey = await wrapKeyForRecipient(input.vaultKey, {
      keySuiteId: input.agentKeySuiteId,
      keyKind: RECIPIENT_KEY_KIND.agentEncryption,
      keyVersion: input.recipientAgentKeyVersion,
      publicKey,
    }, {
      purpose: KEY_WRAPPER_PURPOSE.agentVaultKey,
      scope: {
        organizationId: input.organizationId,
        vaultId: input.vaultId,
        grantOrRequestId: input.grantId,
        agentId: input.agentId,
      },
      resourceRevision: String(input.agentAccessEpoch),
      wrappedKeyVersion: input.vaultKeyVersion,
    })
    return await signAgentWrappedVaultKey(wrappedVaultKey, input.vaultSigning)
  } finally {
    wipe(publicKey)
  }
}

/**
 * Successor ProducerSignature (client-signing-keys v1): the object names the
 * signature suite of the Vault's hybrid signing key. The frozen Ed25519 format
 * is never produced; a Vault still on Ed25519 is migrated first.
 */
export async function signAgentWrappedVaultKey(
  wrappedVaultKey: WrappedKeyContract,
  vaultSigning: VaultSigningKey,
): Promise<AgentWrappedVaultKeyContract> {
  if (!isHybridVaultSigningKey(vaultSigning.publication)) throw new VaultSigningKeyMismatchError()
  const unsigned = {
    signatureSuiteId: vaultSigning.publication.signatureSuiteId,
    vaultSigningKeyFingerprint: signingPublicationFingerprint(vaultSigning.publication),
    vaultSigningKeyVersion: vaultSigning.publication.keyVersion,
    wrappedVaultKey,
  }
  const producerSignature = await signVaultObjectWithKey(
    vaultSigning, AGENT_WRAPPED_VAULT_KEY_SIGNATURE_DOMAIN, unsigned as unknown as CanonicalJson)
  return { ...unsigned, producerSignature }
}

const FROZEN_NULL_DESCRIPTOR_FIELDS = ['memberKeyGeneration', 'parentDescriptorHash'] as const
const FROZEN_NULL_SCOPE_FIELDS = ['agentId', 'entryId', 'grantOrRequestId', 'memberId'] as const

/**
 * client-signing-keys v1 `frozenCanonicalization`: the frozen Ed25519 transcript
 * writes absent wrapper fields as JSON null, as every producer did before v1.
 */
function frozenAgentWrappedVaultKeyTranscript(unsigned: CanonicalJson): CanonicalJson {
  const object = unsigned as unknown as Omit<AgentWrappedVaultKeyContract, 'producerSignature'>
  const descriptor = object.wrappedVaultKey.descriptor as unknown as Record<string, unknown>
  const scope = descriptor.scope as Record<string, unknown>
  return {
    ...object,
    wrappedVaultKey: {
      ...object.wrappedVaultKey,
      descriptor: {
        ...descriptor,
        ...Object.fromEntries(FROZEN_NULL_DESCRIPTOR_FIELDS.map((field) => [field, descriptor[field] ?? null])),
        scope: { ...scope, ...Object.fromEntries(FROZEN_NULL_SCOPE_FIELDS.map((field) => [field, scope[field] ?? null])) },
      },
    },
  } as unknown as CanonicalJson
}

/** Verifies an AgentWrappedVaultKey against the Vault's authenticated signing key publication. */
export async function verifyAgentWrappedVaultKey(
  publication: SigningKeyPublication,
  wrapper: AgentWrappedVaultKeyContract,
): Promise<void> {
  await verifyProducerSignature(publication, AGENT_WRAPPED_VAULT_KEY_SIGNATURE_DOMAIN, wrapper,
    frozenAgentWrappedVaultKeyTranscript)
}
