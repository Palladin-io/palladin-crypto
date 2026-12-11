/**
 * Test-only byte forms of key operations the package keeps inside the core. They run on the
 * `test-vectors` core build, which tests load in place of the published one.
 */
import { toCoreJson } from '../../core/json'
import { testVectorsCall as call } from '../test-core'
import { SecretKeyHandle, type SecretKeyKind } from '../../key-handle'
import { encodeBase64Url } from '../../vault-v2-bytes'
import { vaultSignatureInput } from '../../vault-v2-signatures'
import {
  KEY_WRAPPER_SUITE, keyWrapperError, type KeyWrapperSuiteId,
} from '../../key-wrapper/registry'
import {
  deriveRecipientPublicKey, generateRecipientKeyPairHandle, openKeyHandle,
  type KeyWrapperDescriptor, type KeyWrapperRecipient,
} from '../../key-wrapper/key-wrapper'
import {
  deriveSigningPublicKey, generateSigningKeyPairHandle, signWithSuite,
  type SigningKeyPublication,
} from '../../signature-suite/signature-suite'
import type { SignatureSuiteId } from '../../signature-suite/registry'
import { deriveApproverHybridSigningKeyHandle } from '../../client-signing-keys'
import { unwrapKeyForRecipientHandle, type ExpectedUnwrapBinding, type WrappedKeyContract } from '../../vault-key-wrapping'
import {
  openMemberVaultKeyHandle, openVaultProjectionHandle, type EncryptedVaultProjection,
  type MemberKeyAuthority, type MemberVaultKeyEnvelopeContract,
} from '../../vault-protocol'
import { openAccountPrivateKeyHandle } from '../../account-private-key'
import { QrSignInError } from '../../qr-sign-in'
import { VaultSigningKeyMismatchError } from '../../vault-signing-key'
import { signatureSuiteError } from '../../signature-suite/suites/ed25519-mldsa65-v1'
import type { MemberVaultMetadataV1 } from '../../current-vault-plaintext'
import type { CanonicalJson } from '../../vault-v2-signatures'
import type { EnvelopeAadExtension } from '../../envelope'
import type { EnvelopeDescriptorContract, VaultEnvelopeContract } from '../../vault-envelope'

export type KeyLike = Uint8Array | SecretKeyHandle

interface TestHandle {
  exportBytes(): Uint8Array
}

/** A handle for test key bytes. */
export function importKey(kind: SecretKeyKind | 'approver-message-private-key', bytes: Uint8Array): SecretKeyHandle {
  return call((vectors) => vectors.SecretKeyHandle.importBytes(kind, bytes)) as unknown as SecretKeyHandle
}

/** The bytes of a test handle. */
export function exportKey(handle: SecretKeyHandle): Uint8Array {
  return (handle as unknown as TestHandle).exportBytes()
}

export function exportAndFree(handle: SecretKeyHandle): Uint8Array {
  try {
    return exportKey(handle)
  } finally {
    handle.free()
  }
}

/** Runs `operation` with `key` as a handle; imported bytes are freed afterwards. */
export function withKeyLike<T>(kind: SecretKeyKind, key: KeyLike, operation: (handle: SecretKeyHandle) => T): T {
  if (key instanceof SecretKeyHandle) return operation(key)
  const handle = importKey(kind, key)
  try {
    return operation(handle)
  } finally {
    handle.free()
  }
}

export async function withKeyLikeAsync<T>(kind: SecretKeyKind, key: KeyLike, operation: (handle: SecretKeyHandle) => Promise<T>): Promise<T> {
  if (key instanceof SecretKeyHandle) return operation(key)
  const handle = importKey(kind, key)
  try {
    return await operation(handle)
  } finally {
    handle.free()
  }
}

export async function openVaultEnvelope<TBinding>(
  envelope: VaultEnvelopeContract<TBinding>,
  key: Uint8Array,
  extension?: EnvelopeAadExtension,
): Promise<Uint8Array> {
  return call((vectors) => vectors.openVaultEnvelope(toCoreJson(envelope), key, extension === undefined ? undefined : toCoreJson(extension)))
}

export async function sealVaultEnvelope<TBinding>(
  descriptor: EnvelopeDescriptorContract<TBinding>,
  plaintext: Uint8Array,
  key: Uint8Array,
  extension?: EnvelopeAadExtension,
): Promise<VaultEnvelopeContract<TBinding>> {
  const sealed = JSON.parse(call((vectors) => vectors.sealVaultEnvelope(
    toCoreJson(descriptor), plaintext, key, extension === undefined ? undefined : toCoreJson(extension),
  ))) as VaultEnvelopeContract<TBinding>
  return { descriptor, encodedSuitePayload: sealed.encodedSuitePayload }
}

export interface RecipientKeyPair {
  keySuiteId: KeyWrapperSuiteId
  publicKey: Uint8Array
  privateKey: Uint8Array
}

export async function generateRecipientKeyPair(): Promise<RecipientKeyPair> {
  const pair = await generateRecipientKeyPairHandle()
  return { keySuiteId: pair.keySuiteId, publicKey: pair.publicKey, privateKey: exportAndFree(pair.privateKey) }
}

type ByteRecipient = Omit<KeyWrapperRecipient, 'privateKey'> & { privateKey?: KeyLike }

// The same encoding as the key-wrapper facade (plain JSON, absent fields dropped).
const wrapperJson = (value: unknown) => JSON.stringify(value) ?? 'null'
const recipientPublication = (recipient: ByteRecipient) =>
  wrapperJson({ keySuiteId: recipient.keySuiteId, keyKind: recipient.keyKind, keyVersion: recipient.keyVersion })

/** Seals key bytes for any purpose (fixtures); production `sealKey` takes a handle of the purpose's role. */
export async function sealKeyBytes(descriptor: KeyWrapperDescriptor, wrappedKey: Uint8Array, recipient: ByteRecipient): Promise<string> {
  return call((vectors) => vectors.keyWrapperSealBytes(wrapperJson(descriptor), wrappedKey, recipientPublication(recipient), recipient.publicKey), keyWrapperError)
}

export async function openKey(descriptor: KeyWrapperDescriptor, encodedSealedKeyPackage: string, recipient: ByteRecipient): Promise<Uint8Array> {
  const privateKey = recipient?.privateKey
  if (privateKey === undefined || !(privateKey instanceof Uint8Array || privateKey instanceof SecretKeyHandle)) {
    return exportAndFree(await openKeyHandle(descriptor, encodedSealedKeyPackage, recipient as KeyWrapperRecipient, 'vault-key'))
  }
  const bytes = privateKey instanceof SecretKeyHandle ? exportKey(privateKey) : privateKey
  return call((vectors) => vectors.keyWrapperOpenBytes(
    wrapperJson(descriptor), wrapperJson(encodedSealedKeyPackage), recipientPublication(recipient), recipient.publicKey, bytes,
  ), keyWrapperError)
}

export interface SigningKeyPair {
  signatureSuiteId: SignatureSuiteId
  publicKey: Uint8Array
  privateKey: Uint8Array
}

export async function generateSigningKeyPair(signatureSuiteId: SignatureSuiteId): Promise<SigningKeyPair> {
  const { publicKey, privateKey } = await generateSigningKeyPairHandle(signatureSuiteId)
  return { signatureSuiteId, publicKey, privateKey: exportAndFree(privateKey) }
}

export function deriveApproverHybridSigningKey(root: SecretKeyHandle, organizationId: string, keyVersion: number): Uint8Array {
  return exportAndFree(deriveApproverHybridSigningKeyHandle(root, organizationId, keyVersion))
}

export async function signVaultObjectWithSuite(
  publication: SigningKeyPublication,
  privateKey: KeyLike,
  domainPrefix: string,
  unsignedObject: CanonicalJson,
): Promise<string> {
  return withKeyLikeAsync('signing-private-key', privateKey, async (key) => {
    const derived = await deriveSigningPublicKey(publication.signatureSuiteId as SignatureSuiteId, key)
    if (encodeBase64Url(derived) !== publication.publicKey) throw new Error('Signing key does not match its publication')
    return signWithSuite(publication.signatureSuiteId, key, domainPrefix, vaultSignatureInput(domainPrefix, unsignedObject))
  })
}

export async function signVaultObject(domainPrefix: string, unsignedObject: CanonicalJson, privateKey: Uint8Array): Promise<string> {
  if (privateKey.length !== 64) throw new Error('Ed25519 private key must be 64 bytes')
  const input = vaultSignatureInput(domainPrefix, unsignedObject)
  return encodeBase64Url(call((vectors) => vectors.ed25519Sign(privateKey, input)))
}

export async function unwrapKeyForRecipient(
  wrapped: WrappedKeyContract,
  own: { keySuiteId: string, privateKey: KeyLike },
  keyKind: number,
  expected: ExpectedUnwrapBinding,
): Promise<Uint8Array> {
  return withKeyLikeAsync('member-private-key', own.privateKey, async (key) =>
    exportAndFree(await unwrapKeyForRecipientHandle(wrapped, { keySuiteId: own.keySuiteId, privateKey: key }, keyKind, 'vault-key', expected)))
}

type ByteMemberKey = Omit<MemberKeyAuthority, 'privateKey'> & { privateKey: KeyLike, publicKey?: Uint8Array, keyKind?: number }

export async function openMemberVaultKey(envelope: MemberVaultKeyEnvelopeContract, memberKey: ByteMemberKey): Promise<Uint8Array> {
  return withKeyLikeAsync('member-private-key', memberKey.privateKey, async (key) =>
    exportAndFree(await openMemberVaultKeyHandle(envelope, { ...memberKey, privateKey: key } as MemberKeyAuthority)))
}

export async function openVaultProjection(
  vault: EncryptedVaultProjection,
  memberKey: ByteMemberKey,
  memberId: string,
): Promise<{ metadata: MemberVaultMetadataV1, vaultKey: Uint8Array }> {
  return withKeyLikeAsync('member-private-key', memberKey.privateKey, async (key) => {
    const { metadata, vaultKey } = await openVaultProjectionHandle(vault, { ...memberKey, privateKey: key } as MemberKeyAuthority, memberId)
    return { metadata, vaultKey: exportAndFree(vaultKey) }
  })
}

export async function openVaultDerivedEnvelope<TBinding extends { wrappingVaultKeyVersion: number }>(
  envelope: VaultEnvelopeContract<TBinding>,
  vaultKey: KeyLike,
): Promise<Uint8Array> {
  return withKeyLike('vault-key', vaultKey, (key) =>
    call((vectors) => vectors.openVaultDerivedEnvelope(toCoreJson(envelope), key as never)))
}

export function openAccountPrivateKey(sealed: Uint8Array, wrappingKey: KeyLike, wrappingKind: 'master-key' | 'recovery-key' = 'master-key'): Uint8Array {
  return withKeyLike(wrappingKind, wrappingKey, (key) => exportAndFree(openAccountPrivateKeyHandle(sealed, key, wrappingKind)))
}

export async function openedVaultSigningKey(publication: SigningKeyPublication, plaintext: Uint8Array): Promise<{ publication: SigningKeyPublication, privateKey: SecretKeyHandle }> {
  const privateKey = call((vectors) => vectors.openedVaultSigningKey(toCoreJson(publication), plaintext), (kind, detail) =>
    kind === 'VaultSigningKeyMismatchError' ? new VaultSigningKeyMismatchError() : signatureSuiteError(kind, detail)) as unknown as SecretKeyHandle
  return { publication, privateKey }
}

export { KEY_WRAPPER_SUITE, deriveRecipientPublicKey }

/** The core's check of an opened QR sign-in Member key against the account, over raw bytes. */
export function assertQrSignInMemberKey(
  material: { memberPrivateKey: Uint8Array, memberKeyVersion: number, memberKeySuiteId: string, accountSecret: Uint8Array },
  account: { memberPublicKey: Uint8Array, memberKeyVersion: number, memberKeySuiteId: string },
): void {
  const bytes = (value: unknown): Uint8Array => (value instanceof Uint8Array ? value : new Uint8Array(0))
  const version = (value: unknown): number => (typeof value === 'number' ? value : Number.NaN)
  const text = (value: unknown): string => (typeof value === 'string' ? value : '\u0000')
  try {
    call((vectors) => vectors.qrSignInAssertMemberKey(
      bytes(material.memberPrivateKey), version(material.memberKeyVersion), text(material.memberKeySuiteId),
      bytes(account.memberPublicKey), version(account.memberKeyVersion), text(account.memberKeySuiteId),
    ), qrError)
  } catch (error) {
    material.memberPrivateKey.fill(0)
    material.accountSecret.fill(0)
    throw error
  }
}
const qrError = (kind: string, detail: string): Error | undefined =>
  kind === 'QrSignInError' ? new QrSignInError(detail as never) : undefined
