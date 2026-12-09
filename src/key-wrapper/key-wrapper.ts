import { call } from '../core/wasm'
import { exportAndFree, keyHandleError, withKey, type KeyInput, type SecretKeyHandle } from '../key-handle'
import { getCryptoProvider } from '../provider/active-provider'
import { KEY_WRAPPER_SUITE, type KeyWrapperScopeField, type KeyWrapperSuiteId } from './registry'
import { keyWrapperError } from './suites/xwing-v1'

/** Wire descriptor of a sealed key package (`descriptor` in key-wrapper v1). */
export interface KeyWrapperDescriptor {
  protocolVersion: number
  wrapperSuiteId: string
  purpose: number
  /** Only the identifiers the purpose selects; an explicit null is malformed. */
  scope: Partial<Record<KeyWrapperScopeField, string>>
  /** Positive u64 as canonical decimal text. */
  resourceRevision: string
  wrappedKeyVersion: number
  memberKeyGeneration?: number
  recipientKeyKind: number
  recipientKeyVersion: number
  /** Canonical unpadded base64url of the 32-byte suite fingerprint. */
  recipientFingerprint: string
  parentDescriptorHash?: string
}

/**
 * Recipient key as published in its authenticated key directory or signed
 * manifest. `keySuiteId` is the publication's suite, never a value taken from
 * the envelope being opened.
 */
export interface KeyWrapperRecipient {
  keySuiteId: string
  keyKind: number
  keyVersion: number
  publicKey: Uint8Array
  /** Required only to open: a Member or account private key handle, or its bytes. */
  privateKey?: KeyInput
}

export interface RecipientKeyPair {
  keySuiteId: KeyWrapperSuiteId
  publicKey: Uint8Array
  /** 32-byte seed. Keep in memory only and `wipe` after use. */
  privateKey: Uint8Array
}

export type WrappedKeyKind = 'master-key' | 'vault-key' | 'vault-discovery-key' | 'entry-key' | 'signing-private-key' | 'reason-key'

const wrapperOrHandleError = (kind: string, detail: string): Error | undefined =>
  keyWrapperError(kind, detail) ?? keyHandleError(kind, detail)

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

/** JSON text of a value; `undefined` fields disappear exactly as "absent" in the contract. */
function json(value: unknown): string {
  return JSON.stringify(value) ?? 'null'
}

function publication(recipient: KeyWrapperRecipient): string {
  return isObject(recipient)
    ? json({ keySuiteId: recipient.keySuiteId, keyKind: recipient.keyKind, keyVersion: recipient.keyVersion })
    : 'null'
}

function bytesOrUndefined(value: unknown): Uint8Array | undefined {
  return value instanceof Uint8Array ? value : undefined
}

/**
 * Returns the suite a sender must use for a recipient key publication. A
 * registered suite that is no longer active fails with `key-migration-pending`:
 * the recipient must publish an active-suite key before anything is sealed to it.
 */
export function sealingSuiteForRecipientKey(keySuiteId: string): KeyWrapperSuiteId {
  return call((core) => core.keyWrapperSealingSuite(json(keySuiteId)), keyWrapperError) as KeyWrapperSuiteId
}

/**
 * Seals a 32-byte key for one recipient and returns the canonical base64url
 * package. Only an `active` suite may seal. `descriptor` and `recipient` must
 * be built from authenticated state (key directory, Vault, Member, Agent).
 */
export async function sealKey(
  descriptor: KeyWrapperDescriptor,
  wrappedKey: KeyInput,
  recipient: KeyWrapperRecipient,
): Promise<string> {
  const publicKey = isObject(recipient) ? bytesOrUndefined(recipient.publicKey) : undefined
  return withKey('vault-key', wrappedKey, (key) =>
    call((core) => core.keyWrapperSeal(json(descriptor), key, publication(recipient), publicKey), wrapperOrHandleError))
}

/**
 * Opens a package and returns the 32-byte wrapped key (caller wipes it).
 * `descriptor` is the expected descriptor built independently of the package;
 * `recipient.keySuiteId` is the suite of the authenticated key publication.
 */
export async function openKey(
  descriptor: KeyWrapperDescriptor,
  encodedSealedKeyPackage: string,
  recipient: KeyWrapperRecipient,
): Promise<Uint8Array> {
  return exportAndFree(await openKeyHandle(descriptor, encodedSealedKeyPackage, recipient, 'vault-key'))
}

/** Opens a package into a handle of `kind`, the key the descriptor's purpose wraps. */
export async function openKeyHandle(
  descriptor: KeyWrapperDescriptor,
  encodedSealedKeyPackage: string,
  recipient: KeyWrapperRecipient,
  kind: WrappedKeyKind,
): Promise<SecretKeyHandle> {
  const publicKey = isObject(recipient) ? bytesOrUndefined(recipient.publicKey) : undefined
  return withKey('member-private-key', isObject(recipient) ? recipient.privateKey : undefined, (privateKey) =>
    call((core) => core.keyWrapperOpen(
      json(descriptor), json(encodedSealedKeyPackage), publication(recipient), publicKey, privateKey, kind,
    ), wrapperOrHandleError))
}

/** Canonical encoded context (`PLDNX2W1…`) of a descriptor that is valid to open. */
export function encodeKeyWrapperContext(descriptor: KeyWrapperDescriptor): Uint8Array {
  return call((core) => core.keyWrapperEncodeContext(json(descriptor)), keyWrapperError)
}

/** Suite-specific 32-byte recipient fingerprint for `descriptor.recipientFingerprint`. */
export function computeRecipientFingerprint(
  suiteId: string,
  keyKind: number,
  publicKey: Uint8Array,
): Uint8Array {
  return call((core) => core.keyWrapperFingerprint(
    String(suiteId), typeof keyKind === 'number' ? keyKind : Number.NaN, publicKey,
  ), keyWrapperError)
}

/** Fresh recipient key pair for the active suite; the private key is a CSPRNG seed. */
export async function generateRecipientKeyPair(): Promise<RecipientKeyPair> {
  const provider = getCryptoProvider()
  await provider.ready()
  const keySuiteId = KEY_WRAPPER_SUITE.active
  const privateKey = provider.randomBytes(32)
  return { keySuiteId, privateKey, publicKey: await deriveRecipientPublicKey(keySuiteId, privateKey) }
}

/** A new active-suite Member recipient key pair whose private key stays in the core. */
export async function generateRecipientKeyPairHandle(): Promise<{ keySuiteId: KeyWrapperSuiteId, publicKey: Uint8Array, privateKey: SecretKeyHandle }> {
  const keySuiteId = KEY_WRAPPER_SUITE.active
  await getCryptoProvider().ready()
  const pair = call((core) => core.generateMemberKeyPair(keySuiteId), keyWrapperError)
  try {
    return { keySuiteId, publicKey: pair.publicKey, privateKey: pair.takePrivateKey() }
  } finally {
    pair.free()
  }
}

/** Recomputes the public key of a stored private key so callers can compare it with the key directory. */
export async function deriveRecipientPublicKey(suiteId: string, privateKey: KeyInput): Promise<Uint8Array> {
  return withKey('member-private-key', privateKey, (key) =>
    call((core) => core.keyWrapperPublicKey(String(suiteId), key), wrapperOrHandleError))
}
