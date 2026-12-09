import { toCoreJson } from './core/json'
import { call } from './core/wasm'
import { keyHandleError, withKey, type KeyInput } from './key-handle'

export const MAXIMUM_ICON_PLAINTEXT_BYTES = 2 * 1024 * 1024
/** The 84-byte header and 16-byte tag around the largest icon. */
export const MAXIMUM_ENCRYPTED_ASSET_BYTES = MAXIMUM_ICON_PLAINTEXT_BYTES + 100

export type EncryptedAssetMediaType = 'image/jpeg' | 'image/png' | 'image/webp'
export type EncryptedAssetTarget = 1 | 2

/** From the authenticated request context; target 2 (Entry icon) requires `entryId`. */
export interface EncryptedAssetScope {
  organizationId: string
  vaultId: string
  assetId: string
  target: EncryptedAssetTarget
  entryId?: string
  keyVersion: number
  memberKeyGeneration: number
}

export interface EncryptedAssetPackage {
  assetId: string
  mediaType: EncryptedAssetMediaType
  ciphertext: Uint8Array
}

export type PresentationAssetErrorCode =
  | 'too-large'
  | 'unsupported-format'
  | 'corrupt'
  | 'invalid-container'
  | 'scope-mismatch'
  | 'invalid-scope'
  | 'authentication-failed'
  | 'random-unavailable'

/** Carries only a contract error code; never key material or icon bytes. */
export class PresentationAssetError extends Error {
  readonly code: PresentationAssetErrorCode

  constructor(code: PresentationAssetErrorCode) {
    super(code)
    this.name = 'PresentationAssetError'
    this.code = code
  }
}

const mediaTypes: Record<number, EncryptedAssetMediaType> = { 1: 'image/jpeg', 2: 'image/png', 3: 'image/webp' }

function assetError(kind: string, detail: string): Error | undefined {
  return kind === 'PresentationAssetError' ? new PresentationAssetError(detail as PresentationAssetErrorCode) : keyHandleError(kind, detail)
}

const baseKeyKind = (scope: EncryptedAssetScope) => (scope?.target === 2 ? 'entry-key' : 'vault-key')

/** Size, signature and structural end (PNG IEND, JPEG EOI, WebP RIFF length); not dimensions. */
export function validatePresentationAsset(bytes: Uint8Array, mediaType: EncryptedAssetMediaType): void {
  call((core) => core.validatePresentationAsset(bytes, mediaType), assetError)
}

/** Encrypts an icon under the `encrypted-asset` projection key of the Vault key or Entry DEK. */
export function encryptPresentationAsset(
  plaintext: Uint8Array,
  mediaType: EncryptedAssetMediaType,
  scope: EncryptedAssetScope,
  baseKey: KeyInput,
): EncryptedAssetPackage {
  const ciphertext = withKey(baseKeyKind(scope), baseKey, (key) =>
    call((core) => core.sealPresentationAsset(plaintext, mediaType, toCoreJson(scope), key), assetError))
  return { assetId: scope.assetId, mediaType, ciphertext }
}

/**
 * Opens a container for the expected scope. The media type comes from the authenticated header;
 * `expectedMediaType`, when known from REST metadata, is only a consistency check against it.
 */
export function decryptPresentationAsset(
  container: Uint8Array,
  expected: EncryptedAssetScope,
  baseKey: KeyInput,
  expectedMediaType?: EncryptedAssetMediaType,
): { bytes: Uint8Array; mediaType: EncryptedAssetMediaType } {
  const output = withKey(baseKeyKind(expected), baseKey, (key) =>
    call((core) => core.openPresentationAsset(container, toCoreJson(expected), key, expectedMediaType), assetError))
  const mediaType = mediaTypes[output[0]]
  const bytes = output.slice(1)
  output.fill(0)
  return { bytes, mediaType }
}
