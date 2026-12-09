import { assertWellFormedText, call } from './core/wasm'
import { fromBase64Url } from './encoding'
import { IDENTITY_KDF_PROFILE, type IdentityKdfMetadata, type IdentityKdfOutputs, IDENTITY_KDF_SALT_BYTES, IDENTITY_MAXIMUM_PASSWORD_UTF8_BYTES, splitOutputs, takeIdentityKeys, type IdentityKeys } from './identity-kdf'
import { getCryptoProvider } from './provider/active-provider'
import { wipe } from './sodium'
import { decodeUuid } from './vault-v2-bytes'

/** palladin-protocol `identity-kdf/v2` (derivation) and `identity-kdf/v3` (encodings). */
export const IDENTITY_ACCOUNT_SECRET_PROFILE = Object.freeze({
  id: 'identity-argon2id-account-secret-v2',
  securityVersion: 2,
  memoryKiB: 32_768,
  iterations: 2,
  parallelism: 1,
  outputBytes: 32,
})

export const ACCOUNT_SECRET_BYTES = 32

export type SecretKeyErrorCode = 'secret-key-malformed' | 'secret-key-checksum-mismatch' | 'account-mismatch'

/** Carries only a contract error code; never the input or any secret. */
export class SecretKeyError extends Error {
  readonly code: SecretKeyErrorCode

  constructor(code: SecretKeyErrorCode) {
    super(code)
    this.name = 'SecretKeyError'
    this.code = code
  }
}

export const CROCKFORD_BASE32 = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'

/** Most-significant-bit-first Crockford base32 of the first `bitLength` bits, zero-padded to whole symbols. */
export function encodeCrockfordBits(bytes: Uint8Array, bitLength: number): string {
  return call((core) => core.encodeCrockfordBits(bytes, bitLength))
}

const secretKeyError = (kind: string, detail: string): Error | undefined =>
  kind === 'SecretKeyError' ? new SecretKeyError(detail as SecretKeyErrorCode) : undefined

export function assertIdentityAccountSecretProfile(metadata: IdentityKdfMetadata): void {
  const profile = IDENTITY_ACCOUNT_SECRET_PROFILE
  const matches = metadata.profileId === profile.id
    && metadata.securityVersion === profile.securityVersion
    && metadata.memoryKiB === profile.memoryKiB
    && metadata.iterations === profile.iterations
    && metadata.parallelism === profile.parallelism
  if (!matches) {
    throw new Error(metadata.securityVersion > profile.securityVersion ? 'upgrade-required' : 'unsupported-kdf-profile')
  }
  if (fromBase64Url(metadata.kdfSalt, IDENTITY_KDF_SALT_BYTES).length !== IDENTITY_KDF_SALT_BYTES) {
    throw new TypeError('Invalid Identity KDF salt length')
  }
}

/**
 * Accepts only the Account Secret profile. A security version 1
 * (password-only) account fails with `upgrade-required` before any KDF runs:
 * identity-kdf v3 withdrew its in-place migration.
 */
export function identityKdfProfileVersion(metadata: IdentityKdfMetadata): 2 {
  if (metadata.securityVersion === IDENTITY_KDF_PROFILE.securityVersion) throw new Error('upgrade-required')
  assertIdentityAccountSecretProfile(metadata)
  return 2
}

export async function generateAccountSecret(): Promise<Uint8Array> {
  const provider = getCryptoProvider()
  await provider.ready()
  return provider.randomBytes(ACCOUNT_SECRET_BYTES)
}

export function accountSecretPasswordPrehash(password: Uint8Array, accountSecret: Uint8Array): Uint8Array {
  return call((core) => core.identityV2Prehash(password, accountSecret))
}

export function deriveAccountSecretOutputsFromRoot(
  accountRoot: Uint8Array,
  accountId: string,
  kdfSalt: Uint8Array,
): IdentityKdfOutputs {
  if (accountRoot.length !== IDENTITY_ACCOUNT_SECRET_PROFILE.outputBytes || kdfSalt.length !== IDENTITY_KDF_SALT_BYTES) {
    throw new TypeError('Invalid Identity KDF input length')
  }
  return splitOutputs(call((core) => core.identityV2OutputsFromRoot(accountRoot, accountId, kdfSalt)))
}

export async function deriveIdentityV2(
  password: string,
  accountSecret: Uint8Array,
  accountId: string,
  kdfSalt: Uint8Array,
): Promise<IdentityKdfOutputs> {
  if (accountSecret.length !== ACCOUNT_SECRET_BYTES) throw new Error('account-secret-required')
  if (kdfSalt.length !== IDENTITY_KDF_SALT_BYTES) throw new TypeError('Invalid Identity KDF input length')
  decodeUuid(accountId)
  assertWellFormedText(password)
  // Every UTF-16 code unit encodes to at least one UTF-8 byte; this bound
  // stops TextEncoder from allocating an attacker-sized buffer.
  if (password.length > IDENTITY_MAXIMUM_PASSWORD_UTF8_BYTES) throw new RangeError('password-too-long')
  const provider = getCryptoProvider()
  await provider.ready()
  // The contract hashes the exact user input: no normalization or NUL rejection.
  const passwordBytes = new TextEncoder().encode(password)
  let prehash: Uint8Array | undefined
  let accountRoot: Uint8Array | undefined
  try {
    if (passwordBytes.length > IDENTITY_MAXIMUM_PASSWORD_UTF8_BYTES) throw new RangeError('password-too-long')
    prehash = accountSecretPasswordPrehash(passwordBytes, accountSecret)
    accountRoot = await provider.deriveKey(prehash, kdfSalt, {
      memorySize: IDENTITY_ACCOUNT_SECRET_PROFILE.memoryKiB,
      iterations: IDENTITY_ACCOUNT_SECRET_PROFILE.iterations,
      parallelism: IDENTITY_ACCOUNT_SECRET_PROFILE.parallelism,
      hashLength: IDENTITY_ACCOUNT_SECRET_PROFILE.outputBytes,
    })
    return deriveAccountSecretOutputsFromRoot(accountRoot, accountId, kdfSalt)
  } finally {
    wipe(passwordBytes)
    if (prehash) wipe(prehash)
    if (accountRoot) wipe(accountRoot)
  }
}

export function formatSecretKey(accountId: string, accountSecret: Uint8Array): string {
  if (accountSecret.length !== ACCOUNT_SECRET_BYTES) throw new SecretKeyError('secret-key-malformed')
  decodeUuid(accountId)
  return call((core) => core.formatSecretKey(accountId, accountSecret), secretKeyError)
}

export function parseSecretKey(accountId: string, display: string): Uint8Array {
  decodeUuid(accountId)
  if (typeof display !== 'string') throw new SecretKeyError('secret-key-malformed')
  return call((core) => core.parseSecretKey(accountId, display), secretKeyError)
}

export function encodeEmergencyKitQr(accountId: string, accountSecret: Uint8Array): string {
  if (accountSecret.length !== ACCOUNT_SECRET_BYTES) throw new SecretKeyError('secret-key-malformed')
  decodeUuid(accountId)
  return call((core) => core.encodeEmergencyKitQr(accountId, accountSecret), secretKeyError)
}

export function parseEmergencyKitQr(accountId: string, payload: string): Uint8Array {
  decodeUuid(accountId)
  if (typeof payload !== 'string') throw new SecretKeyError('secret-key-malformed')
  return call((core) => core.parseEmergencyKitQr(accountId, payload), secretKeyError)
}

/** {@link deriveIdentityV2} with the prehash and Argon2id in the core; the MK stays a handle. */
export async function deriveIdentityV2Keys(
  password: string,
  accountSecret: Uint8Array,
  accountId: string,
  kdfSalt: Uint8Array,
): Promise<IdentityKeys> {
  if (accountSecret.length !== ACCOUNT_SECRET_BYTES) throw new Error('account-secret-required')
  if (kdfSalt.length !== IDENTITY_KDF_SALT_BYTES) throw new TypeError('Invalid Identity KDF input length')
  decodeUuid(accountId)
  assertWellFormedText(password)
  if (password.length > IDENTITY_MAXIMUM_PASSWORD_UTF8_BYTES
    || new TextEncoder().encode(password).length > IDENTITY_MAXIMUM_PASSWORD_UTF8_BYTES) {
    throw new RangeError('password-too-long')
  }
  return takeIdentityKeys(call((core) => core.deriveIdentityV2Keys(password, accountSecret, accountId, kdfSalt)))
}
