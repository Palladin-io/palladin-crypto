/** Identity KDF outputs as bytes (Master Key included): test fixtures only. */
import { assertWellFormedText } from '../../core/wasm'
import { testVectorsCall as call } from '../test-core'
import { getCryptoProvider } from './provider/active-provider'
import { wipe } from '../../sodium'
import { decodeUuid } from '../../vault-v2-bytes'
import { ARGON2_PARAMS } from '../../argon2'
import {
  IDENTITY_KDF_PROFILE, IDENTITY_KDF_SALT_BYTES, IDENTITY_MAXIMUM_PASSWORD_UTF8_BYTES, type IdentityKdfOutputs,
} from '../../identity-kdf'
import { ACCOUNT_SECRET_BYTES, IDENTITY_ACCOUNT_SECRET_PROFILE } from '../../identity-account-secret'

export async function deriveIdentityOutputsFromRoot(
  accountRoot: Uint8Array,
  accountId: string,
  kdfSalt: Uint8Array,
): Promise<IdentityKdfOutputs> {
  if (accountRoot.length !== IDENTITY_KDF_PROFILE.outputBytes
    || kdfSalt.length !== IDENTITY_KDF_SALT_BYTES) {
    throw new TypeError('Invalid Identity KDF input length')
  }
  await getCryptoProvider().ready()
  return splitOutputs(call((core) => core.identityV1OutputsFromRoot(accountRoot, accountId, kdfSalt)))
}

/** `[authCredential(32) || masterKey(32)]` from the core, split into two owned buffers. */
export function splitOutputs(outputs: Uint8Array): IdentityKdfOutputs {
  try {
    return { authCredential: outputs.slice(0, 32), masterKey: outputs.slice(32) }
  } finally {
    outputs.fill(0)
  }
}

export async function deriveIdentityV1(
  password: string,
  accountId: string,
  kdfSalt: Uint8Array,
): Promise<IdentityKdfOutputs> {
  if (kdfSalt.length !== IDENTITY_KDF_SALT_BYTES) {
    throw new TypeError('Invalid Identity KDF input length')
  }
  assertWellFormedText(password)
  // Every UTF-16 code unit encodes to at least one UTF-8 byte. This cheap
  // bound prevents TextEncoder from allocating an attacker-sized buffer; the
  // encoded-length check below remains authoritative for multibyte input.
  if (password.length > IDENTITY_MAXIMUM_PASSWORD_UTF8_BYTES) {
    throw new RangeError('password-too-long')
  }
  const provider = getCryptoProvider()
  await provider.ready()
  const passwordBytes = new TextEncoder().encode(password)
  if (passwordBytes.length > IDENTITY_MAXIMUM_PASSWORD_UTF8_BYTES) {
    wipe(passwordBytes)
    throw new RangeError('password-too-long')
  }
  let accountRoot: Uint8Array | null = null
  try {
    accountRoot = await provider.deriveKey(password, kdfSalt, {
      memorySize: IDENTITY_KDF_PROFILE.memoryKiB,
      iterations: IDENTITY_KDF_PROFILE.iterations,
      parallelism: IDENTITY_KDF_PROFILE.parallelism,
      hashLength: IDENTITY_KDF_PROFILE.outputBytes,
    })
    return await deriveIdentityOutputsFromRoot(accountRoot, accountId, kdfSalt)
  } finally {
    wipe(passwordBytes)
    if (accountRoot) wipe(accountRoot)
  }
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

/**
 * Derive a 32-byte key from a password + salt using Argon2id.
 * Returns raw bytes (not hex/base64) so callers can feed it directly
 * into libsodium's crypto_secretbox.
 */
export async function deriveKey(
  password: string,
  salt: Uint8Array,
): Promise<Uint8Array> {
  const provider = getCryptoProvider()
  await provider.ready()
  return provider.deriveKey(password, salt, ARGON2_PARAMS)
}
