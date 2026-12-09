import { assertWellFormedText, call } from './core/wasm'
import { fromBase64Url } from './encoding'
import { getCryptoProvider } from './provider/active-provider'
import { wipe } from './sodium'
import type { SecretKeyHandle } from './key-handle'

export const IDENTITY_SECURITY_VERSION = 1
export const IDENTITY_KDF_PROFILE_ID = 'identity-argon2id-password-v1'
export const IDENTITY_KDF_SALT_BYTES = 16
export const IDENTITY_MAXIMUM_PASSWORD_UTF8_BYTES = 1_024

export const IDENTITY_KDF_PROFILE = Object.freeze({
  id: IDENTITY_KDF_PROFILE_ID,
  securityVersion: IDENTITY_SECURITY_VERSION,
  memoryKiB: 32_768,
  iterations: 2,
  parallelism: 1,
  outputBytes: 32,
})

export interface IdentityKdfMetadata {
  profileId: string
  securityVersion: number
  kdfSalt: string
  memoryKiB: number
  iterations: number
  parallelism: number
}

export interface IdentityKdfOutputs {
  authCredential: Uint8Array
  masterKey: Uint8Array
}

export function assertIdentityKdfProfile(metadata: IdentityKdfMetadata): void {
  const matches = metadata.profileId === IDENTITY_KDF_PROFILE.id
    && metadata.securityVersion === IDENTITY_KDF_PROFILE.securityVersion
    && metadata.memoryKiB === IDENTITY_KDF_PROFILE.memoryKiB
    && metadata.iterations === IDENTITY_KDF_PROFILE.iterations
    && metadata.parallelism === IDENTITY_KDF_PROFILE.parallelism
  if (!matches) {
    throw new Error(
      metadata.securityVersion > IDENTITY_SECURITY_VERSION
        ? 'upgrade-required'
        : 'unsupported-kdf-profile',
    )
  }
  if (fromBase64Url(metadata.kdfSalt, IDENTITY_KDF_SALT_BYTES).length !== IDENTITY_KDF_SALT_BYTES) {
    throw new TypeError('Invalid Identity KDF salt length')
  }
}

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

/** The Identity KDF outputs with the Master Key held only in the core. */
export interface IdentityKeys {
  authCredential: Uint8Array
  masterKey: SecretKeyHandle
}

export function takeIdentityKeys(keys: { authCredential: Uint8Array, takeMasterKey(): SecretKeyHandle, free(): void }): IdentityKeys {
  try {
    return { authCredential: keys.authCredential, masterKey: keys.takeMasterKey() }
  } finally {
    keys.free()
  }
}

/** {@link deriveIdentityV1} with Argon2id in the core, so neither the account root nor the MK reaches JavaScript. */
export async function deriveIdentityV1Keys(
  password: string,
  accountId: string,
  kdfSalt: Uint8Array,
): Promise<IdentityKeys> {
  if (kdfSalt.length !== IDENTITY_KDF_SALT_BYTES) {
    throw new TypeError('Invalid Identity KDF input length')
  }
  assertWellFormedText(password)
  if (password.length > IDENTITY_MAXIMUM_PASSWORD_UTF8_BYTES
    || new TextEncoder().encode(password).length > IDENTITY_MAXIMUM_PASSWORD_UTF8_BYTES) {
    throw new RangeError('password-too-long')
  }
  return takeIdentityKeys(call((core) => core.deriveIdentityV1Keys(password, accountId, kdfSalt)))
}
