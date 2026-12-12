import { assertWellFormedText, call } from './core/wasm'
import { fromBase64Url } from './encoding'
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
