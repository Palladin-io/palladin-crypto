import { call } from './core/wasm'
import { fromBase64Url, toBase64Url } from './encoding'
import { keyHandleError, withKey, type SecretKeyHandle } from './key-handle'

export const ENTRY_USAGE_MAX_PLAINTEXT_BYTES = 32 * 4_096 - 4

/** Both values come from the authenticated session, never from the stored document or the server. */
export interface EntryUsageContext {
  readonly accountId: string
  readonly memberKeyVersion: number
}

function keyVersion({ memberKeyVersion }: EntryUsageContext): number {
  // wasm-bindgen would silently wrap a number outside u32.
  if (!Number.isInteger(memberKeyVersion) || memberKeyVersion < 1 || memberKeyVersion > 0xffff_ffff) {
    throw new RangeError('Entry usage context is invalid')
  }
  return memberKeyVersion
}

/** Encrypts a client-owned document of at most `ENTRY_USAGE_MAX_PLAINTEXT_BYTES`; returns base64url. */
export function sealEntryUsage(plaintext: Uint8Array, memberPrivateKey: SecretKeyHandle, context: EntryUsageContext): string {
  const version = keyVersion(context)
  return toBase64Url(withKey(memberPrivateKey, (key) =>
    call((core) => core.entryUsageSeal(plaintext, key, context.accountId, version), keyHandleError)))
}

export function openEntryUsage(payload: string, memberPrivateKey: SecretKeyHandle, context: EntryUsageContext): Uint8Array {
  const version = keyVersion(context)
  const bytes = fromBase64Url(payload)
  return withKey(memberPrivateKey, (key) =>
    call((core) => core.entryUsageOpen(bytes, key, context.accountId, version), keyHandleError))
}
