import { toCoreJson } from './core/json'
import { call } from './core/wasm'
import type { TotpParams } from './payload-types'

/**
 * RFC 6238 TOTP generation and `otpauth://` parsing.
 *
 * TOTP is standard, non-vault crypto (HMAC over a time counter), independent of
 * the zero-knowledge key hierarchy — the secret is stored inside the entry's
 * encrypted blob and only ever decoded client-side. Because it is deterministic
 * and unrelated to the swappable asymmetric scheme, it stays a standalone
 * utility rather than routing through the crypto provider. HMAC runs in the
 * Rust core.
 *
 * Nothing here is logged or sent to analytics — the secret and the generated
 * code are treated as secret material.
 */

/**
 * Decode a base32 (RFC 4648) secret to bytes. Case-insensitive; spaces and `=`
 * padding are ignored so grouped/padded secrets pasted from authenticator apps
 * work. Throws on any character outside the alphabet.
 */
export function base32Decode(input: string): Uint8Array {
  return call((core) => core.base32Decode(input))
}

/**
 * Parse an `otpauth://totp/...` URI into {@link TotpParams}. Returns null for
 * anything that is not a well-formed TOTP URI with a secret. `algorithm`,
 * `digits`, and `period` fall back to the RFC defaults (SHA1 / 6 / 30). `issuer`
 * is taken from the query param first, else the `Issuer:Account` label prefix.
 */
export function parseOtpauthUri(uri: string): TotpParams | null {
  const parsed = call((core) => core.parseOtpauthUri(String(uri)))
  return parsed === undefined ? null : JSON.parse(parsed) as TotpParams
}

/**
 * Build a {@link TotpParams} from a bare base32 secret plus optional metadata,
 * applying RFC defaults. Returns null when the secret is not valid base32.
 */
export function totpParamsFromSecret(
  secret: string,
  meta?: { algorithm?: TotpParams['algorithm']; digits?: number; period?: number; issuer?: string; account?: string },
): TotpParams | null {
  const parsed = call((core) => core.totpParamsFromSecret(String(secret), toCoreJson(meta ?? {})))
  return parsed === undefined ? null : JSON.parse(parsed) as TotpParams
}

export interface TotpCode {
  /** Current code, zero-padded to `digits`. */
  code: string
  /** Whole seconds until the current window rolls over. */
  expiresIn: number
  /** Window length in seconds (mirrors the params, for the countdown ring). */
  period: number
}

/**
 * Generate the current RFC 6238 code for the given seed. `now` is injectable so
 * tests can pin the clock to the RFC 6238 reference vectors.
 */
export async function generateTotp(
  params: TotpParams,
  now: number = Date.now(),
): Promise<TotpCode> {
  const json = call((core) => core.generateTotp(
    String(params.secret), String(params.algorithm), Number(params.digits), Number(params.period), Number(now),
  ))
  return JSON.parse(json) as TotpCode
}

/**
 * Key URI Format: the label is `issuer:account` when both exist, else the one
 * that exists, else `TOTP`; components are URI-encoded and surrounding
 * whitespace is trimmed.
 */
export function formatOtpauthUri(value: Omit<TotpParams, 'issuer' | 'account'> & {
  issuer?: string | null; account?: string | null
}): string {
  return call((core) => core.formatOtpauthUri(toCoreJson(value)))
}
