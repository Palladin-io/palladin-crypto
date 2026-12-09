import { toCoreJson } from './core/json'
import { call } from './core/wasm'
import { keyHandleError, withKey, type KeyInput } from './key-handle'
import { toBase64Url } from './encoding'
import { VAULT_XCHACHA20_POLY1305_V1 } from './crypto-suite'

export const BROWSER_SESSION_ENVELOPE_PROTOCOL_VERSION = 1
export const BROWSER_SESSION_ENVELOPE_PURPOSE = 'palladin/browser-extension/durable-session-v1'


export interface BrowserSessionEnvelopeContext {
  readonly apiUrl: string
  readonly accountId: string
  readonly clientId: string
  readonly identitySecurityVersion: number
  readonly minimumIdentitySecurityVersion: number
  readonly kdfProfileId: string
  readonly kdfSalt: string
  readonly encryptedPrivateKey: string
  readonly issuedAt: number
  readonly expiresAt: number
}

export interface BrowserSessionEnvelope {
  readonly protocolVersion: typeof BROWSER_SESSION_ENVELOPE_PROTOCOL_VERSION
  readonly purpose: typeof BROWSER_SESSION_ENVELOPE_PURPOSE
  readonly cryptoSuiteId: typeof VAULT_XCHACHA20_POLY1305_V1
  readonly context: BrowserSessionEnvelopeContext
  readonly encodedSuitePayload: string
}

export interface BrowserSessionEnvelopeTransportPolicy {
  /** Exact canonical API URLs approved independently by local connection settings. */
  readonly allowHttpApiUrls?: readonly string[]
}

export interface BrowserSessionEnvelopeOpenOptions {
  readonly transportPolicy?: BrowserSessionEnvelopeTransportPolicy
  /** Injectable wall clock used only to enforce the authenticated validity window. */
  readonly now?: () => number
}

const allowed = (policy: BrowserSessionEnvelopeTransportPolicy = {}) => JSON.stringify(policy.allowHttpApiUrls ?? [])

function normalizedContext(context: BrowserSessionEnvelopeContext): BrowserSessionEnvelopeContext {
  const { apiUrl, accountId, clientId, identitySecurityVersion, minimumIdentitySecurityVersion,
    kdfProfileId, kdfSalt, encryptedPrivateKey, issuedAt, expiresAt } = context
  return { apiUrl, accountId, clientId, identitySecurityVersion, minimumIdentitySecurityVersion,
    kdfProfileId, kdfSalt, encryptedPrivateKey, issuedAt, expiresAt }
}

function envelope(context: BrowserSessionEnvelopeContext, encodedSuitePayload: string): BrowserSessionEnvelope {
  return {
    protocolVersion: BROWSER_SESSION_ENVELOPE_PROTOCOL_VERSION,
    purpose: BROWSER_SESSION_ENVELOPE_PURPOSE,
    cryptoSuiteId: VAULT_XCHACHA20_POLY1305_V1,
    context: normalizedContext(context),
    encodedSuitePayload,
  }
}

export function parseBrowserSessionEnvelope(
  value: unknown,
  policy: BrowserSessionEnvelopeTransportPolicy = {},
): BrowserSessionEnvelope {
  call((core) => core.browserSessionValidateEnvelope(toCoreJson(value), allowed(policy)))
  const input = value as BrowserSessionEnvelope
  return envelope(input.context, input.encodedSuitePayload)
}

export async function sealBrowserSessionEnvelope(
  plaintext: Uint8Array,
  masterKey: KeyInput,
  context: BrowserSessionEnvelopeContext,
  policy: BrowserSessionEnvelopeTransportPolicy = {},
): Promise<BrowserSessionEnvelope> {
  const payload = withKey('master-key', masterKey, (key) =>
    call((core) => core.browserSessionSeal(plaintext, key, toCoreJson(context), allowed(policy)), keyHandleError))
  try {
    return envelope(context, toBase64Url(payload))
  } finally {
    payload.fill(0)
  }
}

export async function openBrowserSessionEnvelope(
  value: unknown,
  masterKey: KeyInput,
  options: BrowserSessionEnvelopeOpenOptions = {},
): Promise<Uint8Array> {
  parseBrowserSessionEnvelope(value, options.transportPolicy)
  const now = (options.now ?? Date.now)()
  return withKey('master-key', masterKey, (key) =>
    call((core) => core.browserSessionOpen(toCoreJson(value), key, allowed(options.transportPolicy), toCoreJson(now)), keyHandleError))
}
