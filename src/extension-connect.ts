import { toCoreJson } from './core/json'
import { call, coreReady, core } from './core/wasm'
import { keyHandleError, SecretKeyHandle, withKey } from './key-handle'

/** Extension connect v1 of palladin-protocol `contracts/extension-connect/v1`. */
export const EXTENSION_CONNECT_PROTOCOL = 'palladin.extension-connect.v1' as const
export const EXTENSION_CONNECT_SUITE = 'XWING-HKDF-SHA256-XCHACHA20POLY1305' as const
export const EXTENSION_CONNECT_LIFETIME_MS = 60_000

export type ExtensionConnectErrorCode =
  | 'shape' | 'protocol' | 'environment-mismatch' | 'origin-mismatch' | 'extension-id-mismatch'
  | 'nonce-mismatch' | 'lifetime' | 'declined-account' | 'public-key' | 'encoding'
  | 'authentication' | 'binding' | 'member-key-mismatch' | 'cancelled'

/** Carries only a contract error code; never key material. */
export class ExtensionConnectError extends Error {
  readonly code: ExtensionConnectErrorCode

  constructor(code: ExtensionConnectErrorCode) {
    super(`Extension connect rejected: ${code}`)
    this.name = 'ExtensionConnectError'
    this.code = code
  }
}

const connectError = (kind: string, detail: string): Error | undefined =>
  kind === 'ExtensionConnectError' ? new ExtensionConnectError(detail as ExtensionConnectErrorCode) : undefined
const connectOrHandleError = (kind: string, detail: string): Error | undefined =>
  connectError(kind, detail) ?? keyHandleError(kind, detail)

export interface ExtensionConnectContext {
  grantId: string
  accountId: string
  organizationId: string
  apiOrigin: string
  webOrigin: string
  extensionId: string
  connectNonce: string
  keyContextDigest: string
  issuedAtMs: number
  expiresAtMs: number
}

export interface ExtensionConnectEnvelope {
  protocol: typeof EXTENSION_CONNECT_PROTOCOL
  suite: typeof EXTENSION_CONNECT_SUITE
  context: ExtensionConnectContext
  grantKemCiphertext: string
  grantCiphertext: string
  materialKemCiphertext: string
  materialCiphertext: string
}

export interface ExtensionConnectRequest {
  type: 'request'
  connectNonce: string
  recipientPublicKey: string
}

/** Identity's `POST api/browser/account/extension-connect/grants` response. */
export interface ExtensionConnectIssueResponse {
  context: ExtensionConnectContext
  grantKemCiphertext: string
  grantCiphertext: string
}

export type ExtensionConnectMessageType = 'hello' | 'request' | 'unavailable' | 'ack'

/** Rejects a Port message that is not exactly the contract's `type` message; `offer` is checked when opened. */
export function parseExtensionConnectMessage(type: ExtensionConnectMessageType, message: unknown): void {
  call((core) => core.extensionConnectParseMessage(String(type), toCoreJson(message)), connectError)
}

/** The panel's own configuration and session, never values from the request or Identity's response. */
export interface ExtensionConnectPanelAuthority {
  apiOrigin: string
  /** `window.location.origin`. */
  webOrigin: string
  /** The extension ID of the panel build configuration. */
  extensionId: string
  accountId: string
  organizationId: string
}

export interface SealExtensionConnectMaterialInput {
  authority: ExtensionConnectPanelAuthority
  /** The extension's `request` message received on the Port. */
  request: unknown
  /** Identity's issue response to that request. */
  issued: unknown
  masterKey: SecretKeyHandle
  /** The 32-byte Account Secret; not modified. */
  accountSecret: Uint8Array
}

/**
 * Panel: checks the request and that Identity's context repeats its own API origin, web origin,
 * extension ID, account, organization and the request's nonce within the 60-second lifetime, then
 * seals `masterKey || accountSecret` to the request's key inside the core. Returns the `offer`
 * envelope; the panel forwards the sealed grant unchanged.
 */
export async function sealExtensionConnectMaterial(input: SealExtensionConnectMaterialInput): Promise<ExtensionConnectEnvelope> {
  await coreReady()
  const accountSecret = input.accountSecret instanceof Uint8Array ? input.accountSecret : new Uint8Array(0)
  const envelope = withKey(input.masterKey, (masterKey) => call((core) => core.extensionConnectSealMaterial(
    toCoreJson(input.authority), toCoreJson(input.request), toCoreJson(input.issued), masterKey, accountSecret,
  ), connectOrHandleError))
  return JSON.parse(envelope) as ExtensionConnectEnvelope
}

/**
 * Values the extension takes from its active configuration, the browser-authored
 * `port.sender.origin`, `chrome.runtime.id` and its declined-account marker.
 */
export interface ExtensionConnectExpected {
  apiOrigin: string
  webOrigin: string
  senderOrigin: string
  extensionId: string
  declinedAccountId: string | null
}

export interface ExtensionConnectOpened {
  /** The checked envelope context, to bind Identity's redeem response. */
  context: ExtensionConnectContext
  /** Canonical base64url grant secret for the redeem request. */
  grantSecret: string
  masterKey: SecretKeyHandle
  /** The 32-byte Account Secret for the browser device wrapper; wipe it after storing. */
  accountSecret: Uint8Array
}

export interface ExtensionConnectRecipient {
  /** The `request` message to send: a fresh connect nonce and one-time X-Wing public key. */
  readonly request: ExtensionConnectRequest
  /** Opens the one `offer` of this request; the one-time key is consumed whether or not it opens. */
  open(offer: unknown, expected: ExtensionConnectExpected): Promise<ExtensionConnectOpened>
  /** Wipes the one-time key without opening, for example on timeout or Port loss. */
  dispose(): void
}

/** The core object behind a recipient; also built from a fixed seed by the test-vectors core. */
export interface ExtensionConnectRecipientKeys {
  readonly publicKey: string
  readonly connectNonce: string
  open(offerJson: string, expectedJson: string): {
    readonly contextJson: string
    readonly grantSecret: string
    readonly accountSecret: Uint8Array
    takeMasterKey(): SecretKeyHandle
    free(): void
  }
  free(): void
}

export function extensionConnectRecipientFromKeys(keys: ExtensionConnectRecipientKeys): ExtensionConnectRecipient {
  let disposed = false
  const dispose = () => {
    if (!disposed) { disposed = true; keys.free() }
  }
  return {
    request: Object.freeze({ type: 'request', connectNonce: keys.connectNonce, recipientPublicKey: keys.publicKey }),
    dispose,
    async open(offer, expected) {
      try {
        if (disposed) throw new ExtensionConnectError('cancelled')
        const offerJson = toCoreJson(offer)
        const expectedJson = toCoreJson(expected)
        await coreReady()
        if (disposed) throw new ExtensionConnectError('cancelled')
        const opened = call(() => keys.open(offerJson, expectedJson), connectError)
        try {
          return {
            context: JSON.parse(opened.contextJson) as ExtensionConnectContext,
            grantSecret: opened.grantSecret,
            accountSecret: opened.accountSecret,
            masterKey: opened.takeMasterKey(),
          }
        } finally {
          opened.free()
        }
      } finally {
        dispose()
      }
    },
  }
}

/** Extension: a RAM-only recipient for one request; never persisted. */
export async function createExtensionConnectRecipient(): Promise<ExtensionConnectRecipient> {
  await coreReady()
  return extensionConnectRecipientFromKeys(call(() => core().ExtensionConnectRecipientKeys.generate(), connectError))
}

/**
 * Extension, after redeem: Identity's response over its own TLS request must repeat the opened
 * context, name its account in the session and key context, and carry the key context whose
 * digest the envelope bound (`binding`); the MasterKey must unwrap the member private key matching
 * `keyContext.publicKey` (`member-key-mismatch`). Returns that member private key. Only these
 * cryptographic bindings are checked, not the response shape.
 */
export function verifyExtensionConnectRedeem(context: ExtensionConnectContext, response: unknown, masterKey: SecretKeyHandle): SecretKeyHandle {
  return withKey(masterKey, (key) => call((core) => core.extensionConnectVerifyRedeem(
    toCoreJson(context), toCoreJson(response), key,
  ), connectOrHandleError))
}
