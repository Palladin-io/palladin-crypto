/**
 * Passkeys for external services: WebAuthn registration, assertion and key import over a
 * `passkey` MemberSecret.
 *
 * SECURITY: nothing here checks an origin. The caller must take the origin from the browser, never
 * from the page, check that the rpId is the origin's host or a registrable parent of it (HTTPS,
 * Public Suffix List), and obtain the user's approval in Palladin's own UI: the authenticator
 * flags assert user presence and verification. Only the assertion may reach the page.
 */
import type { MemberSecretV1, PasskeyContentV1 } from './current-vault-plaintext'
import { plaintextError } from './current-vault-plaintext'
import { toCoreJson } from './core/json'
import { call } from './core/wasm'
import { fromBase64Url } from './encoding'

export type PasskeyAlgorithm = PasskeyContentV1['algorithm']

export type PasskeyErrorCode =
  | 'unsupported-algorithm' | 'invalid-key' | 'expanded-key-only' | 'invalid-input' | 'not-a-passkey'
  | 'rp-id-mismatch' | 'invalid-client-data-hash' | 'operation-failed'

/** Carries only an error code; never a field value or key material. */
export class PasskeyError extends Error {
  readonly code: PasskeyErrorCode

  constructor(code: PasskeyErrorCode) {
    super(`Passkey operation rejected: ${code}`)
    this.name = 'PasskeyError'
    this.code = code
  }
}

export const passkeyError = (kind: string, detail: string): Error | undefined =>
  kind === 'PasskeyError' ? new PasskeyError(detail as PasskeyErrorCode) : plaintextError(kind, detail)

export interface CreatePasskeyInput {
  rpId: string
  rpName: string | null
  /** Canonical unpadded base64url of `user.id`, 1-64 bytes. */
  userHandle: string
  username: string
  userDisplayName: string | null
  /**
   * The `alg` of every `pubKeyCredParams` item whose type is `public-key`, in any order. Pass an
   * empty list only when the service sent an empty one: it selects the WebAuthn defaults.
   */
  algorithms: readonly number[]
  /** RFC 3339 UTC instant. */
  createdAt: string | null
}

export interface CreatedPasskey {
  /** The MemberSecret content, with the private key. Save the Entry before answering the page. */
  content: PasskeyContentV1
  attestationObject: Uint8Array
  authenticatorData: Uint8Array
  /** SubjectPublicKeyInfo for `getPublicKey()`. */
  publicKey: Uint8Array
  publicKeyAlgorithm: PasskeyAlgorithm
}

export interface PasskeyAssertion {
  credentialId: Uint8Array
  authenticatorData: Uint8Array
  signature: Uint8Array
  /** `null` for an imported passkey without one. */
  userHandle: Uint8Array | null
}

/** ML-DSA-65 whenever the service accepts it, whatever its order; else ES256. */
export function selectPasskeyAlgorithm(algorithms: readonly number[]): PasskeyAlgorithm {
  return call((core) => core.passkeySelectAlgorithm(toCoreJson(algorithms)), passkeyError) as PasskeyAlgorithm
}

/** `decode` is a parameter because `@palladin/crypto-testing` decodes with its own core. */
export function decodeCreatedPasskey(json: string, decode = fromBase64Url): CreatedPasskey {
  const created = JSON.parse(json) as Record<'attestationObject' | 'authenticatorData' | 'publicKey', string>
    & Pick<CreatedPasskey, 'content' | 'publicKeyAlgorithm'>
  return {
    content: created.content,
    attestationObject: decode(created.attestationObject),
    authenticatorData: decode(created.authenticatorData),
    publicKey: decode(created.publicKey),
    publicKeyAlgorithm: created.publicKeyAlgorithm,
  }
}

export function decodePasskeyAssertion(json: string, decode = fromBase64Url): PasskeyAssertion {
  const signed = JSON.parse(json) as Record<'credentialId' | 'authenticatorData' | 'signature', string> & { userHandle: string | null }
  return {
    credentialId: decode(signed.credentialId),
    authenticatorData: decode(signed.authenticatorData),
    signature: decode(signed.signature),
    userHandle: signed.userHandle === null ? null : decode(signed.userHandle),
  }
}

/** Creates a credential with a fresh key and a random 32-byte ID. */
export function createPasskey(input: CreatePasskeyInput): CreatedPasskey {
  return decodeCreatedPasskey(call((core) => core.passkeyCreate(toCoreJson(input)), passkeyError))
}

/**
 * Signs one assertion. `expectedRpId` is the rpId authorized for the live origin, never the one
 * read from the Entry; another site's passkey fails with `rp-id-mismatch`.
 */
export function signPasskeyAssertion(secret: MemberSecretV1, expectedRpId: string, clientDataHash: Uint8Array): PasskeyAssertion {
  return decodePasskeyAssertion(call((core) => core.passkeySign(toCoreJson(secret), expectedRpId, clientDataHash), passkeyError))
}

/** Checks an imported PKCS#8 key and returns the `algorithm` and `privateKey` to store. */
export function normalizePasskeyPrivateKey(pkcs8: Uint8Array): Pick<PasskeyContentV1, 'algorithm' | 'privateKey'> {
  const [algorithm, privateKey] = call((core) => core.passkeyNormalizePrivateKey(pkcs8), passkeyError)
  return { algorithm: Number(algorithm) as PasskeyAlgorithm, privateKey }
}
