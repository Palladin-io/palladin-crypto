import { shortAuthenticationString } from './device-pairing'
import { call } from './core/wasm'
import { keyHandleError, SecretKeyHandle, withKey, type KeyInput } from './key-handle'
import { fromBase64Url, toBase64Url } from './encoding'
import { generateXWingSeed, XWING_PUBLIC_KEY_BYTES, XWING_SEED_BYTES, xwingPublicKey } from './key-wrapper/suites/xwing-kem'
import { equalBytes } from './key-wrapper/suites/x25519-sealed-box-v1'
import { sha256Digest } from './portable-sha256'
import { getCryptoProvider } from './provider/active-provider'
import { singleUseSession } from './single-use-session'
import { wipe } from './sodium'

/** Passwordless QR sign-in of palladin-protocol `qr-sign-in/v1`. */
export const QR_SIGN_IN_PROTOCOL_VERSION = 1
export const QR_SIGN_IN_QR_PREFIX = 'palladin-qr-sign-in:v1:'
export const QR_SIGN_IN_ENVELOPE_SUITE_ID = 'palladin-qr-sign-in-xwing-v1'
export const QR_SIGN_IN_SESSION_LIFETIME_SECONDS = 300

export type QrSignInErrorCode =
  | 'malformed-qr'
  | 'challenge-mismatch'
  | 'recipient-key-digest-mismatch'
  | 'sas-not-confirmed'
  | 'malformed-envelope'
  | 'aead-failure'
  | 'claimed-account-mismatch'
  | 'malformed-material'
  | 'unsupported-member-key-suite'
  | 'member-key-mismatch'
  | 'sign-in-expired'
  | 'sign-in-consumed'

/** Carries only a contract error code; never key material. */
export class QrSignInError extends Error {
  readonly code: QrSignInErrorCode

  constructor(code: QrSignInErrorCode) {
    super(code)
    this.name = 'QrSignInError'
    this.code = code
  }
}

export interface QrSignInKeyPair {
  publicKey: Uint8Array
  /** 32-byte seed. Memory only; `wipe` when the sign-in ends. */
  privateKey: Uint8Array
}

/** Browser state: its own one-time key pair and the session values the backend issued for it. */
export interface QrSignInRequest {
  signInId: string
  challenge: string
  keyPair: QrSignInKeyPair
}

/** Values carried by the QR code, as canonical base64url. */
export interface QrSignInQr {
  signInId: string
  challenge: string
  recipientPublicKeyDigest: string
}

/** SAS input: the QR values plus the account the phone is signed in to (browser: the bound account). */
export interface QrSignInSession extends QrSignInQr {
  accountId: string
}

export interface QrSignInEnvelope {
  kemCiphertext: string
  ciphertext: string
}

/** The claim fields of the `approved` claim response, without the session fields. */
export interface QrSignInApprovedClaim extends QrSignInEnvelope {
  state: 'approved'
  accountId: string
}

export interface QrSignInMaterial {
  /** 32-byte X-Wing seed of the account's current member key. Memory only. */
  memberPrivateKey: Uint8Array
  memberKeyVersion: number
  memberKeySuiteId: string
  /** 32-byte Account Secret (Secret Key). */
  accountSecret: Uint8Array
}

/** Member key of the authenticated account response, used to verify the opened material. */
export interface QrSignInAccountMemberKey {
  memberPublicKey: Uint8Array
  memberKeyVersion: number
  memberKeySuiteId: string
}

export interface SealQrSignInInput {
  /** The phone's own authenticated account. */
  accountId: string
  /** Parsed from the QR code on the browser screen. */
  scanned: QrSignInQr
  /** Returned by `GET api/account/qr-sign-ins/{signInId}`. */
  served: { challenge: string, recipientPublicKey: Uint8Array }
  /** The user confirmed that both devices show the same SAS and approved with biometrics. */
  sasConfirmed: true
}

const ALLOWED_MEMBER_KEY_SUITES: readonly string[] = ['palladin-xwing-v1']
const QR_MAXIMUM_LENGTH = 160
const SIGN_IN_ID_BYTES = 16
const CHALLENGE_BYTES = 32
const DIGEST_BYTES = 32
const MEMBER_KEY_VERSION_OFFSET = XWING_SEED_BYTES
const SUITE_LENGTH_OFFSET = MEMBER_KEY_VERSION_OFFSET + 4
const SUITE_OFFSET = SUITE_LENGTH_OFFSET + 1

function exact(value: unknown, length: number, code: QrSignInErrorCode): Uint8Array {
  try {
    if (typeof value === 'string') {
      const bytes = fromBase64Url(value, length)
      if (bytes.length === length) return bytes
    }
  } catch { /* mapped below */ }
  throw new QrSignInError(code)
}







/** Browser: fresh one-time X-Wing key pair; never persisted. */
export async function generateQrSignInKeyPair(): Promise<QrSignInKeyPair> {
  await getCryptoProvider().ready()
  const privateKey = await generateXWingSeed()
  return { privateKey, publicKey: xwingPublicKey(privateKey) }
}

/** Canonical base64url SHA-256 of a one-time recipient public key, as carried in the QR code. */
export function qrSignInRecipientKeyDigest(recipientPublicKey: Uint8Array): string {
  if (!(recipientPublicKey instanceof Uint8Array) || recipientPublicKey.length !== XWING_PUBLIC_KEY_BYTES) {
    throw new QrSignInError('recipient-key-digest-mismatch')
  }
  return toBase64Url(sha256Digest(recipientPublicKey))
}

/** Browser: QR payload for its own request; the key digest is computed from its own key pair. */
export function encodeQrSignInQr(request: QrSignInRequest): string {
  const recipientPublicKeyDigest = qrSignInRecipientKeyDigest(request.keyPair.publicKey)
  exact(request.signInId, SIGN_IN_ID_BYTES, 'malformed-qr')
  exact(request.challenge, CHALLENGE_BYTES, 'malformed-qr')
  return `${QR_SIGN_IN_QR_PREFIX}${request.signInId}.${request.challenge}.${recipientPublicKeyDigest}`
}

/** Phone: parses a scanned QR code; device-pairing codes and any malformed payload fail closed. */
export function parseQrSignInQr(payload: string): QrSignInQr {
  if (typeof payload !== 'string' || payload.length > QR_MAXIMUM_LENGTH || !payload.startsWith(QR_SIGN_IN_QR_PREFIX)) {
    throw new QrSignInError('malformed-qr')
  }
  const parts = payload.slice(QR_SIGN_IN_QR_PREFIX.length).split('.')
  if (parts.length !== 3) throw new QrSignInError('malformed-qr')
  const [signInId, challenge, recipientPublicKeyDigest] = parts
  exact(signInId, SIGN_IN_ID_BYTES, 'malformed-qr')
  exact(challenge, CHALLENGE_BYTES, 'malformed-qr')
  exact(recipientPublicKeyDigest, DIGEST_BYTES, 'malformed-qr')
  return { signInId, challenge, recipientPublicKeyDigest }
}

const qrError = (kind: string, detail: string): Error | undefined =>
  kind === 'QrSignInError' ? new QrSignInError(detail as QrSignInErrorCode) : undefined
const qrOrHandleError = (kind: string, detail: string): Error | undefined => qrError(kind, detail) ?? keyHandleError(kind, detail)

/** A non-string field can never decode; the core reports it with the contract code. */
const text = (value: unknown): string => (typeof value === 'string' ? value : '\u0000')

function sessionFields(session: QrSignInSession): string[] {
  return [String(session.accountId), text(session.signInId), text(session.challenge), text(session.recipientPublicKeyDigest)]
}

export function encodeQrSignInOffer(session: QrSignInSession): Uint8Array {
  return call((core) => core.qrSignInOffer(sessionFields(session)), qrError)
}

export function computeQrSignInSas(session: QrSignInSession): string {
  return shortAuthenticationString(encodeQrSignInOffer(session))
}

/**
 * Phone: seals the member private key and the Secret Key to the browser's
 * one-time key. The served challenge and key must match the scanned QR code,
 * so a backend cannot redirect the material to another key.
 */
/** {@link QrSignInMaterial} whose Member private key may be a handle (the phone's sealing side). */
export type QrSignInSealMaterial = Omit<QrSignInMaterial, 'memberPrivateKey'> & { memberPrivateKey: KeyInput }

export async function sealQrSignInEnvelope(input: SealQrSignInInput, material: QrSignInSealMaterial): Promise<QrSignInEnvelope> {
  if (input.sasConfirmed !== true) throw new QrSignInError('sas-not-confirmed')
  const session: QrSignInSession = {
    accountId: input.accountId,
    signInId: input.scanned?.signInId,
    challenge: input.scanned?.challenge,
    recipientPublicKeyDigest: input.scanned?.recipientPublicKeyDigest,
  }
  const recipientPublicKey = input.served?.recipientPublicKey
  const bytes = (value: unknown) => (value instanceof Uint8Array ? value : undefined)
  await getCryptoProvider().ready()
  const version = typeof material.memberKeyVersion === 'number' ? material.memberKeyVersion : Number.NaN
  const suite = typeof material.memberKeySuiteId === 'string' ? material.memberKeySuiteId : undefined
  const memberKey = material.memberPrivateKey
  const [kemCiphertext, ciphertext] = memberKey instanceof SecretKeyHandle || memberKey instanceof Uint8Array
    ? withKey('member-private-key', memberKey, (key) => call((core) => core.qrSignInSeal(
      sessionFields(session), text(input.served?.challenge), bytes(recipientPublicKey), key, version, suite, bytes(material.accountSecret),
    ), qrOrHandleError))
    : call((core) => core.qrSignInSealWithoutMemberKey(
      sessionFields(session), text(input.served?.challenge), bytes(recipientPublicKey), version, suite, bytes(material.accountSecret),
    ), qrError)
  return { kemCiphertext, ciphertext }
}

const CLAIM_FIELDS = ['accountId', 'ciphertext', 'kemCiphertext', 'state'] as const

function assertApprovedClaimFields(value: unknown): asserts value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) throw new QrSignInError('malformed-envelope')
  const keys = Object.keys(value)
  if (keys.length !== CLAIM_FIELDS.length || !keys.every((key) => (CLAIM_FIELDS as readonly string[]).includes(key))
    || (value as Record<string, unknown>).state !== 'approved') {
    throw new QrSignInError('malformed-envelope')
  }
}

/**
 * Browser: splits the `200 approved` claim response into the claim and the
 * session fields. `sessionFields` names the fields of the password sign-in
 * response; their values are returned unvalidated. Every other field, a
 * missing claim field or another state fails with `malformed-envelope`.
 */
export function parseQrSignInApprovedClaim<TField extends string>(
  response: unknown,
  sessionFields: readonly TField[],
): { claim: QrSignInApprovedClaim, session: Partial<Record<TField, unknown>> } {
  if (sessionFields.some((field) => (CLAIM_FIELDS as readonly string[]).includes(field))) {
    throw new TypeError('Session fields must not include claim fields')
  }
  if (typeof response !== 'object' || response === null || Array.isArray(response)) throw new QrSignInError('malformed-envelope')
  const fields = Object.keys(response)
  const record = response as Record<string, unknown>
  const claimFields = fields.filter((field) => !(sessionFields as readonly string[]).includes(field))
  const claim = Object.fromEntries(claimFields.map((field) => [field, record[field]]))
  assertApprovedClaimFields(claim)
  const session: Partial<Record<TField, unknown>> = {}
  for (const field of sessionFields) if (Object.hasOwn(record, field)) session[field] = record[field]
  return { claim: claim as unknown as QrSignInApprovedClaim, session }
}

/**
 * Browser: opens the approved envelope. `request` is the browser's own state
 * and `boundAccountId` the account from the bound claim response that entered
 * the SAS; values echoed by the approved response are never used as bindings.
 * Call `assertQrSignInMemberKey` before using the result.
 */
export async function openQrSignInEnvelope(
  request: QrSignInRequest,
  boundAccountId: string,
  approved: QrSignInApprovedClaim,
): Promise<QrSignInMaterial> {
  assertApprovedClaimFields(approved)
  if (approved.accountId !== boundAccountId) throw new QrSignInError('claimed-account-mismatch')
  if (!(request.keyPair.privateKey instanceof Uint8Array) || request.keyPair.privateKey.length !== XWING_SEED_BYTES) {
    throw new QrSignInError('aead-failure')
  }
  await getCryptoProvider().ready()
  const session = [String(boundAccountId), text(request.signInId), text(request.challenge), '']
  const plaintext = call((core) => core.qrSignInOpen(session, request.keyPair.privateKey, text(approved.kemCiphertext), text(approved.ciphertext)), qrError)
  try {
    const suiteLength = plaintext[SUITE_LENGTH_OFFSET]
    return {
      memberPrivateKey: plaintext.slice(0, XWING_SEED_BYTES),
      memberKeyVersion: new DataView(plaintext.buffer, plaintext.byteOffset + MEMBER_KEY_VERSION_OFFSET, 4).getUint32(0, false),
      memberKeySuiteId: String.fromCharCode(...plaintext.subarray(SUITE_OFFSET, SUITE_OFFSET + suiteLength)),
      accountSecret: plaintext.slice(SUITE_OFFSET + suiteLength),
    }
  } finally {
    wipe(plaintext)
  }
}

export function assertQrSignInMemberKey(material: QrSignInMaterial, account: QrSignInAccountMemberKey): void {
  let matches = false
  try {
    matches = account.memberPublicKey instanceof Uint8Array
      && account.memberPublicKey.length === XWING_PUBLIC_KEY_BYTES
      && material.memberKeyVersion === account.memberKeyVersion
      && material.memberKeySuiteId === account.memberKeySuiteId
      && ALLOWED_MEMBER_KEY_SUITES.includes(account.memberKeySuiteId)
      && equalBytes(xwingPublicKey(material.memberPrivateKey), account.memberPublicKey)
  } catch {
    matches = false
  }
  if (matches) return
  if (material.memberPrivateKey instanceof Uint8Array) wipe(material.memberPrivateKey)
  if (material.accountSecret instanceof Uint8Array) wipe(material.accountSecret)
  throw new QrSignInError('member-key-mismatch')
}

export interface QrSignInBrowserSession {
  /** Opens the one approved claim of this session; `atMs` defaults to the current time. */
  open(boundAccountId: string, approved: QrSignInApprovedClaim, atMs?: number): Promise<QrSignInMaterial>
  /** Ends the session without a claim, for example on rejection or cancel, and wipes the one-time key. */
  dispose(): void
}

/**
 * Browser over the whole session: opens at most one approved claim within
 * `QR_SIGN_IN_SESSION_LIFETIME_SECONDS` of `createdAtMs` and wipes the
 * one-time key after the first claim, whether it succeeds, expires or fails,
 * and at the end of the lifetime even when no claim arrives.
 */
export function createQrSignInBrowserSession(request: QrSignInRequest, createdAtMs: number = Date.now()): QrSignInBrowserSession {
  const gate = singleUseSession<QrSignInMaterial>(request.keyPair.privateKey, createdAtMs, QR_SIGN_IN_SESSION_LIFETIME_SECONDS, {
    expired: () => new QrSignInError('sign-in-expired'),
    consumed: () => new QrSignInError('sign-in-consumed'),
  })
  return {
    open: (boundAccountId, approved, atMs = Date.now()) => gate.claim(atMs, () => openQrSignInEnvelope(request, boundAccountId, approved)),
    dispose: gate.dispose,
  }
}
