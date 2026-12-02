import { shortAuthenticationString } from './device-pairing'
import { fromBase64Url, toBase64Url } from './encoding'
import { ACCOUNT_SECRET_BYTES } from './identity-account-secret'
import {
  generateXWingSeed,
  openWithSingleUseKey,
  sealWithSingleUseKey,
  XWING_CIPHERTEXT_BYTES,
  XWING_PUBLIC_KEY_BYTES,
  XWING_SEED_BYTES,
  xwingDecapsulate,
  xwingEncapsulate,
  xwingPublicKey,
} from './key-wrapper/suites/xwing-kem'
import { equalBytes } from './key-wrapper/suites/x25519-sealed-box-v1'
import { deriveHkdfSha256, sha256Digest } from './portable-sha256'
import { getCryptoProvider } from './provider/active-provider'
import { singleUseSession } from './single-use-session'
import { wipe } from './sodium'
import { concatBytes, decodeUuid, encodeU16, encodeU32, encodeUtf8 } from './vault-v2-bytes'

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

const VERSION = encodeU16(QR_SIGN_IN_PROTOCOL_VERSION)
const OFFER_MAGIC = encodeUtf8('PLDNQS1O')
const TRANSCRIPT_MAGIC = encodeUtf8('PLDNQS1T')
const AAD_MAGIC = encodeUtf8('PLDNQS1A')
const KEK_INFO = encodeUtf8('palladin:qr-sign-in:v1:sign-in-material')
const ENVELOPE_SUITE = encodeUtf8(QR_SIGN_IN_ENVELOPE_SUITE_ID)
const ALLOWED_MEMBER_KEY_SUITES: readonly string[] = ['palladin-xwing-v1']
const QR_MAXIMUM_LENGTH = 160
const SIGN_IN_ID_BYTES = 16
const CHALLENGE_BYTES = 32
const DIGEST_BYTES = 32
const AEAD_TAG_BYTES = 16
const MEMBER_KEY_VERSION_OFFSET = XWING_SEED_BYTES
const SUITE_LENGTH_OFFSET = MEMBER_KEY_VERSION_OFFSET + 4
const SUITE_OFFSET = SUITE_LENGTH_OFFSET + 1
const MAXIMUM_SUITE_BYTES = 64
const FIXED_PLAINTEXT_BYTES = SUITE_OFFSET + ACCOUNT_SECRET_BYTES
const MINIMUM_CIPHERTEXT_BYTES = FIXED_PLAINTEXT_BYTES + 1 + AEAD_TAG_BYTES
const MAXIMUM_CIPHERTEXT_BYTES = FIXED_PLAINTEXT_BYTES + MAXIMUM_SUITE_BYTES + AEAD_TAG_BYTES

function exact(value: unknown, length: number, code: QrSignInErrorCode): Uint8Array {
  try {
    if (typeof value === 'string') {
      const bytes = fromBase64Url(value, length)
      if (bytes.length === length) return bytes
    }
  } catch { /* mapped below */ }
  throw new QrSignInError(code)
}

function ciphertextBytes(value: unknown): Uint8Array {
  try {
    if (typeof value === 'string') {
      const bytes = fromBase64Url(value, MAXIMUM_CIPHERTEXT_BYTES)
      if (bytes.length >= MINIMUM_CIPHERTEXT_BYTES) return bytes
    }
  } catch { /* mapped below */ }
  throw new QrSignInError('malformed-envelope')
}

function sessionBytes(session: QrSignInSession) {
  return {
    accountId: decodeUuid(session.accountId),
    signInId: exact(session.signInId, SIGN_IN_ID_BYTES, 'malformed-qr'),
    challenge: exact(session.challenge, CHALLENGE_BYTES, 'malformed-qr'),
    recipientDigest: exact(session.recipientPublicKeyDigest, DIGEST_BYTES, 'malformed-qr'),
  }
}

function transcriptHash(session: QrSignInSession, kemCiphertext: Uint8Array): Uint8Array {
  const { accountId, signInId, challenge, recipientDigest } = sessionBytes(session)
  return sha256Digest(concatBytes(
    TRANSCRIPT_MAGIC, VERSION, encodeU16(ENVELOPE_SUITE.length), ENVELOPE_SUITE,
    accountId, signInId, challenge, recipientDigest, sha256Digest(kemCiphertext),
  ))
}

function isPrintableAscii(value: string): boolean {
  return /^[\x21-\x7e]+$/.test(value)
}

function encodeMaterial(material: QrSignInMaterial): Uint8Array {
  const { memberPrivateKey, memberKeyVersion, memberKeySuiteId, accountSecret } = material
  if (!(memberPrivateKey instanceof Uint8Array) || memberPrivateKey.length !== XWING_SEED_BYTES
    || !(accountSecret instanceof Uint8Array) || accountSecret.length !== ACCOUNT_SECRET_BYTES
    || !Number.isInteger(memberKeyVersion) || memberKeyVersion < 1 || memberKeyVersion > 0xffffffff
    || typeof memberKeySuiteId !== 'string' || memberKeySuiteId.length > MAXIMUM_SUITE_BYTES || !isPrintableAscii(memberKeySuiteId)) {
    throw new QrSignInError('malformed-material')
  }
  if (!ALLOWED_MEMBER_KEY_SUITES.includes(memberKeySuiteId)) throw new QrSignInError('unsupported-member-key-suite')
  const suite = encodeUtf8(memberKeySuiteId)
  return concatBytes(memberPrivateKey, encodeU32(memberKeyVersion), Uint8Array.of(suite.length), suite, accountSecret)
}

function decodeMaterial(plaintext: Uint8Array): QrSignInMaterial {
  const suiteLength = plaintext[SUITE_LENGTH_OFFSET]
  if (suiteLength < 1 || suiteLength > MAXIMUM_SUITE_BYTES || plaintext.length !== FIXED_PLAINTEXT_BYTES + suiteLength) {
    throw new QrSignInError('malformed-material')
  }
  const memberKeyVersion = new DataView(plaintext.buffer, plaintext.byteOffset + MEMBER_KEY_VERSION_OFFSET, 4).getUint32(0, false)
  const memberKeySuiteId = String.fromCharCode(...plaintext.subarray(SUITE_OFFSET, SUITE_OFFSET + suiteLength))
  if (memberKeyVersion === 0 || !isPrintableAscii(memberKeySuiteId)) throw new QrSignInError('malformed-material')
  if (!ALLOWED_MEMBER_KEY_SUITES.includes(memberKeySuiteId)) throw new QrSignInError('unsupported-member-key-suite')
  return {
    memberPrivateKey: plaintext.slice(0, XWING_SEED_BYTES),
    memberKeyVersion,
    memberKeySuiteId,
    accountSecret: plaintext.slice(SUITE_OFFSET + suiteLength),
  }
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

export function encodeQrSignInOffer(session: QrSignInSession): Uint8Array {
  const { accountId, signInId, challenge, recipientDigest } = sessionBytes(session)
  return concatBytes(OFFER_MAGIC, VERSION, accountId, signInId, challenge, recipientDigest)
}

/**
 * Short authentication string both devices display. Phone: its own accountId
 * and the scanned QR values. Browser: the bound accountId from the claim
 * response, its own signInId and challenge and `qrSignInRecipientKeyDigest`
 * of its own public key.
 */
export function computeQrSignInSas(session: QrSignInSession): string {
  return shortAuthenticationString(encodeQrSignInOffer(session))
}

/**
 * Phone: seals the member private key and the Secret Key to the browser's
 * one-time key. The served challenge and key must match the scanned QR code,
 * so a backend cannot redirect the material to another key.
 */
export async function sealQrSignInEnvelope(input: SealQrSignInInput, material: QrSignInMaterial): Promise<QrSignInEnvelope> {
  if (input.sasConfirmed !== true) throw new QrSignInError('sas-not-confirmed')
  const session: QrSignInSession = {
    accountId: input.accountId,
    signInId: input.scanned?.signInId,
    challenge: input.scanned?.challenge,
    recipientPublicKeyDigest: input.scanned?.recipientPublicKeyDigest,
  }
  const scanned = sessionBytes(session)
  const servedChallenge = exact(input.served?.challenge, CHALLENGE_BYTES, 'challenge-mismatch')
  if (!equalBytes(servedChallenge, scanned.challenge)) throw new QrSignInError('challenge-mismatch')
  const recipientPublicKey = input.served.recipientPublicKey
  if (!(recipientPublicKey instanceof Uint8Array) || recipientPublicKey.length !== XWING_PUBLIC_KEY_BYTES
    || !equalBytes(sha256Digest(recipientPublicKey), scanned.recipientDigest)) {
    throw new QrSignInError('recipient-key-digest-mismatch')
  }
  const plaintext = encodeMaterial(material)
  let sharedSecret: Uint8Array | undefined
  let kek: Uint8Array | undefined
  try {
    await getCryptoProvider().ready()
    const encapsulated = await xwingEncapsulate(recipientPublicKey)
    sharedSecret = encapsulated.sharedSecret
    const transcript = transcriptHash(session, encapsulated.kemCiphertext)
    kek = deriveHkdfSha256(sharedSecret, transcript, KEK_INFO)
    return {
      kemCiphertext: toBase64Url(encapsulated.kemCiphertext),
      ciphertext: toBase64Url(sealWithSingleUseKey(kek, concatBytes(AAD_MAGIC, transcript), plaintext)),
    }
  } finally {
    wipe(plaintext)
    if (sharedSecret) wipe(sharedSecret)
    if (kek) wipe(kek)
  }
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
  const kemCiphertext = exact(approved.kemCiphertext, XWING_CIPHERTEXT_BYTES, 'malformed-envelope')
  const ciphertext = ciphertextBytes(approved.ciphertext)
  await getCryptoProvider().ready()
  const session: QrSignInSession = {
    accountId: boundAccountId,
    signInId: request.signInId,
    challenge: request.challenge,
    recipientPublicKeyDigest: toBase64Url(sha256Digest(xwingPublicKey(request.keyPair.privateKey))),
  }
  const transcript = transcriptHash(session, kemCiphertext)
  let sharedSecret: Uint8Array | undefined
  let kek: Uint8Array | undefined
  let plaintext: Uint8Array
  try {
    sharedSecret = xwingDecapsulate(kemCiphertext, request.keyPair.privateKey)
    kek = deriveHkdfSha256(sharedSecret, transcript, KEK_INFO)
    plaintext = openWithSingleUseKey(kek, concatBytes(AAD_MAGIC, transcript), ciphertext)
  } catch {
    throw new QrSignInError('aead-failure')
  } finally {
    if (sharedSecret) wipe(sharedSecret)
    if (kek) wipe(kek)
  }
  try {
    return decodeMaterial(plaintext)
  } finally {
    wipe(plaintext)
  }
}

/**
 * Browser, after sign-in: the opened member private key must belong to the
 * member key of the authenticated account response. On any mismatch the
 * material is wiped and the caller must discard the session.
 */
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
