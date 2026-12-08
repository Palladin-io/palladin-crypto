import { call } from './core/wasm'
import { fromBase64Url, toBase64Url } from './encoding'
import { generateXWingSeed, XWING_PUBLIC_KEY_BYTES, xwingPublicKey } from './key-wrapper/suites/xwing-kem'
import { equalBytes } from './key-wrapper/suites/x25519-sealed-box-v1'
import { sha256Digest } from './portable-sha256'
import { getCryptoProvider } from './provider/active-provider'
import { singleUseSession } from './single-use-session'

/** Device pairing protocol 2 of palladin-protocol `identity-kdf/v3` (Secret Key transfer). */
export const DEVICE_PAIRING_PROTOCOL_VERSION = 2
export const DEVICE_PAIRING_SESSION_LIFETIME_SECONDS = 300

export type PairingErrorCode =
  | 'malformed-qr'
  | 'malformed-envelope'
  | 'sas-not-confirmed'
  | 'recipient-key-digest-mismatch'
  | 'aead-failure'
  | 'expired-session'
  | 'consumed-session'

/** Carries only a contract error code; never key material. */
export class PairingError extends Error {
  readonly code: PairingErrorCode

  constructor(code: PairingErrorCode) {
    super(code)
    this.name = 'PairingError'
    this.code = code
  }
}

export interface PairingKeyPair {
  publicKey: Uint8Array
  /** 32-byte seed. Memory only; `wipe` when the transfer ends. */
  privateKey: Uint8Array
}

export type PairingQr =
  | { flow: 'recipient-shows-qr', transferId: string, recipientPublicKeyDigest: string }
  | { flow: 'sender-shows-qr', transferId: string, challenge: string }

/**
 * Session values both devices agree on. `transferId` and `challenge` are the
 * canonical base64url values of the session; `recipientPublicKey` is the key
 * the backend relays for that session.
 */
export interface PairingSession {
  accountId: string
  transferId: string
  challenge: string
  recipientPublicKey: Uint8Array
}

export interface PairingEnvelope {
  kemCiphertext: string
  ciphertext: string
}

const QR_PREFIX = { 'recipient-shows-qr': 'palladin-pair:v2:r:', 'sender-shows-qr': 'palladin-pair:v2:s:' } as const
const TRANSFER_ID_BYTES = 16
const CHALLENGE_BYTES = 32
const DIGEST_BYTES = 32
const ENVELOPE_FIELDS = 'ciphertext,kemCiphertext'

function exact(value: unknown, length: number, code: PairingErrorCode): Uint8Array {
  try {
    if (typeof value === 'string') {
      const bytes = fromBase64Url(value, length)
      if (bytes.length === length) return bytes
    }
  } catch { /* mapped below */ }
  throw new PairingError(code)
}

export async function generatePairingKeyPair(): Promise<PairingKeyPair> {
  await getCryptoProvider().ready()
  const privateKey = await generateXWingSeed()
  return { privateKey, publicKey: xwingPublicKey(privateKey) }
}

export function encodePairingQr(qr: PairingQr): string {
  const value = qr.flow === 'recipient-shows-qr' ? qr.recipientPublicKeyDigest : qr.challenge
  exact(qr.transferId, TRANSFER_ID_BYTES, 'malformed-qr')
  exact(value, qr.flow === 'recipient-shows-qr' ? DIGEST_BYTES : CHALLENGE_BYTES, 'malformed-qr')
  return `${QR_PREFIX[qr.flow]}${qr.transferId}.${value}`
}

export function parsePairingQr(payload: string): PairingQr {
  if (typeof payload !== 'string' || payload.length > 128) throw new PairingError('malformed-qr')
  for (const flow of ['recipient-shows-qr', 'sender-shows-qr'] as const) {
    if (!payload.startsWith(QR_PREFIX[flow])) continue
    const parts = payload.slice(QR_PREFIX[flow].length).split('.')
    if (parts.length !== 2) break
    const [transferId, value] = parts
    exact(transferId, TRANSFER_ID_BYTES, 'malformed-qr')
    exact(value, flow === 'sender-shows-qr' ? CHALLENGE_BYTES : DIGEST_BYTES, 'malformed-qr')
    return flow === 'sender-shows-qr'
      ? { flow, transferId, challenge: value }
      : { flow, transferId, recipientPublicKeyDigest: value }
  }
  throw new PairingError('malformed-qr')
}

/** Canonical base64url SHA-256 of a recipient public key, as carried in the recipient QR. */
export function pairingRecipientKeyDigest(recipientPublicKey: Uint8Array): string {
  if (recipientPublicKey.length !== XWING_PUBLIC_KEY_BYTES) throw new PairingError('recipient-key-digest-mismatch')
  return toBase64Url(sha256Digest(recipientPublicKey))
}

const pairingError = (kind: string, detail: string): Error | undefined =>
  kind === 'PairingError' ? new PairingError(detail as PairingErrorCode) : undefined

/** `[accountId, transferId, challenge]`; a non-string identifier can never decode. */
function sessionFields(session: Omit<PairingSession, 'recipientPublicKey'>): string[] {
  const text = (value: unknown) => (typeof value === 'string' ? value : '\u0000')
  return [String(session.accountId), text(session.transferId), text(session.challenge)]
}

function recipientKey(session: PairingSession): Uint8Array {
  return session.recipientPublicKey instanceof Uint8Array ? session.recipientPublicKey : new Uint8Array(0)
}

export function encodePairingOffer(session: PairingSession): Uint8Array {
  return call((core) => core.pairingOffer(sessionFields(session), recipientKey(session)), pairingError)
}

/** SAS function shared with QR sign-in: first 50 bits of SHA-256(offerBytes), lowercase Crockford base32, 5-5. */
export function shortAuthenticationString(offerBytes: Uint8Array): string {
  return call((core) => core.pairingSas(offerBytes))
}

export function computePairingSas(session: PairingSession): string {
  return shortAuthenticationString(encodePairingOffer(session))
}

export type SealPairingInput = PairingSession & {
  /** The user confirmed that both devices show the same SAS. */
  sasConfirmed: true
} & (
  /** The digest scanned from the recipient's QR must match the key the backend relays. */
  | { flow: 'recipient-shows-qr', scannedRecipientPublicKeyDigest: string }
  | { flow: 'sender-shows-qr' }
)

/** Sender side: seals the Account Secret to the recipient after SAS confirmation. */
export async function sealAccountSecretForPairing(
  input: SealPairingInput,
  accountSecret: Uint8Array,
): Promise<PairingEnvelope> {
  if (input.sasConfirmed !== true) throw new PairingError('sas-not-confirmed')
  if (input.flow === 'recipient-shows-qr') {
    const scanned = exact(input.scannedRecipientPublicKeyDigest, DIGEST_BYTES, 'recipient-key-digest-mismatch')
    if (!equalBytes(scanned, sha256Digest(input.recipientPublicKey))) throw new PairingError('recipient-key-digest-mismatch')
  } else if (input.flow !== 'sender-shows-qr') {
    throw new PairingError('malformed-qr')
  }
  await getCryptoProvider().ready()
  const [kemCiphertext, ciphertext] = call((core) => core.pairingSeal(sessionFields(input), recipientKey(input), accountSecret), pairingError)
  return { kemCiphertext, ciphertext }
}

export async function openPairingEnvelope(
  session: Omit<PairingSession, 'recipientPublicKey'>,
  keyPair: PairingKeyPair,
  envelope: PairingEnvelope,
): Promise<Uint8Array> {
  if (typeof envelope !== 'object' || envelope === null || Object.keys(envelope).sort().join() !== ENVELOPE_FIELDS) {
    throw new PairingError('malformed-envelope')
  }
  await getCryptoProvider().ready()
  const kem = typeof envelope.kemCiphertext === 'string' ? envelope.kemCiphertext : '\u0000'
  const sealed = typeof envelope.ciphertext === 'string' ? envelope.ciphertext : '\u0000'
  return call((core) => core.pairingOpen(sessionFields(session), keyPair.privateKey, kem, sealed), pairingError)
}

export interface PairingRecipientSession {
  /** Opens the one claim of this session; `atMs` defaults to the current time. */
  open(envelope: PairingEnvelope, atMs?: number): Promise<Uint8Array>
  /** Ends the session without a claim, for example when the user cancels, and wipes the pairing key. */
  dispose(): void
}

/**
 * Recipient side over the whole session: opens at most one envelope within
 * `DEVICE_PAIRING_SESSION_LIFETIME_SECONDS` of `createdAtMs` and wipes the
 * pairing key after the first claim, whether it succeeds, expires or fails,
 * and at the end of the lifetime even when no claim arrives.
 */
export function createPairingRecipientSession(
  session: Omit<PairingSession, 'recipientPublicKey'>,
  keyPair: PairingKeyPair,
  createdAtMs: number = Date.now(),
): PairingRecipientSession {
  const gate = singleUseSession<Uint8Array>(keyPair.privateKey, createdAtMs, DEVICE_PAIRING_SESSION_LIFETIME_SECONDS, {
    expired: () => new PairingError('expired-session'),
    consumed: () => new PairingError('consumed-session'),
  })
  return {
    open: (envelope, atMs = Date.now()) => gate.claim(atMs, () => openPairingEnvelope(session, keyPair, envelope)),
    dispose: gate.dispose,
  }
}
