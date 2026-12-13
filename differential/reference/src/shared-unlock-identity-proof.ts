import { fromBase64Url, toBase64Url } from './encoding'
import { SIGNATURE_SUITE } from './signature-suite/registry'
import { generateSigningKeyPair, signWithSuite } from './signature-suite/signature-suite'
import { wipe } from './sodium'

/** palladin-protocol `contracts/shared-unlock/v2/identity-proof.json` (hybrid Ed25519 + ML-DSA-65, key kind 9). */
export const SHARED_UNLOCK_IDENTITY_PROOF_PROTOCOL = 'palladin.shared-unlock.identity-proof.v2' as const
const SIGNATURE_SUITE_ID = SIGNATURE_SUITE.ed25519MlDsa65
const SIGNATURE_CONTEXT = 'PLDNV2SIG:SHARED-UNLOCK-PROOF:'
const PUBLIC_KEY_BYTES = 1984
export type SharedUnlockProofPurpose = 'consume' | 'commit'
export interface SharedUnlockIdentityProofContext {
  operationId: string
  challenge: string
  transcriptHash: string
  issuedAtMs: number
  expiresAtMs: number
}
const fields = ['operationId', 'challenge', 'transcriptHash', 'issuedAtMs', 'expiresAtMs'] as const
function reject(): never { throw new Error('Shared unlock Identity proof rejected') }
function binary(value: unknown, length = 32): string {
  if (typeof value !== 'string') reject()
  try { if (fromBase64Url(value, length).length !== length) reject() } catch { reject() }
  return value
}
function snapshot(value: SharedUnlockIdentityProofContext): Readonly<SharedUnlockIdentityProofContext> {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
    Object.keys(value).length !== fields.length || Object.keys(value).some(key => !fields.includes(key as typeof fields[number])) ||
    typeof value.operationId !== 'string' || !/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(value.operationId) ||
    value.operationId === '00000000-0000-0000-0000-000000000000' ||
    !Number.isSafeInteger(value.issuedAtMs) || !Number.isSafeInteger(value.expiresAtMs) ||
    value.issuedAtMs <= 0 || value.expiresAtMs <= value.issuedAtMs || value.expiresAtMs - value.issuedAtMs > 30_000) reject()
  binary(value.challenge)
  binary(value.transcriptHash)
  return Object.freeze({ ...value })
}
export function encodeSharedUnlockIdentityProof(
  expected: SharedUnlockIdentityProofContext,
  recipientProofPublicKey: string,
  purpose: SharedUnlockProofPurpose,
): Uint8Array {
  const c = snapshot(expected)
  binary(recipientProofPublicKey, PUBLIC_KEY_BYTES)
  if (purpose !== 'consume' && purpose !== 'commit') reject()
  const encoder = new TextEncoder()
  const context = encoder.encode(SIGNATURE_CONTEXT)
  const parts = [SHARED_UNLOCK_IDENTITY_PROOF_PROTOCOL, SIGNATURE_SUITE_ID, purpose, c.operationId,
    c.challenge, c.transcriptHash, recipientProofPublicKey, c.issuedAtMs, c.expiresAtMs]
    .map(value => encoder.encode(String(value)))
  const output = new Uint8Array(context.length + parts.reduce((n, part) => n + part.length + 4, 0))
  output.set(context)
  const view = new DataView(output.buffer)
  let offset = context.length
  for (const part of parts) {
    view.setUint32(offset, part.length, false)
    output.set(part, offset + 4)
    offset += part.length + 4
  }
  return output
}
export interface SharedUnlockIdentityProofSigner {
  readonly publicKey: string
  sign(expected: SharedUnlockIdentityProofContext, purpose: SharedUnlockProofPurpose): Promise<string>
  dispose(): void
}
export interface SharedUnlockIdentityProofSignerOptions {
  assertCurrent: (expected: Readonly<SharedUnlockIdentityProofContext>) => void
  now?: () => number
}

/** Generate before authorizing a handoff and bind publicKey through the verified
 * browser route. Sign consume, then commit, at most once each for one operation.
 * assertCurrent must use independent Identity/browser/lifecycle authority; this
 * helper cannot prove a browser identity or replace server-side single consume.
 * The 64-byte hybrid seed remains RAM-only and is wiped on commit or any error. */
export async function createSharedUnlockIdentityProofSigner(options: SharedUnlockIdentityProofSignerOptions): Promise<SharedUnlockIdentityProofSigner> {
  if (typeof options?.assertCurrent !== 'function') reject()
  const pair = await generateSigningKeyPair(SIGNATURE_SUITE_ID)
  return createSharedUnlockIdentityProofSignerWithKey(options, pair.privateKey, toBase64Url(pair.publicKey))
}

/** Fixed keys exist only to reproduce the shared protocol fixtures; production uses {@link createSharedUnlockIdentityProofSigner}. */
export function createSharedUnlockIdentityProofSignerWithKey(
  options: SharedUnlockIdentityProofSignerOptions,
  privateKey: Uint8Array,
  publicKey: string,
): SharedUnlockIdentityProofSigner {
  const { assertCurrent } = options
  if (typeof assertCurrent !== 'function') reject()
  const now = options.now ?? Date.now
  let stage: 'initial' | 'consumed' | 'signing' | 'disposed' = 'initial'
  let bound: Readonly<SharedUnlockIdentityProofContext> | undefined
  function dispose() { stage = 'disposed'; wipe(privateKey) }
  function current(expected: SharedUnlockIdentityProofContext): Readonly<SharedUnlockIdentityProofContext> {
    const value = snapshot(expected)
    if (bound && fields.some(field => bound![field] !== value[field])) reject()
    const time = now()
    if (!Number.isSafeInteger(time) || time < value.issuedAtMs || time >= value.expiresAtMs) reject()
    assertCurrent(value)
    // Reentrant disposal by an adapter callback still cancels the operation.
    if ((stage as string) === 'disposed') reject()
    return value
  }
  return {
    publicKey, dispose,
    async sign(expected, purpose) {
      try {
        if (stage === 'disposed' || stage === 'signing' || (stage === 'initial' ? purpose !== 'consume' : purpose !== 'commit')) reject()
        stage = 'signing'
        const context = current(expected)
        const signature = await signWithSuite(SIGNATURE_SUITE_ID, privateKey, SIGNATURE_CONTEXT,
          encodeSharedUnlockIdentityProof(context, publicKey, purpose))
        // Signing is asynchronous; authority is checked again immediately before the proof is released.
        current(context)
        bound = context
        stage = 'consumed'
        if (purpose === 'commit') dispose()
        return signature
      } catch { dispose(); return reject() }
    },
  }
}
