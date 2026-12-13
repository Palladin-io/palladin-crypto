import { toCoreJson } from './core/json'
import { call } from './core/wasm'
import { toBase64Url } from './encoding'
import { SIGNATURE_SUITE } from './signature-suite/registry'
import { generateSigningKeyPairHandle, signWithSuite } from './signature-suite/signature-suite'
import type { SecretKeyHandle } from './key-handle'

/** palladin-protocol `contracts/shared-unlock/v2/identity-proof.json` (hybrid Ed25519 + ML-DSA-65, key kind 9). */
export const SHARED_UNLOCK_IDENTITY_PROOF_PROTOCOL = 'palladin.shared-unlock.identity-proof.v2' as const
const SIGNATURE_SUITE_ID = SIGNATURE_SUITE.ed25519MlDsa65
const SIGNATURE_CONTEXT = 'PLDNV2SIG:SHARED-UNLOCK-PROOF:'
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
function snapshot(value: SharedUnlockIdentityProofContext): Readonly<SharedUnlockIdentityProofContext> {
  if (!call((core) => core.sharedUnlockIdentityProofContext(toCoreJson(value)))) reject()
  return Object.freeze({ ...value })
}
export function encodeSharedUnlockIdentityProof(
  expected: SharedUnlockIdentityProofContext,
  recipientProofPublicKey: string,
  purpose: SharedUnlockProofPurpose,
): Uint8Array {
  return call((core) => core.sharedUnlockIdentityProof(toCoreJson(expected), toCoreJson(recipientProofPublicKey), toCoreJson(purpose))) ?? reject()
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
 * The hybrid private key stays in the core and is freed on commit or any error. */
export async function createSharedUnlockIdentityProofSigner(options: SharedUnlockIdentityProofSignerOptions): Promise<SharedUnlockIdentityProofSigner> {
  if (typeof options?.assertCurrent !== 'function') reject()
  const pair = await generateSigningKeyPairHandle(SIGNATURE_SUITE_ID)
  return createSharedUnlockIdentityProofSignerWithKey(options, pair.privateKey, toBase64Url(pair.publicKey))
}

/** Fixed keys exist only to reproduce the shared protocol fixtures; production uses {@link createSharedUnlockIdentityProofSigner}. */
export function createSharedUnlockIdentityProofSignerWithKey(
  options: SharedUnlockIdentityProofSignerOptions,
  privateKey: SecretKeyHandle,
  publicKey: string,
): SharedUnlockIdentityProofSigner {
  const { assertCurrent } = options
  if (typeof assertCurrent !== 'function') reject()
  const now = options.now ?? Date.now
  let stage: 'initial' | 'consumed' | 'signing' | 'disposed' = 'initial'
  let bound: Readonly<SharedUnlockIdentityProofContext> | undefined
  function dispose() { if (stage !== 'disposed') privateKey.free(); stage = 'disposed' }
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
