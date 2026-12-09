import { call } from './core/wasm'
import { keyHandleError, SecretKeyHandle, withKey, type KeyInput } from './key-handle'
import { fromBase64Url } from './encoding'
import { getCryptoProvider } from './provider/active-provider'
import { wipe } from './sodium'
import { decodeUuid } from './vault-v2-bytes'
import { XWING_CIPHERTEXT_BYTES } from './key-wrapper/suites/xwing-kem'

export const ACCOUNT_RECOVERY_CHALLENGE_MAGIC = 'PLDNRCV1'
export const ACCOUNT_RECOVERY_PROOF_BYTES = 32
export const ACCOUNT_RECOVERY_CHALLENGE_PLAINTEXT_BYTES = 8 + 16 + ACCOUNT_RECOVERY_PROOF_BYTES
export const ACCOUNT_RECOVERY_CHALLENGE_SEALED_BYTES = ACCOUNT_RECOVERY_CHALLENGE_PLAINTEXT_BYTES + 48


const MAGIC = new TextEncoder().encode(ACCOUNT_RECOVERY_CHALLENGE_MAGIC)
const USER_ID_OFFSET = MAGIC.length
const SECRET_OFFSET = USER_ID_OFFSET + 16
const KEY_BYTES = 32

export type AccountRecoveryChallengeErrorCode = 'malformed-envelope' | 'aead-failure'

/** Carries only a contract error code; never key material. */
export class AccountRecoveryChallengeError extends Error {
  readonly code: AccountRecoveryChallengeErrorCode

  constructor(code: AccountRecoveryChallengeErrorCode) {
    super('Account recovery challenge rejected')
    this.name = 'AccountRecoveryChallengeError'
    this.code = code
  }
}

function openInCore(version: 2, challenge: string, userId: string, privateKey: KeyInput): Uint8Array {
  if (typeof challenge !== 'string') throw new AccountRecoveryChallengeError('malformed-envelope')
  if (typeof userId !== 'string' || !(privateKey instanceof Uint8Array || privateKey instanceof SecretKeyHandle)) {
    throw new AccountRecoveryChallengeError('aead-failure')
  }
  return withKey('member-private-key', privateKey, (key) => call((core) => core.openAccountRecoveryChallenge(version, challenge, userId, key),
    (kind, detail) => kind === 'AccountRecoveryChallengeError'
      ? new AccountRecoveryChallengeError(detail as AccountRecoveryChallengeErrorCode)
      : keyHandleError(kind, detail)))
}

// v1 stays on the CryptoProvider so the provider wipes the opened plaintext it allocated.
function decodePackage(value: string, bytes: number): Uint8Array {
  try {
    const decoded = fromBase64Url(value, bytes)
    if (decoded.length === bytes) return decoded
  } catch { /* mapped below */ }
  throw new AccountRecoveryChallengeError('malformed-envelope')
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false
  let difference = 0
  for (let index = 0; index < left.length; index++) difference |= left[index] ^ right[index]
  return difference === 0
}

/**
 * Opens a `POST api/account/recovery/challenge` package with the account's
 * X25519 private key and returns the 32-byte `recoveryProof` (encode it with
 * `toBase64Url`, then `wipe` it).
 *
 * `userId` must come from the caller's authenticated session, never from the
 * challenge response. The magic and user binding stop a server from submitting
 * another sealed package addressed to the same key (for example a Vault-key
 * wrapper) and harvesting its plaintext as "proof".
 */
export async function openAccountRecoveryChallenge(
  sealedChallenge: string,
  userId: string,
  recipientPrivateKey: Uint8Array,
): Promise<Uint8Array> {
  const sealed = decodePackage(sealedChallenge, ACCOUNT_RECOVERY_CHALLENGE_SEALED_BYTES)
  let opened: Uint8Array | undefined
  let publicKey: Uint8Array | undefined
  try {
    const expectedUserId = decodeUuid(userId)
    if (recipientPrivateKey.length !== KEY_BYTES) throw new AccountRecoveryChallengeError('aead-failure')
    const provider = getCryptoProvider()
    await provider.ready()
    publicKey = provider.scalarMultBase(recipientPrivateKey)
    opened = provider.boxSealOpen(sealed, publicKey, recipientPrivateKey)
    if (opened.length !== ACCOUNT_RECOVERY_CHALLENGE_PLAINTEXT_BYTES
      || !equalBytes(opened.subarray(0, USER_ID_OFFSET), MAGIC)
      || !equalBytes(opened.subarray(USER_ID_OFFSET, SECRET_OFFSET), expectedUserId)) {
      throw new AccountRecoveryChallengeError('aead-failure')
    }
    return opened.slice(SECRET_OFFSET)
  } catch {
    throw new AccountRecoveryChallengeError('aead-failure')
  } finally {
    if (opened) wipe(opened)
    if (publicKey) wipe(publicKey)
  }
}


export const ACCOUNT_RECOVERY_CHALLENGE_V2_BYTES = XWING_CIPHERTEXT_BYTES + ACCOUNT_RECOVERY_PROOF_BYTES + 16

export async function openAccountRecoveryChallengeV2(
  challenge: string,
  userId: string,
  memberPrivateKey: KeyInput,
): Promise<Uint8Array> {
  return openInCore(2, challenge, userId, memberPrivateKey)
}
