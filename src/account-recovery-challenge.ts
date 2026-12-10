import { call } from './core/wasm'
import { keyHandleError, SecretKeyHandle, withKey, type KeyInput } from './key-handle'
import { XWING_CIPHERTEXT_BYTES } from './key-wrapper/suites/xwing-kem'

export const ACCOUNT_RECOVERY_CHALLENGE_MAGIC = 'PLDNRCV1'
export const ACCOUNT_RECOVERY_PROOF_BYTES = 32
export const ACCOUNT_RECOVERY_CHALLENGE_PLAINTEXT_BYTES = 8 + 16 + ACCOUNT_RECOVERY_PROOF_BYTES
export const ACCOUNT_RECOVERY_CHALLENGE_SEALED_BYTES = ACCOUNT_RECOVERY_CHALLENGE_PLAINTEXT_BYTES + 48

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

function openInCore(version: 1 | 2, challenge: string, userId: string, privateKey: KeyInput): Uint8Array {
  if (typeof challenge !== 'string') throw new AccountRecoveryChallengeError('malformed-envelope')
  if (typeof userId !== 'string' || !(privateKey instanceof Uint8Array || privateKey instanceof SecretKeyHandle)) {
    throw new AccountRecoveryChallengeError('aead-failure')
  }
  return withKey('member-private-key', privateKey, (key) => call((core) => core.openAccountRecoveryChallenge(version, challenge, userId, key),
    (kind, detail) => kind === 'AccountRecoveryChallengeError'
      ? new AccountRecoveryChallengeError(detail as AccountRecoveryChallengeErrorCode)
      : keyHandleError(kind, detail)))
}

/**
 * Opens a v1 `POST api/account/recovery/challenge` package with the legacy
 * account's X25519 Member private key and returns the 32-byte `recoveryProof` (encode it with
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
  recipientPrivateKey: KeyInput,
): Promise<Uint8Array> {
  return openInCore(1, sealedChallenge, userId, recipientPrivateKey)
}

export const ACCOUNT_RECOVERY_CHALLENGE_V2_BYTES = XWING_CIPHERTEXT_BYTES + ACCOUNT_RECOVERY_PROOF_BYTES + 16

export async function openAccountRecoveryChallengeV2(
  challenge: string,
  userId: string,
  memberPrivateKey: KeyInput,
): Promise<Uint8Array> {
  return openInCore(2, challenge, userId, memberPrivateKey)
}
