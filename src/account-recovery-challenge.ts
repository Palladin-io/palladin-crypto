import { fromBase64Url } from './encoding'
import { wipe } from './sodium'
import { coreReady } from './core/wasm'
import { getCryptoProvider } from './provider/active-provider'
import { concatBytes, decodeUuid } from './vault-v2-bytes'
import { deriveHkdfSha256, sha256Digest } from './portable-sha256'
import {
  openWithSingleUseKey,
  XWING_CIPHERTEXT_BYTES,
  XWING_SEED_BYTES,
  xwingDecapsulate,
  xwingPublicKey,
} from './key-wrapper/suites/xwing-kem'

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

const RECOVERY_V2_MAGIC = new TextEncoder().encode('PLDNRCV2')
export const ACCOUNT_RECOVERY_CHALLENGE_V2_BYTES = XWING_CIPHERTEXT_BYTES + ACCOUNT_RECOVERY_PROOF_BYTES + 16

/**
 * Opens a recovery challenge v2 (`identity-kdf/v3` `recoveryChallenge`) with
 * the account's 32-byte member key seed and returns the 32-byte
 * `recoveryProof`. `userId` must come from the authenticated session. The
 * PLDNRCV2 domain keeps the challenge from opening any key-wrapper package.
 */
export async function openAccountRecoveryChallengeV2(
  challenge: string,
  userId: string,
  memberPrivateKey: Uint8Array,
): Promise<Uint8Array> {
  const sealed = decodePackage(challenge, ACCOUNT_RECOVERY_CHALLENGE_V2_BYTES)
  let sharedSecret: Uint8Array | undefined
  let key: Uint8Array | undefined
  try {
    const user = decodeUuid(userId)
    if (memberPrivateKey.length !== XWING_SEED_BYTES) throw new AccountRecoveryChallengeError('aead-failure')
    await coreReady()
    const kemCiphertext = sealed.subarray(0, XWING_CIPHERTEXT_BYTES)
    sharedSecret = xwingDecapsulate(kemCiphertext, memberPrivateKey)
    const info = concatBytes(RECOVERY_V2_MAGIC, user, sha256Digest(xwingPublicKey(memberPrivateKey)), sha256Digest(kemCiphertext))
    key = deriveHkdfSha256(sharedSecret, new Uint8Array(0), info)
    return openWithSingleUseKey(key, concatBytes(RECOVERY_V2_MAGIC, user), sealed.subarray(XWING_CIPHERTEXT_BYTES))
  } catch {
    throw new AccountRecoveryChallengeError('aead-failure')
  } finally {
    if (sharedSecret) wipe(sharedSecret)
    if (key) wipe(key)
  }
}
