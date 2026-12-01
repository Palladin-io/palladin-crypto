import { wipe } from './sodium'

/**
 * Gate for a one-time receiving key: at most one claim within the lifetime.
 * The first claim, an expired claim or a failed open ends the session and
 * wipes the key, so a replayed or late envelope never reaches the KEM.
 */
export function singleUseSession<T>(
  privateKey: Uint8Array,
  createdAtMs: number,
  lifetimeSeconds: number,
  errors: { expired: () => Error, consumed: () => Error },
) {
  let consumed = false
  return async (atMs: number, open: () => Promise<T>): Promise<T> => {
    if (consumed) throw errors.consumed()
    consumed = true
    try {
      if (!(atMs - createdAtMs <= lifetimeSeconds * 1000)) throw errors.expired()
      return await open()
    } finally {
      wipe(privateKey)
    }
  }
}
