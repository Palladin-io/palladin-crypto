import { wipe } from './sodium'

/**
 * Gate for a one-time receiving key: at most one claim within the lifetime.
 * The first claim, a failed open, `dispose` or the end of the lifetime ends
 * the session and wipes the key, also when no claim ever arrives, so a
 * replayed or late envelope never reaches the KEM.
 */
export function singleUseSession<T>(
  privateKey: Uint8Array,
  createdAtMs: number,
  lifetimeSeconds: number,
  errors: { expired: () => Error, consumed: () => Error },
) {
  let state: 'open' | 'expired' | 'consumed' = 'open'
  const end = (next: 'expired' | 'consumed') => {
    clearTimeout(timer)
    if (state === 'open') wipe(privateKey)
    if (state !== 'consumed') state = next
  }
  const timer = setTimeout(() => end('expired'), Math.max(0, createdAtMs + lifetimeSeconds * 1000 - Date.now()))
  // A pending expiry must not keep a Node process alive.
  ;(timer as unknown as { unref?: () => void }).unref?.()

  return {
    async claim(atMs: number, open: () => Promise<T>): Promise<T> {
      if (state === 'consumed') throw errors.consumed()
      const expired = state === 'expired' || !(atMs - createdAtMs <= lifetimeSeconds * 1000)
      clearTimeout(timer)
      state = 'consumed'
      try {
        if (expired) throw errors.expired()
        return await open()
      } finally {
        wipe(privateKey)
      }
    },
    dispose: () => end('consumed'),
  }
}
