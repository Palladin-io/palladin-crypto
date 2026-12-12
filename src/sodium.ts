import { coreReady } from './core/wasm'

/** CSPRNG bytes from the core. */
export async function randomBytes(length: number): Promise<Uint8Array> {
  const core = await coreReady()
  return core.randomBytes(length)
}

/** Overwrites a byte buffer the caller owns with zeros. */
export function wipe(arr: Uint8Array): void {
  arr.fill(0)
}
