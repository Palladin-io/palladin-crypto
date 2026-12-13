/**
 * Removal gate for the TypeScript implementations replaced by the Rust core.
 *
 * `reference/src` is the last pure-TypeScript implementation (origin/main
 * before the cutover). Every test here runs the same input through the
 * reference and through the current package and requires identical bytes or
 * the same error. `DIFFERENTIAL_RUNS` (default 10 000) sets the number of
 * generated cases per deterministic property.
 */
import fc from 'fast-check'
import { exportKey, importKey } from '../src/testing/legacy/bytes'

// Every deterministic property runs RUNS (or HEAVY_RUNS) cases; a smaller explicit count is only
// for a randomized cross-implementation matrix, marked as such at the property.
export const RUNS = Number(process.env.DIFFERENTIAL_RUNS ?? 10_000)
export const HEAVY_RUNS = Number(process.env.DIFFERENTIAL_HEAVY_RUNS ?? RUNS)

export type Outcome =
  | { ok: true, value: unknown }
  | { ok: false, error: string }

function describeError(error: unknown): string {
  if (error instanceof Error) {
    const code = (error as { code?: unknown }).code
    return `${error.name}${typeof code === 'string' ? `:${code}` : ''}`
  }
  return `thrown:${typeof error}`
}

export function outcome(run: () => unknown): Outcome {
  try {
    return { ok: true, value: normalize(run()) }
  } catch (error) {
    return { ok: false, error: describeError(error) }
  }
}

export async function outcomeAsync(run: () => Promise<unknown>): Promise<Outcome> {
  try {
    return { ok: true, value: normalize(await run()) }
  } catch (error) {
    return { ok: false, error: describeError(error) }
  }
}

function normalize(value: unknown): unknown {
  if (value instanceof Uint8Array) return { bytes: Buffer.from(value).toString('hex') }
  if (Array.isArray(value)) return value.map(normalize)
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, normalize(item)]))
  }
  return value
}

export const bytes = (min = 0, max = 96) => fc.uint8Array({ minLength: min, maxLength: max })
export const exact = (length: number) => fc.uint8Array({ minLength: length, maxLength: length })
export const settings = (runs = RUNS) => ({ numRuns: runs, endOnFailure: true })

/** A canonical lower-case RFC 4122 UUID or, sometimes, a near miss. */
export const uuid = fc.oneof(
  { weight: 8, arbitrary: fc.uuid({ version: [1, 2, 3, 4, 5, 6, 7, 8] }).map((id) => id.toLowerCase()) },
  { weight: 1, arbitrary: fc.uuid().map((id) => id.toUpperCase()) },
  { weight: 1, arbitrary: fc.string() },
)

/** A key as the implementation takes it: a core handle for the current package, bytes for the frozen web module. */
export function keyFor(isCurrent: boolean, kind: Parameters<typeof importKey>[0], bytes: Uint8Array): never {
  return (isCurrent ? importKey(kind, bytes) : bytes) as never
}

/** The shared unlock Master Key as bytes from either implementation's recipient participant. */
export async function openSharedUnlock(isCurrent: boolean, participant: object, envelope: unknown): Promise<Uint8Array> {
  const recipient = participant as { open?: (value: unknown) => Promise<Uint8Array>, openHandle?: (value: unknown) => Promise<never> }
  return isCurrent ? exportKey(await recipient.openHandle!(envelope)) : recipient.open!(envelope)
}
