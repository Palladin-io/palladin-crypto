/**
 * The Rust core (rust/crates/palladin-crypto-wasm), embedded as base64 and
 * instantiated synchronously on first use. Nothing is fetched at run time,
 * which keeps the MV3 extension CSP (no remote code) intact.
 */
import * as bindings from './generated/palladin_crypto_wasm.js'
import { WASM_BASE64 } from './generated/wasm-bytes'

export type Core = typeof bindings

let initialized = false

function decodeModule(): Uint8Array {
  const binary = atob(WASM_BASE64)
  const bytes = new Uint8Array(binary.length)
  for (let index = 0; index < binary.length; index++) bytes[index] = binary.charCodeAt(index)
  return bytes
}

// wasm-bindgen encodes string arguments with TextEncoder, which silently turns a lone UTF-16
// surrogate into U+FFFD; for a password that would change the secret, so it fails instead.
const UNPAIRED_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/

function malformed(value: unknown): boolean {
  if (typeof value === 'string') return UNPAIRED_SURROGATE.test(value)
  return Array.isArray(value) && value.some((item) => typeof item === 'string' && UNPAIRED_SURROGATE.test(item))
}

let guarded: Core | undefined

export function core(): Core {
  if (!initialized) {
    bindings.initSync({ module: decodeModule() })
    initialized = true
  }
  guarded ??= new Proxy(bindings, {
    get(target, property, receiver) {
      const member = Reflect.get(target, property, receiver)
      // Exported classes (`SecretKeyHandle`, …) keep their identity for `new`, statics and instanceof.
      if (typeof member !== 'function' || property === 'checkTransportText' || /^[A-Z]/.test(String(property))) return member
      return (...args: unknown[]) => {
        args.forEach(assertWellFormedText)
        return member(...args)
      }
    },
  })
  return guarded
}

/**
 * Throws the core's own unpaired-surrogate error (the one the plaintext parser raises) for a
 * string that is not well-formed UTF-16, before it is encoded or sent to the core.
 */
export function assertWellFormedText(value: unknown): void {
  if (!malformed(value)) return
  const text = typeof value === 'string' ? value : (value as unknown[]).find((item) => malformed(item)) as string
  try {
    bindings.checkTransportText(JSON.stringify(text))
  } catch (error) {
    rethrow(error)
  }
}

/** Awaits once (as the former lazy library load did) and returns the initialized core. */
export async function coreReady(): Promise<Core> {
  return core()
}

type ErrorFactory = (kind: string, detail: string) => Error | undefined

const STANDARD_ERRORS: Record<string, new (message: string) => Error> = {
  Error,
  TypeError,
  RangeError,
  SyntaxError,
  URIError,
}

/**
 * Core errors arrive as `Kind|detail`. `custom` maps contract error kinds
 * (e.g. `KeyWrapperError`) to their TypeScript classes; standard kinds map to
 * the built-in class the previous TypeScript implementation threw.
 */
export function rethrow(error: unknown, custom?: ErrorFactory): never {
  if (error instanceof Error) {
    const separator = error.message.indexOf('|')
    if (separator > 0) {
      const kind = error.message.slice(0, separator)
      const detail = error.message.slice(separator + 1)
      const mapped = custom?.(kind, detail)
      if (mapped) throw mapped
      if (kind === 'DOMException') throw new DOMException(detail, 'InvalidCharacterError')
      const Standard = STANDARD_ERRORS[kind]
      if (Standard) throw new Standard(detail)
    }
  }
  throw error
}

/** Runs one core call, translating its error into the TypeScript error contract. */
export function call<T>(operation: (core: Core) => T, custom?: ErrorFactory): T {
  try {
    return operation(core())
  } catch (error) {
    return rethrow(error, custom)
  }
}
