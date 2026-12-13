/**
 * The Rust core (rust/crates/palladin-crypto-wasm), shipped as `palladin_crypto_wasm_bg.wasm`
 * next to the bundle. `init()` loads it once, by default from
 * `new URL('./palladin_crypto_wasm_bg.wasm', import.meta.url)`, which bundlers resolve at build
 * time; the module is a packaged asset, never remote code (MV3 extension CSP). Environments
 * without a bundler (Node, CommonJS, tests) pass the bytes to `init()`.
 */
import * as bindings from './generated/palladin_crypto_wasm.js'
import initCore from './generated/palladin_crypto_wasm.js'

export type Core = typeof bindings

/** The wasm module: its URL, its bytes, a fetch `Response` or a compiled module. */
export type CoreSource = URL | string | Request | Response | BufferSource | WebAssembly.Module

let initialized = false
let loading: Promise<void> | undefined

function defaultSource(): URL {
  try {
    return new URL('./palladin_crypto_wasm_bg.wasm', import.meta.url)
  } catch {
    throw new Error('@palladin/crypto: pass the wasm module to init() where import.meta.url is unavailable')
  }
}

/** Loads the core once; later calls return the same promise. Call before any synchronous API. */
export function init(source?: CoreSource): Promise<void> {
  if (initialized) return Promise.resolve()
  loading ??= initCore({ module_or_path: source ?? defaultSource() })
    .then(() => { initialized = true })
    .catch((error: unknown) => {
      loading = undefined
      throw error
    })
  return loading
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
  if (!initialized) throw new Error('@palladin/crypto: await init() before using the core')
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

/** Initializes the core from the default module location if needed and returns it. */
export async function coreReady(): Promise<Core> {
  await init()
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
