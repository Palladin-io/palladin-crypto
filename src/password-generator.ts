/**
 * CSPRNG password generator (Rust core): one character of every enabled class
 * is guaranteed, the rest is uniform over the union by rejection sampling, and
 * the result is shuffled.
 */
import { call } from './core/wasm'

export const PASSWORD_MIN_LENGTH = 8
export const PASSWORD_MAX_LENGTH = 64
export const PASSWORD_DEFAULT_LENGTH = 20

export interface PasswordOptions {
  length: number
  digits: boolean
  symbols: boolean
}

export function generatePassword(options: PasswordOptions): string {
  return call((core) => core.generatePassword(Number(options.length), Boolean(options.digits), Boolean(options.symbols)))
}
