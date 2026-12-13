import { call } from './core/wasm'

/** Cryptographically strong Diceware-style passphrases. */
export const PASSPHRASE_MIN_WORDS = 4
export const PASSPHRASE_MAX_WORDS = 10
export const PASSPHRASE_DEFAULT_WORDS = 6

export const PASSPHRASE_SEPARATORS = ['-', '.', '_', ' '] as const
export type PassphraseSeparator = (typeof PASSPHRASE_SEPARATORS)[number]

export interface PassphraseOptions {
  words: number
  separator: PassphraseSeparator
  capitalize: boolean
  includeNumber: boolean
}

/** Diceware-style passphrase from the BIP-39 English list (Rust core CSPRNG). */
export function generatePassphrase(options: PassphraseOptions): string {
  return call((core) => core.generatePassphrase(
    Number(options.words), String(options.separator), Boolean(options.capitalize), Boolean(options.includeNumber),
  ))
}
