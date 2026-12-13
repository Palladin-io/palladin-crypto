import { call } from './core/wasm'

/** BIP-39 24-word phrase: 256 bits of entropy. */
export const MNEMONIC_WORD_COUNT = 24

/** A fresh 24-word English BIP-39 recovery phrase, generated in the core. */
export function generateRecoveryMnemonic(): string[] {
  return call((core) => core.generateRecoveryPhrase())
}

/** Whether `words` are 24 English BIP-39 words, exactly as listed, with a valid checksum. */
export function isValidRecoveryMnemonic(words: readonly string[]): boolean {
  return Array.isArray(words) && words.every((word) => typeof word === 'string')
    && call((core) => core.isValidRecoveryPhrase([...words]))
}

/**
 * Upper-case hex SHA-1 of the password for the Have I Been Pwned k-anonymous range lookup.
 * HIBP mandates SHA-1; never use this digest for key derivation or integrity.
 */
export function hibpSha1Hex(password: string): string {
  return call((core) => core.hibpSha1Hex(password))
}
