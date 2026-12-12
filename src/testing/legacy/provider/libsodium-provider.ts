import { assertWellFormedText, init } from '../../../core/wasm'
import { testVectorsCall as call } from '../../test-core'
import type { Argon2Params, CryptoProvider, KeyPair } from './crypto-provider'

/**
 * The production provider. The name is kept for API stability; the operations
 * run in the Rust core: XSalsa20-Poly1305 `crypto_secretbox`, X25519
 * `crypto_box_seal` and Argon2id, byte-identical to libsodium and hash-wasm.
 */
export class LibsodiumProvider implements CryptoProvider {
  readonly id = 'libsodium'

  private isReady = false

  async ready(): Promise<void> {
    await init()
    this.isReady = true
  }

  private get wasm(): typeof call {
    if (!this.isReady) {
      throw new Error('LibsodiumProvider.ready() must be awaited before use')
    }
    return call
  }

  randomBytes(length: number): Uint8Array {
    return this.wasm((wasm) => wasm.randomBytes(length))
  }

  secretboxKeyBytes(): number {
    return 32
  }

  secretboxNonceBytes(): number {
    return 24
  }

  secretboxSeal(message: Uint8Array, key: Uint8Array): Uint8Array {
    return this.wasm((wasm) => wasm.secretboxSeal(message, key))
  }

  secretboxOpenEasy(ciphertext: Uint8Array, nonce: Uint8Array, key: Uint8Array): Uint8Array {
    return this.wasm((wasm) => wasm.secretboxOpen(ciphertext, nonce, key))
  }

  boxKeypair(): KeyPair {
    const pair = this.wasm((wasm) => wasm.boxKeypair())
    try {
      return { publicKey: pair.slice(0, 32), privateKey: pair.slice(32) }
    } finally {
      pair.fill(0)
    }
  }

  boxSeal(message: Uint8Array, recipientPublicKey: Uint8Array): Uint8Array {
    return this.wasm((wasm) => wasm.boxSeal(message, recipientPublicKey))
  }

  boxSealOpen(ciphertext: Uint8Array, publicKey: Uint8Array, privateKey: Uint8Array): Uint8Array {
    return this.wasm((wasm) => wasm.boxSealOpen(ciphertext, publicKey, privateKey))
  }

  scalarMultBase(privateKey: Uint8Array): Uint8Array {
    return this.wasm((wasm) => wasm.scalarMultBase(privateKey))
  }

  async deriveKey(password: string | Uint8Array, salt: Uint8Array, params: Argon2Params): Promise<Uint8Array> {
    assertWellFormedText(password)
    const bytes = typeof password === 'string' ? new TextEncoder().encode(password) : password
    try {
      return this.wasm((wasm) => wasm.argon2id(bytes, salt, params.memorySize, params.iterations, params.parallelism, params.hashLength))
    } finally {
      if (typeof password === 'string') bytes.fill(0)
    }
  }

  wipe(arr: Uint8Array): void {
    arr.fill(0)
  }
}
