// Records reference outputs of the JavaScript libraries the TypeScript package used before the
// Rust core (libsodium-wrappers, @noble/*, hash-wasm) for deterministic pseudo-random inputs.
// The Rust primitives must reproduce them byte for byte (rust/crates/palladin-crypto-primitives/tests).
// Usage: node scripts/generate-primitive-vectors.mjs > vectors/primitives/javascript-reference.json
import { createHash } from 'node:crypto'
import sodiumModule from 'libsodium-wrappers'
import { argon2id } from 'hash-wasm'
import { hkdf } from '@noble/hashes/hkdf.js'
import { hmac } from '@noble/hashes/hmac.js'
import { sha256, sha512 } from '@noble/hashes/sha2.js'
import { sha3_256, shake256 } from '@noble/hashes/sha3.js'
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js'

await sodiumModule.ready
const sodium = sodiumModule
const hex = (bytes) => Buffer.from(bytes).toString('hex')

let counter = 0
function bytes(length) {
  const out = new Uint8Array(length)
  for (let offset = 0; offset < length; offset += 32) {
    const block = createHash('sha256').update(`palladin-primitive-vectors:${counter++}`).digest()
    out.set(block.subarray(0, Math.min(32, length - offset)), offset)
  }
  return out
}
const size = (max) => bytes(2).reduce((a, b) => a * 256 + b, 0) % (max + 1)

const cases = (count, make) => Array.from({ length: count }, make)

const vectors = {
  description: 'Reference outputs of libsodium-wrappers 0.8, @noble/hashes 2.4, @noble/post-quantum 0.7 and hash-wasm 4.12 for deterministic inputs.',
  secretbox: cases(64, () => {
    const key = bytes(32), nonce = bytes(24), message = bytes(size(300))
    return { key: hex(key), nonce: hex(nonce), message: hex(message), ciphertext: hex(sodium.crypto_secretbox_easy(message, nonce, key)) }
  }),
  xchacha20poly1305: cases(64, () => {
    const key = bytes(32), nonce = bytes(24), message = bytes(size(300)), aad = bytes(size(64))
    return { key: hex(key), nonce: hex(nonce), aad: hex(aad), message: hex(message),
      ciphertext: hex(sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(message, aad, null, nonce, key)) }
  }),
  sealedBox: cases(32, () => {
    const privateKey = bytes(32), publicKey = sodium.crypto_scalarmult_base(privateKey), message = bytes(size(200))
    return { privateKey: hex(privateKey), publicKey: hex(publicKey), message: hex(message), sealed: hex(sodium.crypto_box_seal(message, publicKey)) }
  }),
  x25519: cases(64, () => {
    const privateKey = bytes(32), peerPrivate = bytes(32), peer = sodium.crypto_scalarmult_base(peerPrivate)
    return { privateKey: hex(privateKey), publicKey: hex(sodium.crypto_scalarmult_base(privateKey)), peerPublicKey: hex(peer), shared: hex(sodium.crypto_scalarmult(privateKey, peer)) }
  }),
  ed25519: cases(64, () => {
    const seed = bytes(32), message = bytes(size(300)), pair = sodium.crypto_sign_seed_keypair(seed)
    return { seed: hex(seed), publicKey: hex(pair.publicKey), message: hex(message), signature: hex(sodium.crypto_sign_detached(message, pair.privateKey)) }
  }),
  hkdfSha256: cases(64, () => {
    const ikm = bytes(size(80)), salt = bytes(size(64)), info = bytes(size(80)), length = 1 + size(120)
    return { ikm: hex(ikm), salt: hex(salt), info: hex(info), length, okm: hex(hkdf(sha256, ikm, salt, info, length)) }
  }),
  hash: cases(64, () => {
    const input = bytes(size(400)), shakeLength = 1 + size(200)
    return { input: hex(input), sha256: hex(sha256(input)), sha512: hex(sha512(input)), sha3_256: hex(sha3_256(input)),
      shakeLength, shake256: hex(shake256(input, { dkLen: shakeLength })) }
  }),
  hmac: cases(64, () => {
    const key = bytes(size(150)), message = bytes(size(300))
    return { key: hex(key), message: hex(message), sha256: hex(hmac(sha256, key, message)), sha512: hex(hmac(sha512, key, message)) }
  }),
  xwing: cases(32, () => {
    const seed = bytes(32), randomness = bytes(64), publicKey = xwing.getPublicKey(seed)
    const { cipherText, sharedSecret } = xwing.encapsulate(publicKey, randomness)
    return { seed: hex(seed), publicKey: hex(publicKey), randomness: hex(randomness), ciphertext: hex(cipherText), sharedSecret: hex(sharedSecret) }
  }),
  argon2id: [],
}
for (const [memorySize, iterations] of [[64, 1], [128, 2], [256, 3], [1024, 2], [19456, 2]]) {
  const password = bytes(size(40)), salt = bytes(16)
  const output = await argon2id({ password, salt, memorySize, iterations, parallelism: 1, hashLength: 32, outputType: 'binary' })
  vectors.argon2id.push({ password: hex(password), salt: hex(salt), memoryKib: memorySize, iterations, parallelism: 1, output: hex(output) })
}
process.stdout.write(JSON.stringify(vectors, null, 1) + '\n')
