#!/usr/bin/env node
// Independent producer for the Recovery Key fixtures: Argon2id (m=19456 KiB, t=2, p=1, 32 bytes)
// over the UTF-8 recovery phrase, computed with hash-wasm (the former web implementation), never
// through the package. Each case also wraps a synthetic account private key under the derived key (nonce || secretbox).
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { argon2id } from 'hash-wasm';
import sodium from 'libsodium-wrappers';

await sodium.ready;

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const output = join(root, 'vectors/local/recovery-key-v1/vectors.json');
const base64Url = (bytes) => Buffer.from(bytes).toString('base64url');
const derive = (phrase, salt) => argon2id({ password: Buffer.from(phrase, 'utf8'), salt, iterations: 2, memorySize: 19456, parallelism: 1, hashLength: 32, outputType: 'binary' });
const words = 'abandon ability able about above absent absorb abstract absurd abuse access accident account accuse achieve acid acoustic acquire across act action actor actress actual';

const positive = await Promise.all([
  ['twenty-four-words', words, 0x11],
  ['phrase-is-not-normalized', `${words} `, 0x22],
  ['non-ascii-is-hashed-as-utf8', 'zażółć gęślą jaźń', 0x33],
].map(async ([name, phrase, saltByte]) => {
  const salt = new Uint8Array(16).fill(saltByte);
  const recoveryKey = await derive(phrase, salt);
  const privateKey = Uint8Array.from({ length: 32 }, (_, index) => saltByte + index);
  const nonce = new Uint8Array(24).fill(saltByte);
  const sealed = new Uint8Array([...nonce, ...sodium.crypto_secretbox_easy(privateKey, nonce, recoveryKey)]);
  return { name, phrase, salt: base64Url(salt), recoveryKey: base64Url(recoveryKey), privateKey: base64Url(privateKey), sealedPrivateKey: base64Url(sealed) };
}));

const vectors = {
  contract: 'palladin.recovery-key.v1',
  warning: 'Generated synthetic test material. Never use in production.',
  generator: 'scripts/generate-recovery-key-vectors.mjs',
  profile: { algorithm: 'argon2id', memoryKiB: 19456, iterations: 2, parallelism: 1, outputBytes: 32 },
  positive,
  negative: [
    { name: 'empty-phrase', phrase: '', salt: base64Url(new Uint8Array(16).fill(1)) },
    { name: 'short-salt', phrase: words, salt: base64Url(new Uint8Array(7).fill(1)) },
  ],
};
mkdirSync(dirname(output), { recursive: true });
writeFileSync(output, `${JSON.stringify(vectors, null, 2)}\n`);
