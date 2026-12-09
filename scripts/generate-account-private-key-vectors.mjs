#!/usr/bin/env node
// Independent producer for the account private key wrapper fixtures (nonce || secretbox under
// the Master Key or Recovery Key). It seals with libsodium directly, never through the package.
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import sodium from 'libsodium-wrappers';

await sodium.ready;

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const output = join(root, 'vectors/local/account-private-key-v1/vectors.json');
const base64Url = (bytes) => Buffer.from(bytes).toString('base64url');
const filled = (length, value) => new Uint8Array(length).fill(value);

const wrappingKey = filled(32, 0x31);
const otherKey = filled(32, 0x32);
const privateKey = Uint8Array.from({ length: 32 }, (_, index) => 0x40 + index);
const nonce = Uint8Array.from({ length: 24 }, (_, index) => 0xa0 + index);
const sealed = new Uint8Array([...nonce, ...sodium.crypto_secretbox_easy(privateKey, nonce, wrappingKey)]);
const flipped = (index) => { const copy = new Uint8Array(sealed); copy[index] ^= 0x01; return copy; };
const tooLong = new Uint8Array([...nonce, ...sodium.crypto_secretbox_easy(new Uint8Array(33), nonce, wrappingKey)]);

const vectors = {
  contract: 'palladin.account-private-key-wrapper.v1',
  warning: 'Generated synthetic test material. Never use in production.',
  generator: 'scripts/generate-account-private-key-vectors.mjs',
  format: 'nonce(24) || crypto_secretbox_easy(privateKey(32), nonce, key(32)); 72 bytes, base64url',
  positive: [{
    name: 'master-key-wrap', wrappingKey: base64Url(wrappingKey), nonce: base64Url(nonce),
    privateKey: base64Url(privateKey), sealed: base64Url(sealed),
  }],
  negative: [
    { name: 'wrong-key', wrappingKey: base64Url(otherKey), sealed: base64Url(sealed), expectedError: 'authentication' },
    { name: 'nonce-flipped', wrappingKey: base64Url(wrappingKey), sealed: base64Url(flipped(0)), expectedError: 'authentication' },
    { name: 'tag-flipped', wrappingKey: base64Url(wrappingKey), sealed: base64Url(flipped(24)), expectedError: 'authentication' },
    { name: 'ciphertext-flipped', wrappingKey: base64Url(wrappingKey), sealed: base64Url(flipped(71)), expectedError: 'authentication' },
    { name: 'truncated', wrappingKey: base64Url(wrappingKey), sealed: base64Url(sealed.subarray(0, 71)), expectedError: 'length' },
    { name: 'private-key-not-32-bytes', wrappingKey: base64Url(wrappingKey), sealed: base64Url(tooLong), expectedError: 'length' },
  ],
};
mkdirSync(dirname(output), { recursive: true });
writeFileSync(output, `${JSON.stringify(vectors, null, 2)}\n`);
