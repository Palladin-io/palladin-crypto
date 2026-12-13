#!/usr/bin/env node
// Independent producer for the account private key wrapper fixtures (nonce || secretbox under
// the Master Key or Recovery Key). The wrapped key is the Member private key: an X-Wing seed, or
// the X25519 key of a legacy account. It seals with libsodium and derives public keys with
// @noble/post-quantum and libsodium directly, never through the package.
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import sodium from 'libsodium-wrappers';
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';

await sodium.ready;

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const output = join(root, 'vectors/local/account-private-key-v1/vectors.json');
const base64Url = (bytes) => Buffer.from(bytes).toString('base64url');
const filled = (length, value) => new Uint8Array(length).fill(value);

const wrappingKey = filled(32, 0x31);
const recoveryKey = filled(32, 0x33);
const otherKey = filled(32, 0x32);
const xwingSeed = Uint8Array.from({ length: 32 }, (_, index) => 0x40 + index);
const legacyKey = Uint8Array.from({ length: 32 }, (_, index) => 0x80 + index);
const nonce = Uint8Array.from({ length: 24 }, (_, index) => 0xa0 + index);
const seal = (privateKey, key) => new Uint8Array([...nonce, ...sodium.crypto_secretbox_easy(privateKey, nonce, key)]);
const sealed = seal(xwingSeed, wrappingKey);
const flipped = (index) => { const copy = new Uint8Array(sealed); copy[index] ^= 0x01; return copy; };
const tooLong = new Uint8Array([...nonce, ...sodium.crypto_secretbox_easy(new Uint8Array(33), nonce, wrappingKey)]);
const positive = (name, key, privateKey, publicKeySuiteId, publicKey) => ({
  name, wrappingKey: base64Url(key), nonce: base64Url(nonce), privateKey: base64Url(privateKey),
  publicKeySuiteId, publicKey: base64Url(publicKey), sealed: base64Url(seal(privateKey, key)),
});

const vectors = {
  contract: 'palladin.account-private-key-wrapper.v1',
  warning: 'Generated synthetic test material. Never use in production.',
  generator: 'scripts/generate-account-private-key-vectors.mjs',
  format: 'nonce(24) || crypto_secretbox_easy(privateKey(32), nonce, key(32)); 72 bytes, base64url',
  positive: [
    positive('xwing-member-seed-under-master-key', wrappingKey, xwingSeed, 'palladin-xwing-v1', xwing.getPublicKey(xwingSeed)),
    positive('xwing-member-seed-under-recovery-key', recoveryKey, xwingSeed, 'palladin-xwing-v1', xwing.getPublicKey(xwingSeed)),
    positive('legacy-x25519-member-key-under-master-key', wrappingKey, legacyKey, 'palladin-x25519-sealed-box-v1', sodium.crypto_scalarmult_base(legacyKey)),
  ],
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
