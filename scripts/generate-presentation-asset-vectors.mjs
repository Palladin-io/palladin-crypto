#!/usr/bin/env node
// Independent producer for the encrypted Vault/Entry icon fixtures (PLDNV2AS containers). It
// derives the projection key with node:crypto HKDF and seals with libsodium, never through the
// package.
import { createHash, hkdfSync } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import sodium from 'libsodium-wrappers';

await sodium.ready;

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const output = join(root, 'vectors/local/presentation-asset-v1/vectors.json');
const base64Url = (bytes) => Buffer.from(bytes).toString('base64url');
const filled = (length, value) => new Uint8Array(length).fill(value);
const u16 = (value) => Uint8Array.of(value >> 8, value & 0xff);
const u32 = (value) => Uint8Array.of(value >>> 24, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff);
const uuid = (text) => Buffer.from(text.replaceAll('-', ''), 'hex');
const concat = (...parts) => new Uint8Array(Buffer.concat(parts.map((part) => Buffer.from(part))));
const mediaIds = { 'image/jpeg': 1, 'image/png': 2, 'image/webp': 3 };

const organizationId = '0190a3c4-1111-7aaa-8bbb-000000000001';
const vaultId = '0190a3c4-2222-7aaa-8bbb-000000000002';
const entryId = '0190a3c4-3333-7aaa-8bbb-000000000003';
const vaultAssetId = '6f1c2a9e-4b7d-4e21-9a3c-5d8e7f601234';
const entryAssetId = '1b2c3d4e-5f60-4a71-8b92-a3b4c5d6e7f8';
const baseKey = filled(32, 0x51);

const png = concat(
  [137, 80, 78, 71, 13, 10, 26, 10],
  u32(13), Buffer.from('IHDR'), u32(1), u32(1), [8, 6, 0, 0, 0], filled(4, 0x1f),
  u32(0), Buffer.from('IEND'), [0xae, 0x42, 0x60, 0x82],
);
const jpeg = concat([0xff, 0xd8, 0xff, 0xe0], filled(12, 0x10), [0xff, 0xd9]);
const webpBody = concat(Buffer.from('WEBP'), Buffer.from('VP8L'), u32(0), filled(18, 0x2f));
const webp = concat(Buffer.from('RIFF'), Buffer.from(Uint32Array.of(webpBody.length).buffer), webpBody);

function projectionKey(scope) {
  const target = scope.entryId ? 2 : 1;
  const salt = createHash('sha256').update(concat(
    Buffer.from('PLDNV2HK'), u16(2), u16(target), uuid(scope.organizationId), uuid(scope.vaultId),
    scope.entryId ? uuid(scope.entryId) : filled(16, 0), u32(scope.keyVersion), u32(scope.memberKeyGeneration),
  )).digest();
  return new Uint8Array(hkdfSync('sha256', baseKey, salt, concat(Buffer.from('palladin:vault-v2:'), u16(5)), 32));
}

function aad(scope, mediaType) {
  return concat(
    Buffer.from('PLDNV2AA'), u16(1), uuid(scope.organizationId), uuid(scope.vaultId), uuid(scope.assetId),
    u16(scope.entryId ? 2 : 1), scope.entryId ? uuid(scope.entryId) : filled(16, 0), u16(mediaIds[mediaType]),
    u32(scope.keyVersion), u32(scope.memberKeyGeneration),
  );
}

function seal(plaintext, mediaType, scope, nonce) {
  const header = concat(
    Buffer.from('PLDNV2AS'), u16(1), u16(2), u16(1), u16(scope.entryId ? 2 : 1), u16(mediaIds[mediaType]), u16(0),
    u32(scope.keyVersion), u32(scope.memberKeyGeneration), uuid(scope.assetId),
    scope.entryId ? uuid(scope.entryId) : filled(16, 0), nonce,
  );
  const ciphertext = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(plaintext, aad(scope, mediaType), null, nonce, projectionKey(scope));
  return concat(header, ciphertext);
}

const vaultScope = { organizationId, vaultId, assetId: vaultAssetId, keyVersion: 3, memberKeyGeneration: 2 };
const entryScope = { organizationId, vaultId, assetId: entryAssetId, entryId, keyVersion: 1, memberKeyGeneration: 4 };
const positive = [
  ['vault-png', png, 'image/png', vaultScope, 0x10],
  ['entry-jpeg', jpeg, 'image/jpeg', entryScope, 0x20],
  ['entry-webp', webp, 'image/webp', entryScope, 0x30],
].map(([name, plaintext, mediaType, scope, nonceStart]) => {
  const nonce = Uint8Array.from({ length: 24 }, (_, index) => nonceStart + index);
  return { name, scope, mediaType, nonce: base64Url(nonce), plaintext: base64Url(plaintext), container: base64Url(seal(plaintext, mediaType, scope, nonce)) };
});

const reference = Buffer.from(positive[0].container, 'base64url');
const changed = (offset, value) => { const copy = new Uint8Array(reference); copy[offset] = value; return base64Url(copy); };
const flipped = (offset) => changed(offset, reference[offset] ^ 0x01);
const negative = [
  ['wrong-organization', { ...vaultScope, organizationId: '0190a3c4-1111-7aaa-8bbb-000000000009' }, positive[0].container, 'authentication-failed'],
  ['wrong-vault', { ...vaultScope, vaultId: '0190a3c4-2222-7aaa-8bbb-000000000009' }, positive[0].container, 'authentication-failed'],
  ['wrong-asset', { ...vaultScope, assetId: entryAssetId }, positive[0].container, 'scope-mismatch'],
  ['wrong-key-version', { ...vaultScope, keyVersion: 4 }, positive[0].container, 'scope-mismatch'],
  ['wrong-generation', { ...vaultScope, memberKeyGeneration: 3 }, positive[0].container, 'scope-mismatch'],
  ['entry-scope-for-vault-icon', { ...vaultScope, entryId }, positive[0].container, 'scope-mismatch'],
  ['media-swapped-in-header', vaultScope, changed(17, 1), 'authentication-failed'],
  ['unknown-media', vaultScope, changed(17, 9), 'invalid-container'],
  ['reserved-set', vaultScope, changed(19, 1), 'invalid-container'],
  ['bad-magic', vaultScope, changed(0, 0x51), 'invalid-container'],
  ['bad-version', vaultScope, changed(9, 2), 'invalid-container'],
  ['nonce-flipped', vaultScope, flipped(60), 'authentication-failed'],
  ['tag-flipped', vaultScope, flipped(reference.length - 1), 'authentication-failed'],
  ['truncated-to-header', vaultScope, base64Url(reference.subarray(0, 100)), 'invalid-container'],
].map(([name, scope, container, expectedError]) => ({ name, scope, container, expectedError }));

const vectors = {
  contract: 'palladin.vault-v2.encrypted-presentation-asset.v1',
  warning: 'Generated synthetic test material. Never use in production.',
  generator: 'scripts/generate-presentation-asset-vectors.mjs',
  baseKey: base64Url(baseKey),
  positive,
  negative,
};
mkdirSync(dirname(output), { recursive: true });
writeFileSync(output, `${JSON.stringify(vectors, null, 2)}\n`);
