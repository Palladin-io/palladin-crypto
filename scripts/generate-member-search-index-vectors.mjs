#!/usr/bin/env node
// Independent producer for the mobile Member search index cache fixtures, following the Dart
// `MemberSearchIndexCodec` (rows keep its field order). It uses node:crypto HKDF and libsodium,
// never the package.
import { createHash, hkdfSync } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import sodium from 'libsodium-wrappers';

await sodium.ready;

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const output = join(root, 'vectors/local/member-search-index-v1/vectors.json');
const purpose = 'palladin.mobile.member-search-index.v1';
const sha256 = (bytes) => createHash('sha256').update(bytes).digest();
const vaultKey = new Uint8Array(32).fill(0x61);
let nonceCounter = 0;

const derive = (name) => new Uint8Array(hkdfSync('sha256', vaultKey, new Uint8Array(32), Buffer.from(`${purpose}/${name}`), 32));
function encrypt(plaintext, aad, name) {
  const nonce = Uint8Array.from({ length: 24 }, (_, index) => (nonceCounter * 24 + index) & 0xff);
  nonceCounter += 1;
  const sealed = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(plaintext, Buffer.from(aad), null, nonce, derive(name));
  return Buffer.concat([nonce, sealed]).toString('base64');
}

const accessContext = {
  contextVersion: 1,
  principalId: '0190a3c4-4444-7aaa-8bbb-000000000004',
  organizationId: '0190a3c4-1111-7aaa-8bbb-000000000001',
  organizationMembershipGeneration: '3',
  vaultId: '0190a3c4-2222-7aaa-8bbb-000000000002',
  memberId: '0190a3c4-5555-7aaa-8bbb-000000000005',
  memberKeyGeneration: 2,
  vaultKeyVersion: 1,
  memberRecipientKeyVersion: 1,
  memberRecipientKeyFingerprint: 'fp-Zażółć',
  offlinePolicy: '4h',
  offlinePolicyVersion: 1,
  issuedAt: '2026-12-09T00:00:00.000Z',
  notAfter: '2026-12-09T04:00:00.000Z',
};
const { issuedAt, notAfter, ...scopeContext } = accessContext;
const scope = JSON.stringify(scopeContext);
// MemberSyncCacheState.sequence is decimal text in the mobile cache.
const sequence = '42';
const row = (index, extra = {}) => ({
  entryId: `0190a3c4-6666-7aaa-8bbb-${String(index).padStart(12, '0')}`,
  entryType: index % 3,
  memberLabel: `Entry ${index} — ✓`,
  searchFields: [`field ${index}`],
  revision: String(index * 7),
  currentKeyVersion: 1,
  state: 'active',
  autofillDomains: index % 2 ? ['example.com'] : [],
  iconReference: null,
  username: index % 2 ? `user${index}` : null,
  corrupt: false,
  ...extra,
});
const rows = Array.from({ length: 24 }, (_, index) => row(index + 1));
const bucketOf = (id) => sha256(Buffer.from(id))[0] % 16;

function seal(sealedRows, sealedScope = scope, manifestContext = accessContext, sealedSequence = sequence) {
  const buckets = Array.from({ length: 16 }, () => []);
  for (const item of sealedRows) buckets[bucketOf(item.entryId)].push(item);
  const chunks = buckets.map((bucket, index) => {
    bucket.sort((left, right) => (left.entryId < right.entryId ? -1 : left.entryId > right.entryId ? 1 : 0));
    return encrypt(Buffer.from(JSON.stringify(bucket)), JSON.stringify([purpose, 'chunk', sealedScope, index]), 'chunk');
  });
  const digests = chunks.map((chunk) => sha256(Buffer.from(chunk)).toString('hex'));
  const manifest = encrypt(Buffer.from(JSON.stringify({ digests })), JSON.stringify([purpose, 'manifest', sealedSequence, manifestContext]), 'manifest');
  return { encoded: JSON.stringify({ version: 1, manifest, chunks }), chunks, manifest };
}

const valid = seal(rows);
const swapped = JSON.parse(valid.encoded);
[swapped.chunks[0], swapped.chunks[1]] = [swapped.chunks[1], swapped.chunks[0]];
const misplaced = (() => {
  const wrong = rows.map((item) => ({ ...item }));
  const encoded = JSON.parse(seal(wrong).encoded);
  const firstNonEmpty = rows.map((item) => bucketOf(item.entryId))[0];
  const target = (firstNonEmpty + 1) % 16;
  const moved = rows.filter((item) => bucketOf(item.entryId) === firstNonEmpty)
    .concat(rows.filter((item) => bucketOf(item.entryId) === target));
  encoded.chunks[target] = encrypt(Buffer.from(JSON.stringify(moved)), JSON.stringify([purpose, 'chunk', scope, target]), 'chunk');
  encoded.chunks[firstNonEmpty] = encrypt(Buffer.from('[]'), JSON.stringify([purpose, 'chunk', scope, firstNonEmpty]), 'chunk');
  const digests = encoded.chunks.map((chunk) => sha256(Buffer.from(chunk)).toString('hex'));
  encoded.manifest = encrypt(Buffer.from(JSON.stringify({ digests })), JSON.stringify([purpose, 'manifest', sequence, accessContext]), 'manifest');
  return JSON.stringify(encoded);
})();

const vectors = {
  contract: 'palladin.mobile.member-search-index.v1',
  warning: 'Generated synthetic test material. Never use in production.',
  generator: 'scripts/generate-member-search-index-vectors.mjs',
  vaultKey: Buffer.from(vaultKey).toString('base64url'),
  binding: { scope, sequence, accessContext: JSON.stringify(accessContext) },
  rows,
  encoded: valid.encoded,
  negative: [
    { name: 'next-sequence', encoded: valid.encoded, sequence: '43' },
    { name: 'numeric-sequence', encoded: seal(rows, scope, accessContext, 42).encoded },
    { name: 'chunks-swapped', encoded: JSON.stringify(swapped) },
    { name: 'row-in-wrong-bucket', encoded: misplaced },
    { name: 'other-scope', encoded: seal(rows, JSON.stringify({ ...scopeContext, memberKeyGeneration: 3 })).encoded },
    { name: 'version-2', encoded: valid.encoded.replace('"version":1', '"version":2') },
  ],
};
mkdirSync(dirname(output), { recursive: true });
writeFileSync(output, `${JSON.stringify(vectors, null, 2)}\n`);
