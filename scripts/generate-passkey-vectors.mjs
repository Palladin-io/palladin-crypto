#!/usr/bin/env node
// Independent producer of the passkey fixtures: keys, signatures and encodings come from @noble
// and the DER/CBOR written out below, never from the package. Node's OpenSSL re-reads the keys.
import { createHash, createPrivateKey, createPublicKey } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { p256 } from '@noble/curves/nist.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const output = join(root, 'vectors/local/passkey-v1/vectors.json');
const b64 = (bytes) => Buffer.from(bytes).toString('base64url');
const sha256 = (data) => createHash('sha256').update(data).digest();
const synthetic = (label) => sha256(`palladin synthetic passkey vector: ${label}`);
const hex = (text) => Buffer.from(text.replaceAll(' ', ''), 'hex');

function der(tag, ...parts) {
  const body = Buffer.concat(parts);
  const size = body.length < 128 ? [body.length]
    : body.length < 256 ? [0x81, body.length] : [0x82, body.length >> 8, body.length & 0xff];
  return Buffer.concat([Buffer.from([tag, ...size]), body]);
}
const version1 = hex('020100');
const ecPublicKey = hex('0607 2a8648ce3d0201');
const p256Curve = hex('0608 2a8648ce3d030107');
const p384Curve = hex('0605 2b81040022');
const mlDsa = (last) => Buffer.concat([hex('0609 6086480165030403'), Buffer.from([last])]);
const pkcs8 = (algorithm, key, ...extra) => der(0x30, version1, der(0x30, ...algorithm), der(0x04, key), ...extra);

// --- Keys ---
const scalar = synthetic('es256 private key');
const point = Buffer.from(p256.getPublicKey(scalar, false));
const otherPoint = Buffer.from(p256.getPublicKey(synthetic('other es256 private key'), false));
const ecPrivateKey = ({ parameters, publicKey }) => der(0x30, hex('020101'), der(0x04, scalar),
  ...(parameters ? [der(0xa0, parameters)] : []), ...(publicKey ? [der(0xa1, der(0x03, Buffer.from([0]), publicKey))] : []));
const es256 = (inner, ...extra) => pkcs8([ecPublicKey, p256Curve], ecPrivateKey(inner), ...extra);
const es256Key = es256({ publicKey: point });
const es256Spki = der(0x30, der(0x30, ecPublicKey, p256Curve), der(0x03, Buffer.from([0]), point));

const seed = synthetic('ml-dsa-65 seed');
const mlKeys = ml_dsa65.keygen(seed);
const otherExpanded = ml_dsa65.keygen(synthetic('other ml-dsa-65 seed')).secretKey;
const mlKey = pkcs8([mlDsa(18)], der(0x80, seed));
const both = (expanded) => pkcs8([mlDsa(18)], der(0x30, der(0x04, seed), der(0x04, expanded)));
const mlSpki = der(0x30, der(0x30, mlDsa(18)), der(0x03, Buffer.from([0]), mlKeys.publicKey));
const t0Changed = Buffer.from(mlKeys.secretKey);
t0Changed[t0Changed.length - 1] ^= 1;

for (const [key, spki] of [[es256Key, es256Spki], [mlKey, mlSpki], [both(mlKeys.secretKey), mlSpki]]) {
  const parsed = createPublicKey(createPrivateKey({ key, format: 'der', type: 'pkcs8' }));
  if (!parsed.export({ format: 'der', type: 'spki' }).equals(spki)) throw new Error('OpenSSL disagrees');
}

// --- WebAuthn structures ---
const aaguid = hex('9d00a881d4d04a34b9700e931d06e6ac');
const counter = Buffer.alloc(4);
const cose = {
  [-7]: Buffer.concat([hex('a5 01 02 03 26 20 01 21 58 20'), point.subarray(1, 33), hex('22 58 20'), point.subarray(33)]),
  [-49]: Buffer.concat([hex('a3 01 07 03 38 30 20 59 07a0'), mlKeys.publicKey]),
};
const assertionData = (rpId) => Buffer.concat([sha256(rpId), Buffer.from([0x1d]), counter]);
const registrationData = (rpId, id, algorithm) => Buffer.concat([
  sha256(rpId), Buffer.from([0x5d]), counter, aaguid, Buffer.from([0, id.length]), id, cose[algorithm]]);
const attestationObject = (data) => Buffer.concat([
  hex('a3'), Buffer.from('cfmt'), Buffer.from('dnone'), Buffer.from('gattStmt'), hex('a0'), Buffer.from('hauthData'),
  data.length < 256 ? Buffer.from([0x58, data.length]) : Buffer.from([0x59, data.length >> 8, data.length & 0xff]), data]);

const PRIVATE = { [-7]: es256Key, [-49]: mlKey };
const SPKI = { [-7]: es256Spki, [-49]: mlSpki };
const input = (algorithms, changes = {}) => ({
  rpId: 'login.example.com', rpName: 'Example', userHandle: b64(synthetic('user handle')), username: 'user@example.com',
  userDisplayName: 'Synthetic User', algorithms, createdAt: '2026-12-16T10:20:30.123Z', ...changes,
});
function creation(name, algorithm, request) {
  const { algorithms, ...account } = request;
  const id = synthetic(`credential id ${name}`);
  const data = registrationData(request.rpId, id, algorithm);
  return {
    name, input: request, credentialId: b64(id), privateKey: b64(PRIVATE[algorithm]),
    expected: {
      content: { credentialId: b64(id), ...account, algorithm, privateKey: b64(PRIVATE[algorithm]), notes: null, customFields: [] },
      attestationObject: b64(attestationObject(data)), authenticatorData: b64(data),
      publicKey: b64(SPKI[algorithm]), publicKeyAlgorithm: algorithm,
    },
  };
}
const creations = [
  creation('es256', -7, input([-7, -257])),
  creation('ml-dsa-65-preferred-over-an-earlier-es256', -49, input([-7, -49])),
  creation('webauthn-default-algorithms-and-empty-names', -7,
    input([], { rpId: 'localhost', rpName: null, username: '', userDisplayName: null, createdAt: null })),
];

// --- MemberSecret ---
const custom = 'custom:0b5c7a8e-3f1d-4c2a-9e6b-1d2c3b4a5f60';
const totp = 'custom:0b5c7a8e-3f1d-4c2a-9e6b-1d2c3b4a5f61';
const FIELDS = ['credentialId', 'rpId', 'rpName', 'userHandle', 'username', 'userDisplayName', 'algorithm', 'privateKey', 'createdAt'];
const extensions = { hmacCredentials: { alg: 'HS256', credWithUV: b64(synthetic('prf with uv')), credWithoutUV: b64(synthetic('prf without uv')) } };
const access = (changes = {}) => ({
  memberLabel: 'never', agentLabel: 'discovery', description: 'never', icon: 'never', color: 'never', entryType: 'discovery',
  ...Object.fromEntries(FIELDS.map((field) => [`passkey.${field}`, 'onGrantRuntime'])),
  'passkey.rpId': 'discovery', 'passkey.username': 'discovery', notes: 'never', ...changes,
});
const secret = (content, agentFieldAccess = access(), changes = {}) => ({
  schema: 'palladin.member-secret.v1', memberLabel: 'Example passkey', agentLabel: 'Example', discoverable: true,
  description: null, icon: null, color: null, agentFieldAccess, entryType: 'passkey', content, ...changes,
});
const es256Content = creations[0].expected.content;
const mlContent = creations[1].expected.content;
const imported = {
  ...es256Content, userHandle: null, userDisplayName: null, createdAt: null, fido2Extensions: extensions, notes: 'Synthetic note',
  customFields: [
    { id: custom, label: 'PIN', type: 'concealed', value: '0000' },
    { id: totp, label: 'Code', type: 'totp', value: null },
  ],
};
const importedAccess = access({ 'passkey.fido2Extensions': 'never', notes: 'onGrantRuntime', [custom]: 'onGrantRuntime', [totp]: 'onGrantDerived' });
const index = (content, customIndex = []) => ({
  schema: 'palladin.member-index.v1', entryType: 'passkey', memberLabel: 'Example passkey', description: null, icon: null, color: null,
  username: content.username, urlDomain: content.rpId, customIndex,
});
const discovery = (content) => ({
  schema: 'palladin.agent-discovery.v1', entryType: 'passkey', agentLabel: 'Example', capabilities: ['inject'],
  fields: [{ id: 'passkey.rpId', value: content.rpId }, { id: 'passkey.username', value: content.username }],
});
const valid = (name, memberSecret, stored = memberSecret) => ({
  name, memberSecret, stored, memberIndex: index(memberSecret.content), agentDiscovery: discovery(memberSecret.content),
});
const memberSecrets = [
  valid('es256', secret(es256Content)),
  valid('ml-dsa-65', secret(mlContent)),
  valid('imported-with-extensions-and-custom-fields', secret(imported, importedAccess)),
  valid('ml-dsa-65-both-is-stored-as-its-seed', secret({ ...mlContent, privateKey: b64(both(mlKeys.secretKey)) }), secret(mlContent)),
];
const patched = (name, changes) => ({ name, memberSecret: secret({ ...es256Content, ...changes }) });
const without = (name, field) => {
  const { [field]: _, ...content } = es256Content;
  return { name, memberSecret: secret(content) };
};
const denied = (name, changes, content = es256Content) => ({ name, memberSecret: secret(content, access(changes)) });
const rejectedMemberSecrets = [
  patched('unknown-field', { counter: 0 }),
  without('missing-private-key', 'privateKey'),
  without('missing-user-handle', 'userHandle'),
  patched('credential-id-too-short', { credentialId: b64(Buffer.alloc(15, 1)) }),
  patched('credential-id-too-long', { credentialId: b64(Buffer.alloc(1024, 1)) }),
  patched('credential-id-padded', { credentialId: `${b64(Buffer.alloc(16, 1))}==` }),
  patched('user-handle-empty', { userHandle: '' }),
  patched('user-handle-too-long', { userHandle: b64(Buffer.alloc(65, 1)) }),
  ...['', 'Example.com', 'https://example.com', 'example.com:443', 'example.com.', '.example.com', 'a..example', 'bücher.example',
    '127.0.0.1', '127.1', '0x7f.1', '[::1]', '-a.example', 'a_b.example', 'example.com/', 'xn--a.example',
    `${'a'.repeat(64)}.example`, `${'a.'.repeat(126)}aa`].map((rpId) => patched(`rp-id ${rpId.slice(0, 32) || '(empty)'}`, { rpId })),
  patched('rp-name-too-long', { rpName: 'a'.repeat(257) }),
  patched('username-null', { username: null }),
  patched('algorithm-of-another-key', { algorithm: -49 }),
  patched('algorithm-unsupported', { algorithm: -257 }),
  patched('algorithm-text', { algorithm: '-7' }),
  patched('private-key-standard-base64', { privateKey: es256Key.toString('base64') }),
  patched('private-key-trailing-data', { privateKey: b64(Buffer.concat([es256Key, hex('00')])) }),
  patched('private-key-ml-dsa-expanded-only', { algorithm: -49, privateKey: b64(pkcs8([mlDsa(18)], der(0x04, mlKeys.secretKey))) }),
  patched('private-key-ml-dsa-both-mismatch', { algorithm: -49, privateKey: b64(both(otherExpanded)) }),
  patched('created-at-offset', { createdAt: '2026-12-16T10:20:30+00:00' }),
  patched('created-at-impossible', { createdAt: '2026-02-30T10:20:30Z' }),
  patched('created-at-number', { createdAt: 1 }),
  { name: 'extensions-without-access', memberSecret: secret({ ...es256Content, fido2Extensions: extensions }) },
  denied('extensions-access-without-field', { 'passkey.fido2Extensions': 'never' }),
  denied('extensions-granted', { 'passkey.fido2Extensions': 'onGrantRuntime' }, { ...es256Content, fido2Extensions: extensions }),
  denied('extensions-not-an-object', { 'passkey.fido2Extensions': 'never' }, { ...es256Content, fido2Extensions: [] }),
  denied('extensions-too-large', { 'passkey.fido2Extensions': 'never' }, { ...es256Content, fido2Extensions: { largeBlob: 'a'.repeat(16 * 1024) } }),
  ...['credentialId', 'rpId', 'rpName', 'userHandle', 'username', 'userDisplayName', 'algorithm', 'privateKey', 'createdAt']
    .map((field) => denied(`${field}-as-value`, { [`passkey.${field}`]: 'onGrantValue' })),
  ...['credentialId', 'rpName', 'userHandle', 'userDisplayName', 'algorithm', 'privateKey', 'createdAt']
    .map((field) => denied(`${field}-in-discovery`, { [`passkey.${field}`]: 'discovery' })),
  denied('notes-as-value', { notes: 'onGrantValue' }),
  { name: 'custom-field-as-value', memberSecret: secret(imported, { ...importedAccess, [custom]: 'onGrantValue' }) },
];

// --- Assertions ---
const clientDataHash = sha256('{"type":"webauthn.get","challenge":"c3ludGhldGlj","origin":"https://login.example.com"}');
function assertion(name, content) {
  const data = assertionData(content.rpId);
  const message = Buffer.concat([data, clientDataHash]);
  const signature = content.algorithm === -7
    ? p256.sign(message, scalar, { lowS: false, prehash: true, format: 'der' })
    : ml_dsa65.sign(message, mlKeys.secretKey, { extraEntropy: false });
  return {
    name, content, rpId: content.rpId, clientDataHash: b64(clientDataHash), publicKey: b64(SPKI[content.algorithm]),
    // ML-DSA-65 only: FIPS 204 deterministic signing (32 zero bytes); production signing is hedged.
    deterministic: content.algorithm === -49,
    expected: { credentialId: content.credentialId, authenticatorData: b64(data), signature: b64(signature), userHandle: content.userHandle },
  };
}

// --- Key import ---
const accepted = (name, key, algorithm) => ({ name, pkcs8: b64(key), algorithm, privateKey: b64(PRIVATE[algorithm]) });
const refused = (name, key, error) => ({ name, pkcs8: b64(key), error });
const ed25519 = pkcs8([hex('0603 2b6570')], der(0x04, synthetic('ed25519 private key')));
const attributes = der(0xa0, der(0x30, hex('0603 551d0f'), der(0x31, hex('03020780'))));
const keys = [
  accepted('es256-canonical', es256Key, -7),
  accepted('es256-without-public-key', es256({}), -7),
  accepted('es256-with-parameters', es256({ parameters: p256Curve, publicKey: point }), -7),
  accepted('es256-with-parameters-only', es256({ parameters: p256Curve }), -7),
  accepted('ml-dsa-65-seed', mlKey, -49),
  accepted('ml-dsa-65-both', both(mlKeys.secretKey), -49),
  refused('empty', Buffer.alloc(0), 'invalid-key'),
  refused('es256-trailing-data', Buffer.concat([es256Key, hex('00')]), 'invalid-key'),
  refused('es256-trailing-data-inside', pkcs8([ecPublicKey, p256Curve], Buffer.concat([ecPrivateKey({ publicKey: point }), hex('00')])), 'invalid-key'),
  refused('es256-truncated', es256Key.subarray(0, -1), 'invalid-key'),
  refused('es256-non-minimal-length', Buffer.concat([hex('30820087'), es256Key.subarray(3)]), 'invalid-key'),
  refused('es256-foreign-public-key', es256({ publicKey: otherPoint }), 'invalid-key'),
  refused('es256-other-inner-curve', es256({ parameters: p384Curve, publicKey: point }), 'invalid-key'),
  refused('es256-attributes', es256({ publicKey: point }, attributes), 'invalid-key'),
  refused('es256-zero-scalar', pkcs8([ecPublicKey, p256Curve], der(0x30, hex('020101'), der(0x04, Buffer.alloc(32)))), 'invalid-key'),
  refused('p-384', pkcs8([ecPublicKey, p384Curve], der(0x30, hex('020101'), der(0x04, Buffer.alloc(48, 1)))), 'unsupported-algorithm'),
  refused('ed25519', ed25519, 'unsupported-algorithm'),
  refused('ml-dsa-44', pkcs8([mlDsa(17)], der(0x80, seed)), 'unsupported-algorithm'),
  refused('ml-dsa-65-expanded-only', pkcs8([mlDsa(18)], der(0x04, mlKeys.secretKey)), 'expanded-key-only'),
  refused('ml-dsa-65-both-other-expanded', both(otherExpanded), 'invalid-key'),
  refused('ml-dsa-65-both-last-bit-changed', both(t0Changed), 'invalid-key'),
  refused('ml-dsa-65-with-parameters', pkcs8([mlDsa(18), hex('0500')], der(0x80, seed)), 'invalid-key'),
  refused('ml-dsa-65-short-seed', pkcs8([mlDsa(18)], der(0x80, seed.subarray(1))), 'invalid-key'),
  refused('ml-dsa-65-trailing-data-inside', pkcs8([mlDsa(18)], Buffer.concat([der(0x80, seed), hex('00')])), 'invalid-key'),
  refused('ml-dsa-65-trailing-data', Buffer.concat([mlKey, hex('00')]), 'invalid-key'),
];

const vectors = {
  contract: 'palladin.passkey.v1',
  warning: 'Generated synthetic test material. Never use in production.',
  generator: 'scripts/generate-passkey-vectors.mjs',
  aaguid: '9d00a881-d4d0-4a34-b970-0e931d06e6ac',
  algorithmSelection: [
    { algorithms: [-49], algorithm: -49 }, { algorithms: [-7, -257, -49], algorithm: -49 }, { algorithms: [-49, -7], algorithm: -49 },
    { algorithms: [-257, -7], algorithm: -7 }, { algorithms: [], algorithm: -7 },
    { algorithms: [-257], error: 'unsupported-algorithm' }, { algorithms: [-8, -48, -50], error: 'unsupported-algorithm' },
  ],
  creations,
  rejectedCreations: [
    { name: 'no-supported-algorithm', input: input([-257, -8]), error: 'unsupported-algorithm' },
    { name: 'algorithm-not-an-integer', input: input([-7.5]), error: 'invalid-input' },
    { name: 'rp-id-is-an-address', input: input([-7], { rpId: '192.0.2.1' }), error: 'invalid-input' },
    { name: 'user-handle-missing', input: input([-7], { userHandle: null }), error: 'invalid-input' },
    { name: 'user-handle-too-long', input: input([-7], { userHandle: b64(Buffer.alloc(65)) }), error: 'invalid-input' },
    { name: 'unknown-field', input: input([-7], { signCount: 1 }), error: 'invalid-input' },
  ],
  memberSecrets,
  rejectedMemberSecrets,
  assertions: [assertion('es256', es256Content), assertion('ml-dsa-65', mlContent), assertion('imported-without-user-handle', { ...imported, customFields: [], notes: null, fido2Extensions: undefined })],
  keys,
};
mkdirSync(dirname(output), { recursive: true });
writeFileSync(output, `${JSON.stringify(vectors, null, 2)}\n`);
