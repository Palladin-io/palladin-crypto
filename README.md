# @palladin/crypto

Candidate shared zero-knowledge crypto package for Palladin clients: a thin
TypeScript facade over the Palladin Rust crypto core, shipped as WebAssembly.

```ts
import { init } from '@palladin/crypto'

await init() // bundlers resolve dist/palladin_crypto_wasm_bg.wasm; Node passes its bytes
```

The package is published to npm with signed provenance. The browser extension
uses the reviewed registry release; remaining consumer cutovers must continue to
verify byte compatibility against the protocol contracts before switching.

All encryption and decryption in Palladin happens on the client. This repository
is intended to centralize compatible primitives once each consumer's migration
is implemented, reviewed, and released. Until then, existing consumer code and
protocol contracts remain authoritative for production behavior.

## What's inside

Every operation runs in the Rust core, compiled to WebAssembly. Keys stay inside it as
`SecretKeyHandle` objects; `free()` zeroes a handle. Keys cross the API as bytes only where the
user holds them or they come from outside: the Account Secret and Emergency Kit, the Master Key
device envelope, the one-time X-Wing keys of QR sign-in and device pairing, and the Entry share
link key.

- **Identity** — the frozen Identity KDF v1 and v2 (`deriveIdentityV1Keys`,
  `deriveIdentityV2Keys`), the Secret Key display, Emergency Kit QR, device pairing, QR sign-in,
  shared unlock and the browser device wrapper.
- **Canonical Vault protocol 2** — XChaCha20-Poly1305 envelopes, HKDF-SHA-256 subkeys, canonical
  AAD/JSON, Vault and Entry keys as handles, and the MemberVaultMetadata, MemberIndex,
  MemberSecret and AgentDiscovery projections.
- **Key wrapper** — algorithm-neutral `sealKey` / `openKeyHandle` over the key-wrapper v1 suite
  registry (`palladin-xwing-v1` active, `palladin-x25519-sealed-box-v1` read-only).
- **Grants, reasons, approver submissions and Script execution packages.**
- **Passkeys** — `createPasskey`, `signPasskeyAssertion` and key import for the `passkey` Entry
  type (ML-DSA-65 and ES256). Origin checks are the caller's duty: [docs/passkeys.md](docs/passkeys.md).
- **MCP server Entries.** Encrypted token state, tool catalog and tool policy, keyed tool
  references, and the Vault-signed McpAccess package (mcp-access v1).
- **Account recovery challenge** — `openAccountRecoveryChallenge` (v1) and
  `openAccountRecoveryChallengeV2` (X-Wing) return the `recoveryProof` secret.
- **TOTP and generators** — RFC 6238 (`generateTotp`, `parseOtpauthUri`), `generatePassword`,
  `generatePassphrase`.

Protocol 2 is additive in `0.2.x`. The legacy `0.1.x` operations keep their
original byte format and remain available only for callers that have not yet
completed the coordinated non-production cutover. Protocol 2 consumers must
reject unknown suite/version discriminators; there is no algorithm fallback.

## Install

The CVT-573 branch prepares `0.6.0`; it is not a published release yet. Its new
Credential write APIs share the default web Agent policy and build GRANULAR
replacement envelopes for the canonical API. FULL uses a Vault-key grant and
does not require per-entry replacement envelopes. ScriptExecution packages
remain a separate atomic write input.

`buildCanonicalGrantEnvelope` uses `encodeDeliveryBoundGrantAad`, matching the
deployed backend's `EnvelopeDescriptorCodecTests` vector including DeliveryPolicy.
The existing `encodeCanonicalEnvelopeAad` and `projectGrantPayload` exports retain
their original byte format. The new `projectCanonicalGrantPayload` adapter uses
production namespaced notes and derived TOTP codes, never TOTP seeds. Do not use
the older generic projection for this new write path.

`sealCanonicalCredentialEntry` and `projectCanonicalCredentialDiscovery` produce
the current web Credential discovery contract (Get/Exec/Inject, null/undefined
values omitted, explicit empty strings preserved). The original generic Entry/discovery APIs retain their existing
behavior. `defaultCredentialAgentFieldAccess` also owns custom-field defaults.

`currentVaultPlaintext` exposes the current web plaintext contract separately
from the byte-stable generic exports. `openCurrentMemberSecret` accepts current
Key URL metadata. `buildCanonicalScriptExecutionManifest` preserves the web's
legacy-description fallback, and `sealCanonicalScriptExecutionPackage` projects
exact approved references, including Discovery values and derived TOTP codes.
`refreshCanonicalScriptExecutionPackage` retains that projection when incrementing
the package revision. The generic Script package producer/refresher retain their
original projection behavior. Current Script references also accept the registered
`key.url` field. TOTP generation clears its owned decoded-key and digest buffers;
immutable JavaScript strings and internal hash-wasm allocations are GC-managed.

Readable legacy custom-field UUIDs may contain uppercase, but canonical grant
field IDs require lowercase. Grant choices exclude noncanonical IDs rather than
silently rewriting identity or weakening the receiver's field-set commitment.

Known existing contract limitation: current web TOTP projection stores a code
and relative `expiresIn` at package construction time, not a durable source for
future derivation. This extraction preserves that behavior; it does not make a
stored TOTP code fresh at delayed delivery/execution. Changing delivery timing or
adding authenticated absolute expiry requires a coordinated producer/consumer
contract change outside CVT-573. Generic legacy exports are not a fallback for
the current no-seed payload contract.

Local consumer acceptance covers atomic Entry replacement inputs with GRANULAR
envelopes and complete dependent ScriptExecution packages. Publication still
requires security review and the signed-tag release workflow; local tarball
validation is not evidence of a released registry dependency.

Consumer adoption and registry installation must follow the reviewed, signed
`0.6.0` release; a feature-branch dependency is not a supported installation.

After the reviewed `0.6.0` release is published, install its exact registry version:

```bash
npm install --save-exact @palladin/crypto@0.6.0
```

## Usage

```ts
import { init, deriveIdentityV2Keys, openVaultProjectionHandle } from '@palladin/crypto'

await init()
const { authCredential, masterKey } = await deriveIdentityV2Keys(password, accountSecret, accountId, kdfSalt)
const { metadata, vaultKey } = await openVaultProjectionHandle(vault, {
  keySuiteId: account.memberKeySuiteId, keyVersion: account.memberKeyVersion, privateKey: memberPrivateKey,
}, memberId)
// … use the handles, then free them
vaultKey.free()
masterKey.free()
```

## Develop

```bash
npm install      # runs prepare -> build
npm test         # Vitest (RFC 6238 + cross-client Protocol 2 vectors/negative tests)
npm run build    # tsup -> dist/ (ESM + CJS + d.ts)
npm run typecheck
npm pack --dry-run
```

## Security

Never change the behaviour of an existing operation (KDF params, wire formats) —
it breaks already-stored data and other clients. See [`AGENTS.md`](./AGENTS.md)
for the full rules and [`SECURITY.md`](./SECURITY.md) for responsible disclosure.

All cryptography runs in the Rust core (wasm), with one exception: the browser device wrapper
(`storeAccountSecretOnDevice`, `loadAccountSecretFromDevice`,
`deleteAccountSecretFromDevice`) encrypts the Account Secret under a non-extractable WebCrypto
AES-GCM key kept in IndexedDB. Such a key never leaves the browser by design, so the core cannot
hold it; the wrapper stays a WebCrypto adapter.

Rust dependency exceptions in [`rust/deny.toml`](./rust/deny.toml) are dated and
enforced by `scripts/check_advisory_expiry.py`. RUSTSEC-2026-0173 (unmaintained
`proc-macro-error2`) is ignored until 2027-03-31: it is a compile-time
proc-macro of `hax-lib`, pulled in by `libcrux-ml-kem`, and emits no runtime
code. The exception is removed as soon as libcrux drops the dependency.

Licensed under [Apache-2.0](./LICENSE). See [NOTICE](./NOTICE),
[third-party notices](./THIRD_PARTY_NOTICES.md), and the
[trademark policy](./TRADEMARKS.md).

## Candidate browser shared unlock transport (v2, 0.18.0)

`palladin.shared-unlock.v2` provides one ephemeral, in-memory MK transfer using
X-Wing (ML-KEM-768 + X25519), HKDF-SHA-256 and XChaCha20-Poly1305, with no
negotiation and no X25519 fallback. The v1 API (`createSharedUnlockOffer`, X25519)
is removed. The recipient creates `createSharedUnlockRecipientOffer` (a 1216-byte
X-Wing public key); the source calls `createSharedUnlockSourceOffer` with that
verified key and encapsulates once, yielding a 1120-byte `kemCiphertext`. Both
then `bind(expected, authorizedTranscriptHash)` with the independently authorized
`SharedUnlockContext` and the transcript hash returned by **their own** Identity
request; a different hash fails with `binding` before key use, which is how the
receiver authenticates that the KEM ciphertext came from the authorized source.
Both transfer directions bind the full context, the complete public key and KEM
ciphertext, use distinct key derivation domains, and expire within 30 seconds. A
participant allows one attempt and is disposed on success, failure or explicit
cancellation. Failures throw `SharedUnlockError` with a contract `code`
(`protocol`, `public-key`, `kem-ciphertext`, `binding`, `time`, `state`,
`authority`, `cancelled`, `authentication`, …) and never key material. The X-Wing
seed and shared secret are wiped on use, failure or disposal.

This API is a crypto primitive, **not a browser authenticator or Identity login
API**. Callers must implement `assertCurrent`, recheck current authority after
awaiting `open` and before installing the returned MK, and wipe a cancelled
result. It must reject lock/logout/off/revoke, changed account, environment,
document/generation, authorization or expired inherited limits. Persistent
markers, copied tokens and possession of an MK cannot authorize a new session.

The candidate contract and generated synthetic vectors are owned by
[palladin-protocol](https://github.com/Palladin-io/palladin-protocol/tree/5b97f3a120c05ec45ffe1413af59844fdb7d72a3/contracts/shared-unlock).
The pinned copy in `vectors/protocol/shared-unlock/v2/` is test-only and
excluded from the package. The contract remains candidate pending the complete Identity
bootstrap/lifecycle contract, browser integration and release verification;
The contract source is pinned to the immutable commit above; package release
provenance and fixture digests must be verified before consumer cutover. Existing
Vault, Identity KDF and Agent Inject operations are unchanged.

`createSharedUnlockIdentityProofSigner` generates the separate, RAM-only Ed25519
receiver proof key before source authorization. It signs consume once and then
commit once for the same Identity operation, binding the full MK transcript hash,
challenge and lifetime. `assertCurrent` remains mandatory. This local ordering
complements the required server-side atomic consume; it does not replace it.
Independent Node-generated proof vectors are also consumed by the .NET verifier.

Bootstrap starts with the recipient offer; the source encapsulates to it, lets
Identity authorize the resulting transcript, then both call `bind` once using that
independent authority. `hashSharedUnlockTranscript(expected, recipientPublicKey,
kemCiphertext)` supplies the exact SHA-256 binding for the receiver proof. Offers expire after 30 seconds even if a
later operation has a newer expiry; rebinding or disposal cancels their key. An offer itself grants no authority and contains no MK.

`hashSharedUnlockKeyContext` and `encodeSharedUnlockKeyContext` bind Identity's
current account descriptor (KDF metadata, account/key revisions, public key and
private-key ciphertext) to the authorized MK operation. The typed encoder follows
`palladin.shared-unlock.key-context.v1`; it does not duplicate server-owned account
validation or authenticate a peer. Get the descriptor directly from Identity,
check the independently selected account and compare the digest with the current
operation authority before using recovered keys. Never treat a descriptor inside
a peer payload or encrypted envelope as its own expected authority. Node golden
vectors cover exact bytes and substitution of every field, with matching .NET
consumer tests. No plaintext private key or MK is included in this descriptor.

Self-hosted HTTP transport requires an independent, exact-origin opt-in. Pass
`transportPolicy: { allowHttpOrigins: [...] }` to both offer constructors and the
same policy as the last argument to transcript encoding/hashing. Populate this
list only from user-approved client configuration, never from the received
envelope or peer message. Offers snapshot the policy. Without it, remote HTTP
remains rejected; existing HTTPS and loopback behavior is preserved. Scheme,
host and port are still bound byte-for-byte in the transcript. This option does
not bypass browser TLS validation or protect an HTTP page against network script
replacement.

Durable browser-session envelopes accept an optional
`BrowserSessionEnvelopeTransportPolicy` containing `allowHttpApiUrls`. Supply it
as the final argument to `sealBrowserSessionEnvelope` / `parseBrowserSessionEnvelope`
and as `transportPolicy` in the open options. These are exact canonical API URLs,
including port and path, approved from local settings independently of the envelope.
Parsing does not authenticate an envelope or its expected account/API/client;
consumers still check their independently selected session context before use.
The default HTTPS/loopback behavior and existing encrypted wire format are unchanged.
Session HKDF also works without SubtleCrypto; a fixture from the previous WebCrypto
implementation proves existing sessions remain decryptable.

SHA-256/HKDF operations (Identity, Vault, shared unlock, scripts,
provider frames and local generator history) use bundled `@noble/hashes` and do
not require SubtleCrypto. `sha256Digest` and `deriveHkdfSha256` expose the same
primitives for client crypto layers. RFC vectors, WebCrypto comparisons and
existing independent shared-unlock vectors cover byte compatibility. Client rollout, cross-tab serialization and an actual remote HTTP browser
handoff remain separate gates;
the package change alone does not establish HTTP application support.

Pinned synthetic fixture SHA-256 digests (excluded from the npm package):

- `fixtures.json`: `46e825d31b7cf27d2c011761bc0156ce6822a6eec08c249a0726fcaba23d9cf4`
- `identity-proof-fixtures.json`: `e6a3888f31399bb5c8a7f1acb8361be15a0115ccec9528eedc2cba407465f6e1`
- `key-context-fixtures.json`: `9edb3ee852dd1f9d3dd5dfffae46376a7be3d6b729864c4f11552a29023dd12d`
- `negative-fixtures.json`: `04cc25748139be52f6bcffd448f05ec412d22cb12b6997aae223b5a4a4eb7705`

### Local channels and shared unlock proof on post-quantum crypto (CVT-690)

`createInjectClientSession` implements the extension side of palladin-protocol
`inject-provider/v2` (`palladin.inject-provider.v2`): the extension generates a
fresh X-Wing key pair, the native host encapsulates once and signs the transcript
with its hybrid Ed25519 + ML-DSA-65 key (signing key kind 8), and the extension
verifies it with the key from the `session.offer` on the same port. Pass the raw
offer as `offer`; `parseInjectSessionOffer` and every handshake or frame failure
throw `InjectChannelError` with the contract code, and a v1 offer or frame fails
with `unsupported-protocol`. The v1 session (X25519 + Ed25519) is removed. The
application messages inside frames keep `INJECT_PROVIDER_PROTOCOL`
(`palladin.inject-provider.v1`).

The shared unlock receiver proof is `palladin.shared-unlock.identity-proof.v2`:
a RAM-only hybrid key (signing key kind 9) and a hedged signature over a message
that starts with `PLDNV2SIG:SHARED-UNLOCK-PROOF:` and names the suite. The proof
public key has 1984 bytes and the signature 3373 bytes. `sign` is now
asynchronous and checks the caller's authority again before it releases the
proof. Breaking change for consumers of both APIs.

### Optional card CVV (0.9.0 candidate)

Both MemberSecret adapters accept an optional `cvv` string of 3–4 ASCII digits,
with `creditCard.cvv: never` required exactly when that field exists. Existing
cards without CVV keep their encoding. CVV is never projected into MemberIndex,
Discovery or Agent grant payloads. FULL Vault-key holders can still decrypt
the complete MemberSecret. Coordinate the consumer rollout before writing CVV:
older strict parsers reject the new field. Clients must consume the published
registry release after review; local candidate tarballs are for verification only.

### Account recovery challenge (0.14.0)

Identity proves that a client can open the account's X25519 private key before
it accepts a new recovery wrapping. `POST api/account/recovery/challenge` returns
`sealedChallenge` (canonical base64url, 104 bytes):

```
crypto_box_seal("PLDNRCV1" || userId (16 B, RFC 4122 big-endian) || secret (32 B),
                accountX25519PublicKey)
```

`openAccountRecoveryChallenge(sealedChallenge, userId, privateKey)` returns the
32-byte secret; send it as `recoveryProof` with `toBase64Url` and `wipe` it.
Pass the `userId` of the authenticated session, never a value from the challenge
response. The function requires exactly 104 sealed bytes, a 56-byte plaintext,
the `PLDNRCV1` magic and the caller's userId, so a server cannot use it to open
another sealed package addressed to the same key, such as a Vault-key wrapper.
Every failure throws `AccountRecoveryChallengeError` without partial data, and
the opened plaintext is wiped. Existing operations are unchanged.

Synthetic vectors for other implementations live in
`vectors/local/account-recovery-challenge-v1/vectors.json` (test-only, excluded
from the package). `node scripts/generate-account-recovery-challenge-vectors.mjs`
regenerates them with libsodium directly; sealed boxes use a fresh ephemeral key,
so regeneration changes the sealed bytes while keys, userId and secret stay fixed.

### Post-quantum key wrapper and Secret Key (0.18.0)

Breaking: the X25519-named wrapper exports (`sealKeyToX25519Recipient`,
`openKeyFromX25519Recipient`, `encodeX25519WrapperContext`,
`computeVaultKeyFingerprint`, `wrapperContextFromMemberVaultKey`,
`VAULT_KEY_KIND`, `WRAPPER_PURPOSE`, `X25519_SEALED_BOX_V1`) are no longer
public. No consumer imported them. The provider's `deriveKey` also accepts bytes.

New Grant, Script execution and reason envelopes use the suite of the
recipient's published key (`recipient-key-publication.json`); nothing new is
sealed with `palladin-x25519-sealed-box-v1`, and envelopes written with it stay
openable. Breaking signatures:

- `buildCanonicalGrantEnvelope(V2)` requires `agentKeySuiteId` from the Agent
  key directory; the wrapper descriptor and the Grant binding carry it as
  `wrapperSuiteId`. A read-only Agent key fails with `key-migration-pending`.
- Script execution packages carry a signed `wrapperSuiteId` (absent only on
  packages written before this release). `sealScriptExecutionPackage` and the
  refresh helpers take `recipientAgentKey: { keySuiteId, publicKey }`;
  `openScriptExecutionPackage` takes `{ keySuiteId, privateKey }`.
- `openMemberVaultKey` and `openVaultProjection` take the member's own
  `KeyWrapperRecipient` (`keySuiteId`, `keyKind` 5, `keyVersion`, `publicKey`,
  `privateKey`) and open every readable suite. `openMemberVaultMetadata(vault,
  vaultKey)` opens the metadata with an already opened Vault key.
- `openEncryptedReason` requires `expected.vaultAgentMessageKeySuiteId` from the
  verified VaultManifest, and `verifyEncryptedReasonSignature` takes the suite id.
- `sealVaultKey`, `produceGrantEntryEnvelope` and the X25519 `generateKeyPair`
  are removed. New recipient keys come from `generateRecipientKeyPair`.
- `toWireKeyWrapperDescriptor` / `fromWireKeyWrapperDescriptor` map between the
  numeric descriptor and the backend JSON names (`purpose: "memberVaultKey"`,
  `recipientKeyKind: "memberEncryption"`, …). Unknown names fail closed with
  `unsupported-purpose` or `malformed-descriptor`.

Byte contracts: palladin-protocol `contracts/key-wrapper/v1`,
`contracts/identity-kdf/v2` + `v3` and `contracts/qr-sign-in/v1`. All protocol
contracts and vectors are pinned once, byte for byte, in `vectors/protocol/`
(test-only, excluded from the package); `vectors/protocol/SOURCE` records the
palladin-protocol commit and `SHA256SUMS` the digests.

**Key wrapper.** `sealKey(descriptor, key, recipient)` returns the base64url
package; `openKey(descriptor, package, recipient)` returns the 32-byte key.
Build `descriptor` from authenticated Vault/Member/Agent state, never from the
envelope, and take `recipient.keySuiteId`, `keyKind`, `keyVersion` and
`publicKey` from the authenticated key publication (key directory or signed
manifest). Senders pick `descriptor.wrapperSuiteId` with
`sealingSuiteForRecipientKey(keySuiteId)`; a published key whose suite is not
active fails with `key-migration-pending`. A publication suite that differs from
`descriptor.wrapperSuiteId` fails as `recipient-mismatch`. Only
the `active` suite seals; `read-only` suites only open; unknown or retired
suites, purposes and descriptor fields fail closed. An absent optional field
or unselected scope identifier is omitted; an explicit `null` is a present
field and fails with `malformed-descriptor`. Failures throw
`KeyWrapperError` with a registry `code`. `KEY_WRAPPER_PURPOSE` and
`RECIPIENT_KEY_KIND` keys are the neutral backend JSON enum names (for example
`memberVaultKey`, `memberEncryption`) mapped to their numeric context values. `generateRecipientKeyPair` creates an
active-suite key pair (32-byte seed); `computeRecipientFingerprint` computes the
suite-specific `recipientFingerprint`.

**X-Wing.** `@noble/post-quantum` `ml_kem768_x25519` checked against the
draft-connolly-cfrg-xwing-kem-10 known-answer vector; XChaCha20-Poly1305 and
HKDF-SHA-256 per `palladin-xwing-v1`. Public key 1216 bytes, package 1168 bytes;
lengths are checked before the KEM.

**Secret Key.** `deriveIdentityV2(password, accountSecret, accountId, salt)`
implements `identity-argon2id-account-secret-v2`; `identityKdfProfileVersion`
accepts only the v2 profile; a security version 1 (password-only) account fails
with `upgrade-required` before any KDF, because identity-kdf v3 withdrew the
in-place migration.
`formatSecretKey` / `parseSecretKey` handle the account-bound PSK2 text and
`encodeEmergencyKitQr` / `parseEmergencyKitQr` the kit QR. Errors throw
`SecretKeyError`.

**Device pairing.** `generatePairingKeyPair`, `encodePairingQr` /
`parsePairingQr`, `computePairingSas`, `sealAccountSecretForPairing` (sender,
after the user confirms the SAS; in `recipient-shows-qr` the scanned key digest
must match the relayed key) and `openPairingEnvelope` (recipient; the envelope
has exactly `kemCiphertext` and `ciphertext`). `createPairingRecipientSession`
opens at most one envelope within 300 seconds (`expired-session`,
`consumed-session`) and wipes the pairing key after the first claim, at the end
of the lifetime or on `dispose()`. Errors
throw `PairingError`. `openAccountRecoveryChallengeV2` failures carry
`malformed-envelope` or `aead-failure` as `AccountRecoveryChallengeError.code`.

**QR sign-in.** Passwordless browser sign-in approved on a signed-in phone
(palladin-protocol `contracts/qr-sign-in/v1`). Browser:
`generateQrSignInKeyPair`, then `encodeQrSignInQr({ signInId, challenge,
keyPair })` with the values from `POST api/auth/qr-sign-ins`
(`palladin-qr-sign-in:v1:` prefix). Phone: `parseQrSignInQr`, then
`sealQrSignInEnvelope({ accountId, scanned, served, sasConfirmed: true },
material)` after the SAS and biometric approval; the served challenge and key
must match the scanned QR code. Both sides show `computeQrSignInSas`.
`parseQrSignInApprovedClaim(response, sessionFields)` splits the
`200 approved` response of `POST api/browser/auth/qr-sign-ins/{signInId}/claim`
into the claim (exactly `state: "approved"`, `accountId`, `kemCiphertext`,
`ciphertext`) and the named session fields; anything else fails with
`malformed-envelope` before decapsulation.
`openQrSignInEnvelope(request, boundAccountId, approved)` requires that exact
claim, uses only the browser's own request and the bound `accountId`, and
returns the member private key, `memberKeyVersion`, `memberKeySuiteId` and the
Secret Key. `createQrSignInBrowserSession` opens at most one approved claim
within 300 seconds (`sign-in-expired`, `sign-in-consumed`) and wipes the
one-time key after the first claim, at the end of the lifetime or on
`dispose()`.
`assertQrSignInMemberKey(material, account)` must pass against the
authenticated account response before the material is used; on a mismatch it
wipes the material and the caller discards the session. Labels are separate
from device pairing, so neither protocol accepts the other's QR codes or
envelopes. Errors throw `QrSignInError`.

**Browser device wrapper.** `storeAccountSecretOnDevice`,
`loadAccountSecretFromDevice` and `deleteAccountSecretFromDevice` keep the
Account Secret in IndexedDB `palladin-device`/`account-secrets` as AES-256-GCM
ciphertext under a non-extractable key. Sign-out and session expiry keep it, so
signing in again in that browser needs only the password. Call
`deleteAccountSecretFromDevice` only for an explicit "Remove account from this
browser", account recovery and account deletion. Removal replaces the wrapper and key
with an account-scoped denial until manual enrollment. Automatic shared-unlock
enrollment uses an atomic insert and cannot replace a denial or existing wrapper. Same-origin script or malware in the
browser profile can still use the key; the wrapper keeps the raw secret out of
storage dumps and off the backend.

## Multiple Credential sign-in methods (0.17.0 candidate)

Use `SIGN_IN_FIELD_TYPE_V2` for each new per-method custom field, retaining its
stable `custom:<UUID>` ID, preserving legacy UUID hexadecimal case. Ordering and uniqueness use exact IDs. The value uses the existing strict
`signInMethodValueSchema` (`provider`, nullable `account`, nullable provider Entry
reference). New methods default to `never`; only Credential methods can opt into
`discovery`. They are never grantable fields.

`projectSignInDiscoveryField` chooses the serialized Discovery field. With any
v2 field it emits `signInMethods`, containing only sorted method IDs, providers
and optional Entry references. `projectSignInMethodsDiscovery` returns the
structured v2 collection; `canonicalSignInMethodsDiscovery` serializes it.
`signInMethodsDiscoverySchema` and `signInMethodIdSchema` validate this independent
Agent protocol boundary. Accounts and custom-field labels never enter Discovery.
The existing v1 exports and legacy-only bytes remain supported. The singleton
helper returns null for mixed/v2 data so callers cannot select a legacy subset.

Migration belongs to an explicit editor operation: preserve IDs, values,
per-field policies and unrelated/opaque custom fields while converting recognized
v1 methods to v2. Coordinate all clients and the native Agent MemberSecret
validator before enabling v2 discovery; old SDKs reject its policy. Agent choice
must be explicit when multiple methods are visible, independent of available
grants. The provider Credential's grant and exact HTTPS origin boundaries remain.

The checked-in `src/sign-in-method-v2.fixtures.json` is an exact generated copy
of `palladin-protocol/contracts/federated-signin/v2/fixtures.json` for isolated
repository tests. Regenerate in the protocol repository and copy the output;
never edit individual vectors.
