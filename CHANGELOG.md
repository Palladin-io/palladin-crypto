# Changelog

## 0.19.0 — unreleased

The TypeScript implementation is replaced by the Rust core (`rust/crates/palladin-crypto`)
compiled to WebAssembly. Every cryptographic operation, protocol encoding and plaintext
validation now runs in the core; `src/` is a thin facade. Mobile (Dart, through
`palladin-crypto-frb`) and the agent use the same core.

### Breaking changes

- **The core must be initialized.** The package ships `dist/palladin_crypto_wasm_bg.wasm`
  instead of an embedded base64 module. Call `await init()` once at startup; bundlers resolve
  the module from `new URL('./palladin_crypto_wasm_bg.wasm', import.meta.url)`. Node, CommonJS
  and test runners pass the module bytes: `await init(readFileSync(path))`. Synchronous APIs
  throw until `init()` has resolved; asynchronous APIs that go through the crypto provider
  initialize the core from the default location. With Vite, exclude `@palladin/crypto` from
  `optimizeDeps`, or the module URL is lost during pre-bundling. In an MV3 extension,
  initialize in the service worker and in every other context that calls the package.
- **No runtime dependencies.** `libsodium-wrappers`, `zod`, `@noble/*`, `@scure/*` and
  `hash-wasm` are no longer installed with the package.
- **Removed exports**, old → new:

  | 0.18                              | 0.19                                                   |
  |-----------------------------------|--------------------------------------------------------|
  | `loadSodium()`                    | none; no operation needs libsodium                     |
  | `scriptExecutionMetadataSchema`   | `parseScriptExecutionMetadata(value)`                  |
  | `scriptParameterDefinitionSchema` | `parseScriptParameterDefinition(value)`                |
  | `signInMethodIdSchema`            | `isSignInMethodId(value)`                              |
  | `signInMethodValueSchema`         | `isSignInMethodValue(value)`, `parseSignInMethodValue(value)` (value or `null`) |
  | `signInMethodsDiscoverySchema`    | `parseSignInMethodsDiscovery(value)`                   |

- **`CryptoProvider.secretboxEasy(message, nonce, key)`** is replaced by
  **`secretboxSeal(message, key)`**, which returns `nonce(24) || ciphertext` under a nonce the
  core generates. No production API accepts a caller-chosen nonce or randomness any more; those
  variants exist only in the core's `test-vectors` build. `encryptWithKey` and `encryptEntry`
  keep their formats.
- **Validation errors** are the package's own classes (`PlaintextSchemaError`,
  `KeyHandleError`, `PresentationAssetError`, `SharedUnlockError`, …) instead of `ZodError`.
- **Stricter, contract-aligned behaviour:**
  - X25519 and the X25519 half of X-Wing reject low-order points (an all-zero shared secret),
    on encapsulation and decapsulation, as libsodium does.
  - Ed25519 verification is strict everywhere: canonical `R`, `A` and `S`, no small-order
    keys.
  - Strings with an unpaired UTF-16 surrogate are rejected before anything is encoded or
    sealed, with the plaintext parser's error, in every argument.
  - Argon2id rejects an empty password.
  - An explicit `null` in a key-wrapper descriptor field is `malformed-descriptor`.
  - An empty grant field set has no commitment and is rejected.
  - Envelope scope IDs accept every RFC 9562 UUID version with the RFC variant.
  - MemberSecret parsing follows one strict model on every path, including the agent's FULL
    delivery.
  - NFC is required only for structural and presentation text (labels, names, TOTP issuer and
    account, descriptions, parameter names). Secret values and notes are kept byte for byte and
    are never normalized.
  - A `discovery` field in an explicit Script reference projects as `mode: "runtime"` (a TOTP
    as `derived`), per the script-execution v1 contract; 0.18 produced `value` for Credential,
    Key and custom fields.
  - Encrypted Vault/Entry icons: plaintext up to 2 MiB, container up to 2 MiB + 100 bytes
    (0.18 rejected icons from 2 MiB − 3 bytes). The core checks the signature and the
    structural end (PNG `IEND`, JPEG `EOI`, WebP RIFF length); pixel dimensions stay with the
    clients.
- **Key handles (transitional).** Keys can stay inside the core as `SecretKeyHandle` objects
  (Master Key, Recovery Key, Vault key, Vault Discovery key, Entry DEK, account, Member and
  signing private keys). `free()` zeroes a handle; an unreachable handle is zeroed by a
  `FinalizationRegistry`. Facades that take a key accept a handle or, until the consumers
  migrate, its bytes. Byte key inputs and outputs will be removed in the next breaking release.
  The Master Key bytes leave the core only through `exportMasterKeyForDeviceEnvelope` for a
  native biometric envelope.
- **`credentialHost` returns a host only for an http(s) URL or a bare host** (`host`,
  `host:port/path`). Text with any other scheme (`mailto:`, `javascript:`, `foo://`) has no
  host, so a userinfo part can no longer turn it into one.
- **One-time session secrets stay in the core.** The inject session's extension X-Wing seed
  and its directional keys and nonce bases, the shared unlock recipient seed and the source's
  KEM shared secret live in core objects; JavaScript holds only an object whose `free()`
  zeroes them. The public functions are unchanged. The fixed-material inject session
  (`createInjectClientSessionWithMaterial`) exists only in the repository's tests.
- **Removed `sealGeneratorHistory`, `openGeneratorHistory`, `GENERATOR_HISTORY_MAX_BYTES`**
  and their types. No client uses the local generator history any more.
- **The account private key is the Member private key** (`member-private-key`); there is no
  `account-private-key` kind and no `generateAccountKeyPairHandle`.
- **Script reference payloads** have their own parser, `parseScriptReferencePayload`.
  `parseGrantPayload` stays the stricter Grant contract and refuses the Discovery fields an
  explicit Script reference may carry.
- **Crypto outside the core.** `storeAccountSecretOnDevice`, `loadAccountSecretFromDevice` and
  `deleteAccountSecretFromDevice` are the only cryptography left in TypeScript: the wrapping key
  is a non-extractable WebCrypto key kept in IndexedDB, which by design never leaves the browser
  and so cannot be handled inside the wasm core.

### Added

- `init`, `CoreSource`.
- Key handles: `SecretKeyHandle`, `KeyHandleError`, `KeyInput`, `SecretKeyKind`,
  `deriveIdentityV1Keys`, `deriveIdentityV2Keys`, `openAccountPrivateKeyHandle`,
  `openKeyHandle`, `openMemberVaultKeyHandle`, `openVaultProjectionHandle`,
  `generateSigningKeyPairHandle`, `deriveApproverHybridSigningKeyHandle`,
  `exportMasterKeyForDeviceEnvelope`, `importMasterKeyFromDeviceEnvelope`.
- Account private key wrapper: `sealAccountPrivateKey`, `openAccountPrivateKey`. The wrapped
  key is the Member private key: an X-Wing seed, or the X25519 key of a legacy account; use
  `generateRecipientKeyPairHandle`.
- Keys under the Vault key as handles: `openVaultDerivedKey`, `openVaultSigningKey`,
  `sealVaultDerivedKey`, `openEntryKey`, `sealEntryKey`, `decryptVaultEnvelopeKey`,
  `encryptVaultEnvelopeKey`, `generateAgentMessageKeyPair`, `generateVaultSigningKey`.
- `MemberKeyAuthority` for `openVaultProjectionHandle` and `openMemberVaultKeyHandle`: the
  Member key version and suite from the authenticated account; the public key is derived in the
  core.
- Shared unlock: `seal` takes a Master Key handle, `openHandle` returns one.
- `parseScriptReferencePayload`.
- `@palladin/crypto-testing` (`testing/`, `npm run build:testing`): a separate, test-only
  devDependency released at the same version, with the `test-vectors` core build for consumers'
  fixture tests: explicit-nonce and explicit-randomness seals, `aeadXChaChaSealWithNonce`,
  `x25519SeedKeyPair`, and agent simulation (`generateAgentKeyPair`,
  `openScriptExecutionPackageAsAgent`, `openGrantEnvelopeAsAgent`, `openAgentDiscoveryAsAgent`).
  Never a production dependency.
- `openQrSignInMaterialHandle` is exported from the package entry.
- `openQrSignInMaterialHandle`: opens an approved QR sign-in claim and checks the Member key
  against the account in one step; the Member private key is a handle.
- Encrypted Vault/Entry icons: `encryptPresentationAsset`, `decryptPresentationAsset`,
  `validatePresentationAsset`, `PresentationAssetError`, `MAXIMUM_ICON_PLAINTEXT_BYTES`,
  `MAXIMUM_ENCRYPTED_ASSET_BYTES`.
- Vault protocol 2: `encodeVaultAad`, `assertEnvelopeBindings`, `deriveVaultProjectionKey`,
  `canonicalizeVaultJson`, `signVaultObject`, `verifyVaultSignature`, `vaultSignatureInput`,
  `assertMinimumGeneration`, `VAULT_PROTOCOL_VERSION`, `VAULT_ALGORITHM_SUITE`, and the byte
  helpers `concatBytes`, `encodeU16`, `encodeU32`, `encodeU64`, `encodeUtf8`, `encodeHex`,
  `decodeHex`, `decodeUuid`, `encodeBase64Url`, `decodeBase64Url`.
- Grant payloads: `projectGrantPayloadV2`, `encodeGrantPayloadV2`, `parseGrantPayloadV2`,
  `projectScriptReferencePayload`, `encodeScriptReferencePayload`,
  `grantPayloadPolicyFieldId`.
- Plaintext and helpers: `PlaintextSchemaError`, `plaintextError`, `constantTimeEqual`,
  `credentialHost`, `isSameCredentialHost`, `isSignInMethodId`, `isSignInMethodValue`,
  `parseSignInMethodValue`, `parseSignInMethodsDiscovery`, `parseScriptExecutionMetadata`,
  `parseScriptParameterDefinition`.

### Size

Full API bundled with esbuild (minified ESM, browser), gzip -9: 0.18.0-rc.5 with its runtime
dependencies 351 KB; 0.19 28 KB JavaScript plus a 599 KB WebAssembly module (1.43 MB
uncompressed), optimized with binaryen `wasm-opt -Oz` (version 133).
