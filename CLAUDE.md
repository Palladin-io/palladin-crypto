# @palladin/crypto

Candidate shared implementation of Palladin's client-side, zero-knowledge
crypto. Consumer cutover and Protocol 2 integration are pending; this repository
is not yet the production single source. Once migrated, the React web panel and
browser extension (MV3) must produce byte-identical ciphertext so the mobile and
MCP-agent clients can decrypt it.

## Hard rules

- **Target architecture after cutover:** web panel and extension import crypto
  from here and do not inline `libsodium`/`hash-wasm` calls. Until their cutover
  lands, verify claims against current consumer code and protocol contracts.
- **Never change the behaviour of an existing operation.** KDF parameters
  (`ARGON2_PARAMS`), the `crypto_secretbox` / `crypto_box_seal` wire formats, and
  the base64 encoding are the contract shared with already-stored data and other
  clients. A parameter or format change silently breaks unlock/decrypt for
  existing users. Any such change requires a versioned migration, not an edit.
- **Semver.** Behaviour-preserving refactors → patch. Additive API → minor.
  Anything that could change produced bytes → treat as a breaking change and
  coordinate a migration before publishing.
- **No secrets, ever.** Nothing here logs, throws, or returns key material,
  passwords, mnemonics, or generated codes. This repo is public.
- **One Rust core.** Algorithms and Vault protocol code live in `rust/`
  (`palladin-mldsa`, `palladin-crypto-primitives`, `palladin-crypto`). The npm
  package is a TypeScript facade over `palladin-crypto-wasm`; do not add
  JavaScript crypto implementations or call crypto libraries from `src/`.
- **No remote code.** The core ships as the packaged asset
  `dist/palladin_crypto_wasm_bg.wasm` (`npm run build:wasm`), loaded once by
  `init()` from `new URL(…, import.meta.url)` or from bytes the caller passes;
  nothing is fetched from another origin, as the extension's MV3 CSP requires.
  The blind MCP tunnel's TLS client (`palladin-mcp-tunnel-wasm`) is a second packaged
  module, `dist/palladin_mcp_tunnel_wasm_bg.wasm`, loaded the same way by `initMcpTunnel()`
  from the separate entry `@palladin/crypto/mcp-tunnel` so only the MCP connector carries it.
  Synchronous APIs throw until `init()` has resolved. `libsodium-wrappers`, `hash-wasm`, `@noble/*` and
  `@scure/*` are dev-only, as independent references in tests and the
  differential gate (`src/testing/`, `differential/`).
- **Removal gate.** A TypeScript implementation is replaced only after
  `npm run test:differential` (frozen reference in `differential/reference`,
  10 000 generated cases per deterministic property, cross-implementation
  matrix for randomized operations, positive and negative vectors) passes.
- **Key wrapper suites come from the registry.** Product code seals and opens
  keys with a `wrapperSuiteId`; the suite algorithms live in the Rust core and
  `src/key-wrapper/` is a facade. A new suite needs a palladin-protocol registry
  entry and vectors first. Only an `active` suite seals.
- **Signature suites come from the registry.** Signatures with a
  `signatureSuiteId` go through the registry facade in `src/signature-suite/`
  over the Rust core. The verifier takes the suite from the pinned signing key
  publication, never from the envelope. Production ML-DSA signing is hedged;
  deterministic randomness exists only to reproduce vectors.
- **Keys stay in the core.** Master Key, Vault keys, VDK, DEKs and private keys
  cross the facade only as `SecretKeyHandle`s (one kind per key role, `free()`
  on the JS side); ephemeral inject and shared-unlock secrets live in core
  session objects. Keys leave as bytes only in the owner-approved exceptions:
  the Master Key device envelope, the Account Secret and Emergency Kit, the
  one-time X-Wing seeds for QR sign-in and device pairing, and the Entry share
  link key from the URL. A passkey's private key is not a Palladin key but Entry content, like a
  password: it crosses inside the MemberSecret. Byte-key forms for fixtures exist only in the
  `test-vectors` build and `@palladin/crypto-testing`.

## Test-only companion package

`@palladin/crypto-testing` (`testing/`, built from `src/test-vectors.ts` with
`npm run build:testing`) carries the `test-vectors` core: caller-chosen nonces
and randomness, byte-key forms and agent-side openers for consumers' fixture
tests. It is released only at the package's own version and must never be a
runtime dependency of a client. `scripts/build-wasm.mjs` refuses a production
core that exports a vector-only function.

## Layout

```
rust/                      # Cargo workspace: the Rust core (see rust/Cargo.toml)
vectors/                   # pinned protocol fixtures, ACVP and reference vectors (SHA256SUMS)
differential/              # removal gate: frozen pre-Rust TypeScript + fast-check properties
dart/palladin_crypto/      # Flutter FFI plugin over rust/crates/palladin-crypto-frb (flutter_rust_bridge v2, cargokit)
src/
  core/                    # wasm loader, error mapping, JSON transport (generated/ is git-ignored)
  index.ts                 # public barrel
  key-handle.ts            # SecretKeyHandle kinds and withKey
  test-vectors.ts          # entry of @palladin/crypto-testing (test-vectors core)
  testing/                 # test-only helpers and legacy byte forms (never exported)
  argon2.ts                # KDF params + deriveKey
  identity-kdf.ts          # Frozen Identity password KDF v1 + profile guard
  identity-account-secret.ts # Identity KDF v2 (Account Secret), Secret Key, Emergency Kit QR
  device-pairing.ts        # Secret Key transfer between devices (X-Wing)
  browser-device-wrapper.ts # Account Secret under a non-extractable WebCrypto key
  key-wrapper/             # Algorithm-neutral key wrapper facade: registry, API
  signature-suite/         # Signature suite facade (Ed25519, RFC 10073 Ed25519 + ML-DSA-65)
  sodium.ts                # randomBytes + wipe
  encoding.ts              # base64 <-> bytes
  entry-crypto.ts          # encrypt/decrypt entry payloads
  vault-key.ts             # protocol 1 VK unseal (read-only)
  password-generator.ts    # CSPRNG password generator
  passphrase-generator.ts  # CSPRNG Diceware-style passphrase generator
  totp.ts                  # RFC 6238 TOTP + otpauth parsing
  payload-types.ts         # crypto payload types
  passkey.ts               # WebAuthn registration and assertion with a stored passkey (docs/passkeys.md)
  mcp-tunnel/              # @palladin/crypto/mcp-tunnel: blind MCP tunnel TLS client, own wasm module
```

## Build & test

- `npm run build:wasm` - builds the Rust core for wasm32 and embeds it; `build`, `build:testing`
  and the test scripts rebuild it automatically when its inputs (Rust sources, `Cargo.lock`,
  toolchain, wasm-bindgen, binaryen) changed since the last build (needs the
  pinned Rust toolchain, `wasm-bindgen-cli` matching `rust/Cargo.lock`, binaryen
  `wasm-opt` version 133 on `PATH` or in `WASM_OPT`, and LLVM clang with the wasm32
  backend for the vendored C; set `CC_wasm32_unknown_unknown`).
- `npm run build` / `npm run prepare` - tsup, emits ESM + CJS + `.d.ts` to `dist/`.
- `cd rust && cargo test --workspace` - Rust unit, ACVP/RFC and vector tests.
- `cd dart/palladin_crypto && flutter_rust_bridge_codegen generate` regenerates the
  Dart bindings (codegen 2.13.0); `flutter test` loads the host build from
  `cargo build -p palladin-crypto-frb --features test-vectors` (or
  `PALLADIN_CRYPTO_LIBRARY`). Like the wasm facade, it passes keys as opaque handles;
  no Dart crypto implementations. Deterministic seals (`package:palladin_crypto/test_vectors.dart`)
  exist only in that host test build; app builds never enable `test-vectors`.
- `npm run test:differential` - the removal gate.
  `mcp-access.diff.test.ts` compares the MCP rules with the vendored palladin-protocol reference on generated inputs.
- Public npm releases come from signed GitHub release tags through npm trusted
  publishing with provenance. The browser extension consumes the reviewed
  registry release; remaining consumer cutovers are still coordinated. Consumers
  must use an exact semver range from the registry - never a Git branch or commit
  dependency.
- `npm test` — Vitest (node env). Includes RFC 6238 TOTP vectors and
  producer→consumer round-trips (derive→wrap→unwrap, seal→unseal, grant envelope
  decrypted as the agent would).
- `npm run typecheck` — `tsc --noEmit`.

## Pull requests

- All changes go through PRs and must pass typecheck, build, tests, and security
  review before merge.

`AGENTS.md` and `CLAUDE.md` are kept byte-for-byte identical.
