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
  Synchronous APIs throw until `init()` has resolved. `libsodium-wrappers`, `hash-wasm`, `@noble/*` and
  `@scure/*` are dev-only, as independent references in tests and the
  differential gate (`src/testing/`, `differential/`).
- **Removal gate.** A TypeScript implementation is replaced only after
  `npm run test:differential` (frozen reference in `differential/reference`,
  10 000 generated cases per deterministic property, cross-implementation
  matrix for randomized operations, positive and negative vectors) passes.
- **Key wrapper suites come from the registry.** Product code uses
  `sealKey`/`openKey` with a `wrapperSuiteId`; algorithm code lives only in
  `src/key-wrapper/suites/`. A new suite needs a palladin-protocol registry
  entry and vectors first. Only an `active` suite seals.
- **Signature suites come from the registry.** Signatures with a
  `signatureSuiteId` use `signWithSuite`/`verifyWithSuite`; algorithm code lives
  only in `src/signature-suite/suites/`. The verifier takes the suite from the
  pinned signing key publication, never from the envelope. Production ML-DSA
  signing is hedged; deterministic randomness exists only to reproduce vectors.

## Provider abstraction

The public API routes through a swappable `CryptoProvider`:

- `LibsodiumProvider` — the only live implementation (name kept for API
  stability): XSalsa20-Poly1305 secretbox, X25519 `crypto_box_seal` and
  Argon2id, all in the Rust core and byte-identical to libsodium/hash-wasm.
- `WebCryptoProvider` — reserved, empty slot for the passkeys work (ECDSA P-256).
  Implements the contract but every method throws `NotImplementedError`. Do not
  wire it into `getCryptoProvider()`.

TOTP (RFC 6238), the password generator, and the passphrase generator are
standalone standard utilities - they are unrelated to the swappable asymmetric
scheme, so they do not route through the provider.

## Layout

```
rust/                      # Cargo workspace: the Rust core (see rust/Cargo.toml)
vectors/                   # pinned protocol fixtures, ACVP and reference vectors (SHA256SUMS)
differential/              # removal gate: frozen pre-Rust TypeScript + fast-check properties
dart/palladin_crypto/      # Flutter FFI plugin over rust/crates/palladin-crypto-frb (flutter_rust_bridge v2, cargokit)
src/
  core/                    # wasm loader, error mapping, JSON transport (generated/ is git-ignored)
  index.ts                 # public barrel
  provider/                # CryptoProvider contract + implementations
  testing/                 # test-only helpers (libsodium reference, never exported)
  argon2.ts                # KDF params + deriveKey
  identity-kdf.ts          # Frozen Identity password KDF v1 + profile guard
  identity-account-secret.ts # Identity KDF v2 (Account Secret), Secret Key, Emergency Kit QR
  device-pairing.ts        # Secret Key transfer between devices (X-Wing)
  browser-device-wrapper.ts # Account Secret under a non-extractable WebCrypto key
  key-wrapper/             # Algorithm-neutral key wrapper: registry, API, suites/
  signature-suite/         # Signature suites (Ed25519, RFC 10073 Ed25519 + ML-DSA-65): registry, API, suites/
  sodium.ts                # keypair + symmetric helpers (via provider)
  encoding.ts              # base64 <-> bytes
  entry-crypto.ts          # encrypt/decrypt entry payloads
  vault-key.ts             # protocol 1 VK unseal (read-only)
  password-generator.ts    # CSPRNG password generator
  passphrase-generator.ts  # CSPRNG Diceware-style passphrase generator
  totp.ts                  # RFC 6238 TOTP + otpauth parsing
  payload-types.ts         # crypto payload types
```

## Build & test

- `npm run build:wasm` - builds the Rust core for wasm32 and embeds it (needs the
  pinned Rust toolchain, `wasm-bindgen-cli` matching `rust/Cargo.lock`, binaryen
  `wasm-opt` version 133 on `PATH` or in `WASM_OPT`, and LLVM clang with the wasm32
  backend for the vendored C; set `CC_wasm32_unknown_unknown`).
- `npm run build` / `npm run prepare` - tsup, emits ESM + CJS + `.d.ts` to `dist/`.
- `cd rust && cargo test --workspace` - Rust unit, ACVP/RFC and vector tests.
- `cd dart/palladin_crypto && flutter_rust_bridge_codegen generate` regenerates the
  Dart bindings (codegen 2.13.0); `flutter test` loads the host build from
  `cargo build -p palladin-crypto-frb --features test-vectors` (or
  `PALLADIN_CRYPTO_LIBRARY`). The Flutter facade stays byte-oriented like the wasm one;
  no Dart crypto implementations. Deterministic seals (`package:palladin_crypto/test_vectors.dart`)
  exist only in that host test build; app builds never enable `test-vectors`.
- `npm run test:differential` - the removal gate.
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
