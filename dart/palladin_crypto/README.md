# palladin_crypto (Flutter)

Flutter FFI plugin over Palladin's Rust crypto core
(`rust/crates/palladin-crypto-frb`, flutter_rust_bridge 2.13.0), mirroring the
wasm facade of `@palladin/crypto`; no crypto is implemented in Dart. Secret
inputs are zeroized in Rust after use.

## Key handles (decision 34)

Keys are `SecretKeyHandle` objects (RustOpaque) whose bytes stay in Rust:
Master Key, Recovery Key, Vault, Vault Discovery, entry and reason keys,
Member, account, Vault Agent Message and signing private keys. Functions take
and return handles; the kind is checked before any cryptography. `dispose()`
zeroes a key at once; the owner disposes, borrowers never do.

The only byte exit is the Master Key's `exportForDeviceEnvelope` /
`importFromDeviceEnvelope`, for the native biometric envelope (decision 27).

These values stay bytes on purpose, because they are not session keys:

- the account Secret Key: the user sees and stores it (Emergency Kit, QR), so
  it exists outside the app by design;
- the entry share link key: it lives in the URL fragment the recipient opens;
- one-time transfer seeds of device pairing and QR sign-in: ephemeral, used
  once by the receiving side;
- the password: user input.

- App builds: cargokit (`cargokit/`, vendored, patched to honour
  `rust/rust-toolchain.toml` and hyphenated crate names) compiles the core for
  iOS (device, simulator) and Android. Call `await PalladinCrypto.init()` once.
- Host tests: `cargo build --release -p palladin-crypto-frb --features test-vectors` in `rust/`, then
  `await PalladinCrypto.initForHostTests()` from `flutter_test_config.dart`
  (or set `PALLADIN_CRYPTO_LIBRARY`).
- `package:palladin_crypto/test_vectors.dart`: seals with fixed randomness or nonce, byte-key
  primitives, the non-Argon identity KDF stages and `exportKeyBytes`, only to build test inputs
  and compare with shared vectors; app builds never enable the feature and these functions fail
  closed.
- Bindings: `flutter_rust_bridge_codegen generate` after changing
  `rust/crates/palladin-crypto-frb/src/api`.
- `example/` is the CI build host and on-device smoke test
  (`flutter test integration_test -d <device>`).

Not published; consumers use a path or Git dependency until the owner approves
pub.dev publishing.
