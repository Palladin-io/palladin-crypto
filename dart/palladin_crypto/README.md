# palladin_crypto (Flutter)

Flutter FFI plugin over Palladin's Rust crypto core
(`rust/crates/palladin-crypto-frb`, flutter_rust_bridge 2.13.0). The Dart API
is byte-oriented, like the wasm facade of `@palladin/crypto`; no crypto is
implemented in Dart. Secret inputs are zeroized in Rust after use.

- App builds: cargokit (`cargokit/`, vendored, patched to honour
  `rust/rust-toolchain.toml` and hyphenated crate names) compiles the core for
  iOS (device, simulator) and Android. Call `await PalladinCrypto.init()` once.
- Host tests: `cargo build --release -p palladin-crypto-frb --features test-vectors` in `rust/`, then
  `await PalladinCrypto.initForHostTests()` from `flutter_test_config.dart`
  (or set `PALLADIN_CRYPTO_LIBRARY`).
- `package:palladin_crypto/test_vectors.dart`: seals with fixed randomness or nonce, only to
  reproduce shared vectors; app builds never enable the feature and these functions fail closed.
- Bindings: `flutter_rust_bridge_codegen generate` after changing
  `rust/crates/palladin-crypto-frb/src/api`.
- `example/` is the CI build host and on-device smoke test
  (`flutter test integration_test -d <device>`).

Not published; consumers use a path or Git dependency until the owner approves
pub.dev publishing.
