# @palladin/crypto-testing

> **TEST ONLY. Never add this package to `dependencies` or import it from production code.**
>
> Every operation here takes a caller-chosen nonce or randomness. Reusing a nonce or
> predictable randomness with a real key breaks the confidentiality and authenticity of
> everything sealed under it. Production code uses [`@palladin/crypto`](../README.md), whose
> public API never accepts a nonce or randomness.

The Palladin Rust crypto core built with the `test-vectors` feature, so consumers' tests can
reproduce the shared protocol fixtures byte for byte without writing cryptography of their own.
Install it as a `devDependency` at exactly the same version as `@palladin/crypto`.

```ts
import { aeadXChaChaSealWithNonce, x25519SeedKeyPair } from '@palladin/crypto-testing'
```

| Export | Purpose |
|--------|---------|
| `aeadXChaChaSealWithNonce(message, aad, nonce, key)` | XChaCha20-Poly1305 IETF `ciphertext ‖ tag` |
| `x25519SeedKeyPair(seed)` | libsodium `crypto_box_seed_keypair` |
| `xwingEncapsulateWithRandomness(publicKey, randomness)` | X-Wing encapsulation |
| `sealXWingPackageWithRandomness(…)` | Key-wrapper package |
| `compositeSignWithRandomness(…)` | Ed25519 + ML-DSA-65 composite signature |
| `sharedUnlockSealWithNonce(…)` | Shared unlock Master Key envelope |
| `nfcNormalizeAll(strings)` | The core's NFC check and normalization |

The module embeds its own core and initializes it on first use; it does not need `init()`.
Errors are instances of this package's own copies of the error classes, so match them by
`name` and `code`, not with `instanceof` against `@palladin/crypto`.

Licensed under [Apache-2.0](./LICENSE).
