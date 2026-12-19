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
| `createPasskeyWithRandomness(input, credentialId, privateKey)` | `createPasskey` with a fixed credential ID and PKCS#8 key |
| `signPasskeyAssertionWithRandomness(…)` | `signPasskeyAssertion` with fixed ML-DSA-65 randomness |
| `sharedUnlockSealWithNonce(…)` | Shared unlock Master Key envelope |
| `nfcNormalizeAll(strings)` | The core's NFC check and normalization |

Agent and server simulation for end-to-end harnesses. Keys here are plain bytes of this
package's own core and never mix with `@palladin/crypto` handles:

| Export | Purpose |
|--------|---------|
| `generateAgentKeyPair(keySuiteId?)` | A fresh agent encryption key pair |
| `openScriptExecutionPackageAsAgent(package, agent, expected)` | A Script execution package as the recipient agent opens it |
| `openMcpAccessPackageAsAgent(package, agentPrivateKey, expected)` | An McpAccess package as the recipient agent opens it |
| `sealMcpAccessReason(reason, scope, context, vaultMessagePublicKey)` | An MCP access request from a fresh Agent signing key, for `openMcpAccessReason` |
| `openGrantEnvelopeAsAgent(envelope, agent, expected)` | The GrantPayload bytes of a delivery-bound Grant envelope |
| `openAgentDiscoveryAsAgent(envelope, { wrappedVdk, agent, expected })` | An Entry's AgentDiscovery: the Vault Discovery key wrapped to the agent (key-wrapper purpose 2, recipient kind 1) is unwrapped against `expected`, or the key bytes are given directly |
| `sealEntryPlaintexts(coordinates, { memberIndex, memberSecret }, vaultKey, discovery?)` | Entry envelopes of any plaintext, e.g. an Entry of a future type; AgentDiscovery too when `discovery` is `{ agentDiscovery, vaultDiscoveryKey }` |
| `buildAgentSubmission(input)` | An entry submission to the approvers of a manifest, from fresh Agent keys; the content is sealed without the contract rules; `entryType` 5 uses payload v3 |
| `resignAgentSubmission(submission, agentSigningSecret)` | The submission signed again after a test changed its fields |

The module embeds its own core and initializes it on first use; it does not need `init()`.
Errors are instances of this package's own copies of the error classes, so match them by
`name` and `code`, not with `instanceof` against `@palladin/crypto`.

Licensed under [Apache-2.0](./LICENSE).
