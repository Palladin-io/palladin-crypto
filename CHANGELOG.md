# Changelog

## 0.32.0

### Added

- **Agent submission payload v4** (palladin-protocol `contracts/agent-submission/v4`, CVT-983): the
  fields of payload v2 with a URL in any form an Entry can hold (any scheme, a host or `host:port`).
  Payloads v1 and v2 are unchanged and still require an https URL.
  - Rust: `build_agent_submission_v4`, `open_agent_submission_v4`, and
    `open_agent_submission_for_inject`, which opens the login fields of payload v1 or v4 for the
    Agent's pre-approval Inject.
  - Approver clients (TypeScript, Dart): opening a submission returns a v4 payload with
    `schema: "palladin.agent-submission-payload.v4"`. Clients that branch on the v2 schema must
    treat v4 the same way.

## 0.31.0

### Added

- `sealEntryUsage` and `openEntryUsage` (`docs/entry-usage.md`): the account's list of recently used
  Entries, encrypted under a key derived from the Member private key so clients can synchronize it
  through the server without revealing Entries, sites or times. Dart has no counterpart yet.

## 0.30.0

### Added

- **Bank account Entry** (`entryType: "bankAccount"`, CVT-985): `iban` in electronic format (upper
  case, no spaces, ISO 7064 checksum), optional `accountHolder`, `bankName` and `bic`, notes and
  custom fields. MemberIndex carries only the masked IBAN (`PL61 •••• 2874`) in `username`.
  - No Agent sees or receives a bank account: every `agentFieldAccess` entry must be `never`,
    `discoverable` must be `false`, and no GrantPayload or Script reference carries the type.
  - `palladin.entry-share.v1` carries the whole account; releases before this one refuse such a
    snapshot and list the Entry as `unsupported`.

## 0.28.0

### Added

- **Encrypted MCP call details** (palladin-protocol `contracts/mcp-call-details/v1`, CVT-865): the
  tool name and arguments of one audited MCP call, sealed by the Agent runtime to the Vault Agent
  message key and signed by its hybrid key. Envelope purpose 16 and the signature context
  `PLDNV2SIG:MCP-CALL-DETAILS:` are its own, so details never open as an access reason and a
  reason never as details; the binding carries `eventId` and `toolRef`. Plaintext is the RFC 8785
  `{ arguments, tool, truncated }` of at most 4080 bytes; larger or too deeply nested arguments
  become a prefix of their canonical text with `truncated: true`; arguments nested deeper than 128
  levels are refused.
  - Rust (Agent runtime): `mcp_call_details::seal_mcp_call_details` with `McpCallDetailsContext`,
    and `call_details_plaintext`.
  - Members: `openMcpCallDetails(envelope, privateKeys, vaultKey, agentSigningKey, expected)`
    (TypeScript), `mcpOpenCallDetails` (Dart), `mcp_call_details::open_mcp_call_details` (Rust).
    Every coordinate comes from the audit row (`organizationId`, `vaultId`, `entryId`, `grantId`,
    `agentId`, `eventId`, `toolRef`) and the verified Vault manifest; the recipient key version and
    member key generation must belong to a Vault private key the member opened. The envelope is
    passed in the runtime's wire form, as Palladin returns it.
  - Vector build: `sealMcpCallDetails` (TypeScript), `mcpSealCallDetails` (Dart).
- `EnvelopePurpose::McpCallDetails` and `EnvelopeBinding::McpCallDetails` in the Rust core; code
  that matches these enums exhaustively must add the new variants.

## 0.27.0

### Added

- **Blind MCP tunnel client** (Palladin contract CVT-865 §14), a separate entry
  `@palladin/crypto/mcp-tunnel` with its own wasm module `palladin_mcp_tunnel_wasm_bg.wasm`, built
  from the new crates `palladin-mcp-tunnel` and `palladin-mcp-tunnel-wasm`. Only the MCP connector
  loads it. `createMcpTunnelFetch({ tunnelUrl, requestTicket })` returns a fetch-like function:
  one HTTP/1.1 request per tunnel connection, a streaming `Response` (SSE works), no redirects
  followed, no cookies, identity encoding. TLS 1.3 only, ALPN `http/1.1`, no resumption or 0-RTT;
  key exchange offers X25519MLKEM768 (ML-KEM-768 from libcrux-ml-kem, X25519 from *ring*) and
  X25519 in one `ClientHello`, so a server without the hybrid falls back without a
  `HelloRetryRequest`. Certificates are checked against the compiled-in Mozilla roots
  (`webpki-roots`) with the page clock; there is no option to disable verification. Requests are
  limited to GET, POST and DELETE with a 1 MiB body; responses to 32 KiB of headers and 16 MiB of
  body. Errors are `McpTunnelError` with a code (`host-rejected`, `ticket-rejected`,
  `tls-certificate-invalid`, `tls-handshake-failed`, `response-too-large`, …).
- `mcpTunnelHostCommitment(host)` in the main core: a fresh nonce and
  `base64url(SHA-256("palladin-mcp-tunnel-host-v1" || 0x00 || nonce || host))`, which the panel
  sends to the backend instead of the host. Shared vectors:
  `vectors/local/mcp-tunnel-v1/host-commitment.json`; the vector build adds
  `mcpTunnelHostCommitmentWithNonce`. Both reject IP literals, ports, uppercase, trailing dots and
  special-use names (`localhost`, `.local`, `.internal`, `.home.arpa`, `.onion`, `.test`).

## 0.26.0

### Added

- `palladin.entry-share.v1` carries a whole passkey (`entryType: "passkey"`, `docs/passkeys.md`):
  `entryShareFields` and `createEntryShareSnapshot` share every passkey field, and a snapshot
  without the credential ID, rpId, account, algorithm (`-7` or `-49`) or private key is refused.
  Releases before this one refuse such a snapshot. MCP servers stay unshareable.
- `passkeyFromEntryShare(snapshot)`: the passkey content of a received share for the recipient's own
  copy. Dart has no counterpart yet (mobile sharing, CVT-862).

## 0.25.0

### Added

- **Hermes and Playwright delivery channels** (palladin-protocol `contracts/grant-methods/v1`,
  `contracts/grant-payload/v5`): GrantMethods `hermes` = 16 and `playwright` = 32 next to
  `get` = 1, `exec` = 2, `inject` = 4 and `call` = 8. Rust: `palladin_crypto::grant_methods`
  (`GET`, `EXEC`, `INJECT`, `CALL`, `HERMES`, `PLAYWRIGHT`, `CREDENTIAL_DELIVERY_MASK` = `0x37`,
  `FULL_GRANT_MASK` = `0x3F`, `is_credential_delivery`, `is_origin_bound`). TypeScript:
  `GRANT_METHODS` and `GRANT_CREDENTIAL_DELIVERY_METHODS`.
- GrantPayload v5: `buildCanonicalGrantEnvelopeV5`, `projectCanonicalGrantPayloadV5`
  (`projectGrantPayloadV5`), `encodeGrantPayloadV5`, `parseGrantPayloadV5`, the type
  `GrantPayloadV5` and the plaintext kind `grantPayloadV5`; Rust
  `vault_plaintext::{project,encode,parse}_grant_payload_v5`; Dart passes version `5` to
  `buildGrantEnvelope`. v5 is the v3 plaintext under the schema `palladin.grant-payload.v5`, and a
  passkey keeps the v4 shape under that schema, so v5 serves every Entry type. Only v5 may approve
  Hermes or Playwright, and only for a key or credential with a URL. The payload may carry notes,
  as for Inject. `decrypt_passkey_credential_at` opens a v4 or v5 passkey Grant.

### Changed

- A credential delivery requests exactly one of Get, Exec, Inject, Hermes or Playwright. Hermes
  and Playwright follow the Inject rules: only key and credential Entries, a non-empty URL is
  required, and an `injectOnly` or `execOnly` Entry still delivers only Inject or Exec.
- Notes allow only Get: an Inject, Hermes or Playwright delivery never contains them, also from a
  FULL Grant or a v1 to v3 payload.
- A granular Grant approves only bits within `0x37`; Call fails closed. A v1 to v4 payload whose
  Grant approves Hermes or Playwright fails closed.
- `decrypt_passkey_credential_at` requires exactly the five signing keys in the passkey object (it
  counted them before). `buildGrantEnvelope` refuses a version other than 1 to 5.
- Protocol vectors from palladin-protocol `1f9ed0d`: `grant-payload/v4` is now the released passkey
  payload, `grant-payload/v5` the channels and the passkey.

### Fixed

- A FULL Grant that also approves Call (for example `9` or `15`) no longer refuses its Get, Exec
  and Inject deliveries.

## 0.24.0

### Added

- **Agent signing with a passkey** (`docs/passkeys.md`, CVT-950). GrantPayload v4 carries one
  passkey for an inject-only GRANULAR Grant (`buildCanonicalGrantEnvelopeV4`; version 4 in the
  Dart `buildGrantEnvelope`). The Rust runtime opens it, or the passkey of a FULL Grant, with
  `decrypt_passkey_credential_at` / `decrypt_full_passkey_credential_at` into an `AgentPasskey`
  that signs for its own rpId and never exposes the key. `listCanonicalGrantableFieldIds` returns
  the passkey signing fields when the policy allows them.
- `vault_plaintext::ENTRY_TYPES`: every Entry type of this core.

## 0.23.0

### Added

- `resealUnsupportedEntryForRotation(coordinates, current, { current, target })`: Vault-key
  rotation of an Entry whose type reads as `unsupported`, at its unchanged revision. The core
  seals the current MemberIndex, MemberSecret and, when given, AgentDiscovery again byte for byte
  for the target member-key generation, Vault key and Vault Discovery key. Like
  `resealCurrentCanonicalEntry` it keeps the Entry DEK, so earlier revisions sharing its key
  version stay readable, and the MemberSecret keeps its operation. `entryKeyVersion` must be the
  current Entry key's version. The plaintext and the DEK are never returned and a known type is
  refused. Mobile needs no counterpart: it handles Entry plaintext as bytes through the Dart binding.
- `@palladin/crypto-testing`: `sealEntryPlaintexts` also seals an AgentDiscovery plaintext when
  given `{ agentDiscovery, vaultDiscoveryKey }`.

## 0.22.0

### Added

- **MCP server Entry** (palladin-protocol `contracts/mcp-access/v1`, `contracts/agent-submission/v3`).
  - Entry type `mcp` in MemberSecret, MemberIndex and AgentDiscovery. No MCP field is grantable
    through a GrantPayload; AgentDiscovery carries `mcp.authKind`, `mcp.catalogKey`,
    `mcp.host` and an optional `description` (at most 2048 bytes), with no capability.
  - Key kinds `mcp-state-key`, `mcp-catalog-key` and `mcp-policy-key`: `generateMcpKeys()` and
    `mcpKeyHandles(content)`. The policy key seals the tool policy, which an Agent with only discovery
    can neither read nor forge; it shares `stateKey.version`.
  - `sealMcpTokenState`/`openMcpTokenState`, `…McpCatalog`, `…McpToolPolicy`, `…McpCatalogProposal`
    and `…McpGrantScope` (envelope purposes 11-15). The members' scope copy is sealed with the Vault
    key and names its recipient, expiry and state key version; the core computes the recipient's
    fingerprint and refuses a copy of another state key version. The expected scope, revision and key version are
    arguments; a token state of another issuer or another server origin (`mcpServerOrigin`) and a
    catalog with a foreign `catalogRef` or `toolDigest` are refused. `openApprovedMcpCatalog` also
    refuses a catalog that differs from what the member approved, even in a shortened text.
  - `mcpToolRef`, `mcpToolDigest`, `mcpCatalogRef`, `mcpToolAccess` and `mcpScopeIncludes`, so every
    client derives the same references and the same tool scope.
  - `listMcpTools`: which tools of raw `tools/list` responses exist for members and Agents. A broken
    entry is skipped and counted; a repeated name and an incomplete, contradictory or oversized
    response refuse the list.
  - `reduceMcpCatalog`: the one size reduction of every catalog, proposal and submission, with the
    digest of every removed or shortened field in `reduced`; `mcp-catalog-too-large` when nothing
    fits. `mcpApprovedToolsDigest` for the tool policy and `mcpToolChanged` for the next publication.
  - `sealMcpAccessPackage` (key-wrapper purpose 11, X-Wing and Ed25519 + ML-DSA-65 only). Every
    revision is sealed from the current Entry; no operation reads or signs the previous package.
    The caller chooses the basis. A member's new decision seals revision 1. Every later revision
    takes the encrypted members' copy and the Vault key: the core opens the copy itself, refuses
    another recipient (`mcp-recipient-changed`) or an expired copy (`mcp-grant-expired`), and
    returns the copy for the new revision with the package (`{ package, memberScope }`). In a
    state key rotation the basis is `rotatedScope` with the replaced MemberSecret, which the sealed
    one must follow by exactly one rotation; the copy must belong to the replaced revision. No
    operation takes a plaintext copy, and `sealMcpGrantScope` writes only the copy of revision 1.
    Only a member's decision names the tool scope: `newDecision` and `scopeChange` take `scope`,
    while `openedScope` and `rotatedScope` keep the copy's scope and refuse one
    (`Invalid MCP input scope`).
  - Server, issuer and resource addresses have one form: exactly `https://`, an authority without
    `@` or `%`, no backslash; the issuer's authority is ASCII. `auth.resource` must name the server
    (`mcpResourceMatches`), otherwise every reader refuses with `mcp-resource-mismatch`.
  - An MCP Entry is never shared: `palladin.entry-share.v1` carries none of its fields.
  - `mcpCheckMemberSecretSuccessor(previous, next)`: a new revision of an MCP Entry keeps its three keys,
    or one state key rotation to the next version renews the state and policy keys; otherwise
    `mcp-keys-changed`. Clients call it before sealing every new revision.
  - `openMcpAccessReason`: the reason and the requested tool scope of an MCP access request.
  - `openSubmissionAsApprover` opens payload v3 for `entryType` 5.
  - Dart: the same operations in `api/mcp.dart`, with JSON text and handles; `mcpOpenObjectAsync` (catalog and
    proposal only) and `mcpOpenApprovedCatalogAsync` open a large catalog on a Rust worker thread, with the
    key as a handle.
  - Rust, for the Agent runtime: `mcp_access::open`, `mcp_objects`, `seal_mcp_access_reason` and
    `mcp_tool_list`, `build_agent_submission_v3`; `CryptoError::VaultSigningKeyMigrationRequired` and
    `CryptoError::McpCatalogTooLarge`.
  - `@palladin/crypto-testing`: `openMcpAccessPackageAsAgent` and `sealMcpAccessReason`;
    `package:palladin_crypto/test_vectors.dart`: `mcpSealAccessReason` and `mcpOpenAccessPackage`.

## 0.21.0-rc.1

### Added

- Entry type `passkey` in MemberSecret, MemberIndex and AgentDiscovery (`docs/passkeys.md`).
  MemberIndex carries the account in `username` and the rpId in `urlDomain`; AgentDiscovery offers
  only `inject`. Releases before this one read such an Entry as `unsupported`. GrantPayload v1-v3,
  Script references, FULL-grant delivery and `palladin.entry-share.v1` refuse it, and
  `onGrantValue` is never valid for it.
- `createPasskey`, `signPasskeyAssertion`, `selectPasskeyAlgorithm`, `normalizePasskeyPrivateKey`
  and `PasskeyError`; in Dart `passkeyCreate`, `passkeySign`, `passkeySelectAlgorithm` and
  `passkeyNormalizePrivateKey`. WebAuthn registration and assertion with ML-DSA-65 (-49, preferred
  whenever the service lists it) or ES256 (-7). Checking the origin and the rpId against it is the
  caller's duty.
- `@palladin/crypto-testing` and `package:palladin_crypto/test_vectors.dart`: the same operations
  with a fixed credential ID, key and ML-DSA randomness.
- Shared vectors `vectors/local/passkey-v1`.

### Changed

- The `entryType` of the GrantPayload types is `GrantEntryTypeName`, which has no `passkey`.
- The Rust core depends on `p256` (RustCrypto).

## 0.20.0-rc.4

### Added

- `resealUnsupportedEntryForDeletion(coordinates, current, vaultKey)`: the `deleted` revision of an
  Entry whose type reads as `unsupported`. The core seals the current MemberIndex and MemberSecret
  again byte for byte under a fresh Entry DEK, so a newer client can restore them unchanged. The
  plaintext is never returned and a known type is refused. Mobile needs no counterpart: it already
  handles Entry plaintext as bytes through the Dart binding.
- `@palladin/crypto-testing`: `sealEntryPlaintexts` for consumers' tests with future Entry types.

### Changed

- `parseMemberIndex`, `openMemberIndex`, `parseAgentDiscovery` and the Dart `plaintextParse`
  report an Entry type added after this release as `entryType: 'unsupported'` instead of failing,
  so one newer Entry no longer breaks a client's list. The types `ReadMemberIndexV1` and
  `ReadAgentDiscoveryV1` make consumers handle it. The name must be 1-64 ASCII letters or digits
  starting with a lowercase letter; every other schema, signature and binding check is unchanged.
  MemberSecret and GrantPayload of an unknown type still do not open, and no encoder accepts an
  unknown type or `unsupported`.

## 0.20.0-rc.3

### Added

- `resealCurrentCanonicalEntry(coordinates, secret, entryKey, vaultKey, vaultDiscoveryKey, operation)`:
  the envelope set of `sealCurrentCanonicalEntry` (Entry key, MemberIndex, MemberSecret,
  AgentDiscovery) under the caller's existing Entry DEK handle instead of a fresh one, so a
  Vault-key rotation can move the current revision to the new member-key generation without
  making older revisions that share its key version unreadable. `entryKeyVersion` is required.
  The DEK never leaves the core. Same HKDF context, canonical AAD and `{ operation }` extension.
- `openHistoricalMemberSecret(entryKey, memberSecret, vaultKey, expected)`: opens a retained
  MemberSecret whose Entry key was re-wrapped to a newer member-key generation by Vault-key
  rotation. The Entry key generation may be equal to or higher than the envelope's, never lower;
  the key version must be equal and every scope and revision check is unchanged. The envelope's
  own generation stays bound by its KDF context and AAD. `openCurrentMemberSecret` keeps
  requiring equal generations. Dart reads history through `openEntryKey` and
  `openDescriptorEnvelope`, which have no generation-equality check, so it needs no counterpart.

- Dart (`palladin_crypto`, `palladin-crypto-frb`): the approver side of Agent Entry Submission,
  as the wasm facade already exposes it: `assertSubmissionTransportShape`,
  `openSubmissionAsApprover`, `verifyApproverManifest`, `verifyApproverManifestChain`,
  `openOwnApproverKeys` (returns `OpenedApproverKeys` with `summary`, `takeMessagePrivateKey()`
  and `takeSigningSecret()`), `computeApproverSetDigest`, `buildApproverKeySetChange` and
  `buildFirstApproverKeySet`. Approver and Member private keys cross only as `SecretKeyHandle`s;
  structured values cross as JSON. No new cryptography.
- `package:palladin_crypto/test_vectors.dart`: `buildTestAgentSubmission` and
  `resignTestAgentSubmission` for consumers' tests (host `test-vectors` build only).

## 0.20.0-rc.2

### Fixed

- Release workflow skips an exact version that is already on npm, so a partly failed release can be re-run. rc.1 published only `@palladin/crypto`; rc.2 publishes both packages with the same content.

## 0.20.0-rc.1

### Added

- **Extension connect v1** (palladin-protocol `contracts/extension-connect/v1`): a freshly
  installed browser extension connects to the unlocked web panel. The core implements the
  `material` half and opens both halves; Identity seals the `grant` half itself.
  - Panel: `sealExtensionConnectMaterial({ authority, request, issued, masterKey, accountSecret })`
    takes the MasterKey as a `SecretKeyHandle`, checks the extension's request and that
    Identity's context repeats the panel's own API origin, web origin, extension ID, account,
    organization and the request nonce within 60 seconds, and returns the `offer` envelope.
  - Extension: `createExtensionConnectRecipient()` keeps the one-time X-Wing seed in the core
    and exposes the `request` message; `open(offer, expected)` checks every context binding
    against the extension's own configuration, browser sender and nonce, consumes the seed and
    returns the MasterKey as a handle, the Account Secret and the grant secret.
    `verifyExtensionConnectRedeem(context, response, masterKey)` binds Identity's redeem
    response and returns the member private key handle.
  - `parseExtensionConnectMessage(type, message)` validates `hello`, `request`, `unavailable`
    and `ack`; errors are `ExtensionConnectError` with the contract code.
  - `@palladin/crypto-testing`: `sealExtensionConnectGrantWithRandomness`,
    `sealExtensionConnectMaterialWithRandomness` and `openExtensionConnectOfferWithSeed`.

## 0.19.0-rc.1 — unreleased

The TypeScript implementation is replaced by the Rust core (`rust/crates/palladin-crypto`)
compiled to WebAssembly. Every cryptographic operation, protocol encoding and plaintext
validation now runs in the core; `src/` is a thin facade. Mobile (Dart, through
`palladin-crypto-frb`) and the agent use the same core. A test-only companion package,
`@palladin/crypto-testing`, is released at the same version.

### Breaking changes

#### Loading and packaging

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

#### Removed and replaced exports

| 0.18                                         | 0.19                                                        |
|----------------------------------------------|-------------------------------------------------------------|
| `loadSodium()`                               | none; no operation needs libsodium                          |
| `scriptExecutionMetadataSchema`              | `parseScriptExecutionMetadata(value)`                       |
| `scriptParameterDefinitionSchema`            | `parseScriptParameterDefinition(value)`                     |
| `signInMethodIdSchema`                       | `isSignInMethodId(value)`                                   |
| `signInMethodValueSchema`                    | `isSignInMethodValue(value)`, `parseSignInMethodValue(value)` (value or `null`) |
| `signInMethodsDiscoverySchema`               | `parseSignInMethodsDiscovery(value)`                        |
| `CryptoProvider.secretboxEasy(message, nonce, key)` | `secretboxSeal(message, key)`: `nonce(24) ‖ ciphertext` under a core-generated nonce |
| `sealGeneratorHistory`, `openGeneratorHistory`, `GENERATOR_HISTORY_MAX_BYTES` | none; no client uses the local generator history |

No production API accepts a caller-chosen nonce or randomness any more; those operations exist
only in `@palladin/crypto-testing`. `encryptWithKey` and `encryptEntry` keep their formats.

#### Keys stay in the core

- **Key handles.** Keys stay inside the core as `SecretKeyHandle` objects of one kind per key
  role: Master Key, Recovery Key, Vault key, Vault Discovery key, Entry DEK, Member private
  key, signing private key, Vault Agent Message private key, Reason key and approver message
  private key. `free()` zeroes a handle; an unreachable handle is zeroed by a
  `FinalizationRegistry`; `matches()` compares two handles in constant time.
- **The account private key is the Member private key** (`member-private-key`): an X-Wing
  seed, or the X25519 key of a legacy account. There is no `account-private-key` kind.
- **One-time session secrets stay in the core.** The inject session's extension X-Wing seed
  and its directional keys and nonce bases, the shared unlock recipient seed and the source's
  KEM shared secret live in core objects; JavaScript holds only an object whose `free()` zeroes
  them. The public functions are unchanged.
- **No key crosses the API as bytes**, except where the user holds it or it comes from outside:
  the Master Key device envelope (`exportMasterKeyForDeviceEnvelope`,
  `importMasterKeyFromDeviceEnvelope`), the Account Secret and Emergency Kit, the one-time X-Wing
  keys of QR sign-in and device pairing, and the Entry share link key from the URL. Every function
  that takes a key takes a `SecretKeyHandle`; `KeyInput` is gone. Removed, with their
  replacements:

  | Removed | Use |
  |---------|-----|
  | `SecretKeyHandle.importBytes`, `exportBytes` | the handle-returning operations |
  | `deriveIdentityV1`, `deriveIdentityV2`, `deriveIdentityOutputsFromRoot`, `deriveKey` | `deriveIdentityV1Keys`, `deriveIdentityV2Keys`, `deriveRecoveryKeyHandle` |
  | `openAccountPrivateKey` | `openAccountPrivateKeyHandle` |
  | `openKey`, `unwrapKeyForRecipient`, `generateRecipientKeyPair` | `openKeyHandle`, `unwrapKeyForRecipientHandle`, `generateRecipientKeyPairHandle` |
  | `openMemberVaultKey`, `openVaultProjection` | `openMemberVaultKeyHandle`, `openVaultProjectionHandle` |
  | `openVaultDerivedEnvelope`, `openedVaultSigningKey` | `openVaultDerivedKey`, `openVaultSigningKey` |
  | `generateSigningKeyPair`, `deriveApproverHybridSigningKey`, `signVaultObject`, `signVaultObjectWithSuite` | `generateSigningKeyPairHandle`, `deriveApproverHybridSigningKeyHandle`, `signVaultObjectWithKey` |
  | `openQrSignInEnvelope`, `assertQrSignInMemberKey` | `openQrSignInMaterialHandle` (and `createQrSignInBrowserSession(...).open(..., account)`) |
  | shared unlock `participant.open` | `openHandle` |
  | `openScriptExecutionPackage` | the agent opens packages; tests use `@palladin/crypto-testing` |
  | `deriveVaultSubkey`, `deriveVaultProjectionKey`, `sealVaultEnvelope`/`openVaultEnvelope` with a key, `requireCryptoSuite` | the Vault and Entry operations over handles; `deriveVaultProjectionKeyHandle` |
  | `encryptWithKey`, `decryptWithKey`, `CryptoProvider`, `LibsodiumProvider`, `WebCryptoProvider`, `getCryptoProvider`, `setCryptoProvider` | none; `randomBytes` and `wipe` remain |
  | `unsealVaultKey`, `encryptEntry`, `decryptEntry` (Vault protocol 1) | none; no protocol 1 data remains |

  The published core has none of these operations; they exist only in the `test-vectors` build
  that `@palladin/crypto-testing` and the repository's tests use.
- **A wrapped key opens only as the role its purpose carries.** `sealKey`, `openKeyHandle`,
  `wrapKeyForRecipient` and `unwrapKeyForRecipientHandle` accept a handle kind only when the
  descriptor's key-wrapper purpose carries that role (purposes 1 and 5: `vault-key`, 2:
  `vault-discovery-key`, 3: `reason-key`, 9 and 10: `signing-private-key`); otherwise they fail
  with `key-kind`. `WrappedKeyKind` no longer includes `master-key` or `entry-key`, so no wrapper
  can relabel a key as the exportable Master Key.
- **`unwrapKeyForRecipientHandle` requires the expected binding.** A new required last
  parameter, `expected: ExpectedUnwrapBinding`, comes from the caller's authenticated state:
  `purpose`, the exact `scope` (organization, Vault, principal: member, grant or agent),
  `recipientKeyVersion` and `resourceRevision`, plus `wrappedKeyVersion`, `memberKeyGeneration`
  and `parentDescriptorHash` when given. The core compares them with the wrapper's descriptor
  before opening and fails with `KeyWrapperError` `recipient-mismatch`, so a wrapper addressed to
  the same key cannot be replayed from another context. 0.18 took the recipient key version from
  the wrapper itself.
- **Per-envelope ciphertexts take the key of their role.** `decryptVaultEnvelope`,
  `encryptVaultEnvelope` and the key-envelope variants take a projection key handle from the new
  `deriveVaultProjectionKeyHandle(baseKey, context)` (the Vault key for `member-vault-metadata`,
  the Entry DEK for `member-index`/`member-secret`, the Vault Discovery key for `agent-discovery`),
  and an encrypted reason takes its `reason-key` handle.
- **Signature envelopes have exactly two fields.** `verifyWithSuite` refuses an envelope with a
  missing or unknown field (anything besides `signatureSuiteId` and `signature`) with
  `malformed-signature` before the suite is resolved (palladin-protocol signature-suite v1).
- **Inject secure frames fit Native Messaging.** The inject-provider v2 plaintext bound is 786291
  bytes (was 786432), so the largest secure frame fits Chrome's 1 MB message limit.
- **Key envelopes open only as handles.** `decryptVaultEnvelope` (wasm and Flutter) refuses the
  key profiles `entry-key-wrapper`, `vault-private-key` and `vault-discovery-key` with
  `Vault key envelopes open only as key handles`; open them with `decryptVaultEnvelopeKey`.
- **Crypto outside the core.** `storeAccountSecretOnDevice`, `loadAccountSecretFromDevice` and
  `deleteAccountSecretFromDevice` are the only cryptography left in TypeScript: the wrapping key
  is a non-extractable WebCrypto key kept in IndexedDB, which by design never leaves the browser
  and so cannot be handled inside the wasm core.

#### Stricter, contract-aligned behaviour

- Validation errors are the package's own classes (`PlaintextSchemaError`, `KeyHandleError`,
  `PresentationAssetError`, `SharedUnlockError`, …) instead of `ZodError`.
- X25519 and the X25519 half of X-Wing reject low-order points (an all-zero shared secret), on
  encapsulation and decapsulation, as libsodium does.
- Ed25519 verification is strict everywhere: canonical `R`, `A` and `S`, no small-order keys.
- Strings with an unpaired UTF-16 surrogate are rejected before anything is encoded or sealed,
  with the plaintext parser's error, in every argument.
- Argon2id rejects an empty password.
- An explicit `null` in a key-wrapper descriptor field is `malformed-descriptor`.
- An empty grant field set has no commitment and is rejected.
- Envelope scope IDs accept every RFC 9562 UUID version with the RFC variant.
- MemberSecret parsing follows one strict model on every path, including the agent's FULL
  delivery.
- NFC is required only for structural and presentation text (labels, names, TOTP issuer and
  account, descriptions, parameter names). Secret values and notes are kept byte for byte and
  are never normalized.
- A `discovery` field in an explicit Script reference projects as `mode: "runtime"` (a TOTP as
  `derived`), per the script-execution v1 contract; 0.18 produced `value` for Credential, Key
  and custom fields. Such payloads are read with `parseScriptReferencePayload`;
  `parseGrantPayload` stays the stricter Grant contract and refuses them.
- Opening a Vault binds the Member key version and suite to the authenticated account
  (`MemberKeyAuthority`), never to the envelope being opened.
- `credentialHost` returns a host only for an http(s) URL or a bare host (`host`,
  `host:port/path`). Text with any other scheme (`mailto:`, `javascript:`, `foo://`) has no
  host, so a userinfo part can no longer turn it into one.
- `encodePairingQr` refuses an unknown flow with `malformed-qr`.
- Encrypted Vault/Entry icons: plaintext up to 2 MiB, container up to 2 MiB + 100 bytes (0.18
  rejected icons from 2 MiB − 3 bytes). The core checks the signature and the structural end
  (PNG `IEND`, JPEG `EOI`, WebP RIFF length); pixel dimensions stay with the clients.

### Changed

- GrantPayload v2 and v3 TOTP sources accept secrets from 80 bits (16 Base32 characters,
  10 bytes) instead of 128 bits, so the common 16-character seeds can be granted to an Agent,
  which receives only derived codes. Producer and parser follow palladin-protocol
  `grant-payload` v2/v3 (vectors `SHA1-minimum80bits` and `below80bits`); the 1024-character
  maximum and the canonical Base32 rules are unchanged.

### Added

- `init`, `CoreSource`.
- Key handles: `SecretKeyHandle`, `KeyHandleError`, `SecretKeyKind`,
  `deriveIdentityV1Keys`, `deriveIdentityV2Keys`, `deriveRecoveryKeyHandle`,
  `openAccountPrivateKeyHandle`, `openKeyHandle`, `generateRecipientKeyPairHandle`,
  `generateSigningKeyPairHandle`, `deriveApproverHybridSigningKeyHandle`,
  `exportMasterKeyForDeviceEnvelope`, `importMasterKeyFromDeviceEnvelope`.
- Vault opening: `openVaultProjectionHandle` and `openMemberVaultKeyHandle` with
  `MemberKeyAuthority`.
- Keys under the Vault key as handles: `openVaultDerivedKey`, `openVaultSigningKey`,
  `sealVaultDerivedKey`, `openEntryKey`, `sealEntryKey`, `decryptVaultEnvelopeKey`,
  `encryptVaultEnvelopeKey`, `generateAgentMessageKeyPair`, `generateVaultSigningKey`.
- Account private key wrapper: `sealAccountPrivateKey`, `openAccountPrivateKey`.
- Shared unlock: `seal` takes a Master Key handle, `openHandle` returns one.
- QR sign-in: `openQrSignInMaterialHandle` opens an approved claim and checks the Member key
  against the account in one step; the Member private key is a handle.
- Encrypted Vault/Entry icons: `encryptPresentationAsset`, `decryptPresentationAsset`,
  `validatePresentationAsset`, `PresentationAssetError`, `MAXIMUM_ICON_PLAINTEXT_BYTES`,
  `MAXIMUM_ENCRYPTED_ASSET_BYTES`.
- Vault protocol 2: `encodeVaultAad`, `assertEnvelopeBindings`, `deriveVaultProjectionKey`,
  `canonicalizeVaultJson`, `signVaultObject`, `verifyVaultSignature`, `vaultSignatureInput`,
  `assertMinimumGeneration`, `VAULT_PROTOCOL_VERSION`, `VAULT_ALGORITHM_SUITE`, and the byte
  helpers `concatBytes`, `encodeU16`, `encodeU32`, `encodeU64`, `encodeUtf8`, `encodeHex`,
  `decodeHex`, `decodeUuid`, `encodeBase64Url`, `decodeBase64Url`.
- GrantPayload v3 (v2 plus the Member's label on every granted custom field), carried over from
  0.17.3 (#48, maintenance line `release/0.17.x`, merged into this line) and implemented in the
  Rust core: `projectGrantPayloadV3`, `encodeGrantPayloadV3`, `parseGrantPayloadV3`,
  `projectCanonicalGrantPayloadV3`, `buildCanonicalGrantEnvelopeV3`. Unlike 0.17.3, the whole
  MemberSecret is validated before projection, and a decomposed label is carried in NFC, as the
  MemberSecret model normalizes structural text.
- Grant and Script payloads: `projectGrantPayloadV2`, `encodeGrantPayloadV2`,
  `parseGrantPayloadV2`, `projectScriptReferencePayload`, `encodeScriptReferencePayload`,
  `parseScriptReferencePayload`, `grantPayloadPolicyFieldId`.
- Plaintext and helpers: `PlaintextSchemaError`, `plaintextError`, `constantTimeEqual`,
  `credentialHost`, `isSameCredentialHost`, `isSignInMethodId`, `isSignInMethodValue`,
  `parseSignInMethodValue`, `parseSignInMethodsDiscovery`, `parseScriptExecutionMetadata`,
  `parseScriptParameterDefinition`.
- `@palladin/crypto-testing` (`testing/`): a separate, test-only devDependency at the same
  version, with the `test-vectors` core build for consumers' fixture tests: explicit-nonce and
  explicit-randomness seals, `aeadXChaChaSealWithNonce`, `x25519SeedKeyPair`, and agent
  simulation (`generateAgentKeyPair`, `openScriptExecutionPackageAsAgent`,
  `openGrantEnvelopeAsAgent`, `openAgentDiscoveryAsAgent` with a wrapped Vault Discovery key,
  `buildAgentSubmission`, `resignAgentSubmission`). Never a production dependency.

### Size

Full API bundled with esbuild (minified ESM, browser), gzip -9: 0.18.0-rc.5 with its runtime
dependencies 351 KB; 0.19.0-rc.1 29 KB JavaScript plus a 612 KB WebAssembly module (1.47 MB
uncompressed), optimized with binaryen `wasm-opt -Oz` (version 133).
