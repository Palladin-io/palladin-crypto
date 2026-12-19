# Passkeys (`passkey` Entry type)

Palladin stores passkeys for external services, creates them and signs with them. The Rust core
(`rust/crates/palladin-crypto/src/passkey.rs`) generates the key, the authenticator data and the
signature for every client; `src/passkey.ts` and `package:palladin_crypto` are its facades.

## What the caller must do

The core never sees an origin and cannot tell whether a page may use an rpId. Before every
`createPasskey` / `signPasskeyAssertion` the caller must:

- take the origin from the browser or operating system, never from the page or request body;
- require HTTPS and check that the rpId is the origin's host or a registrable parent of it, and not
  a public suffix (Public Suffix List);
- compute `clientDataHash` over client data built from that origin;
- obtain the user's approval in Palladin's own UI: the flags assert presence and verification;
- for registration, honour `excludeCredentials` and save the Entry before answering the service.

`expectedRpId` is the rpId authorized this way, never the one read from the Entry.

## MemberSecret content

| Field | Rule |
|-------|------|
| `credentialId` | base64url, 16-1023 bytes; Palladin creates 32 random bytes |
| `rpId` | lower-case ASCII (punycode) domain, at most 253 characters, or `localhost`; no scheme, port, IP address or trailing dot |
| `rpName` | at most 256 UTF-16 units, or `null` |
| `userHandle` | base64url, 1-64 bytes; `null` only for an imported passkey |
| `username`, `userDisplayName` | text as the service sent it; `userDisplayName` may be `null` |
| `algorithm` | COSE `-7` (ES256) or `-49` (ML-DSA-65); must match the key |
| `privateKey` | base64url PKCS#8 DER, see below |
| `fido2Extensions` | optional JSON object kept as imported (for example a PRF secret), at most 16 KiB of canonical JSON, safe integers only |
| `createdAt` | RFC 3339 UTC instant with at most 6 fractional digits, or `null` |
| `notes`, `customFields` | as in the other types |

MemberIndex carries the account in `username` and the rpId in `urlDomain`. Agent Discovery offers
only `inject` and may show `passkey.rpId` and `passkey.username`.

A passkey is used, never read: `onGrantValue` is refused for every field, and GrantPayload v1-v3,
Script references and the ordinary FULL-grant credential delivery refuse the type.
`passkey.fido2Extensions` is `never`, and its access entry exists exactly when the field does.

## Sharing

A member shares a passkey whole through `palladin.entry-share.v1` (`entryType: "passkey"`): the
recipient gets a copy of the same key, which revoking the link does not take back. The snapshot
carries `passkey.credentialId`, `passkey.rpId`, `passkey.username`, `passkey.algorithm` (`"-7"` or
`"-49"`) and `passkey.privateKey` (concealed), all required, and `passkey.rpName`,
`passkey.userHandle`, `passkey.userDisplayName`, `passkey.createdAt` and `passkey.fido2Extensions`
(canonical JSON object) when the passkey has them, plus description, notes and custom fields as for
other types. `passkeyFromEntryShare` returns the passkey content for the recipient's own copy;
encoding that MemberSecret checks the key.

## Agent signing

An Agent may sign in with a passkey but never read it. Its delivery policy is `injectOnly` (2) and
only Inject (4) reaches the key. A GRANULAR passkey Grant approves exactly Inject; a FULL Grant may
approve other methods for the Vault's other Entries, but the passkey still opens only for Inject.

- **GRANULAR:** the approver seals GrantPayload v4 (`buildCanonicalGrantEnvelopeV4`, or version 4
  in the Dart binding): `{"schema":"palladin.grant-payload.v4","entryType":"passkey","passkey":
  {credentialId, rpId, userHandle, algorithm, privateKey}}` in canonical JSON. `approvedFieldIds`
  are exactly `PASSKEY_GRANT_FIELD_IDS` (what `listCanonicalGrantableFieldIds` returns for a
  passkey whose policy allows it). v4 carries only a passkey. GrantPayload v5
  (`buildCanonicalGrantEnvelopeV5`, version 5) carries the same passkey object under
  `palladin.grant-payload.v5` and every other type as v3 plus Hermes and Playwright; Hermes and
  Playwright never reach a passkey. Both are palladin-protocol `contracts/grant-payload/v4` and
  `v5`.
- **FULL:** the runtime opens the MemberSecret with the Vault key it already holds.
- The agent-access policy must make `passkey.algorithm`, `passkey.credentialId`,
  `passkey.privateKey` and `passkey.userHandle` `onGrantRuntime`, and `passkey.rpId` `discovery`
  or `onGrantRuntime`; otherwise both paths refuse.
- The Rust runtime opens it (v4 or v5) with `decrypt_passkey_credential_at` or
  `decrypt_full_passkey_credential_at`. The result is an `AgentPasskey`: it reports its `rp_id()`
  and signs with `sign_assertion(expected_rp_id, client_data_hash)`; the private key never leaves
  it. As for members, `expected_rp_id` is what the runtime authorized from the browser-reported
  origin, and another site fails with `rp-id-mismatch`.
- `vault_plaintext::ENTRY_TYPES` lists every Entry type of this core, so a runtime can test that it
  handles each one.

## Private keys

| Key | Read | Written |
|-----|------|---------|
| ES256 | RFC 5915 `ECPrivateKey` on P-256 in PKCS#8 version 1, with or without the inner parameters and public key | with the public key, without inner parameters (as WebCrypto exports) |
| ML-DSA-65 | RFC 9881 `seed`, or `both` when the expanded key is the expansion of the seed | `seed` |

Reading is strict DER: trailing data, attributes, a PKCS#8 version 2 public key, a foreign public
key or another curve are refused. `normalizePasskeyPrivateKey` reports `unsupported-algorithm` for
another key type and `expanded-key-only` for an ML-DSA key without its seed. Every writer stores
the canonical encoding.

## WebAuthn

- **Algorithm:** ML-DSA-65 whenever the service lists it, in any position; else ES256; else
  `unsupported-algorithm`. An empty list means the WebAuthn L3 defaults (-7, -257), so ES256.
- **AAGUID:** `9d00a881-d4d0-4a34-b970-0e931d06e6ac`. Permanent: services store it with each
  credential.
- **Flags:** registration UP, UV, BE, BS, AT (`0x5d`); assertion UP, UV, BE, BS (`0x1d`).
- **Counter:** always 0, because a synchronized passkey has no single device that could count.
- **Attestation:** `none`, in CTAP2 canonical CBOR.
- **Signature:** over `authenticatorData || clientDataHash`. ES256 is DER with the deterministic
  RFC 6979 nonce; ML-DSA-65 is pure and hedged, with an empty context.

Vectors: `vectors/local/passkey-v1/vectors.json`, generated by
`scripts/generate-passkey-vectors.mjs` from independent implementations.
