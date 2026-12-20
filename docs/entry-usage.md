# Entry usage document v1

`sealEntryUsage` and `openEntryUsage` encrypt the list of Entries an account used recently. Clients
synchronize it through the server, which sees only ciphertext, a revision and the member key version.

| Part | Value |
|------|-------|
| Key | HKDF-SHA256, IKM = Member private key (32 bytes), salt = 32 zero bytes, info = `PLDNEUK1` \|\| context |
| Cipher | XChaCha20-Poly1305, fresh 24-byte nonce, AAD = `PLDNEUE1` \|\| context |
| Context | `palladin/entry-usage/v1` \|\| `0x00` \|\| account ID (lowercase UUID text) \|\| member key version (u32 BE) |
| Plaintext | length (u32 BE) \|\| document \|\| zero bytes up to a multiple of 4096, at most 131072 |
| Payload | base64url of nonce \|\| ciphertext \|\| tag |

- The account ID and key version come from the authenticated session, never from the server's answer.
- The key is symmetric: the server knows the Member public key, so a document sealed to it could be forged.
- The server can return an older document or none. The consequence is limited to the order of
  suggestions, and clients merge it with their own copy. Never use the document for authorization.
- The size reveals the number of used Entries to within one 4 KiB block. The time of an upload is
  visible to the server, so clients upload in batches instead of after every sign-in.
- After a member key change an old document does not open and the client starts a new one.
- The document format, retention and merging belong to the client.
