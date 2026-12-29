/**
 * Test-only access to the vector-reproducing core build (`--features test-vectors`), which
 * takes caller-supplied randomness. The published package never imports this module and its
 * embedded core has none of these exports.
 */
import { testVectorsCall as call } from './testing/test-core'
import { KeyWrapperError, type KeyWrapperErrorCode } from './key-wrapper/registry'
import { signatureSuiteError } from './signature-suite/suites/ed25519-mldsa65-v1'
import { toCoreJson } from './core/json'
import { decodeOpenedScriptPackage } from './script-execution-opened'
import type {
  OpenedScriptExecutionPackageV1, ScriptExecutionEncryptedPackageV1, ScriptExecutionPackageExpectedContextV1,
} from './script-execution'
import type { MemberSecretV1, ReadAgentDiscoveryV1 } from './current-vault-plaintext'
import type { CanonicalEntryEnvelopes, EntryCryptoCoordinates } from './entry-protocol'
import { AgentSubmissionCryptoError, type AgentSubmissionErrorCode } from './approver-submission'
import { decodeCreatedPasskey, decodePasskeyAssertion, passkeyError, type CreatedPasskey, type CreatePasskeyInput, type PasskeyAssertion } from './passkey'
import type { SigningKeyPublication } from './signature-suite/signature-suite'
import { ExtensionConnectError, type ExtensionConnectErrorCode } from './extension-connect'
import type { McpAccessPackageV1, McpCallDetailsEnvelope, McpEntryScope, McpKeyValues, McpScope } from './mcp'
import type { EncryptedReasonContract } from './reason-protocol'

// No import of the X-Wing suite modules: tests mock them and load this module from the mock.
const keyWrapperError = (kind: string, detail: string): Error | undefined =>
  kind === 'KeyWrapperError' ? new KeyWrapperError(detail as KeyWrapperErrorCode) : undefined

const XWING_PUBLIC_KEY_BYTES = 1216
const XWING_CIPHERTEXT_BYTES = 1120

export function xwingEncapsulateWithRandomness(publicKey: Uint8Array, randomness: Uint8Array): { kemCiphertext: Uint8Array, sharedSecret: Uint8Array } {
  if (publicKey.length !== XWING_PUBLIC_KEY_BYTES) throw new RangeError('Invalid X-Wing public key length')
  if (randomness.length !== 64) throw new RangeError('Invalid X-Wing encapsulation randomness length')
  const encapsulated = call((vectors) => vectors.xwingEncapsulateWithRandomness(publicKey, randomness))
  try {
    return {
      kemCiphertext: encapsulated.slice(0, XWING_CIPHERTEXT_BYTES),
      sharedSecret: encapsulated.slice(XWING_CIPHERTEXT_BYTES),
    }
  } finally {
    encapsulated.fill(0)
  }
}

export function sealXWingPackageWithRandomness(
  wrappedKey: Uint8Array,
  publicKey: Uint8Array,
  contextHash: Uint8Array,
  encapsulationRandomness: Uint8Array,
): Uint8Array {
  if (encapsulationRandomness.length !== 64) throw new KeyWrapperError('recipient-mismatch')
  return call((vectors) => vectors.keyWrapperSuiteSealWithRandomness('palladin-xwing-v1', wrappedKey, publicKey, contextHash, encapsulationRandomness), keyWrapperError)
}

/** 32 zero bytes is the FIPS 204 deterministic variant. */
export async function compositeSignWithRandomness(
  privateKey: Uint8Array,
  message: Uint8Array,
  context: Uint8Array,
  mldsaRandomness: Uint8Array,
): Promise<Uint8Array> {
  return call((vectors) => vectors.compositeSignWithRandomness(privateKey, message, context, mldsaRandomness), signatureSuiteError)
}

/** The shared unlock MK envelope `nonce || ciphertext` under an explicit nonce. */
export function sharedUnlockSealWithNonce(
  sharedSecret: Uint8Array,
  transcript: Uint8Array,
  direction: string,
  masterKey: Uint8Array,
  nonce: Uint8Array,
): Uint8Array {
  return call((vectors) => vectors.sharedUnlockSealWithNonce(sharedSecret, transcript, direction, masterKey, nonce))
}

/** `[isNfc, nfc]` of each string, computed by the core's ICU4X normalizer. */
export function nfcNormalizeAll(strings: string[]): Array<[boolean, string]> {
  return JSON.parse(call((vectors) => vectors.nfcNormalizeAll(JSON.stringify(strings)))) as Array<[boolean, string]>
}

/** XChaCha20-Poly1305 IETF `ciphertext || tag` of `message` under `aad` and an explicit nonce. */
export function aeadXChaChaSealWithNonce(message: Uint8Array, aad: Uint8Array, nonce: Uint8Array, key: Uint8Array): Uint8Array {
  return call((vectors) => vectors.vaultXchachaSealWithNonce(key, message, aad, nonce)).slice(24)
}

/** libsodium `crypto_box_seed_keypair`: the X25519 private key is `SHA-512(seed)[0..32]`. */
export function x25519SeedKeyPair(seed: Uint8Array): { publicKey: Uint8Array, privateKey: Uint8Array } {
  const pair = call((vectors) => vectors.x25519SeedKeyPair(seed))
  return { privateKey: pair.slice(0, 32), publicKey: pair.slice(32) }
}


// --- Agent and server simulation for consumers' end-to-end harnesses ---
// Agent keys here are plain bytes of this test core; they never mix with `@palladin/crypto` handles.

export interface TestAgentKey {
  keySuiteId: string
  publicKey: Uint8Array
  privateKey: Uint8Array
}

const AGENT_ENCRYPTION = 1
const base64Url = (bytes: Uint8Array): string => call((vectors) => vectors.toBase64Url(bytes))
const fromBase64Url = (text: string): Uint8Array => call((vectors) => vectors.fromBase64Url(text, undefined))

/** A fresh agent encryption key pair (X-Wing by default). */
export function generateAgentKeyPair(keySuiteId = 'palladin-xwing-v1'): TestAgentKey {
  const pair = call((vectors) => vectors.generateMemberKeyPair(keySuiteId), keyWrapperError)
  try {
    const handle = pair.takePrivateKey()
    try {
      return { keySuiteId, publicKey: pair.publicKey, privateKey: handle.exportBytes() }
    } finally {
      handle.free()
    }
  } finally {
    pair.free()
  }
}

function withAgentKey<T>(agent: Pick<TestAgentKey, 'privateKey'>, operation: (key: ReturnType<typeof importAgentKey>) => T): T {
  const key = importAgentKey(agent.privateKey)
  try {
    return operation(key)
  } finally {
    key.free()
  }
}
const importAgentKey = (bytes: Uint8Array) => call((vectors) => vectors.SecretKeyHandle.importBytes('member-private-key', bytes))

/** `openScriptExecutionPackage` as the recipient agent: the manifest and the grant payloads. */
export function openScriptExecutionPackageAsAgent(
  encryptedPackage: ScriptExecutionEncryptedPackageV1,
  agent: Pick<TestAgentKey, 'keySuiteId' | 'privateKey'>,
  expectedContext: ScriptExecutionPackageExpectedContextV1,
): OpenedScriptExecutionPackageV1 {
  const { vaultSigningPublicKey, ...expected } = expectedContext
  const output = call((vectors) => vectors.scriptOpenPackage(
    toCoreJson(encryptedPackage), agent.keySuiteId, agent.privateKey,
    toCoreJson({ ...expected, ...(vaultSigningPublicKey instanceof Uint8Array ? { vaultSigningPublicKey: base64Url(vaultSigningPublicKey) } : {}) }),
  ))
  return decodeOpenedScriptPackage(output)
}

/** What the Agent knows about the access it asked for, outside the package. */
export interface McpAccessExpectedContext {
  organizationId: string
  vaultId: string
  mcpEntryId: string
  grantId: string
  agentId: string
  agentAccessEpoch: number
  mcpRevision: string
  packageRevision: string
  recipientAgentKeyVersion: number
  vaultSigningPublication: SigningKeyPublication
}

export interface McpAccessPayloadV1 extends McpKeyValues {
  schema: 'palladin.mcp-access-payload.v1'
  binding: Record<string, unknown>
  scope: McpScope
  server: { url: string, host: string }
  auth: Record<string, unknown>
  extraHeaders: { name: string, value: string }[]
  signInEntryId: string | null
}

/** An McpAccess package as the recipient Agent opens it. */
export function openMcpAccessPackageAsAgent(
  accessPackage: McpAccessPackageV1,
  agentPrivateKey: Uint8Array,
  expected: McpAccessExpectedContext,
): McpAccessPayloadV1 {
  return JSON.parse(call((vectors) => vectors.mcpOpenAccessPackage(toCoreJson(accessPackage), agentPrivateKey, toCoreJson(expected)))) as McpAccessPayloadV1
}

/** An MCP access reason from a fresh hybrid Agent key, sealed to the Vault Agent message key. */
export function sealMcpAccessReason(
  reason: string,
  scope: McpScope,
  context: McpEntryScope & { grantId: string, agentId: string, memberKeyGeneration: number, agentMessageKeyVersion: number },
  vaultMessagePublicKey: Uint8Array,
): { envelope: EncryptedReasonContract, agentSigningKey: SigningKeyPublication } {
  return JSON.parse(call((vectors) => vectors.mcpSealAccessReason(reason, toCoreJson(scope), toCoreJson(context), vaultMessagePublicKey))) as {
    envelope: EncryptedReasonContract, agentSigningKey: SigningKeyPublication
  }
}

/** The details of one MCP call from a fresh hybrid Agent key, sealed to the Vault Agent message key. */
export function sealMcpCallDetails(
  tool: string,
  args: Record<string, unknown>,
  context: McpEntryScope & {
    grantId: string, agentId: string, eventId: string, toolRef: string, memberKeyGeneration: number, agentMessageKeyVersion: number
  },
  vaultMessagePublicKey: Uint8Array,
): { envelope: McpCallDetailsEnvelope, agentSigningKey: SigningKeyPublication } {
  return JSON.parse(call((vectors) => vectors.mcpSealCallDetails(tool, toCoreJson(args), toCoreJson(context), vaultMessagePublicKey))) as {
    envelope: McpCallDetailsEnvelope, agentSigningKey: SigningKeyPublication
  }
}

/** The bindings the agent expects for one delivery-bound GRANULAR Grant envelope. */
export interface ExpectedAgentGrant {
  organizationId: string
  vaultId: string
  entryId: string
  grantId: string
  agentId: string
  resourceRevision: string
  keyVersion: number
  memberKeyGeneration: number
  entryRevision: string
  methods: number
  deliveryPolicy: number
  fieldIds: string[]
  /** Present only when the Grant limits its uses. */
  remainingUses?: number
}

/** Opens a delivery-bound Grant envelope as the agent and returns the GrantPayload bytes. */
export function openGrantEnvelopeAsAgent(
  envelope: { wrappedGrantDek: { encodedSealedKeyPackage: string }, encodedSuitePayload: string },
  agent: TestAgentKey & { keyVersion: number },
  expected: ExpectedAgentGrant,
): Uint8Array {
  const descriptor = {
    protocolVersion: 2, cryptoSuiteId: 'palladin-vault-xchacha-v1', purpose: 10,
    organizationId: expected.organizationId, vaultId: expected.vaultId, entryId: expected.entryId,
    grantOrRequestId: expected.grantId, agentId: expected.agentId, resourceRevision: BigInt(expected.resourceRevision),
    keyVersion: expected.keyVersion, memberKeyGeneration: expected.memberKeyGeneration,
  }
  const fingerprint = call((vectors) => vectors.keyWrapperFingerprint(agent.keySuiteId, AGENT_ENCRYPTION, agent.publicKey), keyWrapperError)
  const commitment = call((vectors) => vectors.computeFieldSetCommitment(JSON.stringify(expected.fieldIds)))
  const aad = call((vectors) => vectors.encodeDeliveryBoundGrantAad(toCoreJson(descriptor), toCoreJson({
    entryRevision: BigInt(expected.entryRevision), wrapperSuiteId: agent.keySuiteId, recipientKeyVersion: agent.keyVersion,
    recipientKeyFingerprint: fingerprint, methods: expected.methods, deliveryPolicy: expected.deliveryPolicy,
    fieldSetCommitment: commitment, ...(expected.remainingUses === undefined ? {} : { remainingUses: expected.remainingUses }),
  })))
  const parentHash = call((vectors) => vectors.sha256(aad))
  const wrapper = {
    protocolVersion: 2, wrapperSuiteId: agent.keySuiteId, purpose: 4,
    scope: { organizationId: expected.organizationId, vaultId: expected.vaultId, entryId: expected.entryId,
      grantOrRequestId: expected.grantId, agentId: expected.agentId },
    resourceRevision: expected.resourceRevision, wrappedKeyVersion: expected.keyVersion,
    memberKeyGeneration: expected.memberKeyGeneration, recipientKeyKind: AGENT_ENCRYPTION, recipientKeyVersion: agent.keyVersion,
    recipientFingerprint: base64Url(fingerprint), parentDescriptorHash: base64Url(parentHash),
  }
  {
    const dekBytes = call((vectors) => vectors.keyWrapperOpenBytes(
      toCoreJson(wrapper), toCoreJson(envelope.wrappedGrantDek.encodedSealedKeyPackage),
      toCoreJson({ keySuiteId: agent.keySuiteId, keyKind: AGENT_ENCRYPTION, keyVersion: agent.keyVersion }), agent.publicKey, agent.privateKey,
    ), keyWrapperError)
    const { resourceRevision, ...kdf } = descriptor
    void resourceRevision
    const key = call((vectors) => vectors.deriveVaultSubkey(dekBytes, toCoreJson(kdf)))
    try {
      return call((vectors) => vectors.vaultXChaChaOpen(fromBase64Url(envelope.encodedSuitePayload), key, aad))
    } finally {
      dekBytes.fill(0)
      key.fill(0)
    }
  }
}

/** The Vault Discovery key the agent unwraps, bound to its authenticated coordinates. */
export interface AgentVaultDiscoveryKey {
  /** The `wrappedVdk` of the agent's discovery envelope (`createAgentDiscoveryMaterial`). */
  wrappedVdk: { descriptor: unknown, encodedSealedKeyPackage: string }
  agent: TestAgentKey & { keyVersion: number }
  expected: { organizationId: string, vaultId: string, agentId: string, vdkVersion: number }
}

/**
 * The AgentDiscovery of an Entry as the agent reads it: the Vault Discovery key is unwrapped with
 * the agent key against a descriptor built from `expected` (key-wrapper purpose 2,
 * agentVaultDiscoveryKey, recipient kind 1), never from the wrapper, then opens the envelope.
 */
export function openAgentDiscoveryAsAgent(
  envelope: { descriptor: { purpose: number } } & Record<string, unknown>,
  vaultDiscoveryKey: Uint8Array | AgentVaultDiscoveryKey,
): ReadAgentDiscoveryV1 {
  const vdk = vaultDiscoveryKey instanceof Uint8Array ? vaultDiscoveryKey : unwrapVaultDiscoveryKey(vaultDiscoveryKey)
  try {
    const plaintext = call((vectors) => vectors.openAgentDiscoveryEnvelope(toCoreJson(envelope), vdk))
    try {
      return JSON.parse(call((vectors) => vectors.plaintextParse('agentDiscovery', plaintext))) as ReadAgentDiscoveryV1
    } finally {
      plaintext.fill(0)
    }
  } finally {
    if (vdk !== vaultDiscoveryKey) vdk.fill(0)
  }
}

/**
 * The Entry key, MemberIndex, MemberSecret and, when `discovery` is given, AgentDiscovery envelopes
 * of plaintext the caller chose, without the plaintext contract, so a test can hold an Entry of a
 * type this package does not know.
 */
export function sealEntryPlaintexts(
  coordinates: EntryCryptoCoordinates,
  plaintext: { memberIndex: Record<string, unknown>, memberSecret: Record<string, unknown> },
  vaultKey: Uint8Array,
  discovery?: { agentDiscovery: Record<string, unknown>, vaultDiscoveryKey: Uint8Array },
): Omit<CanonicalEntryEnvelopes, 'agentDiscovery'> & { agentDiscovery?: CanonicalEntryEnvelopes['agentDiscovery'] } {
  const bytes = (value: unknown) => new TextEncoder().encode(JSON.stringify(value))
  return JSON.parse(call((vectors) => vectors.sealEntryPlaintexts(
    toCoreJson(coordinates), bytes(plaintext.memberIndex), bytes(plaintext.memberSecret), vaultKey,
    discovery && bytes(discovery.agentDiscovery), discovery?.vaultDiscoveryKey,
  ))) as Omit<CanonicalEntryEnvelopes, 'agentDiscovery'> & { agentDiscovery?: CanonicalEntryEnvelopes['agentDiscovery'] }
}

function unwrapVaultDiscoveryKey({ wrappedVdk, agent, expected }: AgentVaultDiscoveryKey): Uint8Array {
  const fingerprint = call((vectors) => vectors.keyWrapperFingerprint(agent.keySuiteId, AGENT_ENCRYPTION, agent.publicKey), keyWrapperError)
  const descriptor = {
    protocolVersion: 2, wrapperSuiteId: agent.keySuiteId, purpose: 2,
    scope: { organizationId: expected.organizationId, vaultId: expected.vaultId, agentId: expected.agentId },
    resourceRevision: String(expected.vdkVersion), wrappedKeyVersion: expected.vdkVersion,
    recipientKeyKind: AGENT_ENCRYPTION, recipientKeyVersion: agent.keyVersion, recipientFingerprint: base64Url(fingerprint),
  }
  return withAgentKey(agent, (privateKey) => {
    const vdk = call((vectors) => vectors.keyWrapperOpen(
      toCoreJson(descriptor), toCoreJson(wrappedVdk.encodedSealedKeyPackage),
      toCoreJson({ keySuiteId: agent.keySuiteId, keyKind: AGENT_ENCRYPTION, keyVersion: agent.keyVersion }), agent.publicKey, privateKey,
      'vault-discovery-key',
    ), keyWrapperError)
    try {
      return vdk.exportBytes()
    } finally {
      vdk.free()
    }
  })
}

const submissionError = (kind: string, detail: string): Error | undefined =>
  kind === 'AgentSubmissionCryptoError' ? new AgentSubmissionCryptoError(detail as AgentSubmissionErrorCode) : undefined

export interface BuildAgentSubmissionInput {
  organizationId: string
  submissionId: string
  agentId: string
  /** Transport values: 1 new, 2 update. */
  submissionKind: number
  /** Transport values: 0 Key, 1 Credential, 5 MCP server (payload v3). */
  entryType: number
  target: Record<string, unknown>
  /** The organization's approver manifest whose message key receives the DEK. */
  approverManifest: unknown
  /** The submission `content`, sealed as given: the contract rules are not applied. */
  payload: Record<string, unknown>
  label?: string
  agentAccessEpoch?: number
}

export interface TestAgentSubmission {
  submission: Record<string, unknown>
  agentSigningKey: SigningKeyPublication
  /** The fresh hybrid Agent signing key, for {@link resignAgentSubmission}. */
  agentSigningSecret: Uint8Array
}

/** An Agent's entry submission to the approvers of `approverManifest`, from fresh Agent keys. */
export function buildAgentSubmission(input: BuildAgentSubmissionInput): TestAgentSubmission {
  const { approverManifest, payload, label, agentAccessEpoch = 1, ...identity } = input
  const built = JSON.parse(call((vectors) => vectors.buildTestAgentSubmission(
    toCoreJson(identity), toCoreJson(approverManifest), toCoreJson(payload), label, agentAccessEpoch,
  ), submissionError)) as { submission: Record<string, unknown>, agentSigningKey: SigningKeyPublication, agentSigningSecret: string }
  return { submission: built.submission, agentSigningKey: built.agentSigningKey, agentSigningSecret: fromBase64Url(built.agentSigningSecret) }
}

/** The submission signed again by its Agent key after a test changed its fields. */
export function resignAgentSubmission(submission: Record<string, unknown>, agentSigningSecret: Uint8Array): Record<string, unknown> {
  return JSON.parse(call((vectors) => vectors.resignTestAgentSubmission(toCoreJson(submission), agentSigningSecret), submissionError)) as Record<string, unknown>
}

/** Identity's `[grantKemCiphertext, grantCiphertext]` of extension connect v1 under explicit X-Wing randomness. */
export function sealExtensionConnectGrantWithRandomness(
  context: unknown,
  recipientPublicKey: string,
  grantSecret: Uint8Array,
  randomness: Uint8Array,
): { grantKemCiphertext: string, grantCiphertext: string } {
  const [grantKemCiphertext, grantCiphertext] = call((vectors) => vectors.extensionConnectSealGrantWithRandomness(
    toCoreJson(context), recipientPublicKey, grantSecret, randomness), extensionConnectError)
  return { grantKemCiphertext, grantCiphertext }
}

/** The panel's extension connect `offer.envelope` from byte keys under explicit X-Wing randomness. */
export function sealExtensionConnectMaterialWithRandomness(
  input: { authority: unknown, request: unknown, issued: unknown, masterKey: Uint8Array, accountSecret: Uint8Array },
  randomness: Uint8Array,
): unknown {
  return JSON.parse(call((vectors) => vectors.extensionConnectSealMaterialWithRandomness(
    toCoreJson(input.authority), toCoreJson(input.request), toCoreJson(input.issued),
    input.masterKey, input.accountSecret, randomness), extensionConnectError))
}

/** Opens an extension connect `offer` with a fixed recipient seed and connect nonce; keys as bytes. */
export function openExtensionConnectOfferWithSeed(
  seed: Uint8Array,
  connectNonce: string,
  offer: unknown,
  expected: unknown,
): { context: unknown, grantSecret: string, masterKey: Uint8Array, accountSecret: Uint8Array } {
  return call((vectors) => {
    const keys = vectors.ExtensionConnectRecipientKeys.fromSeed(seed, connectNonce)
    try {
      const opened = keys.open(toCoreJson(offer), toCoreJson(expected))
      const masterKey = opened.takeMasterKey()
      try {
        return { context: JSON.parse(opened.contextJson), grantSecret: opened.grantSecret, masterKey: masterKey.exportBytes(), accountSecret: opened.accountSecret }
      } finally {
        masterKey.free()
        opened.free()
      }
    } finally {
      keys.free()
    }
  }, extensionConnectError)
}

const extensionConnectError = (kind: string, detail: string): Error | undefined =>
  kind === 'ExtensionConnectError' ? new ExtensionConnectError(detail as ExtensionConnectErrorCode) : undefined

/** `createPasskey` with a fixed 32-byte credential ID and PKCS#8 key. */
export function createPasskeyWithRandomness(input: CreatePasskeyInput, credentialId: Uint8Array, privateKey: Uint8Array): CreatedPasskey {
  return decodeCreatedPasskey(call((vectors) => vectors.passkeyCreateWithRandomness(toCoreJson(input), credentialId, privateKey), passkeyError), fromBase64Url)
}

/** `signPasskeyAssertion` with fixed ML-DSA randomness; 32 zero bytes is the FIPS 204 deterministic variant. */
export function signPasskeyAssertionWithRandomness(
  secret: MemberSecretV1,
  expectedRpId: string,
  clientDataHash: Uint8Array,
  randomness: Uint8Array,
): PasskeyAssertion {
  return decodePasskeyAssertion(call((vectors) => vectors.passkeySignWithRandomness(toCoreJson(secret), expectedRpId, clientDataHash, randomness), passkeyError), fromBase64Url)
}

/** {@link mcpTunnelHostCommitment} with a caller-chosen base64url nonce, to reproduce the shared vectors. */
export function mcpTunnelHostCommitmentWithNonce(host: string, nonce: string): string {
  return call((core) => core.mcpTunnelHostCommitmentWithNonce(host, nonce))
}
