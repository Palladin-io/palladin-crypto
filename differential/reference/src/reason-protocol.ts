import { sha256Digest } from './portable-sha256'
import { ENVELOPE_PURPOSE } from './envelope'
import { MAX_ENCODED_SUITE_PAYLOAD_BYTES, VAULT_XCHACHA20_POLY1305_V1 } from './crypto-suite'
import { encodeCanonicalEnvelopeAad } from './canonical-aad'
import { fromBase64, fromBase64Url, toBase64Url } from './encoding'
import { deriveVaultSubkey } from './hkdf'
import { loadSodium } from './sodium-loader'
import { wipe } from './sodium'
import { assertEnvelopeScope, openVaultEnvelope, toEnvelopeDescriptor, type VaultEnvelopeContract } from './vault-envelope'
import { deriveRecipientPublicKey, openKey, type KeyWrapperDescriptor } from './key-wrapper/key-wrapper'
import { KEY_WRAPPER_PURPOSE, RECIPIENT_KEY_KIND } from './key-wrapper/registry'
import { fingerprint32ByteKey, SIGNING_KEY_KIND } from './signing-key-fingerprint'
import { signingKeyFingerprint, verifyWithSuite, type SigningKeyPublication } from './signature-suite/signature-suite'
import { SIGNATURE_SUITE } from './signature-suite/registry'

const MAX_SEALED_KEY_PACKAGE_BYTES = 1168
const REASON_CONTEXT = 'PLDNV2SIG:ENCRYPTED-REASON:'

export type VaultPrivateKeyEnvelopeContract = VaultEnvelopeContract<{ wrappingVaultKeyVersion: number }>

export interface EncryptedReasonContract extends VaultEnvelopeContract<{
  wrapperSuiteId: string
  recipientKeyVersion: number
  recipientKeyFingerprint: string
  requestedMethods: number
}> {
  wrappedReasonDek: {
    descriptor: KeyWrapperDescriptor
    encodedSealedKeyPackage: string
  }
  agentSignature: string
  /** Hybrid format (agent-structure-signatures v1): the Agent signing key that signed the reason. */
  signatureSuiteId?: string
  agentSigningKeyVersion?: number
}

export interface ExpectedReasonCoordinates {
  organizationId: string
  vaultId: string
  entryId?: string
  grantId: string
  agentId: string
  /** Suite of the Vault Agent message key from the verified VaultManifest. */
  vaultAgentMessageKeySuiteId: string
}

/**
 * The authoring Agent's signing keys from the authenticated grant response, never from the reason.
 * `publicKey`/`keyVersion`/`keyFingerprint` are its Ed25519 key (keyVersion 1); `current` is its
 * current key publication. A hybrid reason verifies only with `current`. A frozen Ed25519 reason is
 * rejected once `current` is not Ed25519 (no downgrade), unless `acceptFrozenAfterRotation` is set
 * for read-only display of a reason accepted before the rotation; approval never sets it.
 */
export interface AgentSigningIdentity {
  publicKey: string
  keyVersion: number
  keyFingerprint: string
  current?: SigningKeyPublication
  acceptFrozenAfterRotation?: boolean
}

/** The signing key a hybrid reason names inside its signed bytes. */
export interface ReasonSigningKey {
  signatureSuiteId: string
  agentSigningKeyVersion: number
}

export async function verifyEncryptedReasonSignature(
  descriptorBytes: Uint8Array,
  encodedSuitePayload: string,
  wrapperSuiteId: string,
  encodedSealedKeyPackage: string,
  signatureValue: string,
  agentSigning: AgentSigningIdentity,
  signingKey?: ReasonSigningKey,
): Promise<void> {
  const encodedPayload = fromBase64Url(encodedSuitePayload, MAX_ENCODED_SUITE_PAYLOAD_BYTES)
  const encodedWrapper = fromBase64Url(encodedSealedKeyPackage, MAX_SEALED_KEY_PACKAGE_BYTES)
  if (signingKey) {
    await verifyHybridReason(descriptorBytes, encodedPayload, wrapperSuiteId, encodedWrapper, signatureValue,
      agentSigning, signingKey)
    return
  }
  if (agentSigning.current && agentSigning.current.signatureSuiteId !== SIGNATURE_SUITE.ed25519
    && !agentSigning.acceptFrozenAfterRotation) {
    throw new Error('Encrypted reason uses the frozen Ed25519 format after the Agent rotated its signing key')
  }
  if (agentSigning.keyVersion !== 1) throw new Error('Unsupported Agent signing key version')
  if (agentSigning.publicKey.length !== 44) throw new Error('Invalid Agent signing public key')
  const signingPublicKey = fromBase64(agentSigning.publicKey)
  const signature = fromBase64Url(signatureValue, 64)
  const signaturePrefix = new TextEncoder().encode('PLDNV2SIG:ENCRYPTED-REASON:')
  const wrapperSuite = new TextEncoder().encode(wrapperSuiteId)
  const transcript = new Uint8Array(signaturePrefix.length + 2 + descriptorBytes.length
    + encodedPayload.length + 2 + wrapperSuite.length + encodedWrapper.length)
  let transcriptOffset = 0
  transcript.set(signaturePrefix, transcriptOffset); transcriptOffset += signaturePrefix.length
  new DataView(transcript.buffer).setUint16(transcriptOffset, 2); transcriptOffset += 2
  transcript.set(descriptorBytes, transcriptOffset); transcriptOffset += descriptorBytes.length
  transcript.set(encodedPayload, transcriptOffset); transcriptOffset += encodedPayload.length
  new DataView(transcript.buffer).setUint16(transcriptOffset, wrapperSuite.length); transcriptOffset += 2
  transcript.set(wrapperSuite, transcriptOffset); transcriptOffset += wrapperSuite.length
  transcript.set(encodedWrapper, transcriptOffset)
  const sodium = await loadSodium()
  try {
    const fingerprint = fingerprint32ByteKey(signingPublicKey, SIGNING_KEY_KIND.agentSigning)
    const fingerprintMatches = toBase64Url(fingerprint) === agentSigning.keyFingerprint
    wipe(fingerprint)
    if (signingPublicKey.length !== sodium.crypto_sign_PUBLICKEYBYTES
      || signature.length !== sodium.crypto_sign_BYTES
      || !fingerprintMatches
      || !sodium.crypto_sign_verify_detached(signature, transcript, signingPublicKey)) {
      throw new Error('Encrypted reason signature is invalid')
    }
  } finally {
    wipe(signingPublicKey); wipe(signature); wipe(transcript)
  }
}

/**
 * `context || u16be(2) || [u16be(len) || signatureSuiteId || u32be(agentSigningKeyVersion)] ||
 * descriptor || payload || u16be(len) || wrapperSuiteId || wrapper`; the bracketed signing key
 * only in the hybrid format.
 */
export function encryptedReasonTranscript(
  descriptorBytes: Uint8Array,
  encodedPayload: Uint8Array,
  wrapperSuiteId: string,
  encodedWrapper: Uint8Array,
  signingKey?: ReasonSigningKey,
): Uint8Array {
  const prefix = new TextEncoder().encode(REASON_CONTEXT)
  const wrapperSuite = new TextEncoder().encode(wrapperSuiteId)
  const signingSuite = new TextEncoder().encode(signingKey?.signatureSuiteId ?? '')
  const signingKeyLength = signingKey ? 2 + signingSuite.length + 4 : 0
  const transcript = new Uint8Array(prefix.length + 2 + signingKeyLength + descriptorBytes.length
    + encodedPayload.length + 2 + wrapperSuite.length + encodedWrapper.length)
  const view = new DataView(transcript.buffer)
  let offset = 0
  transcript.set(prefix, offset); offset += prefix.length
  view.setUint16(offset, 2); offset += 2
  if (signingKey) {
    view.setUint16(offset, signingSuite.length); offset += 2
    transcript.set(signingSuite, offset); offset += signingSuite.length
    view.setUint32(offset, signingKey.agentSigningKeyVersion); offset += 4
  }
  transcript.set(descriptorBytes, offset); offset += descriptorBytes.length
  transcript.set(encodedPayload, offset); offset += encodedPayload.length
  view.setUint16(offset, wrapperSuite.length); offset += 2
  transcript.set(wrapperSuite, offset); offset += wrapperSuite.length
  transcript.set(encodedWrapper, offset)
  return transcript
}

async function verifyHybridReason(
  descriptorBytes: Uint8Array,
  encodedPayload: Uint8Array,
  wrapperSuiteId: string,
  encodedWrapper: Uint8Array,
  signatureValue: string,
  agentSigning: AgentSigningIdentity,
  signingKey: ReasonSigningKey,
): Promise<void> {
  const current = agentSigning.current
  if (!current || signingKey.signatureSuiteId === SIGNATURE_SUITE.ed25519) {
    throw new Error('Encrypted reason names an unsupported Agent signing key')
  }
  if (signingKey.signatureSuiteId !== current.signatureSuiteId || signingKey.agentSigningKeyVersion !== current.keyVersion
    || current.keyKind !== SIGNING_KEY_KIND.agentSigning) {
    throw new Error('Encrypted reason was not signed by the Agent\'s current signing key')
  }
  const transcript = encryptedReasonTranscript(descriptorBytes, encodedPayload, wrapperSuiteId, encodedWrapper, signingKey)
  try {
    await verifyWithSuite({
      pinned: {
        signatureSuiteId: current.signatureSuiteId,
        keyKind: current.keyKind,
        keyVersion: current.keyVersion,
        fingerprint: toBase64Url(signingKeyFingerprint(current)),
      },
      publication: current,
      envelope: { signatureSuiteId: signingKey.signatureSuiteId, signature: signatureValue },
      context: REASON_CONTEXT,
      message: transcript,
    })
  } finally {
    wipe(transcript)
  }
}

export async function openEncryptedReason(
  envelope: EncryptedReasonContract,
  privateKeys: VaultPrivateKeyEnvelopeContract[],
  vaultKey: Uint8Array,
  agentSigning: AgentSigningIdentity,
  expected: ExpectedReasonCoordinates,
): Promise<string> {
  assertEnvelopeScope(envelope.descriptor, {
    purpose: ENVELOPE_PURPOSE.reason, organizationId: expected.organizationId,
    vaultId: expected.vaultId, entryId: expected.entryId,
    grantOrRequestId: expected.grantId, agentId: expected.agentId,
  })
  const wrapper = envelope.wrappedReasonDek.descriptor
  const privateEnvelope = privateKeys.find((candidate) =>
    candidate.descriptor.purpose === ENVELOPE_PURPOSE.agentMessagePrivateByVk
    && candidate.descriptor.keyVersion === wrapper.recipientKeyVersion)
  if (!privateEnvelope) throw new Error('Matching Vault Agent Message private key is unavailable')
  assertEnvelopeScope(privateEnvelope.descriptor, {
    purpose: ENVELOPE_PURPOSE.agentMessagePrivateByVk,
    organizationId: expected.organizationId, vaultId: expected.vaultId,
  })
  if (privateEnvelope.descriptor.memberKeyGeneration !== envelope.descriptor.memberKeyGeneration
    || wrapper.scope.organizationId !== expected.organizationId || wrapper.scope.vaultId !== expected.vaultId
    || wrapper.scope.entryId !== expected.entryId || wrapper.scope.grantOrRequestId !== expected.grantId
    || wrapper.scope.agentId !== expected.agentId || wrapper.protocolVersion !== 2
    || wrapper.wrapperSuiteId !== expected.vaultAgentMessageKeySuiteId
    || envelope.descriptor.binding.wrapperSuiteId !== expected.vaultAgentMessageKeySuiteId
    || wrapper.purpose !== KEY_WRAPPER_PURPOSE.reasonDek
    || wrapper.resourceRevision !== envelope.descriptor.resourceRevision
    || wrapper.wrappedKeyVersion !== envelope.descriptor.keyVersion
    || wrapper.memberKeyGeneration !== envelope.descriptor.memberKeyGeneration
    || wrapper.recipientKeyKind !== RECIPIENT_KEY_KIND.vaultAgentMessage
    || wrapper.recipientKeyVersion !== envelope.descriptor.binding.recipientKeyVersion
    || wrapper.recipientFingerprint !== envelope.descriptor.binding.recipientKeyFingerprint) {
    throw new Error('Reason wrapper does not match its encrypted reason envelope')
  }
  const reasonExtension = {
    wrapperSuiteId: envelope.descriptor.binding.wrapperSuiteId,
    recipientKeyVersion: envelope.descriptor.binding.recipientKeyVersion,
    recipientKeyFingerprint: fromBase64Url(envelope.descriptor.binding.recipientKeyFingerprint, 32),
    methods: envelope.descriptor.binding.requestedMethods,
  }
  const descriptorBytes = encodeCanonicalEnvelopeAad(toEnvelopeDescriptor(envelope.descriptor), reasonExtension)
  const expectedParentHash = sha256Digest(descriptorBytes)
  const suppliedParentHash = wrapper.parentDescriptorHash ? fromBase64Url(wrapper.parentDescriptorHash, 32) : new Uint8Array()
  if (expectedParentHash.length !== suppliedParentHash.length
    || expectedParentHash.some((value, index) => value !== suppliedParentHash[index])) {
    expectedParentHash.fill(0); suppliedParentHash.fill(0)
    throw new Error('Reason wrapper parent descriptor hash does not match')
  }
  expectedParentHash.fill(0); suppliedParentHash.fill(0)
  if ((envelope.signatureSuiteId === undefined) !== (envelope.agentSigningKeyVersion === undefined)) {
    throw new Error('Encrypted reason signing key is incomplete')
  }
  await verifyEncryptedReasonSignature(
    descriptorBytes, envelope.encodedSuitePayload, expected.vaultAgentMessageKeySuiteId,
    envelope.wrappedReasonDek.encodedSealedKeyPackage, envelope.agentSignature, agentSigning,
    envelope.signatureSuiteId === undefined
      ? undefined
      : { signatureSuiteId: envelope.signatureSuiteId, agentSigningKeyVersion: envelope.agentSigningKeyVersion! },
  )
  const privateDescriptor = toEnvelopeDescriptor(privateEnvelope.descriptor)
  const wrappingKey = await deriveVaultSubkey(vaultKey, {
    protocolVersion: privateDescriptor.protocolVersion, cryptoSuiteId: privateDescriptor.cryptoSuiteId,
    purpose: privateDescriptor.purpose, organizationId: privateDescriptor.organizationId,
    vaultId: privateDescriptor.vaultId, keyVersion: privateDescriptor.keyVersion,
    memberKeyGeneration: privateDescriptor.memberKeyGeneration,
  })
  let messagePrivateKey: Uint8Array | undefined
  let messagePublicKey: Uint8Array | undefined
  let reasonDek: Uint8Array | undefined
  let reasonPayloadKey: Uint8Array | undefined
  try {
    messagePrivateKey = await openVaultEnvelope(privateEnvelope, wrappingKey, {
      wrappingVkVersion: privateEnvelope.descriptor.binding.wrappingVaultKeyVersion,
    })
    messagePublicKey = await deriveRecipientPublicKey(expected.vaultAgentMessageKeySuiteId, messagePrivateKey)
    reasonDek = await openKey({
      ...wrapper,
      scope: {
        organizationId: expected.organizationId, vaultId: expected.vaultId, entryId: expected.entryId,
        grantOrRequestId: expected.grantId, agentId: expected.agentId,
      },
    }, envelope.wrappedReasonDek.encodedSealedKeyPackage, {
      keySuiteId: expected.vaultAgentMessageKeySuiteId,
      keyKind: RECIPIENT_KEY_KIND.vaultAgentMessage,
      keyVersion: wrapper.recipientKeyVersion,
      publicKey: messagePublicKey,
      privateKey: messagePrivateKey,
    })
    // Canonical Rust writers treat the unwrapped ReasonDEK as root key
    // material and derive the actual payload key from the full descriptor.
    // Using the raw DEK here authenticates neither the KDF scope nor the wire
    // payload and fails XChaCha authentication for cross-client requests.
    reasonPayloadKey = await deriveVaultSubkey(reasonDek, {
      protocolVersion: envelope.descriptor.protocolVersion,
      cryptoSuiteId: VAULT_XCHACHA20_POLY1305_V1,
      purpose: envelope.descriptor.purpose,
      organizationId: expected.organizationId,
      vaultId: expected.vaultId,
      entryId: expected.entryId,
      grantOrRequestId: expected.grantId,
      agentId: expected.agentId,
      keyVersion: envelope.descriptor.keyVersion,
      memberKeyGeneration: envelope.descriptor.memberKeyGeneration ?? undefined,
    })
    const plaintext = await openVaultEnvelope(envelope, reasonPayloadKey, reasonExtension)
    try {
      if (plaintext.length === 0 || plaintext.length > 4096) throw new Error('Encrypted reason plaintext is out of bounds')
      const decoded: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plaintext))
      if (!decoded || typeof decoded !== 'object' || Object.keys(decoded).length !== 1
        || !('reason' in decoded) || typeof decoded.reason !== 'string'
        || decoded.reason.length === 0 || decoded.reason.length > 4096) {
        throw new Error('Encrypted reason plaintext contract is invalid')
      }
      return decoded.reason
    } catch {
      // JSON parser diagnostics may contain decrypted input.
      throw new Error('Encrypted reason plaintext contract is invalid')
    } finally { wipe(plaintext) }
  } finally {
    wipe(wrappingKey)
    if (messagePrivateKey) wipe(messagePrivateKey)
    if (messagePublicKey) wipe(messagePublicKey)
    if (reasonDek) wipe(reasonDek)
    if (reasonPayloadKey) wipe(reasonPayloadKey)
  }
}
