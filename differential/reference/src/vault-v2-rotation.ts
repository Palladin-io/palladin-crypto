// Frozen copy of palladin-react-web-panel src/shared/crypto/vault-v2-rotation.ts (4e180766), the web
// implementation the core's vault_key_wrapping module replaces. Only imports are adapted.
import {
  pinSigningKey, verifyVaultObjectWithSuite, type SigningKeyPublication, fromBase64,
} from './index'
import { sha256Digest } from './portable-sha256'

const wipe = (bytes: Uint8Array) => bytes.fill(0)
import type { CanonicalJson } from './vault-v2-signatures'
import { concatBytes, decodeBase64Url, encodeBase64Url, encodeU16, encodeUtf8 } from './vault-v2-bytes'
import { VAULT_PROTOCOL_VERSION } from './vault-v2-protocol'
import {
  AGENT_SIGNING_KEY_KIND,
  isHybridVaultSigningKey,
  signingPublicationFingerprint,
  signVaultObjectWithKey,
  VaultSigningKeyMismatchError,
  type VaultSigningKey,
} from './vault-signing-key'
import {
  derivePublicKeyFor,
  KEY_WRAPPER_PURPOSE,
  KEY_WRAPPER_SUITE,
  RECIPIENT_KEY_KIND,
  recipientFingerprint,
  wrapKeyForRecipient,
  type WrappedKeyContract,
} from './vault-key-wrapping'

function canonicalInstant(now: Date): string {
  const iso = now.toISOString()
  return iso.endsWith('.000Z') ? `${iso.slice(0, -5)}Z` : iso.replace(/0+Z$/, 'Z')
}

export class AgentSigningKeyUnavailableError extends Error {
  constructor() {
    super('Agent signing key publication is unavailable')
    this.name = 'AgentSigningKeyUnavailableError'
  }
}

export interface DiscoveryAgent {
  agentId: string
  encryptionPublicKey: string
  encryptionKeySuiteId: string
  recipientKeyVersion: number
  manifestRevision: string | null
  /** The Agent's current signing key publication from the authenticated provisioning response. */
  agentSigningKey: SigningKeyPublication | null
}

type DiscoveryScope = { organizationId: string; vaultId: string }
type DiscoveryVersions = { vdkVersion: number; agentMessageKeyVersion: number }
type DiscoveryKeys = { agentMessagePrivateKey: Uint8Array; agentMessageKeySuiteId: string; manifestSigning: VaultSigningKey }
const VAULT_MANIFEST_SIGNATURE_DOMAIN = 'PLDNV2SIG:VAULT-MANIFEST:'

export interface AgentDiscoveryEnvelope {
  protocolVersion: number
  organizationId: string
  vaultId: string
  agentId: string
  vdkVersion: number
  wrappedVdk: WrappedKeyContract
  manifestRevision: string
  manifestSignature: string
}

export class DiscoveryResignRefusedError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'DiscoveryResignRefusedError'
  }
}

export function agentWrappedVdkDigest(wrappedVdk: WrappedKeyContract): string {
  const wrapped = decodeBase64Url(wrappedVdk.encodedSealedKeyPackage, 4096)
  return encodeBase64Url(sha256Digest(concatBytes(encodeUtf8('PLDNV2DG:AGENT-WRAPPED-VDK:'), encodeU16(2), wrapped)))
}

/** The hybrid VaultManifest (client-signing-keys v1) for an already wrapped VDK, signed with the Vault's hybrid key. */
async function signHybridDiscovery(
  agent: DiscoveryAgent, scope: DiscoveryScope, versions: DiscoveryVersions, keys: DiscoveryKeys,
  wrappedVdk: WrappedKeyContract, manifestRevision: string, now: Date,
) {
  if (!isHybridVaultSigningKey(keys.manifestSigning.publication)) throw new VaultSigningKeyMismatchError()
  const agentSigningKey = agent.agentSigningKey
  if (!agentSigningKey || agentSigningKey.keyKind !== AGENT_SIGNING_KEY_KIND) throw new AgentSigningKeyUnavailableError()
  const signingPublication = keys.manifestSigning.publication
  const messagePublic = await derivePublicKeyFor({ keySuiteId: keys.agentMessageKeySuiteId, privateKey: keys.agentMessagePrivateKey })
  try {
    const legacyMessageKey = keys.agentMessageKeySuiteId === KEY_WRAPPER_SUITE.legacy
    const unsigned = {
      protocolVersion: VAULT_PROTOCOL_VERSION,
      cryptoSuiteId: 'palladin-vault-xchacha-v1', wrapperSuiteId: wrappedVdk.descriptor.wrapperSuiteId,
      signatureSuiteId: signingPublication.signatureSuiteId, ...scope, agentId: agent.agentId,
      agentX25519Fingerprint: wrappedVdk.descriptor.recipientFingerprint,
      agentSigningKeySuiteId: agentSigningKey.signatureSuiteId,
      agentSigningKeyVersion: agentSigningKey.keyVersion,
      agentSigningKeyFingerprint: signingPublicationFingerprint(agentSigningKey),
      vaultSigningPublicKey: signingPublication.publicKey,
      vaultSigningKeyFingerprint: signingPublicationFingerprint(signingPublication),
      manifestSigningKeyVersion: signingPublication.keyVersion,
      vaultAgentMessagePublicKey: encodeBase64Url(messagePublic),
      vaultAgentMessageKeyFingerprint: recipientFingerprint({
        keySuiteId: keys.agentMessageKeySuiteId, keyKind: RECIPIENT_KEY_KIND.vaultAgentMessage, publicKey: messagePublic,
      }),
      ...(legacyMessageKey ? {} : { vaultAgentMessageKeySuiteId: keys.agentMessageKeySuiteId }),
      agentMessageKeyVersion: versions.agentMessageKeyVersion, vdkVersion: versions.vdkVersion,
      agentWrappedVdkDigest: agentWrappedVdkDigest(wrappedVdk), manifestRevision,
      issuedAt: canonicalInstant(now), minimumAgentRuntimeProtocol: 2,
    }
    const signature = await signVaultObjectWithKey(keys.manifestSigning, VAULT_MANIFEST_SIGNATURE_DOMAIN, unsigned)
    const envelope: AgentDiscoveryEnvelope = {
      protocolVersion: 2, ...scope, agentId: agent.agentId, vdkVersion: versions.vdkVersion,
      wrappedVdk, manifestRevision, manifestSignature: signature,
    }
    return { agentId: agent.agentId, envelope, manifest: { ...unsigned, signature } }
  } finally {
    wipe(messagePublic)
  }
}

/**
 * Discovery provisioning for one Agent with the hybrid VaultManifest
 * (client-signing-keys v1). The VDK is sealed with the suite of the Agent's
 * published encryption key, the manifest names the Agent's current signing key
 * and is signed in the suite of the Vault's signing key publication. A frozen
 * Ed25519 Vault key is migrated before this is called; it is never used here.
 */
export async function createAgentDiscoveryMaterial(agent: DiscoveryAgent, scope: DiscoveryScope, versions: DiscoveryVersions, keys: DiscoveryKeys & { vdk: Uint8Array }, now = new Date()) {
  if (!isHybridVaultSigningKey(keys.manifestSigning.publication)) throw new VaultSigningKeyMismatchError()
  if (!agent.agentSigningKey || agent.agentSigningKey.keyKind !== AGENT_SIGNING_KEY_KIND) throw new AgentSigningKeyUnavailableError()
  const agentPublicKey = fromBase64(agent.encryptionPublicKey)
  try {
    const wrappedVdk = await wrapKeyForRecipient(keys.vdk, {
      keySuiteId: agent.encryptionKeySuiteId,
      keyKind: RECIPIENT_KEY_KIND.agentEncryption,
      keyVersion: agent.recipientKeyVersion,
      publicKey: agentPublicKey,
    }, {
      purpose: KEY_WRAPPER_PURPOSE.agentVaultDiscoveryKey,
      scope: { ...scope, agentId: agent.agentId },
      resourceRevision: String(versions.vdkVersion),
      wrappedKeyVersion: versions.vdkVersion,
    })
    const manifestRevision = (BigInt(agent.manifestRevision ?? '0') + 1n).toString()
    return await signHybridDiscovery(agent, scope, versions, keys, wrappedVdk, manifestRevision, now)
  } finally {
    wipe(agentPublicKey)
  }
}

/**
 * Signing-key migration (re-sign only): keeps the Agent's stored wrapped VDK
 * byte for byte and signs the next hybrid manifest with the new key. The stored
 * envelope is accepted only when its current manifest verifies with the Vault's
 * current key (whose publication the client reproduced from its own private
 * key) and binds exactly this wrapped VDK, scope, VDK version and the Agent's
 * current recipient key; otherwise a server could get a substituted wrapper
 * signed by the new key.
 */
export async function resignAgentDiscoveryMaterial(
  agent: DiscoveryAgent, scope: DiscoveryScope, versions: DiscoveryVersions, keys: DiscoveryKeys,
  current: { envelope: AgentDiscoveryEnvelope; manifest: Record<string, unknown>; signing: VaultSigningKey },
  now = new Date(),
) {
  const { envelope, manifest } = current
  const descriptor = envelope.wrappedVdk.descriptor
  const agentPublicKey = fromBase64(agent.encryptionPublicKey)
  let expectedRecipient: string
  try {
    expectedRecipient = recipientFingerprint({
      keySuiteId: agent.encryptionKeySuiteId, keyKind: RECIPIENT_KEY_KIND.agentEncryption, publicKey: agentPublicKey,
    })
  } finally {
    wipe(agentPublicKey)
  }
  const signer = current.signing.publication
  if (envelope.organizationId !== scope.organizationId || envelope.vaultId !== scope.vaultId
    || envelope.agentId !== agent.agentId || envelope.vdkVersion !== versions.vdkVersion
    || descriptor.purpose !== KEY_WRAPPER_PURPOSE.agentVaultDiscoveryKey
    || descriptor.scope.organizationId !== scope.organizationId || descriptor.scope.vaultId !== scope.vaultId
    || descriptor.scope.agentId !== agent.agentId
    || descriptor.wrappedKeyVersion !== versions.vdkVersion
    || descriptor.recipientKeyKind !== RECIPIENT_KEY_KIND.agentEncryption
    || descriptor.recipientKeyVersion !== agent.recipientKeyVersion
    || descriptor.recipientFingerprint !== expectedRecipient) {
    throw new DiscoveryResignRefusedError('Stored Discovery wrapper does not match its Agent and Vault')
  }
  const { signature, ...unsigned } = manifest
  if (typeof signature !== 'string' || signature !== envelope.manifestSignature
    || manifest.organizationId !== scope.organizationId || manifest.vaultId !== scope.vaultId
    || manifest.agentId !== agent.agentId || manifest.vdkVersion !== versions.vdkVersion
    || manifest.manifestRevision !== envelope.manifestRevision
    || manifest.agentX25519Fingerprint !== descriptor.recipientFingerprint
    || manifest.agentWrappedVdkDigest !== agentWrappedVdkDigest(envelope.wrappedVdk)) {
    throw new DiscoveryResignRefusedError('Stored Discovery manifest does not bind its wrapped VDK')
  }
  try {
    await verifyVaultObjectWithSuite({
      pinned: pinSigningKey(signer),
      publication: signer,
      signatureSuiteId: String(manifest.signatureSuiteId),
      domainPrefix: VAULT_MANIFEST_SIGNATURE_DOMAIN,
      unsignedObject: unsigned as CanonicalJson,
      signature,
    })
  } catch {
    throw new DiscoveryResignRefusedError('Stored Discovery manifest is not signed by the current Vault key')
  }
  const manifestRevision = (BigInt(envelope.manifestRevision) + 1n).toString()
  return signHybridDiscovery(agent, scope, versions, keys, envelope.wrappedVdk, manifestRevision, now)
}
