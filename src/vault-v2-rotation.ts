import { toCoreJson } from './core/json'
import { call } from './core/wasm'
import { withKey, type KeyInput, type SecretKeyHandle } from './key-handle'
import type { SigningKeyPublication } from './signature-suite/signature-suite'
import { vaultKeyWrappingError, type WrappedKeyContract } from './vault-key-wrapping'
import type { VaultSigningKey } from './vault-signing-key'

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
type DiscoveryKeys = { agentMessagePrivateKey: KeyInput; agentMessageKeySuiteId: string; manifestSigning: VaultSigningKey }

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

export interface AgentDiscoveryMaterial {
  agentId: string
  envelope: AgentDiscoveryEnvelope
  manifest: Record<string, unknown>
}

export function agentWrappedVdkDigest(wrappedVdk: WrappedKeyContract): string {
  return call((core) => core.agentWrappedVdkDigest(toCoreJson(wrappedVdk)), vaultKeyWrappingError)
}

function withDiscoveryKeys<T>(keys: DiscoveryKeys, operation: (message: SecretKeyHandle, signing: SecretKeyHandle) => T): T {
  return withKey('vault-agent-message-private-key', keys.agentMessagePrivateKey, (message) =>
    withKey('signing-private-key', keys.manifestSigning.privateKey, (signing) => operation(message, signing)))
}

/**
 * Discovery provisioning for one Agent with the hybrid VaultManifest: the VDK sealed with the
 * suite of the Agent's published encryption key, signed with the Vault's hybrid signing key.
 */
export async function createAgentDiscoveryMaterial(
  agent: DiscoveryAgent, scope: DiscoveryScope, versions: DiscoveryVersions, keys: DiscoveryKeys & { vdk: KeyInput }, now = new Date(),
): Promise<AgentDiscoveryMaterial> {
  return JSON.parse(withKey('vault-discovery-key', keys.vdk, (vdk) => withDiscoveryKeys(keys, (message, signing) =>
    call((core) => core.createAgentDiscoveryMaterial(
      toCoreJson(agent), toCoreJson(scope), toCoreJson(versions), vdk, message, keys.agentMessageKeySuiteId,
      toCoreJson(keys.manifestSigning.publication), signing, now.getTime(),
    ), vaultKeyWrappingError)))) as AgentDiscoveryMaterial
}

/**
 * Signing-key migration (re-sign only): keeps the stored wrapped VDK byte for byte. The stored
 * envelope is accepted only when its manifest verifies with the Vault's current key and binds
 * exactly this wrapped VDK, scope, VDK version and the Agent's current recipient key.
 */
export async function resignAgentDiscoveryMaterial(
  agent: DiscoveryAgent, scope: DiscoveryScope, versions: DiscoveryVersions, keys: DiscoveryKeys,
  current: { envelope: AgentDiscoveryEnvelope; manifest: Record<string, unknown>; signing: VaultSigningKey },
  now = new Date(),
): Promise<AgentDiscoveryMaterial> {
  return JSON.parse(withDiscoveryKeys(keys, (message, signing) => call((core) => core.resignAgentDiscoveryMaterial(
    toCoreJson(agent), toCoreJson(scope), toCoreJson(versions), message, keys.agentMessageKeySuiteId,
    toCoreJson(keys.manifestSigning.publication), signing, toCoreJson(current.envelope), toCoreJson(current.manifest),
    toCoreJson(current.signing.publication), now.getTime(),
  ), vaultKeyWrappingError))) as AgentDiscoveryMaterial
}
