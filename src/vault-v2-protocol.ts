import { toCoreJson } from './core/json'
import { call } from './core/wasm'

export const VAULT_PROTOCOL_VERSION = 2 as const
export const VAULT_ALGORITHM_SUITE = 1 as const

export type VaultAadProfile =
  | 'member-vault-metadata'
  | 'member-index'
  | 'member-secret'
  | 'agent-discovery'
  | 'entry-key-wrapper'
  | 'vault-private-key'
  | 'vault-discovery-key'
  | 'encrypted-reason'
  | 'grant-payload'

export interface VaultEnvelopeHeader {
  protocolVersion: number
  algorithmSuite: number
  resourceKind: number
  projectionKind: number
  resourceRevision: string
  keyVersion: number
  memberKeyGeneration: number
  nonce: string
}

export type VaultAadContext = Record<string, unknown> & { header: VaultEnvelopeHeader }

export function encodeVaultAad(profile: VaultAadProfile, context: VaultAadContext): Uint8Array {
  return call((core) => core.encodeVaultAad(String(profile), toCoreJson(context)))
}

export function assertEnvelopeBindings(profile: VaultAadProfile, context: VaultAadContext): void {
  call((core) => core.assertVaultEnvelopeBindings(String(profile), toCoreJson(context)))
}

export function assertMinimumGeneration(actual: number, minimum: number): void {
  if (!Number.isInteger(actual) || !Number.isInteger(minimum) || actual < minimum) throw new Error('stale key generation')
}
