import { toCoreJson } from './core/json'
import { call } from './core/wasm'
import { toBase64 } from './encoding'

export interface EntryShareField {
  id: string
  label: string
  type: 'text' | 'multiline' | 'concealed' | 'totp'
  value: string
}

export interface EntryShareSnapshot {
  schema: 'palladin.entry-share.v1'
  title: string
  entryType: 'key' | 'credential' | 'script' | 'creditCard' | 'passkey' | 'bankAccount'
  fields: EntryShareField[]
}

export interface EntryShareScope {
  shareId: string
  organizationId: string
  vaultId: string
  entryId: string
  sourceRevision: string
  expiresAt: string
}

export interface EntryShareCiphertext {
  nonce: string
  ciphertext: string
}

export interface PreparedEntryShare extends EntryShareCiphertext {
  key: Uint8Array
  accessToken: Uint8Array
}

export function parseEntryShareSnapshot(value: unknown): EntryShareSnapshot {
  return JSON.parse(call((core) => core.entryShareSnapshot(toCoreJson(value)))) as EntryShareSnapshot
}

export function entryShareAad(scope: EntryShareScope): Uint8Array {
  return call((core) => core.entryShareAad(toCoreJson(scope)))
}

export async function prepareEntryShare(
  scope: EntryShareScope,
  snapshot: EntryShareSnapshot,
): Promise<PreparedEntryShare> {
  const prepared = call((core) => core.entrySharePrepare(toCoreJson(scope), toCoreJson(snapshot)))
  try {
    return {
      key: prepared.slice(0, 32),
      accessToken: prepared.slice(32, 64),
      nonce: toBase64(prepared.subarray(64, 88)),
      ciphertext: toBase64(prepared.subarray(88)),
    }
  } finally {
    prepared.fill(0)
  }
}

export async function openEntryShare(
  packet: EntryShareCiphertext,
  authority: EntryShareScope,
  requestedShareId: string,
  key: Uint8Array,
): Promise<EntryShareSnapshot> {
  if (!(key instanceof Uint8Array)) throw new Error('Invalid Entry sharing snapshot')
  return JSON.parse(call((core) => core.entryShareOpen(
    toCoreJson(packet), toCoreJson(authority), toCoreJson(requestedShareId), key,
  ))) as EntryShareSnapshot
}
