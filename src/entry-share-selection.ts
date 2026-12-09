import type { EntryShareField, EntryShareSnapshot } from './entry-share'
import type { MemberSecretV1 } from './current-vault-plaintext'
import { toCoreJson } from './core/json'
import { call } from './core/wasm'

/** The fields an Entry share carries and the custom fields it cannot carry (selection runs in the core). */
export function entryShareFields(source: MemberSecretV1): {
  fields: EntryShareField[]
  unsupported: { id: string; label: string }[]
} {
  return JSON.parse(call((core) => core.entryShareFields(toCoreJson(source))))
}

export function createEntryShareSnapshot(source: MemberSecretV1): EntryShareSnapshot {
  return JSON.parse(call((core) => core.createEntryShareSnapshot(toCoreJson(source)))) as EntryShareSnapshot
}
