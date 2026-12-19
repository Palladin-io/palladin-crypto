import type { EntryShareField, EntryShareSnapshot } from './entry-share'
import type { MemberSecretV1, PasskeyContentV1 } from './current-vault-plaintext'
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

/**
 * The passkey of a `passkey` share, for the recipient's own copy: every field except notes and
 * custom fields, which travel as for other types. The MemberSecret encoder checks the key.
 */
export function passkeyFromEntryShare(snapshot: EntryShareSnapshot): Omit<PasskeyContentV1, 'notes' | 'customFields'> {
  return JSON.parse(call((core) => core.passkeyFromEntryShare(toCoreJson(snapshot)))) as Omit<PasskeyContentV1, 'notes' | 'customFields'>
}
