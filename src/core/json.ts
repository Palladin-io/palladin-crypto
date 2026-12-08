/**
 * Serializes caller values for the Rust core without losing what JSON cannot
 * express: `bigint`, `Uint8Array`, a present-but-`undefined` property and the
 * non-finite numbers (see rust/crates/palladin-crypto/src/js_value.rs).
 */
function base64(bytes: Uint8Array): string {
  let binary = ''
  for (let index = 0; index < bytes.length; index += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(index, index + 0x8000))
  }
  return btoa(binary)
}

export function toCoreJson(value: unknown): string {
  const encoded = JSON.stringify(value, function replacer(this: Record<string, unknown>, key: string, item: unknown) {
    const raw = key === '' ? value : this[key]
    if (typeof raw === 'bigint') return { __palladinBigInt: raw.toString() }
    if (raw instanceof Uint8Array) return { __palladinBytes: base64(raw) }
    if (raw === undefined && key !== '') return { __palladinUndefined: true }
    if (typeof raw === 'number' && !Number.isFinite(raw)) return { __palladinNumber: String(raw) }
    return item
  })
  return encoded ?? 'null'
}
