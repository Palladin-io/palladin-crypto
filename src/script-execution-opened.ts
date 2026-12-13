import type {
  OpenedScriptExecutionPackageV1, ScriptExecutionManifestV1, ScriptExecutionPackageBindingV1,
} from './script-execution'

/** The core's opened-package buffer: u32 big-endian header length, the JSON header, then the
 * grant payloads in `entries` order. The buffer is wiped. */
export function decodeOpenedScriptPackage(output: Uint8Array): OpenedScriptExecutionPackageV1 {
  try {
    const headerLength = new DataView(output.buffer, output.byteOffset, 4).getUint32(0)
    const header = JSON.parse(new TextDecoder().decode(output.subarray(4, 4 + headerLength))) as {
      binding: ScriptExecutionPackageBindingV1
      manifest: ScriptExecutionManifestV1
      entries: { entryId: string, entryRevision: string, length: number }[]
    }
    let offset = 4 + headerLength
    const entries = header.entries.map((entry) => {
      const encodedGrantPayload = output.slice(offset, offset + entry.length)
      offset += entry.length
      return { entryId: entry.entryId, entryRevision: entry.entryRevision, encodedGrantPayload }
    })
    return { binding: header.binding, manifest: header.manifest, entries }
  } finally {
    output.fill(0)
  }
}
