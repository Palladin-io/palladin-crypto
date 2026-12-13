import { call } from './core/wasm'
import { toCoreJson } from './core/json'
import type {
  CanonicalEnvelopeAad,
  EnvelopeAadExtension,
  EnvelopeDescriptor,
  GrantAadExtension,
  KdfContextDescriptor,
} from './envelope'

/** Canonical `PLDNENV2` AAD of an envelope descriptor and its purpose extension. */
export function encodeCanonicalEnvelopeAad(
  descriptor: EnvelopeDescriptor,
  extension?: EnvelopeAadExtension,
): CanonicalEnvelopeAad {
  return call((core) => core.encodeEnvelopeAad(
    toCoreJson(descriptor), extension === undefined ? undefined : toCoreJson(extension),
  )) as CanonicalEnvelopeAad
}

// The deployed canonical API binds DeliveryPolicy; the published generic v2 encoder remains byte-stable.
export function encodeDeliveryBoundGrantAad(
  descriptor: EnvelopeDescriptor,
  extension: GrantAadExtension & { deliveryPolicy: 0 | 1 | 2 },
): CanonicalEnvelopeAad {
  return call((core) => core.encodeDeliveryBoundGrantAad(toCoreJson(descriptor), toCoreJson(extension))) as CanonicalEnvelopeAad
}

export function encodeCanonicalKdfContext(context: KdfContextDescriptor): Uint8Array {
  return call((core) => core.encodeKdfContext(toCoreJson(context)))
}

export async function computeFieldSetCommitment(fieldIds: readonly string[]): Promise<Uint8Array> {
  return call((core) => core.computeFieldSetCommitment(toCoreJson(fieldIds)))
}
