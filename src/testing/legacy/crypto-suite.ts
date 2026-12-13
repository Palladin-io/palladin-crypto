/** The Vault XChaCha suite over raw keys: test fixtures only. */
import type { CanonicalEnvelopeAad, CryptoSuiteId, EncodedSuitePayload } from '../../envelope'
import { MAX_ENCODED_SUITE_PAYLOAD_BYTES, VAULT_XCHACHA20_POLY1305_V1 } from '../../crypto-suite'
import { wipe } from '../../sodium'
import { testVectorsCall as call } from '../test-core'

const XCHACHA_KEY_BYTES = 32
const XCHACHA_NONCE_BYTES = 24
const XCHACHA_TAG_BYTES = 16

export interface SealSuitePayloadParams {
  plaintext: Uint8Array
  key: Uint8Array
  aad: CanonicalEnvelopeAad
}

export interface OpenSuitePayloadParams {
  payload: EncodedSuitePayload
  key: Uint8Array
  aad: CanonicalEnvelopeAad
}

/** Client-side suite: owns its payload layout and authenticated encryption. */
export interface ClientEnvelopeSuite {
  readonly id: CryptoSuiteId
  seal(params: SealSuitePayloadParams): Promise<EncodedSuitePayload>
  open(params: OpenSuitePayloadParams): Promise<Uint8Array>
  validateEncodedPayload(payload: Uint8Array): EncodedSuitePayload
}

function assertKeyLength(key: Uint8Array): void {
  if (key.length !== XCHACHA_KEY_BYTES) {
    throw new RangeError(`XChaCha20-Poly1305 key must be ${XCHACHA_KEY_BYTES} bytes`)
  }
}

function validateXChaChaPayload(payload: Uint8Array): EncodedSuitePayload {
  const minimum = XCHACHA_NONCE_BYTES + XCHACHA_TAG_BYTES
  if (payload.length < minimum || payload.length > MAX_ENCODED_SUITE_PAYLOAD_BYTES) {
    throw new RangeError(`Encoded suite payload must be between ${minimum} and ${MAX_ENCODED_SUITE_PAYLOAD_BYTES} bytes`)
  }
  return new Uint8Array(payload) as EncodedSuitePayload
}

const xChaCha20Poly1305V1: ClientEnvelopeSuite = {
  id: VAULT_XCHACHA20_POLY1305_V1,
  validateEncodedPayload: validateXChaChaPayload,
  async seal({ plaintext, key, aad }) {
    assertKeyLength(key)
    return validateXChaChaPayload(call((core) => core.vaultXChaChaSeal(plaintext, key, aad)))
  },
  async open({ payload, key, aad }) {
    assertKeyLength(key)
    const encoded = validateXChaChaPayload(payload)
    try {
      return call((core) => core.vaultXChaChaOpen(encoded, key, aad))
    } finally {
      wipe(encoded)
    }
  },
}

const SUITES: ReadonlyMap<CryptoSuiteId, ClientEnvelopeSuite> = new Map([
  [xChaCha20Poly1305V1.id, xChaCha20Poly1305V1],
])

/** Resolve only compiled-in suites. Unknown or downgraded identifiers fail closed. */
export function requireCryptoSuite(id: string): ClientEnvelopeSuite {
  const suite = SUITES.get(id as CryptoSuiteId)
  if (!suite) throw new Error(`Unsupported crypto suite: ${id}`)
  return suite
}
