/** Algorithm-specific half of a signature suite. Only `../signature-suite.ts` selects one. */
export interface SignatureSuiteImplementation {
  readonly publicKeyBytes: number
  readonly privateKeyBytes: number
  readonly signatureBytes: number
  fingerprint(publicKey: Uint8Array, keyKind: number, protocolVersion: number): Uint8Array
  publicKeyFromPrivateKey(privateKey: Uint8Array): Promise<Uint8Array>
  sign(privateKey: Uint8Array, context: Uint8Array, message: Uint8Array): Promise<Uint8Array>
  verify(publicKey: Uint8Array, context: Uint8Array, message: Uint8Array, signature: Uint8Array): Promise<boolean>
}
