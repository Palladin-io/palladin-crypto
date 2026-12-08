import { toCoreJson } from './core/json'
import { call } from './core/wasm'
import { decodeBase64Url, encodeBase64Url } from './vault-v2-bytes'

export type CanonicalJson = null | boolean | number | string | CanonicalJson[] | { [key: string]: CanonicalJson }

export function canonicalizeVaultJson(value: CanonicalJson): string {
  return call((core) => core.canonicalVaultJson(toCoreJson(value, { exact: true })))
}

export function vaultSignatureInput(domainPrefix: string, unsignedObject: CanonicalJson): Uint8Array {
  return call((core) => core.vaultSignatureInput(toCoreJson(domainPrefix), toCoreJson(unsignedObject, { exact: true })))
}

export async function verifyVaultSignature(domainPrefix: string, unsignedObject: CanonicalJson, signature: string, publicKey: Uint8Array): Promise<boolean> {
  if (publicKey.length !== 32) throw new Error('Ed25519 public key must be 32 bytes')
  const signatureBytes = decodeBase64Url(signature)
  if (signatureBytes.length !== 64) throw new Error('Ed25519 signature must be 64 bytes')
  const input = vaultSignatureInput(domainPrefix, unsignedObject)
  return call((core) => core.ed25519Verify(publicKey, input, signatureBytes))
}

export async function signVaultObject(domainPrefix: string, unsignedObject: CanonicalJson, privateKey: Uint8Array): Promise<string> {
  if (privateKey.length !== 64) throw new Error('Ed25519 private key must be 64 bytes')
  const input = vaultSignatureInput(domainPrefix, unsignedObject)
  return encodeBase64Url(call((core) => core.ed25519Sign(privateKey, input)))
}
