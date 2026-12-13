import { describe, expect, it } from 'vitest'
import fixture from '../vectors/protocol/agent-structure-signatures/v1/fixture.json'
import { encryptedReasonTranscript, verifyEncryptedReasonSignature, type AgentSigningIdentity } from './reason-protocol'
import { fingerprint32ByteKey, SIGNING_KEY_KIND } from './signing-key-fingerprint'
import { fromBase64Url, toBase64, toBase64Url } from './encoding'

// palladin-protocol contracts/agent-structure-signatures/v1, vendored byte-for-byte.
const hex = (value: string) => Uint8Array.from(value.match(/../g) ?? [], (byte) => Number.parseInt(byte, 16))
const toHex = (bytes: Uint8Array) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('')
const parts = fixture.reasonParts
const descriptor = hex(parts.descriptorAadHex)
const ed25519PublicKey = fromBase64Url(fixture.keys.ed25519.publicKey, 32)
const ed25519 = {
  publicKey: toBase64(ed25519PublicKey),
  keyVersion: 1,
  keyFingerprint: toBase64Url(fingerprint32ByteKey(ed25519PublicKey, SIGNING_KEY_KIND.agentSigning)),
}
const agents: Record<string, AgentSigningIdentity> = {
  hybrid: { ...ed25519, current: fixture.keys.hybrid },
  ed25519: { ...ed25519, current: fixture.keys.ed25519 },
}

interface ReasonVector {
  name: string
  kind: string
  currentKey: string
  reason: { agentSignature: string, signatureSuiteId?: string, agentSigningKeyVersion?: number }
  parts?: typeof parts
  transcriptHex?: string
}

const verify = (vector: ReasonVector, agent = agents[vector.currentKey]) => {
  const reasonParts = vector.parts ?? parts
  const { signatureSuiteId, agentSigningKeyVersion } = vector.reason
  return verifyEncryptedReasonSignature(
    descriptor, reasonParts.encodedSuitePayload, reasonParts.wrapperSuiteId, reasonParts.encodedSealedKeyPackage,
    vector.reason.agentSignature, agent,
    // The signing metadata as the envelope carries it, so a pair with only one field is refused.
    signatureSuiteId === undefined && agentSigningKeyVersion === undefined
      ? undefined
      : { signatureSuiteId, agentSigningKeyVersion } as never,
  )
}

const reasons = (list: unknown[]) => (list as ReasonVector[]).filter((vector) => vector.kind === 'reason')

describe('encrypted reason signatures (agent-structure-signatures v1)', () => {
  it('reproduces the hybrid transcript', () => {
    const vector = reasons(fixture.vectors).find((item) => item.name === 'reason-hybrid')!
    const transcript = encryptedReasonTranscript(descriptor, fromBase64Url(parts.encodedSuitePayload, 1024),
      parts.wrapperSuiteId, fromBase64Url(parts.encodedSealedKeyPackage, 1168),
      { signatureSuiteId: vector.reason.signatureSuiteId!, agentSigningKeyVersion: vector.reason.agentSigningKeyVersion! })
    expect(toHex(transcript)).toBe(vector.transcriptHex)
  })

  it.each(reasons(fixture.vectors))('accepts $name with the Agent current key', async (vector) => {
    await expect(verify(vector)).resolves.toBeUndefined()
  })

  it.each(reasons(fixture.negative))('rejects $name', async (vector) => {
    await expect(verify(vector)).rejects.toThrow()
  })

  it('shows a frozen reason accepted before the rotation only when display opts in', async () => {
    const frozen = reasons(fixture.vectors).find((item) => item.name === 'reason-ed25519-before-rotation')!
    await expect(verify(frozen, agents.hybrid)).rejects.toThrow('frozen Ed25519 format')
    await expect(verify(frozen, { ...agents.hybrid, acceptFrozenAfterRotation: true })).resolves.toBeUndefined()
  })

  it('never verifies a hybrid reason with the Ed25519 key or without the current key', async () => {
    const hybrid = reasons(fixture.vectors).find((item) => item.name === 'reason-hybrid')!
    await expect(verify(hybrid, ed25519)).rejects.toThrow()
    await expect(verify(hybrid, agents.ed25519)).rejects.toThrow()
  })
})
