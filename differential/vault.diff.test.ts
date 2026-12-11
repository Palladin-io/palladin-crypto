/**
 * Removal gate, step 5: Vault projection (Member VK wrapper, Vault metadata) and MemberIndex.
 */
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import * as current from '../src/index'
import * as reference from './reference/src/index'
import { RUNS, exact, outcomeAsync, settings } from './harness'
import * as legacy from '../src/testing/legacy/compat'
import { importKey } from '../src/testing/legacy/bytes'

const organizationId = '11111111-1111-4111-8111-111111111111'
const vaultId = '22222222-2222-4222-8222-222222222222'
const memberId = '33333333-3333-4333-8333-333333333333'

async function projection(vaultKey: Uint8Array, name: string) {
  const member = await reference.generateRecipientKeyPair()
  const fingerprint = reference.toBase64Url(reference.computeRecipientFingerprint(member.keySuiteId, 5, member.publicKey))
  const wrapper = {
    protocolVersion: 2, wrapperSuiteId: member.keySuiteId, purpose: 1,
    scope: { organizationId, vaultId, memberId }, resourceRevision: '3', wrappedKeyVersion: 3, memberKeyGeneration: 2,
    recipientKeyKind: 5, recipientKeyVersion: 1, recipientFingerprint: fingerprint,
  }
  const recipient = { keySuiteId: member.keySuiteId, keyKind: 5, keyVersion: 1, publicKey: member.publicKey, privateKey: member.privateKey }
  const encodedSealedKeyPackage = await reference.sealKey(wrapper, vaultKey, recipient)
  const metadataDescriptor = {
    protocolVersion: 2, cryptoSuiteId: 'palladin-vault-xchacha-v1', purpose: 1, scope: { organizationId, vaultId },
    resourceRevision: '4', keyVersion: 3, memberKeyGeneration: 2, binding: {},
  }
  const metadata = await reference.sealMemberVaultMetadata(
    { id: vaultId, organizationId, memberKeyGeneration: 2 }, { descriptor: { ...metadataDescriptor, resourceRevision: '3' }, encodedSuitePayload: '' } as never,
    { schema: 'palladin.member-vault-metadata.v1', name, description: null, icon: null, color: null, grantMode: 'full' }, vaultKey,
  )
  const vault = {
    id: vaultId, organizationId, metadataRevision: '4', memberKeyGeneration: 2, currentKeyEpoch: { vaultKeyVersion: 3 },
    memberVaultMetadata: metadata, memberVaultKey: { wrappedVaultKey: { descriptor: wrapper, encodedSealedKeyPackage } },
  }
  return { vault, recipient }
}

describe('Vault projection', () => {
  it('opens identically and rejects the same outer mismatches', async () => {
    await fc.assert(fc.asyncProperty(exact(32), fc.string({ minLength: 1, maxLength: 20 }),
      fc.constantFrom('none', 'metadataRevision', 'memberKeyGeneration', 'vaultKeyVersion', 'memberId', 'organizationId'),
      async (vaultKey, name, mutation) => {
        const { vault, recipient } = await projection(vaultKey, name)
        let target: Record<string, any> = vault
        let member = memberId
        if (mutation === 'metadataRevision') target = { ...vault, metadataRevision: '5' }
        if (mutation === 'memberKeyGeneration') target = { ...vault, memberKeyGeneration: 9 }
        if (mutation === 'vaultKeyVersion') target = { ...vault, currentKeyEpoch: { vaultKeyVersion: 4 } }
        if (mutation === 'organizationId') target = { ...vault, organizationId: '44444444-4444-4444-8444-444444444444' }
        if (mutation === 'memberId') member = '55555555-5555-4555-8555-555555555555'
        const left = await outcomeAsync(() => legacy.openVaultProjection(target as never, recipient, member))
        const right = await outcomeAsync(() => reference.openVaultProjection(target as never, recipient, member))
        expect(left).toEqual(right)
        expect(await outcomeAsync(() => current.openMemberVaultMetadata(target as never, importKey('vault-key', vaultKey))))
          .toEqual(await outcomeAsync(() => reference.openMemberVaultMetadata(target as never, vaultKey)))
      }), settings(Math.min(RUNS, 1_000)))
  })
})
