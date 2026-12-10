import { describe, expect, it } from 'vitest'
import * as publicApi from './index'

describe('public Protocol 2 API', () => {
  it('exposes only the frozen PLDNENV2 / PLDNKDF2 implementation', () => {
    expect(publicApi).toHaveProperty('encodeCanonicalEnvelopeAad')
    expect(publicApi).toHaveProperty('encodeCanonicalKdfContext')
    expect(publicApi).toHaveProperty('deriveVaultSubkey')
    expect(publicApi).toHaveProperty('buildScriptExecutionManifest')
    expect(publicApi).toHaveProperty('assertScriptExecutionPackage')
    expect(publicApi).toHaveProperty('sealScriptExecutionPackage')
    expect(publicApi).toHaveProperty('openScriptExecutionPackage')

  })

  it('exposes the Vault protocol 2 helpers the web panel needs and no libsodium or zod surface', () => {
    for (const name of ['encodeVaultAad', 'assertEnvelopeBindings', 'deriveVaultProjectionKey', 'decodeBase64Url',
      'canonicalizeVaultJson', 'signVaultObject', 'verifyVaultSignature', 'constantTimeEqual',
      'isSignInMethodValue', 'parseSignInMethodValue', 'isSignInMethodId', 'parseScriptExecutionMetadata']) {
      expect(publicApi).toHaveProperty(name)
    }
    for (const name of ['loadSodium', 'signInMethodValueSchema', 'signInMethodIdSchema', 'signInMethodsDiscoverySchema',
      'scriptExecutionMetadataSchema', 'scriptParameterDefinitionSchema']) {
      expect(publicApi).not.toHaveProperty(name)
    }
  })

  it('exposes the handle APIs consumers migrate to in 0.19', () => {
    for (const name of ['openQrSignInMaterialHandle', 'openVaultProjectionHandle', 'openMemberVaultKeyHandle',
      'openVaultDerivedKey', 'openVaultSigningKey', 'sealVaultDerivedKey', 'openEntryKey', 'sealEntryKey',
      'generateAgentMessageKeyPair', 'generateVaultSigningKey', 'parseScriptReferencePayload', 'openAccountPrivateKeyHandle']) {
      expect(publicApi).toHaveProperty(name)
    }
    for (const name of ['sealGeneratorHistory', 'openGeneratorHistory', 'generateAccountKeyPairHandle']) {
      expect(publicApi).not.toHaveProperty(name)
    }
  })

  it('exposes the key wrapper only through algorithm-neutral names', () => {
    for (const name of ['sealKey', 'openKey', 'computeRecipientFingerprint', 'generateRecipientKeyPair', 'KEY_WRAPPER_PURPOSE',
      'toWireKeyWrapperDescriptor', 'fromWireKeyWrapperDescriptor']) {
      expect(publicApi).toHaveProperty(name)
    }
    for (const name of ['sealKeyToX25519Recipient', 'openKeyFromX25519Recipient', 'encodeX25519WrapperContext', 'VAULT_KEY_KIND', 'WRAPPER_PURPOSE',
      'sealVaultKey', 'produceGrantEntryEnvelope', 'generateKeyPair']) {
      expect(publicApi).not.toHaveProperty(name)
    }
  })

  it('exposes signatures only through the suite registry API', () => {
    for (const name of ['signWithSuite', 'verifyWithSuite', 'signingKeyFingerprint', 'generateSigningKeyPair', 'SIGNATURE_SUITE']) {
      expect(publicApi).toHaveProperty(name)
    }
    for (const name of ['compositeSign', 'compositeVerify', 'ml_dsa65']) {
      expect(publicApi).not.toHaveProperty(name)
    }
  })
})
