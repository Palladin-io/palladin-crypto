import { openScriptExecutionPackageAsAgent } from './test-vectors'
import { describe, expect, it } from 'vitest'
import { KEY_WRAPPER_SUITE } from './key-wrapper/registry'
import { assertScriptExecutionPackage, buildScriptExecutionManifest, buildCanonicalScriptExecutionManifest, buildScriptExecutionPackageBinding, effectiveReturnResultToAgent, encodeScriptExecutionManifest, encodeScriptExecutionParameters, parseScriptExecutionManifest, refreshScriptExecutionPackage, refreshCanonicalScriptExecutionPackage, refreshScriptExecutionPackageBinding, sealScriptExecutionPackage, sealCanonicalScriptExecutionPackage, scriptExecutionDiscovery, validateScriptExecutionParameters, type ScriptExecutionAuthorizationV1, type ScriptExecutionPackageScopeV1 } from './script-execution'
import { encodeMemberSecret, parseGrantPayload, type MemberSecretV1 } from './current-vault-plaintext'
import { loadSodium } from './testing/libsodium'
import * as currentPlaintext from './current-vault-plaintext'
import { wipe } from './sodium'
import { fromBase64Url, toBase64Url } from './encoding'
import { SIGNATURE_SUITE } from './signature-suite/registry'
import { signingKeyFingerprint } from './signature-suite/signature-suite'
import { generateRecipientKeyPair, generateSigningKeyPair } from './testing/legacy/bytes'
import { importKey } from './testing/legacy/bytes'
import { openScriptExecutionPackage } from './testing/legacy/script-execution'

const organizationId = '11111111-1111-4111-8111-111111111111'
const agentId = '22222222-2222-4222-8222-222222222222'
const vaultId = '33333333-3333-4333-8333-333333333333'
const scriptEntryId = '44444444-4444-4444-8444-444444444444'
const passwordEntryId = '55555555-5555-4555-8555-555555555551'
const hostEntryId = '55555555-5555-4555-8555-555555555552'
const portEntryId = '55555555-5555-4555-8555-555555555553'
const userEntryId = '55555555-5555-4555-8555-555555555554'

const secret: MemberSecretV1 = {
  schema: 'palladin.member-secret.v1',
  entryType: 'script',
  memberLabel: 'Test SQL users',
  agentLabel: 'List database users',
  discoverable: true,
  description: null,
  icon: null,
  color: null,
  content: {
    source: 'const input = JSON.parse(require("fs").readFileSync(0, "utf8"));\nprocess.stdout.write(JSON.stringify({ limit: input.limit }));',
    interpreter: 'node',
    refs: [
      { env: 'DB_PASSWORD', vaultId, entryId: passwordEntryId, fieldId: 'credential.password' },
      { env: 'DB_HOST', vaultId, entryId: hostEntryId, fieldId: 'credential.url' },
      { env: 'DB_PORT', vaultId, entryId: portEntryId, fieldId: 'key.value' },
      { env: 'DB_USER', vaultId, entryId: userEntryId, fieldId: 'credential.username' },
    ],
    execution: {
      contractVersion: 1,
      description: 'Pobiera użytkowników z bazy',
      parameters: [
        { name: 'limit', description: 'Maksymalna liczba użytkowników', type: 'integer', required: true, minimum: 1, maximum: 100 },
        { name: 'activeOnly', description: 'Tylko aktywni użytkownicy', type: 'boolean', required: true },
        { name: 'role', description: 'Filtr roli', type: 'string', required: false, enum: ['admin', 'member', 'viewer'] },
      ],
      returnResultToAgent: true,
    },
    notes: null,
    customFields: [],
  },
  agentFieldAccess: {
    memberLabel: 'never', agentLabel: 'discovery', description: 'never', icon: 'never', color: 'never', entryType: 'discovery',
    'script.source': 'onGrantRuntime', 'script.interpreter': 'discovery', 'script.refs': 'onGrantRuntime', notes: 'never',
  },
}

const referenceRevisions = {
  [passwordEntryId]: '6',
  [hostEntryId]: '3',
  [portEntryId]: '1',
  [userEntryId]: '4',
}

function manifest() {
  return buildScriptExecutionManifest({
    organizationId,
    agentId,
    agentAccessEpoch: 3,
    vaultId,
    scriptEntryId,
    scriptRevision: '7',
    memberSecret: secret,
    referenceRevisions,
  })
}

const directAuthorization: ScriptExecutionAuthorizationV1 = {
  source: 'scriptExecution',
  grantId: '66666666-6666-4666-8666-666666666666',
}

const credentialReference: MemberSecretV1 = {
  schema: 'palladin.member-secret.v1',
  entryType: 'credential',
  memberLabel: 'SQL fixture credential',
  agentLabel: 'SQL connection',
  discoverable: true,
  description: null,
  icon: null,
  color: null,
  content: {
    username: 'fixture_user',
    password: 'fixture_password_never_production',
    url: 'db.fixture.invalid',
    urlDomain: 'fixture.invalid',
    totp: null,
    notes: null,
    customFields: [],
  },
  agentFieldAccess: {
    memberLabel: 'never', agentLabel: 'discovery', description: 'never', icon: 'never', color: 'never',
    entryType: 'discovery', 'credential.username': 'onGrantValue', 'credential.password': 'onGrantValue',
    'credential.url': 'onGrantValue', 'credential.urlDomain': 'discovery', 'credential.totp': 'never', notes: 'never',
  },
}

const keyReference: MemberSecretV1 = {
  schema: 'palladin.member-secret.v1',
  entryType: 'key',
  memberLabel: 'SQL fixture port',
  agentLabel: 'SQL port',
  discoverable: true,
  description: null,
  icon: null,
  color: null,
  content: { value: '5432', notes: null, customFields: [] },
  agentFieldAccess: {
    memberLabel: 'never', agentLabel: 'discovery', description: 'never', icon: 'never', color: 'never',
    entryType: 'discovery', 'key.value': 'onGrantValue', notes: 'never',
  },
}

function packageEntries() {
  return [
    { entryId: hostEntryId, entryRevision: '3', encodedMemberSecret: encodeMemberSecret(credentialReference) },
    { entryId: passwordEntryId, entryRevision: '6', encodedMemberSecret: encodeMemberSecret(credentialReference) },
    { entryId: portEntryId, entryRevision: '1', encodedMemberSecret: encodeMemberSecret(keyReference) },
    { entryId: userEntryId, entryRevision: '4', encodedMemberSecret: encodeMemberSecret(credentialReference) },
  ]
}

function expectedContext(
  vaultSigningPublicKey: Uint8Array,
  packageValue: { grantId: string; packageRevision: string; vaultSigningKeyVersion: number; vaultSigningKeyFingerprint: string },
  scriptRevision = '7',
) {
  return {
    organizationId,
    vaultId,
    grantId: packageValue.grantId,
    agentId,
    agentAccessEpoch: 3,
    scriptEntryId,
    scriptRevision,
    packageRevision: packageValue.packageRevision,
    recipientAgentKeyVersion: 2,
    vaultSigningKeyVersion: packageValue.vaultSigningKeyVersion,
    vaultSigningKeyFingerprint: packageValue.vaultSigningKeyFingerprint,
    vaultSigningPublicKey,
  }
}

describe('Script execution package', () => {
  it('current manifest preserves the web legacy-description fallback without changing the old API', () => {
    const legacy = structuredClone(secret)
    if (legacy.entryType !== 'script') throw new Error('fixture')
    delete legacy.content.execution
    legacy.description = 'Legacy Script description'
    const input = { organizationId, agentId, agentAccessEpoch: 3, vaultId, scriptEntryId,
      scriptRevision: '7', memberSecret: legacy, referenceRevisions }
    expect(() => buildScriptExecutionManifest(input)).toThrow('metadata is missing')
    expect(buildCanonicalScriptExecutionManifest(input)).toMatchObject({
      description: 'Legacy Script description', parameters: [], returnResultToAgent: false,
    })
  })
  it('current Script MemberSecrets accept the registered Key URL reference', () => {
    const withUrl = { ...secret, content: { ...secret.content,
      refs: [{ env: 'KEY_URL', vaultId, entryId: portEntryId, fieldId: 'key.url' }] } }
    expect(currentPlaintext.parseMemberSecret(currentPlaintext.encodeMemberSecret(withUrl))).toEqual(withUrl)
  })
  it.each(['initial', 'refresh'])('current %s packages carry exact Discovery, Key URL and derived TOTP references', async (mode) => {
    const sodium = await loadSodium()
    const recipient = await generateRecipientKeyPair()
    const signer = sodium.crypto_sign_keypair()
    const credential = { ...credentialReference, agentFieldAccess: { ...credentialReference.agentFieldAccess,
      'credential.username': 'discovery' as const, 'credential.totp': 'onGrantDerived' as const },
      content: { ...credentialReference.content,
        totp: { secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', algorithm: 'SHA1' as const, // RFC 6238 public vector; gitleaks:allow
          digits: 8 as const, period: 30, issuer: null, account: null } } }
    const key = { ...keyReference, content: { ...keyReference.content, url: 'https://key.example.test' },
      agentFieldAccess: { ...keyReference.agentFieldAccess, 'key.url': 'onGrantValue' as const } }
    const entries = packageEntries().map((entry) => ({ ...entry, encodedMemberSecret: currentPlaintext.encodeMemberSecret(
      entry.entryId === portEntryId ? key : credential,
    ) }))
    const value = { ...manifest(), references: [...manifest().references,
      { env: 'DB_URL', vaultId, entryId: portEntryId, entryRevision: referenceRevisions[portEntryId], fieldId: 'key.url' },
      { env: 'DB_OTP', vaultId, entryId: passwordEntryId, entryRevision: '6', fieldId: 'credential.totp' }] }
    let opened: Awaited<ReturnType<typeof openScriptExecutionPackage>> | undefined
    try {
      const input = { manifest: value, grantId: directAuthorization.grantId, packageRevision: '1',
        recipientAgentKeyVersion: 2, recipientAgentKey: recipient,
        vaultSigningKeyVersion: 5, vaultSigningPrivateKey: importKey('signing-private-key', signer.privateKey), entries }
      await expect(sealScriptExecutionPackage(input)).rejects.toThrow()
      let sealed = await sealCanonicalScriptExecutionPackage(input)
      if (mode === 'refresh') {
        const next = { ...value, scriptRevision: '8' }
        await expect(refreshScriptExecutionPackage(sealed, next, entries, recipient, importKey('signing-private-key', signer.privateKey))).rejects.toThrow()
        sealed = await refreshCanonicalScriptExecutionPackage(sealed, next, entries, recipient, importKey('signing-private-key', signer.privateKey))
        expect(sealed.packageRevision).toBe('2')
        expect(sealed.grantId).toBe(input.grantId)
      }
      opened = await openScriptExecutionPackage(sealed, recipient, expectedContext(signer.publicKey, sealed, sealed.scriptRevision))
      // The agent simulation of the test package opens the same package to the same result.
      expect(openScriptExecutionPackageAsAgent(sealed, recipient, expectedContext(signer.publicKey, sealed, sealed.scriptRevision))).toEqual(opened)
      // A discovery field is runtime-only in a Script reference (script-execution v1 modeBinding),
      // which the closed per-field GrantPayload v1 parser does not admit.
      const user = JSON.parse(new TextDecoder().decode(opened.entries.find((entry) => entry.entryId === userEntryId)!.encodedGrantPayload))
      expect(user.fields).toEqual([{ id: 'credential.username', kind: 'text', mode: 'runtime', value: credential.content.username }])
      const password = parseGrantPayload(opened.entries.find((entry) => entry.entryId === passwordEntryId)!.encodedGrantPayload)
      expect(password.fields.map((field) => field.id)).toEqual(['credential.password', 'credential.totp'])
      expect(password.fields[1].value).toMatchObject({ code: expect.stringMatching(/^\d{8}$/), expiresIn: expect.any(Number) })
      expect(JSON.stringify(password)).not.toContain(credential.content.totp.secret)
      const port = parseGrantPayload(opened.entries.find((entry) => entry.entryId === portEntryId)!.encodedGrantPayload)
      expect(port.fields).toEqual([
        { id: 'key.url', kind: 'url', mode: 'value', value: key.content.url },
        { id: 'key.value', kind: 'concealed', mode: 'value', value: '5432' },
      ])
    } finally {
      wipe(recipient.privateKey); wipe(signer.privateKey)
      for (const entry of entries) wipe(entry.encodedMemberSecret)
      for (const entry of opened?.entries ?? []) wipe(entry.encodedGrantPayload)
    }
  })
  it('a hybrid Vault signing key seals the successor format and the pinned publication selects the suite', async () => {
    const recipient = await generateRecipientKeyPair()
    const signer = await generateSigningKeyPair(SIGNATURE_SUITE.ed25519MlDsa65)
    const publication = { signatureSuiteId: signer.signatureSuiteId, keyKind: 3, keyVersion: 6, publicKey: toBase64Url(signer.publicKey) }
    const entries = packageEntries()
    let opened: Awaited<ReturnType<typeof openScriptExecutionPackage>> | undefined
    try {
      const sealed = await sealCanonicalScriptExecutionPackage({ manifest: manifest(), grantId: directAuthorization.grantId,
        packageRevision: '1', recipientAgentKeyVersion: 2, recipientAgentKey: recipient,
        vaultSigningKeyVersion: 6, vaultSigningPrivateKey: importKey('signing-private-key', signer.privateKey), vaultSigningPublication: publication, entries })
      expect(sealed.signatureSuiteId).toBe(SIGNATURE_SUITE.ed25519MlDsa65)
      expect(sealed.vaultSigningKeyFingerprint).toBe(toBase64Url(signingKeyFingerprint(publication)))
      expect(fromBase64Url(sealed.producerSignature, 4096)).toHaveLength(3373)
      const context = { ...expectedContext(new Uint8Array(), sealed), vaultSigningPublicKey: undefined, vaultSigningPublication: publication }
      opened = await openScriptExecutionPackage(sealed, recipient, context)
      expect(opened.manifest.scriptEntryId).toBe(scriptEntryId)
      const { signatureSuiteId: _suite, ...downgraded } = sealed
      await expect(openScriptExecutionPackage(downgraded, recipient, context)).rejects.toThrow('legacy-format-rejected')
      // The suite is part of the transport AAD: a package re-labelled for another key cannot be opened.
      await expect(openScriptExecutionPackage(sealed, recipient, { ...context, vaultSigningPublication: { ...publication, keyVersion: 7 } }))
        .rejects.toThrow()
      await expect(sealCanonicalScriptExecutionPackage({ manifest: manifest(), grantId: directAuthorization.grantId,
        packageRevision: '1', recipientAgentKeyVersion: 2, recipientAgentKey: recipient,
        vaultSigningKeyVersion: 7, vaultSigningPrivateKey: importKey('signing-private-key', signer.privateKey), vaultSigningPublication: publication, entries: packageEntries() }))
        .rejects.toThrow('does not match the signing key version')
    } finally {
      wipe(recipient.privateKey); wipe(signer.privateKey)
      for (const entry of opened?.entries ?? []) wipe(entry.encodedGrantPayload)
    }
  })
  it('an Ed25519 package is rejected once the pinned Vault key is hybrid and a hybrid package needs a hybrid pin', async () => {
    const sodium = await loadSodium()
    const recipient = await generateRecipientKeyPair()
    const signer = sodium.crypto_sign_keypair()
    try {
      const sealed = await sealCanonicalScriptExecutionPackage({ manifest: manifest(), grantId: directAuthorization.grantId,
        packageRevision: '1', recipientAgentKeyVersion: 2, recipientAgentKey: recipient,
        vaultSigningKeyVersion: 5, vaultSigningPrivateKey: importKey('signing-private-key', signer.privateKey), entries: packageEntries() })
      expect(sealed).not.toHaveProperty('signatureSuiteId')
      const hybrid = await generateSigningKeyPair(SIGNATURE_SUITE.ed25519MlDsa65)
      const publication = { signatureSuiteId: hybrid.signatureSuiteId, keyKind: 3, keyVersion: 5, publicKey: toBase64Url(hybrid.publicKey) }
      wipe(hybrid.privateKey)
      await expect(openScriptExecutionPackage(sealed, recipient, { ...expectedContext(signer.publicKey, sealed), vaultSigningPublication: publication }))
        .rejects.toThrow('legacy-format-rejected')
      await expect(openScriptExecutionPackage({ ...sealed, signatureSuiteId: SIGNATURE_SUITE.ed25519MlDsa65 }, recipient,
        expectedContext(signer.publicKey, sealed))).rejects.toThrow('does not match the Vault key')
    } finally {
      wipe(recipient.privateKey); wipe(signer.privateKey)
    }
  })
  it('builds one canonical manifest and exposes only discovery metadata to the Agent', () => {
    const value = manifest()
    expect(value.parameters.map((item) => item.name)).toEqual(['activeOnly', 'limit', 'role'])
    expect(value.references.map((item) => item.env)).toEqual(['DB_HOST', 'DB_PASSWORD', 'DB_PORT', 'DB_USER'])
    expect(scriptExecutionDiscovery(value)).toEqual({
      contractVersion: 1,
      description: 'Pobiera użytkowników z bazy',
      parameters: value.parameters,
      returnResultToAgent: true,
    })
    expect(scriptExecutionDiscovery(value)).not.toHaveProperty('scriptSource')
    expect(scriptExecutionDiscovery(value)).not.toHaveProperty('references')
    expect(parseScriptExecutionManifest(encodeScriptExecutionManifest(value))).toEqual(value)
  })

  it('defaults a missing result policy to false without changing existing Scripts', () => {
    expect(effectiveReturnResultToAgent(undefined)).toBe(false)
    expect(effectiveReturnResultToAgent({})).toBe(false)
    const legacy = structuredClone(secret)
    if (legacy.entryType !== 'script' || !legacy.content.execution) throw new Error('fixture')
    delete legacy.content.execution.returnResultToAgent
    const value = buildScriptExecutionManifest({
      organizationId, agentId, agentAccessEpoch: 3, vaultId, scriptEntryId,
      scriptRevision: '7', memberSecret: legacy, referenceRevisions,
    })
    expect(value.returnResultToAgent).toBe(false)
  })

  it('rejects reserved and case-insensitively duplicated reference environment names', () => {
    const reserved = structuredClone(secret)
    if (reserved.entryType !== 'script') throw new Error('fixture')
    reserved.content.refs[0].env = 'NODE_OPTIONS'
    expect(() => buildScriptExecutionManifest({
      organizationId, agentId, agentAccessEpoch: 3, vaultId, scriptEntryId,
      scriptRevision: '7', memberSecret: reserved, referenceRevisions,
    })).toThrow(/reserved or invalid/)

    const duplicated = structuredClone(secret)
    if (duplicated.entryType !== 'script') throw new Error('fixture')
    duplicated.content.refs[1].env = 'db_password'
    expect(() => buildScriptExecutionManifest({
      organizationId, agentId, agentAccessEpoch: 3, vaultId, scriptEntryId,
      scriptRevision: '7', memberSecret: duplicated, referenceRevisions,
    })).toThrow(/must be unique/)
  })

  it('validates and canonically encodes typed parameters before a package request', () => {
    const definitions = manifest().parameters
    expect(validateScriptExecutionParameters(definitions, { limit: 25, activeOnly: true, role: 'member' }))
      .toEqual({ activeOnly: true, limit: 25, role: 'member' })
    expect(new TextDecoder().decode(encodeScriptExecutionParameters(definitions, { limit: 25, activeOnly: true })))
      .toBe('{"activeOnly":true,"limit":25}')
    expect(() => validateScriptExecutionParameters(definitions, { activeOnly: true })).toThrow(/required/)
    expect(() => validateScriptExecutionParameters(definitions, { activeOnly: true, limit: 25, debug: true })).toThrow(/undeclared/)
    expect(() => validateScriptExecutionParameters(definitions, { activeOnly: true, limit: '25' })).toThrow(/type/)
    expect(() => validateScriptExecutionParameters(definitions, { activeOnly: true, limit: 25, role: 'owner' })).toThrow(/enum/)
  })

  it('preserves a declared __proto__ parameter as an own canonical property', () => {
    const definitions = [
      { name: '__proto__', description: 'Literal value', type: 'string' as const, required: true },
    ]
    const input = JSON.parse('{"__proto__":"safe-literal"}') as unknown
    const validated = validateScriptExecutionParameters(definitions, input)
    expect(Object.hasOwn(validated, '__proto__')).toBe(true)
    expect(validated.__proto__).toBe('safe-literal')
    expect(new TextDecoder().decode(encodeScriptExecutionParameters(definitions, input)))
      .toBe('{"__proto__":"safe-literal"}')
  })

  it('binds exactly one authorization and the complete Script plus reference scope set', async () => {
    const value = manifest()
    const binding = await buildScriptExecutionPackageBinding(value, directAuthorization)
    const opened: ScriptExecutionPackageScopeV1[] = binding.scopes.map((scope) => ({ ...scope }))
    await expect(assertScriptExecutionPackage(binding, value, opened)).resolves.toBeUndefined()
    await expect(assertScriptExecutionPackage(binding, value, opened.slice(0, -1))).rejects.toThrow(/incomplete/)
    await expect(assertScriptExecutionPackage(binding, value, [...opened, opened[0]])).rejects.toThrow(/unique/)
    await expect(assertScriptExecutionPackage({ ...binding, agentId: organizationId }, value, opened)).rejects.toThrow(/does not match/)
  })

  it('deduplicates one field referenced through multiple environment names', async () => {
    const repeated = structuredClone(secret)
    if (repeated.entryType !== 'script') throw new Error('fixture')
    repeated.content.refs = [
      { env: 'DB_PASSWORD', vaultId, entryId: passwordEntryId, fieldId: 'credential.password' },
      { env: 'DB_PASSWORD_COPY', vaultId, entryId: passwordEntryId, fieldId: 'credential.password' },
    ]
    const repeatedManifest = buildScriptExecutionManifest({
      organizationId,
      agentId,
      agentAccessEpoch: 3,
      vaultId,
      scriptEntryId,
      scriptRevision: '7',
      memberSecret: repeated,
      referenceRevisions,
    })

    const binding = await buildScriptExecutionPackageBinding(repeatedManifest, directAuthorization)
    expect(binding.scopes).toHaveLength(2)
    expect(binding.scopes.filter((scope) => scope.fieldId === 'credential.password')).toHaveLength(1)
  })

  it('preserves the durable direct grant identity on binding refresh and rejects per-Script FULL material', async () => {
    const current = await buildScriptExecutionPackageBinding(manifest(), directAuthorization)
    const nextManifest = { ...manifest(), scriptRevision: '8', description: 'Pobiera aktywnych użytkowników z bazy' }
    const refreshed = await refreshScriptExecutionPackageBinding(current, nextManifest)
    expect(refreshed.authorization).toEqual(directAuthorization)
    expect(refreshed.scriptRevision).toBe('8')
    expect(refreshed.manifestDigest).not.toBe(current.manifestDigest)

    const full = await buildScriptExecutionPackageBinding(manifest(), { ...directAuthorization, source: 'full' })
    await expect(refreshScriptExecutionPackageBinding(full, nextManifest)).rejects.toThrow(/do not carry/)
  })

  it('seals and opens one opaque direct package and increments only packageRevision on refresh', async () => {
    const sodium = await loadSodium()
    const recipient = await generateRecipientKeyPair()
    const signer = sodium.crypto_sign_keypair()
    const sealed = await sealScriptExecutionPackage({
      manifest: manifest(),
      grantId: directAuthorization.grantId,
      packageRevision: '1',
      recipientAgentKeyVersion: 2,
      recipientAgentKey: recipient,
      vaultSigningKeyVersion: 5,
      vaultSigningPrivateKey: importKey('signing-private-key', signer.privateKey),
      entries: packageEntries(),
    })

    expect(sealed.grantId).toBe(directAuthorization.grantId)
    expect(sealed.packageRevision).toBe('1')
    expect(sealed.scopes).toHaveLength(5)
    expect(JSON.stringify(sealed)).not.toContain('fixture_password_never_production')
    expect(JSON.stringify(sealed)).not.toContain('Pobiera użytkowników')

    const opened = await openScriptExecutionPackage(
      sealed,
      recipient,
      expectedContext(signer.publicKey, sealed),
    )
    expect(opened.manifest).toEqual(manifest())
    expect(opened.entries).toHaveLength(4)
    expect(parseGrantPayload(opened.entries.find((entry) => entry.entryId === passwordEntryId)!.encodedGrantPayload))
      .toEqual({
        schema: 'palladin.grant-payload.v1',
        entryType: 'credential',
        fields: [{ id: 'credential.password', kind: 'concealed', mode: 'value', value: 'fixture_password_never_production' }],
      })
    expect(new TextDecoder().decode(
      opened.entries.find((entry) => entry.entryId === passwordEntryId)!.encodedGrantPayload,
    )).not.toContain('fixture_user')

    const nextManifest = { ...manifest(), scriptRevision: '8', description: 'Pobiera aktywnych użytkowników z bazy' }
    const refreshed = await refreshScriptExecutionPackage(
      sealed,
      nextManifest,
      packageEntries(),
      recipient,
      importKey('signing-private-key', signer.privateKey),
    )
    expect(refreshed.grantId).toBe(sealed.grantId)
    expect(refreshed.packageRevision).toBe('2')
    expect((await openScriptExecutionPackage(
      refreshed,
      recipient,
      expectedContext(signer.publicKey, refreshed, '8'),
    )).manifest).toEqual(nextManifest)
  })

  it('wraps the package DEK with the Agent key suite and signs the suite id', async () => {
    const sodium = await loadSodium()
    const recipient = await generateRecipientKeyPair()
    const signer = sodium.crypto_sign_keypair()
    const input = {
      manifest: manifest(), grantId: directAuthorization.grantId, packageRevision: '1',
      recipientAgentKeyVersion: 1, recipientAgentKey: recipient,
      vaultSigningKeyVersion: 5, vaultSigningPrivateKey: importKey('signing-private-key', signer.privateKey), entries: packageEntries(),
    }
    const legacyAgent = sodium.crypto_box_keypair()
    await expect(sealScriptExecutionPackage({
      ...input, recipientAgentKey: { keySuiteId: KEY_WRAPPER_SUITE.legacy, publicKey: legacyAgent.publicKey },
    })).rejects.toThrow('key-migration-pending')

    const sealed = await sealScriptExecutionPackage(input)
    expect(sealed.wrapperSuiteId).toBe(KEY_WRAPPER_SUITE.active)
    await expect(openScriptExecutionPackage({ ...sealed, wrapperSuiteId: KEY_WRAPPER_SUITE.legacy }, recipient, {
      ...expectedContext(signer.publicKey, sealed), recipientAgentKeyVersion: 1,
    })).rejects.toThrow(/signature is invalid/)
    wipe(recipient.privateKey); wipe(signer.privateKey); wipe(legacyAgent.privateKey)
  })

  it('rejects an incomplete package, a substituted recipient and ciphertext tampering', async () => {
    const sodium = await loadSodium()
    const recipient = await generateRecipientKeyPair()
    const attacker = await generateRecipientKeyPair()
    const signer = sodium.crypto_sign_keypair()
    await expect(sealScriptExecutionPackage({
      manifest: manifest(),
      grantId: directAuthorization.grantId,
      packageRevision: '1',
      recipientAgentKeyVersion: 1,
      recipientAgentKey: recipient,
      vaultSigningKeyVersion: 5,
      vaultSigningPrivateKey: importKey('signing-private-key', signer.privateKey),
      entries: packageEntries().slice(0, -1),
    })).rejects.toThrow(/incomplete/)

    const sealed = await sealScriptExecutionPackage({
      manifest: manifest(),
      grantId: directAuthorization.grantId,
      packageRevision: '1',
      recipientAgentKeyVersion: 1,
      recipientAgentKey: recipient,
      vaultSigningKeyVersion: 5,
      vaultSigningPrivateKey: importKey('signing-private-key', signer.privateKey),
      entries: packageEntries(),
    })
    await expect(openScriptExecutionPackage(sealed, attacker, {
      ...expectedContext(signer.publicKey, sealed),
      recipientAgentKeyVersion: 1,
    })).rejects.toThrow(/recipient/)
    await expect(openScriptExecutionPackage(sealed, recipient, {
      ...expectedContext(signer.publicKey, sealed),
      recipientAgentKeyVersion: 1,
      scriptRevision: '8',
    })).rejects.toThrow(/requested execution context/)
    const last = sealed.encodedPackageCiphertext.at(-1)!
    const tampered = {
      ...sealed,
      encodedPackageCiphertext: `${sealed.encodedPackageCiphertext.slice(0, -1)}${last === 'A' ? 'B' : 'A'}`,
    }
    await expect(openScriptExecutionPackage(tampered, recipient, {
      ...expectedContext(signer.publicKey, sealed),
      recipientAgentKeyVersion: 1,
    })).rejects.toBeDefined()
    await expect(openScriptExecutionPackage(sealed, recipient, {
      ...expectedContext(signer.publicKey, sealed),
      packageRevision: '2',
      recipientAgentKeyVersion: 1,
    })).rejects.toThrow(/requested execution context/)
    const signatureFirst = sealed.producerSignature[0]
    const forged = {
      ...sealed,
      producerSignature: `${signatureFirst === 'A' ? 'B' : 'A'}${sealed.producerSignature.slice(1)}`,
    }
    await expect(openScriptExecutionPackage(forged, recipient, {
      ...expectedContext(signer.publicKey, sealed),
      recipientAgentKeyVersion: 1,
    })).rejects.toThrow(/producer signature/)

    const oversized = {
      ...sealed,
      encodedPackageCiphertext: 'A'.repeat(Math.ceil(2_097_152 * 4 / 3) + 1),
    }
    await expect(openScriptExecutionPackage(oversized, recipient, {
      ...expectedContext(signer.publicKey, sealed),
      recipientAgentKeyVersion: 1,
    })).rejects.toThrow(/producer authentication/)
  })

  it('rejects missing, cross-Vault, duplicate, stale and substituted material fail closed', async () => {
    expect(() => buildScriptExecutionManifest({
      organizationId, agentId, agentAccessEpoch: 3, vaultId, scriptEntryId,
      scriptRevision: '7', memberSecret: secret, referenceRevisions: {},
    })).toThrow(/revision is missing/)
    const crossVault = structuredClone(secret)
    if (crossVault.entryType !== 'script') throw new Error('fixture')
    crossVault.content.refs[0].vaultId = organizationId
    expect(() => buildScriptExecutionManifest({
      organizationId, agentId, agentAccessEpoch: 3, vaultId, scriptEntryId,
      scriptRevision: '7', memberSecret: crossVault, referenceRevisions,
    })).toThrow(/Cross-Vault/)

    const value = manifest()
    const binding = await buildScriptExecutionPackageBinding(value, directAuthorization)
    const stale = binding.scopes.map((scope) => scope.entryId === passwordEntryId ? { ...scope, entryRevision: '5' } : scope)
    await expect(assertScriptExecutionPackage(binding, value, stale)).rejects.toThrow(/incomplete or substituted/)
  })
})
