/**
 * Removal gate, step 5: the canonical Vault plaintext contract (`currentVaultPlaintext`).
 * Generated MemberSecrets satisfy the policy by construction and are then mutated, so both
 * the accepting and the rejecting paths are compared.
 */
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import { currentVaultPlaintext as current } from '../src/index'
import { currentVaultPlaintext as reference } from './reference/src/index'
import { outcome, outcomeAsync, settings } from './harness'

/** The reference throws zod errors where the core throws `PlaintextSchemaError`. */
function comparable(result: ReturnType<typeof outcome>): unknown {
  return result.ok ? result : { ok: false, error: result.error.replace(/^ZodError$/, 'PlaintextSchemaError') }
}
const same = (left: ReturnType<typeof outcome>, right: ReturnType<typeof outcome>) => expect(comparable(left)).toEqual(comparable(right))

// NFC input only: the frozen reference rejects every non-NFC string, while the core normalizes
// structural text and keeps values byte for byte (decision 28). That rule is pinned by the
// palladin-protocol member-secret-v1 cases and the core tests instead.
const text = fc.oneof(
  { weight: 6, arbitrary: fc.string({ maxLength: 12 }) },
  { weight: 2, arbitrary: fc.string({ unit: 'grapheme', maxLength: 6 }) },
  { weight: 1, arbitrary: fc.constantFrom('é', ' padded ', 'é', 'x'.repeat(257), '') },
).map((value) => value.normalize('NFC'))
const nullable = <T>(arbitrary: fc.Arbitrary<T>) => fc.oneof(fc.constant(null), arbitrary)
const uuid = fc.uuid({ version: [1, 4, 7] })
const jsonValue = fc.oneof(
  { weight: 4, arbitrary: text },
  { weight: 1, arbitrary: fc.integer() },
  { weight: 1, arbitrary: fc.boolean() },
  { weight: 1, arbitrary: fc.constant(null) },
  { weight: 1, arbitrary: fc.dictionary(fc.string({ maxLength: 4 }), fc.integer(), { maxKeys: 3 }) },
)
const icon = fc.oneof(
  fc.constant(null),
  fc.record({ kind: fc.constant('glyph'), value: text }),
  fc.record({ kind: fc.constant('encryptedAsset'), assetId: uuid }),
  fc.record({ kind: fc.constant('publicAsset'), assetId: uuid, revision: fc.integer({ min: 0, max: 5 }), url: fc.oneof(fc.webUrl(), text) }),
)
const color = nullable(fc.oneof(fc.stringMatching(/^#[0-9A-F]{6}$/), fc.constant('#abcdef')))
const totp = fc.record({
  secret: fc.stringMatching(/^[A-Z2-7]{16,32}$/),
  algorithm: fc.constantFrom('SHA1', 'SHA256', 'SHA512'),
  digits: fc.constantFrom(6, 8),
  period: fc.constantFrom(30, 60, 15, 120),
  issuer: nullable(text),
  account: nullable(text),
})
const signIn = fc.record({
  provider: fc.constantFrom('google', 'apple', 'github', 'unknown'),
  account: nullable(text),
  entry: nullable(fc.record({ vaultId: uuid, entryId: uuid })),
})

const ALLOWED: Record<string, string[]> = {
  memberLabel: ['never'], icon: ['never'], color: ['never'],
  description: ['never', 'discovery'],
  'key.value': ['never', 'onGrantValue'], 'key.url': ['never', 'onGrantValue'], notes: ['never', 'onGrantValue', 'onGrantRuntime'],
  'credential.username': ['never', 'discovery', 'onGrantValue'], 'credential.password': ['never', 'onGrantValue'],
  'credential.url': ['never', 'onGrantValue'], 'credential.urlDomain': ['never', 'discovery', 'onGrantValue'],
  'credential.totp': ['never', 'onGrantDerived'],
  'script.source': ['never', 'onGrantRuntime'], 'script.interpreter': ['never', 'discovery', 'onGrantRuntime'], 'script.refs': ['never', 'onGrantRuntime'],
  'creditCard.cardholderName': ['never', 'onGrantRuntime'], 'creditCard.cardNumber': ['never', 'onGrantRuntime'],
  'creditCard.cvv': ['never'], 'creditCard.expiryMonth': ['never', 'onGrantRuntime'], 'creditCard.expiryYear': ['never', 'onGrantRuntime'],
  'creditCard.billingAddress': ['never', 'onGrantRuntime'],
}
/**
 * Intended divergence: the reference projected a discovery field of a Credential, Key or custom
 * Entry as `value`; the script-execution v1 contract makes it runtime-only.
 */
function contractScriptReference(secret: any, payload: any): any {
  return {
    ...payload,
    fields: payload.fields.map((field: any) => field.mode === 'value' && secret.agentFieldAccess[field.id] === 'discovery'
      ? { ...field, mode: 'runtime' }
      : field),
  }
}

/**
 * Intended divergence (owner decision, CVT-690): a GrantPayload v2 TOTP source accepts 80-bit
 * (16-character) secrets, the frozen reference only 128-bit (26-character) ones. The reference
 * projects with every shorter secret prefixed by sixteen 'A's, which keeps the length class and the
 * residual bits, and the prefix is removed from its output again.
 */
const LIFT = 'A'.repeat(16)
function liftShortTotpSecrets(secret: any): { lifted: any, restore: (payload: any) => any } {
  const liftedSecrets = new Set<string>()
  const lift = (totp: any) => {
    if (typeof totp?.secret !== 'string' || totp.secret.length >= 26) return totp
    liftedSecrets.add(LIFT + totp.secret)
    return { ...totp, secret: LIFT + totp.secret }
  }
  const content = secret.content
  const lifted = { ...secret, content: { ...content,
    ...('totp' in content ? { totp: lift(content.totp) } : {}),
    customFields: content.customFields.map((field: any) => field.type === 'totp' ? { ...field, value: lift(field.value) } : field) } }
  const restore = (payload: any) => ({ ...payload, fields: payload.fields.map((field: any) => field.kind === 'totp' && liftedSecrets.has(field.value?.secret)
    ? { ...field, value: { ...field.value, secret: field.value.secret.slice(LIFT.length) } }
    : field) })
  return { lifted, restore }
}

const MODES = ['never', 'discovery', 'onGrantValue', 'onGrantDerived', 'onGrantRuntime']

const customField = fc.oneof(
  fc.record({ id: uuid.map((id) => `custom:${id}`), label: text, type: fc.constantFrom('text', 'multiline', 'concealed', 'url'), value: jsonValue }),
  fc.record({ id: uuid.map((id) => `custom:${id}`), label: text, type: fc.constant('totp'), value: totp }),
  fc.record({ id: uuid.map((id) => `custom:${id}`), label: text, type: fc.constantFrom('palladin.signin.v1', 'palladin.signin.v2'), value: signIn }),
)

const content = (entryType: string) => {
  const common = { notes: nullable(text), customFields: fc.array(customField, { maxLength: 3 }) }
  switch (entryType) {
    case 'key': return fc.record({ value: text, url: fc.option(nullable(text), { nil: undefined }), ...common }, { requiredKeys: ['value', 'notes', 'customFields'] })
    case 'credential': return fc.record({ username: text, password: text, url: nullable(text), urlDomain: nullable(text), totp: nullable(totp), ...common })
    case 'script': return fc.record({
      source: text, interpreter: fc.constantFrom('bash', 'sh', 'node', 'python'),
      refs: fc.array(fc.record({ env: fc.stringMatching(/^[A-Za-z_][A-Za-z0-9_]{0,6}$/), vaultId: uuid, entryId: uuid, fieldId: fc.constantFrom('key.value', 'notes', 'credential.password') }), { maxLength: 2 }),
      execution: fc.option(fc.record({ contractVersion: fc.constant(1), description: text, parameters: fc.constant([]) }), { nil: undefined }),
      ...common,
    }, { requiredKeys: ['source', 'interpreter', 'refs', 'notes', 'customFields'] })
    default: return fc.record({
      cardholderName: text, cardNumber: fc.stringMatching(/^\d{12,19}$/), cvv: fc.option(fc.stringMatching(/^\d{3,4}$/), { nil: undefined }),
      expiryMonth: fc.constantFrom('01', '12', '13'), expiryYear: fc.stringMatching(/^\d{4}$/), billingAddress: nullable(text), ...common,
    }, { requiredKeys: ['cardholderName', 'cardNumber', 'expiryMonth', 'expiryYear', 'billingAddress', 'notes', 'customFields'] })
  }
}

const BUILTIN: Record<string, string[]> = {
  key: ['memberLabel', 'agentLabel', 'description', 'icon', 'color', 'entryType', 'key.value', 'notes'],
  credential: ['memberLabel', 'agentLabel', 'description', 'icon', 'color', 'entryType', 'credential.username', 'credential.password', 'credential.url', 'credential.urlDomain', 'credential.totp', 'notes'],
  script: ['memberLabel', 'agentLabel', 'description', 'icon', 'color', 'entryType', 'script.source', 'script.interpreter', 'script.refs', 'notes'],
  creditCard: ['memberLabel', 'agentLabel', 'description', 'icon', 'color', 'entryType', 'creditCard.cardholderName', 'creditCard.cardNumber', 'creditCard.expiryMonth', 'creditCard.expiryYear', 'creditCard.billingAddress', 'notes'],
}

const memberSecret = fc.constantFrom('key', 'credential', 'script', 'creditCard').chain((entryType) => fc.record({
  entryType: fc.constant(entryType),
  content: content(entryType),
  memberLabel: text,
  agentLabel: text,
  discoverable: fc.boolean(),
  description: nullable(text),
  icon,
  color,
  choices: fc.array(fc.nat(), { minLength: 40, maxLength: 40 }),
}).map(({ entryType, content: body, memberLabel, agentLabel, discoverable, description, icon: chosenIcon, color: chosenColor, choices }) => {
  const record = body as Record<string, any>
  const fields = [...BUILTIN[entryType],
    ...(entryType === 'creditCard' && record.cvv !== undefined ? ['creditCard.cvv'] : []),
    ...(entryType === 'key' && typeof record.url === 'string' ? ['key.url'] : []),
    ...record.customFields.map((field: { id: string }) => field.id)]
  const access: Record<string, string> = {}
  fields.forEach((field, index) => {
    if (field === 'agentLabel' || field === 'entryType') access[field] = discoverable ? 'discovery' : 'never'
    else {
      const custom = record.customFields.find((candidate: { id: string }) => candidate.id === field)
      const allowed = custom ? MODES : ALLOWED[field] ?? MODES
      access[field] = allowed[choices[index % choices.length] % allowed.length]
    }
  })
  return {
    schema: 'palladin.member-secret.v1', memberLabel, agentLabel: discoverable ? agentLabel || 'Agent' : null, discoverable,
    description, icon: chosenIcon, color: chosenColor, agentFieldAccess: access, entryType, content: body,
  }
}))

const mutation = fc.oneof(
  { weight: 6, arbitrary: fc.constant((secret: any) => secret) },
  { weight: 1, arbitrary: fc.constantFrom(...Object.keys(ALLOWED), 'agentLabel', 'entryType').chain((field) => fc.constantFrom(...MODES).map((mode) => (secret: any) => ({ ...secret, agentFieldAccess: { ...secret.agentFieldAccess, [field]: mode } }))) },
  { weight: 1, arbitrary: fc.constant((secret: any) => ({ ...secret, unexpected: true })) },
  { weight: 1, arbitrary: fc.constantFrom('memberLabel', 'description', 'icon', 'color', 'content').map((field) => (secret: any) => { const copy = { ...secret }; delete copy[field]; return copy }) },
  { weight: 1, arbitrary: fc.constant((secret: any) => ({ ...secret, discoverable: !secret.discoverable })) },
)

/**
 * The reference read with one intended change (decision 9): an icon that fails validation is
 * read as `null` instead of refusing the whole Entry.
 */
function referenceRead(secret: any, raw: Uint8Array) {
  const strict = outcome(() => reference.parseMemberSecret(raw))
  if (strict.ok || secret === null || typeof secret !== 'object' || !('icon' in secret)) return strict
  return outcome(() => reference.parseMemberSecret(new TextEncoder().encode(JSON.stringify({ ...secret, icon: null }))))
}

function concealedInDiscovery(secret: any): boolean {
  const fields = Array.isArray(secret?.content?.customFields) ? secret.content.customFields : []
  return fields.some((field: any) => field?.type === 'concealed' && secret?.agentFieldAccess?.[field.id] === 'discovery')
}

describe('MemberSecret (deterministic)', () => {
  it('encode, parse and every projection agree', async () => {
    await fc.assert(fc.asyncProperty(memberSecret, mutation, fc.array(fc.constantFrom(...Object.keys(ALLOWED)), { maxLength: 4 }), fc.integer({ min: 0, max: 4_102_444_800_000 }), async (generated, mutate, ids, now) => {
      const secret = mutate(generated)
      const raw = new TextEncoder().encode(JSON.stringify(secret))
      if (concealedInDiscovery(secret)) {
        // Intended change (decision 30): the frozen reference let a concealed value into the
        // organization-wide Agent Discovery; the core rejects it on write and read.
        expect(outcome(() => current.encodeMemberSecret(secret)).ok).toBe(false)
        expect(outcome(() => current.parseMemberSecret(raw)).ok).toBe(false)
        return
      }
      same(outcome(() => current.encodeMemberSecret(secret)), outcome(() => reference.encodeMemberSecret(secret)))
      same(outcome(() => current.parseMemberSecret(raw)), referenceRead(secret, raw))
      const duplicated = new TextEncoder().encode(JSON.stringify(secret).replace('{', '{"schema":"x",'))
      same(outcome(() => current.parseMemberSecret(duplicated)), outcome(() => reference.parseMemberSecret(duplicated)))
      const truncated = raw.slice(0, raw.length - 1)
      same(outcome(() => current.parseMemberSecret(truncated)), outcome(() => reference.parseMemberSecret(truncated)))
      const parsed = outcome(() => reference.parseMemberSecret(raw))
      if (!parsed.ok) return
      const valid = reference.parseMemberSecret(raw)
      same(outcome(() => current.projectMemberIndex(valid)), outcome(() => reference.projectMemberIndex(valid)))
      same(outcome(() => current.projectAgentDiscovery(valid)), outcome(() => reference.projectAgentDiscovery(valid)))
      same(outcome(() => current.listGrantableFieldIds(valid)), outcome(() => reference.listGrantableFieldIds(valid)))
      const grantable = [...reference.listGrantableFieldIds(valid), ...ids.filter((id) => !ids.includes(`${id}x`))].slice(0, 5)
      const unique = [...new Set(grantable)]
      same(await outcomeAsync(() => current.projectGrantPayload(valid, unique, now)), await outcomeAsync(() => reference.projectGrantPayload(valid, unique, now)))
      const { lifted, restore } = liftShortTotpSecrets(valid)
      same(await outcomeAsync(() => current.projectGrantPayloadV2(valid, unique)), await outcomeAsync(async () => restore(await reference.projectGrantPayloadV2(lifted, unique))))
      same(await outcomeAsync(() => current.projectScriptReferencePayload(valid, unique, now)), await outcomeAsync(async () => contractScriptReference(valid, await reference.projectScriptReferencePayload(valid, unique, now))))
      const payload = await outcomeAsync(() => reference.projectGrantPayloadV2(valid, unique))
      if (payload.ok) {
        const bytes = reference.encodeGrantPayloadV2(await reference.projectGrantPayloadV2(valid, unique))
        same(outcome(() => current.parseGrantPayloadV2(bytes)), outcome(() => reference.parseGrantPayloadV2(bytes)))
      }
    }), settings())
  })

  it('public asset references agree', () => {
    fc.assert(fc.property(uuid, fc.integer({ min: -1, max: 10 }), fc.oneof(fc.webUrl(), fc.string({ maxLength: 10 }), fc.string({ maxLength: 10 }).map((text) => ` ${text}\t`)), fc.string({ maxLength: 20 }), (assetId, revision, url, noise) => {
      const reference_ = reference.publicAssetIconReference({ assetId, revision, url })
      const [, revisionText, encodedUrl] = reference_.slice('public-asset:'.length).split('|')
      const variants = [`|0${revisionText}|`, `| ${revisionText}|`, `|${revisionText}.0|`, `|${revisionText}e0|`, `|0x${revisionText}|`]
        .map((part) => reference_.replace(`|${revisionText}|`, part))
      for (const value of [reference_, noise, reference_.replace('|', '||'), `public-asset:${noise}`, ...variants,
        reference_.replace(encodedUrl, `%20${encodedUrl}%20`), reference_.replace(encodedUrl, `${encodedUrl}%`)]) {
        same(outcome(() => current.parsePublicAssetIconReference(value)), outcome(() => reference.parsePublicAssetIconReference(value)))
      }
    }), settings())
  })
})
