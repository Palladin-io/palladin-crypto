/**
 * The palladin-protocol JavaScript reference of `mcp-access/v1` against the Rust core. Both get the
 * same generated input, valid, at a limit or hostile, and must both accept it, with the same
 * result, or both refuse it. The vectors only prove the cases somebody thought of. Two sides that
 * agree can still both be wrong, so the limits are checked against the contract itself.
 *
 * The seed is fixed, so a run is reproducible. `MCP_DIFFERENTIAL_SEED` tries another one.
 */
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import { buildApproverKeySetChange, openOwnApproverKeys, openSubmissionAsApprover } from '../src/approver-submission'
import { encodeAgentDiscovery, encodeMemberSecret, parseAgentDiscovery, parseMemberIndex, parseMemberSecret } from '../src/current-vault-plaintext'
import { toBase64, toBase64Url } from '../src/encoding'
import { computeRecipientFingerprint, generateRecipientKeyPairHandle } from '../src/key-wrapper/key-wrapper'
import * as core from '../src/mcp'
import { buildAgentSubmission, openMcpAccessPackageAsAgent, sealMcpAccessReason } from '../src/test-vectors'
import { importKey } from '../src/testing/legacy/bytes'
import { fingerprint32ByteKey, SIGNING_KEY_KIND } from '../src/signing-key-fingerprint'
import { generateAgentMessageKeyPair, sealVaultDerivedKey } from '../src/vault-keys'
import ruleCases from '../vectors/protocol/mcp-access/v1/rule-cases.json'
import fixture from '../vectors/protocol/mcp-access/v1/fixture.json'
import submissionContract from '../vectors/protocol/agent-submission/v1/contract.json'
import submissions from '../vectors/protocol/agent-submission/v3/fixture.json'
import wrapperRegistry from '../vectors/protocol/key-wrapper/v1/registry.json'
import signatureRegistry from '../vectors/protocol/signature-suite/v1/registry.json'
// @ts-expect-error the protocol reference is plain JavaScript
import * as reference from '../vectors/protocol/mcp-access/test/reference.mjs'
// @ts-expect-error the protocol reference is plain JavaScript
import { createKeyWrapper, xwingV1 } from '../vectors/protocol/key-wrapper/test/reference.mjs'
// @ts-expect-error the protocol reference is plain JavaScript
import { createSignatureSuites, hybridV1 } from '../vectors/protocol/signature-suite/test/reference.mjs'
// @ts-expect-error the protocol reference is plain JavaScript
import { limitCases } from '../vectors/protocol/mcp-access/test/limit-cases.mjs'
// @ts-expect-error the protocol reference is plain JavaScript
import { listTools } from '../vectors/protocol/mcp-access/test/tools-list.mjs'

const SEED = Number(process.env.MCP_DIFFERENTIAL_SEED ?? 865_874)
type Json = null | boolean | number | string | Json[] | { [key: string]: Json }
const clone = <T>(value: T): T => structuredClone(value)
const utf8 = (text: string) => new TextEncoder().encode(text)

// --- Values, one generator per field type of contract.json ------------------------------------

const ODD = ['\u0000', '\t', '\n', ' ', '\u0085', ' ', '­', '͏', ' ', '᠎', '​', '‍', ' ', '⁠', '　', '﻿', '�', '￿', '́', 'é', 'ß', 'İ', 'ı', 'K', '。', '．', 'Ａ', '１', '%', '%2', '%41', '%00', '%C3%A9', '%FF', '/', '\\', '?', '#', '@', ':', '[', ']', '|', '^', '`', '"', '<', '>', '{', '\'', '.', '..', '-', '_', '+', '=', ',', '🧪', '\ud800', '\udc00', '0', '9', 'a', 'Z']
const odd = fc.constantFrom(...ODD)
/** One to three edits of a text: an odd character put in, or a character taken out or doubled. */
const edited = (base: fc.Arbitrary<string>) => fc.tuple(base, fc.array(fc.tuple(fc.nat(), fc.nat(2), odd), { maxLength: 3 })).map(([text, edits]) => edits.reduce((value, [at, kind, character]) => {
  const index = value.length === 0 ? 0 : at % (value.length + 1)
  return kind === 0 ? value.slice(0, index) + character + value.slice(index) : kind === 1 ? value.slice(0, index) + value.slice(index + 1) : value.slice(0, index) + value.slice(index, index + 1) + value.slice(index)
}, text))
const digits = (value: number, width: number) => String(value).padStart(width, '0')
const validInstant = fc.tuple(fc.constantFrom('2026', '2024', '2000'), fc.integer({ min: 1, max: 12 }), fc.integer({ min: 27, max: 31 }), fc.constantFrom(0, 23), fc.constantFrom(0, 59), fc.constantFrom(0, 59), fc.constantFrom('', '.5', '.123456', '.000001'))
  .map(([year, month, day, hour, minute, second, fraction]) => `${year}-${digits(month, 2)}-${digits(day, 2)}T${digits(hour, 2)}:${digits(minute, 2)}:${digits(second, 2)}${fraction}Z`)
const instant = fc.oneof(fc.constantFrom('2016-12-31T23:59:60Z', '2026-06-30T23:59:60.5Z', '2026-12-31T24:00:00Z'), validInstant, edited(validInstant), edited(fc.tuple(
  fc.constantFrom('2026', '2024', '1900', '2000', '0000', '0001', '9999', '2100'), fc.integer({ min: 0, max: 13 }), fc.integer({ min: 0, max: 32 }), fc.constantFrom(0, 1, 12, 23, 24, 25), fc.constantFrom(0, 30, 59, 60),
  fc.constantFrom(0, 1, 59, 60, 61), fc.constantFrom('', '', '.5', '.0', '.10', '.123456', '.1234567', '.000001', '.', ',5'), fc.constantFrom('Z', 'Z', 'Z', 'z', '', '+00:00', '-00:00'),
).map(([year, month, day, hour, minute, second, fraction, zone]) => `${year}-${digits(month, 2)}-${digits(day, 2)}T${digits(hour, 2)}:${digits(minute, 2)}:${digits(second, 2)}${fraction}${zone}`)))
const LABELS = ['mcp', 'MCP', 'a', '-a', 'a-', 'a--b', 'a_b', '', 'xn--bcher-kva', 'xn--BCHER-kva', 'xn--a', 'xn--', 'xn--zca', 'xn--ls8h', 'xn--0', 'xn--a-', 'xn--99999999', 'bücher', 'BÜCHER', 'bücher', 'faß', 'ｍｃｐ', '例え', 'مثال', 'א', 'אa', '0', '0x7f', '08', '127', '1', '256', '4294967295', 'localhost', 'local', 'internal', 'example', 'com', 'com.', 'x'.repeat(63), 'x'.repeat(64), 'x'.repeat(235), '%6d', '😀', '٣', 'a‍b']
const host = fc.oneof(
  { weight: 4, arbitrary: fc.array(fc.constantFrom(...LABELS), { minLength: 1, maxLength: 4 }).map((labels) => labels.join('.')) },
  { weight: 1, arbitrary: fc.constantFrom('127.0.0.1', '0x7f.1', '2130706433', '[::1]', '[::ffff:1.2.3.4]', '1.2.3', '1.2.3.4.5', 'mcp.example.com', 'LOCALHOST', 'foo.localhost.', 'example.com.') },
)
const url = fc.oneof(
  { weight: 1, arbitrary: fc.constantFrom('https://mcp.example.com/'.padEnd(2048, 'x'), 'https://mcp.example.com/'.padEnd(2049, 'x'), `https://mcp.example.com/${'é'.repeat(1012)}`, `https://mcp.example.com/${'é'.repeat(1013)}`) },
  { weight: 9, arbitrary: edited(fc.tuple(
    fc.constantFrom('https://', 'https://', 'https://', 'HTTPS://', 'http://', 'https:/', 'https:', 'https:///', 'wss://', ' https://', '//'), fc.constantFrom('', '', '', '', '@', 'user@', ':@', ':p@'), fc.oneof(host, fc.constant('mcp.example.com')),
    fc.constantFrom('', '', '', ':443', ':0443', ':8443', ':0', ':', ':65535', ':65536', ':+1', ':x'), fc.constantFrom('', '/', '/mcp', '/a/../b', '/é', '/%zz', '?q=1', '/?a b', '#', '#x', '\\x', '/[]|'),
  ).map((parts) => parts.join(''))) },
)
const headerName = fc.oneof(fc.constantFrom('Authorization', 'AUTHORIZATION', 'X-Api-Key', 'Host', 'host', 'Cookie', 'Content-Type', 'content', 'Mcp-Session-Id', 'MCP', 'Accept', 'Accept-Language', 'Origin', 'Connection', 'Transfer-Encoding', 'X_1', "!#$%&'*+-.^_`|~", 'İ'), edited(fc.constantFrom('X-Region', 'X')))
const headerValue = edited(fc.constantFrom('', 'eu', 'Bearer ', 'a b', 'é'))
const scope = edited(fc.constantFrom('mcp', 'files:read', '!', '~', 'a'))
const revision = fc.oneof(fc.constantFrom('0', '1', '01', '+1', '-1', '1.0', '1e3', '18446744073709551615', '18446744073709551616', '9007199254740993', '99999999999999999999', '100000000000000000000', '', ' 1', '1 ', '١'), fc.bigInt({ min: 1n, max: 0xffffffffffffffffn }).map(String), edited(fc.constant('12')))
const toolName = fc.oneof(edited(fc.constantFrom('query-run', 'delete_all', 'a.b')), fc.constantFrom('', 'a'.repeat(128), 'a'.repeat(129), '__proto__', 'constructor', '-', '.'))
const sized = (...limits: number[]) => fc.tuple(fc.constantFrom(...limits), fc.integer({ min: -2, max: 2 }), fc.constantFrom('x', 'é', '🧪', '́')).map(([limit, delta, character]) => {
  const unit = limit < 100_000 && character !== 'x' ? [character.length, utf8(character).length] : [1, 1]
  return character.repeat(Math.max(0, Math.floor(limit / unit[limit % 2]) + delta))
})
const text = fc.oneof({ weight: 3, arbitrary: edited(fc.constantFrom('', 'Runs a query.', 'Zażółć', 'a')) }, { weight: 1, arbitrary: sized(64, 256, 2048, 8192) })
const uuid = fc.oneof(fc.uuid(), fc.uuid().map((id) => id.toUpperCase()), fc.constantFrom('', '00000000-0000-0000-0000-000000000000', 'ffffffff-ffff-ffff-ffff-ffffffffffff', '3a5e000000004000800000000000a1', '3a5e0000-0000-0000-8000-0000000000a1', '3a5e0000-0000-9000-8000-0000000000a1', '3a5e0000-0000-4000-c000-0000000000a1'), edited(fc.constant('3a5e0000-0000-4000-8000-0000000000a1')))
const base64url = fc.oneof(
  fc.uint8Array({ minLength: 32, maxLength: 32 }).map((bytes) => Buffer.from(bytes).toString('base64url')), fc.uint8Array({ minLength: 0, maxLength: 40 }).map((bytes) => Buffer.from(bytes).toString('base64url')),
  fc.constantFrom('A'.repeat(43), `${'A'.repeat(42)}B`, `${'A'.repeat(43)}=`, '+'.repeat(43), `${'A'.repeat(42)} `, `${'A'.repeat(42)}\n`), edited(fc.constant('A'.repeat(43))),
)
const integer = fc.constantFrom<Json>(0, 1, 2, -1, 1.5, 4294967295, 4294967296, 9007199254740991, 9007199254740992, 1e21, '1', true, null)
const junk = fc.constantFrom<Json>(null, true, false, 0, 1, -1, '', 'x', [], {}, [null], { a: 1 }, [[]], '\ud800', 'é')

/** Which generator suits a member; anything else gets a text or junk. */
function valueFor(key: string | number, value: Json): fc.Arbitrary<Json> {
  const name = String(key)
  const typed: fc.Arbitrary<Json>[] = [
    ...(/^(url|issuer|resource|serverOrigin)$/.test(name) ? [url, url, url] : []), ...(/^(host)$/.test(name) ? [host] : []),
    ...(/At$/.test(name) || name === 'at' ? [instant, instant, instant] : []), ...(/Id$/.test(name) ? [uuid] : []),
    ...(name === 'headerName' ? [headerName, headerName] : []), ...(/^(prefix|accessToken|apiKey|secret)$/.test(name) ? [headerValue] : []),
    ...(/^(tool|name)$/.test(name) ? [toolName, headerName] : []), ...(/(Ref|Digest)$/.test(name) ? [base64url] : []),
    ...(/^(version|skippedToolCount|keyVersion)$/.test(name) ? [integer, integer] : []),
    ...(typeof value === 'string' && /^[\w-]{43}$/.test(value) ? [base64url, base64url] : []),
    ...(typeof key === 'number' && typeof value === 'string' ? [scope, toolName] : []), ...(name === 'value' && typeof value === 'string' ? [headerValue, host] : []),
  ]
  return fc.oneof({ weight: 5, arbitrary: typed.length > 0 ? fc.oneof(...typed) : text }, { weight: 2, arbitrary: text }, { weight: 1, arbitrary: junk })
}

type Path = (string | number)[]
function paths(value: Json, path: Path = []): Path[] {
  if (value === null || typeof value !== 'object') return [path]
  return [path, ...Object.entries(value).flatMap(([key, child]) => paths(child, [...path, Array.isArray(value) ? Number(key) : key]))]
}
const at = (value: Json, path: Path): any => path.reduce<any>((node, key) => node[key], value)

/** One or two members of a valid document replaced, removed, added, repeated or moved. */
function mutated(document: Json, skip: (path: Path) => boolean = () => false): fc.Arbitrary<Json> {
  const places = paths(document).filter((path) => path.length > 0 && !skip(path))
  const change = fc.constantFrom(...places).chain((path) => fc.tuple(fc.constant(path), fc.constantFrom('set', 'set', 'set', 'set', 'set', 'set', 'remove', 'add', 'repeat', 'swap'), valueFor(path.at(-1)!, at(document, path)), text))
  return fc.array(change, { minLength: 0, maxLength: 2 }).map((changes) => {
    const result = clone(document)
    for (const [path, kind, value, extra] of changes) {
      let parent: any
      try { parent = at(result, path.slice(0, -1)) } catch { continue }
      if (parent === null || typeof parent !== 'object' || !Object.hasOwn(parent, path.at(-1)!)) continue
      const key = path.at(-1)! as never
      if (kind === 'set') parent[key] = clone(value)
      else if (kind === 'remove') { if (Array.isArray(parent)) parent.splice(key, 1); else delete parent[key] } else if (kind === 'add') { if (Array.isArray(parent)) parent.push(clone(value)); else Object.defineProperty(parent, extra, { value: clone(value), enumerable: true, configurable: true, writable: true }) } else if (Array.isArray(parent)) {
        if (kind === 'repeat') parent.splice(key, 0, clone(parent[key])); else parent.reverse()
      }
    }
    return result
  })
}

// --- Comparison -------------------------------------------------------------------------------

type Result = { accepted: true, value: unknown } | { accepted: false, reason: string }
/** A defect of the reference must not count as a refusal. */
function ofReference(run: () => unknown): Result {
  try { return { accepted: true, value: run() } } catch (error) {
    if (error instanceof reference.McpError) return { accepted: false, reason: (error as Error).message }
    throw error
  }
}
/** Nor may a crash of the core. */
function ofCore(run: () => unknown): Result {
  try { return { accepted: true, value: run() } } catch (error) {
    if (error instanceof WebAssembly.RuntimeError || error instanceof RangeError) throw error
    return { accepted: false, reason: (error as Error).message }
  }
}
const text64 = (value: unknown) => typeof value === 'string' ? value : reference.canonical(value ?? null)

async function compare<T>(name: string, runs: number, input: fc.Arbitrary<T>, theirs: (input: T) => unknown, ours: (input: T) => unknown | Promise<unknown>): Promise<void> {
  const differences: string[] = []
  let accepted = 0
  for (const item of fc.sample(input, { seed: SEED, numRuns: runs })) {
    const expected = ofReference(() => theirs(item))
    let actual = ofCore(() => ours(item))
    if (actual.accepted && actual.value instanceof Promise) {
      const pending = actual.value
      actual = await pending.then((value) => ({ accepted: true, value }), (error: Error) => ({ accepted: false, reason: error.message })) as Result
    }
    if (expected.accepted) accepted += 1
    const same = expected.accepted ? actual.accepted && text64(expected.value) === text64(actual.value) : !actual.accepted
    if (!same) differences.push(`${JSON.stringify(item).slice(0, 8000)}\n    reference: ${JSON.stringify(expected).slice(0, 300)}\n    core: ${JSON.stringify(actual).slice(0, 300)}`)
  }
  if (process.env.MCP_DIFFERENTIAL_LOG) (await import('node:fs')).appendFileSync(process.env.MCP_DIFFERENTIAL_LOG, `## ${name}: ${runs} inputs, ${accepted} accepted, ${differences.length} differences\n${differences.slice(0, 40).join('\n')}\n`)
  expect(differences).toEqual([])
  // A generator that only makes refused inputs, or only valid ones, proves little.
  expect(accepted).toBeGreaterThan(runs / 100)
  expect(accepted).toBeLessThan(runs)
}

// --- Subjects ---------------------------------------------------------------------------------

const { ids } = fixture
const entry = { organizationId: ids.organizationId, vaultId: ids.vaultId, entryId: ids.entryId }
const hex = (value: string) => new Uint8Array(Buffer.from(value, 'hex'))
const rawKeys: Record<string, Uint8Array> = {
  mcpTokenState: hex(fixture.keys.stateKeyHex), mcpCatalog: hex(fixture.keys.catalogKeyHex), mcpCatalogProposal: hex(fixture.keys.catalogKeyHex),
  mcpToolPolicy: hex(fixture.keys.policyKeyHex), mcpGrantScope: hex(fixture.keys.vaultKeyHex),
}
const handles = core.mcpKeyHandles(fixture.entry.memberSecrets.oauth.content)
const references = reference.createReferences(rawKeys.mcpCatalog, entry)
const issuer = fixture.entry.memberSecrets.oauth.content.auth.issuer
const serverOrigin = core.mcpServerOrigin(fixture.entry.memberSecrets.oauth.content.server.url)
const positive = (name: string) => clone(fixture.objects.positive.find((item) => item.name === name)!.document) as Json
const vaultKey = importKey('vault-key', hex(fixture.keys.vaultKeyHex))
const context = { ...entry, stateRevision: '7', stateKeyVersion: 1, vaultKeyVersion: 1, catalogRevision: '7', policyRevision: '7', baseCatalogRevision: '6', grantId: ids.grantId, packageRevision: '7', issuer, serverOrigin }
const coreObjects: Record<string, { seal(document: never): core.McpObjectEnvelope, open(envelope: core.McpObjectEnvelope): unknown }> = {
  mcpTokenState: { seal: (document) => core.sealMcpTokenState(handles.stateKey, context, document), open: (envelope) => core.openMcpTokenState(handles.stateKey, context, envelope) },
  mcpCatalog: { seal: (document) => core.sealMcpCatalog(handles.catalogKey, context, document), open: (envelope) => core.openMcpCatalog(handles.catalogKey, context, envelope) },
  mcpCatalogProposal: { seal: (document) => core.sealMcpCatalogProposal(handles.catalogKey, context, document), open: (envelope) => core.openMcpCatalogProposal(handles.catalogKey, context, envelope) },
  mcpToolPolicy: { seal: (document) => core.sealMcpToolPolicy(handles.policyKey, context, document), open: (envelope) => core.openMcpToolPolicy(handles.policyKey, context, envelope) },
  // The core writes a copy from its parts and computes the recipient, so only its reader is compared.
  mcpGrantScope: { seal: () => { throw new Error('a copy is written from its parts') }, open: (envelope) => core.openMcpGrantScope(vaultKey, context, envelope) },
}
const descriptorOf = (purpose: string) => reference.objectDescriptor(purpose, { ...entry, grantId: purpose === 'mcpGrantScope' ? ids.grantId : undefined, revision: '7', keyVersion: 1 })
const openReference = (purpose: string, envelope: unknown) => reference.openObject(rawKeys[purpose], descriptorOf(purpose), envelope, { references, issuer, serverOrigin, stateKeyVersion: 1 })
const sealBytes = (purpose: string, plaintext: Uint8Array) => reference.sealPlaintext(rawKeys[purpose], descriptorOf(purpose), plaintext, new Uint8Array(24).fill(3))

/** A changed tool is refused for its digest alone, so the references follow the change where they can. */
function relinked(document: Json): Json {
  const catalog = document as any
  try {
    for (const tool of catalog.tools) tool.toolDigest = references.toolDigest(tool)
    catalog.catalogRef = references.catalogRef(catalog.tools)
  } catch { /* the document stays as it is and must be refused */ }
  return catalog
}

/** A JSON text, sometimes written in another way than RFC 8785 allows. */
const jsonText = (value: fc.Arbitrary<Json>) => fc.tuple(value, fc.nat(11), fc.nat()).map(([document, kind, position]) => {
  const canonical = reference.canonical(document) as string
  const index = position % (canonical.length + 1)
  if (kind === 0) return canonical.slice(0, index) + ' ' + canonical.slice(index)
  if (kind === 1) return canonical.slice(0, index) + canonical.slice(index + 1)
  if (kind === 2) return JSON.stringify(document)
  return canonical
})

const runs = { objects: 600, entries: 1000, small: 1000, lists: 600, packages: 200, submissions: 200, reasons: 300 }

describe('MCP: the protocol reference and the core decide alike', () => {
  it.each([
    ['token state', 'mcpTokenState', positive('token-state')], ['catalog', 'mcpCatalog', positive('catalog')], ['catalog proposal', 'mcpCatalogProposal', positive('proposal')],
    ['tool policy', 'mcpToolPolicy', positive('policy')], ['automatic policy', 'mcpToolPolicy', positive('policy-automatic')], ['grant scope', 'mcpGrantScope', positive('grant-scope')],
  ])('%s', async (name, purpose, document) => {
    const isCatalog = purpose.startsWith('mcpCatalog')
    const input = jsonText(mutated(document).map((value) => isCatalog ? relinked(value) : value))
    await compare(`open ${name}`, runs.objects, input, (json) => openReference(purpose, sealBytes(purpose, utf8(json))), (json) => coreObjects[purpose].open(sealBytes(purpose, utf8(json))))
    // What the core seals, the reference opens, and the core refuses to seal what it would not open.
    if (purpose !== 'mcpGrantScope') await compare(`seal ${name}`, runs.objects, mutated(document).map((value) => isCatalog ? relinked(value) : value),
      (value) => openReference(purpose, sealBytes(purpose, utf8(reference.canonical(value)))), (value) => openReference(purpose, coreObjects[purpose].seal(value as never)))
  })

  it.each(['oauth', 'described', 'header'] as const)('%s Entry', async (name) => {
    const secret = fixture.entry.memberSecrets[name] as unknown as Json
    // The common MemberSecret members and custom fields belong to the Vault plaintext contract.
    const skip = ([first, second]: Path) => !['content', 'agentFieldAccess'].includes(String(first)) || second === 'customFields' || second === 'memberLabel' || second === undefined
    const check = (value: any) => { reference.checkMemberSecretContent(value.content); reference.checkFieldAccess(value); return value }
    await compare(`${name} MemberSecret`, runs.entries, mutated(secret, skip), check, (value) => parseMemberSecret(utf8(JSON.stringify(value))))
    await compare(`${name} MemberSecret bytes`, runs.entries / 5, mutated(secret, skip), (value) => reference.canonical(check(value)), (value) => new TextDecoder().decode(encodeMemberSecret(value as never)))
  })

  it('AgentDiscovery', async () => {
    const document = fixture.entry.agentDiscovery.described as unknown as Json
    const check = (value: any) => { reference.checkAgentDiscovery(value); return value }
    await compare('AgentDiscovery', runs.entries, mutated(document, ([first]) => first === 'schema' || first === 'entryType'), check, (value) => parseAgentDiscovery(utf8(JSON.stringify(value))))
    await compare('AgentDiscovery bytes', runs.entries / 5, mutated(document), (value) => reference.canonical(check(value)), (value) => new TextDecoder().decode(encodeAgentDiscovery(value as never)))
  })

  // Every field type alone in a valid document, so that nothing else decides the result.
  const inObject = (name: string, purpose: string, change: (value: any) => object) => [
    (value: unknown) => openReference(purpose, sealBytes(purpose, utf8(reference.canonical({ ...positive(name) as object, ...change(value) })))),
    (value: unknown) => coreObjects[purpose].open(sealBytes(purpose, utf8(reference.canonical({ ...positive(name) as object, ...change(value) })))),
  ] as const
  const inSecret = (name: 'oauth' | 'header', change: (content: any, value: any) => void) => {
    const secret = (value: unknown) => { const document = clone(fixture.entry.memberSecrets[name]); change(document.content, value); return document }
    return [(value: unknown) => { const document = secret(value); reference.checkMemberSecretContent(document.content); return document }, (value: unknown) => parseMemberSecret(utf8(JSON.stringify(secret(value))))] as const
  }
  const discovery = (host: unknown) => ({ ...fixture.entry.agentDiscovery.oauth, fields: fixture.entry.agentDiscovery.oauth.fields.map((field) => field.id === 'mcp.host' ? { ...field, value: host } : field) })
  const index = (urlDomain: unknown) => ({ ...fixture.entry.memberIndexes.oauth, urlDomain })
  const wellFormed = (value: fc.Arbitrary<string>) => value.filter((item) => item.isWellFormed())
  it.each<[string, fc.Arbitrary<unknown>, readonly [(value: unknown) => unknown, (value: unknown) => unknown]]>([
    ['instant', wellFormed(instant), inObject('token-state', 'mcpTokenState', (obtainedAt) => ({ obtainedAt }))],
    ['token scopes', fc.array(wellFormed(scope), { maxLength: 3 }), inObject('token-state', 'mcpTokenState', (scopes) => ({ scopes }))],
    ['tool names', fc.array(wellFormed(toolName), { maxLength: 3 }), inObject('grant-scope', 'mcpGrantScope', (tools) => ({ tools }))],
    ['header name', headerName, inSecret('header', (content, value) => { content.auth.headerName = value })],
    ['header value', headerValue, inSecret('header', (content, value) => { content.auth.prefix = value })],
    ['id', uuid, inSecret('oauth', (content, value) => { content.signInEntryId = value })],
    ['key', base64url, inSecret('oauth', (content, value) => { content.catalogKey.value = value })],
    ['account label', text, inSecret('oauth', (content, value) => { content.auth.accountLabel = value })],
    ['server', fc.tuple(url, fc.oneof(host, fc.constant(null))), inSecret('oauth', (content, [serverUrl, stored]) => { content.server = { url: serverUrl, host: reference.publicHost(serverUrl) ?? stored }; content.auth.resource = reference.serverOrigin(serverUrl) ?? 'https://mcp.example.com' })],
    ['discovery host', fc.oneof(host, edited(fc.constant('mcp.example.com'))), [(value) => { reference.checkAgentDiscovery(discovery(value)); return discovery(value) }, (value) => parseAgentDiscovery(utf8(JSON.stringify(discovery(value))))]],
    ['index host', fc.oneof(host, edited(fc.constant('mcp.example.com'))), [(value) => { reference.checkAgentDiscovery(discovery(value)); return index(value) }, (value) => parseMemberIndex(utf8(JSON.stringify(index(value))))]],
  ])('field: %s', async (name, input, [theirs, ours]) => {
    await compare(`field ${name}`, runs.small, input, theirs, ours)
  })

  it('server URLs and origins', async () => {
    const origin = (value: string) => { const found = reference.serverOrigin(value); if (found === undefined) throw new reference.McpError('payload', 'url'); return found }
    await compare('mcpServerOrigin', runs.small * 2, url, origin, (value) => core.mcpServerOrigin(value))
  })

  it('classification and scope', async () => {
    const hints = fc.record({ readOnlyHint: fc.constantFrom<Json>(true, false, null, 'true', 1), destructiveHint: fc.constantFrom<Json>(true, false, null, 'false', 0), title: text }, { requiredKeys: [] })
    await compare('mcpToolAccess', runs.small, fc.tuple(fc.oneof({ weight: 4, arbitrary: hints }, { weight: 1, arbitrary: junk }), fc.constantFrom(null, null, 'read', 'write', 'destructive', 'unknown', 'READ', '')),
      ([annotations, member]) => { if (!JSON.stringify(annotations).isWellFormed() || /\\ud[89a-f]/.test(JSON.stringify(annotations))) throw new reference.McpError('payload', 'surrogate'); return reference.toolAccess(annotations, member) },
      ([annotations, member]) => core.mcpToolAccess(annotations as never, member as never))
    const scopes = fixture.scopeCases.map(({ scope: value }) => value)
    await compare('mcpScopeIncludes', runs.small / 2, fc.tuple(fc.constantFrom(...scopes), fc.constantFrom('delete_all', 'Query-run', 'query-run', ''), fc.constantFrom('read', 'write', 'destructive', 'unknown', 'other')),
      ([value, tool, access]) => { if (access === 'other') throw new reference.McpError('payload', 'access'); return reference.scopeIncludes(value, tool, access) }, ([value, tool, access]) => core.mcpScopeIncludes(value as never, tool, access as never))
  })

  it('contexts', async () => {
    const policy = positive('policy')
    const input = fc.record({ organizationId: fc.oneof(fc.constant(ids.organizationId), uuid), entryId: fc.oneof(fc.constant(ids.entryId), uuid), policyRevision: revision, stateKeyVersion: fc.oneof(fc.constant(1), integer) })
    await compare('object context', runs.small, input, ({ organizationId, entryId, policyRevision, stateKeyVersion }) => {
      if (![organizationId, entryId].every(reference.isUuid) || !reference.isRevision(policyRevision) || !reference.isU32(stateKeyVersion)) throw new reference.McpError('context', 'input')
      return policy
    }, (changed) => {
      const full = { ...entry, ...changed } as never as core.McpToolPolicyContext
      const descriptor = reference.objectDescriptor('mcpToolPolicy', { ...full, revision: full.policyRevision, keyVersion: full.stateKeyVersion })
      return reference.openObject(rawKeys.mcpToolPolicy, descriptor, core.sealMcpToolPolicy(handles.policyKey, full, policy as never), { references })
    })
  })

  it('tool references', async () => {
    const name = fc.oneof(toolName, text).filter((value) => value.isWellFormed())
    await compare('mcpToolRef', runs.small / 2, fc.oneof(name, fc.constant('\ud800')), (value) => { if (!value.isWellFormed()) throw new reference.McpError('payload', 'surrogate'); return references.toolRef(value) }, (value) => {
      if (!value.isWellFormed()) throw new Error('a JavaScript text with an unpaired surrogate never reaches the core')
      return core.mcpToolRef(handles.catalogKey, entry, value)
    })
  })

  it('raw tools/list responses', async () => {
    const scalar = fc.constantFrom('null', 'true', '0', '-0', '1e300', '1e999', '1.0', '1E5', '18446744073709551615', '9007199254740993', '5e-324', '""', '"x"', '"\\u0061"', '"\\ud800"', '"\\ud83d\\ude00"', '{}', '[]')
    const { value: raw } = fc.letrec<{ value: string }>((tie) => ({ value: fc.oneof({ maxDepth: 3 }, scalar, scalar,
      fc.array(tie('value'), { maxLength: 3 }).map((items) => `[${items.join(',')}]`),
      fc.array(fc.tuple(fc.constantFrom('a', 'b', '__proto__', 'type', '\\u0061', '\\ud800', 'é', ''), tie('value')), { maxLength: 3 }).map((members) => `{${members.map(([key, value]) => `"${key}":${value}`).join(',')}}`)) }))
    const object = fc.array(fc.tuple(fc.constantFrom('type', 'a', 'readOnlyHint', 'destructiveHint'), raw), { maxLength: 3 }).map((members) => `{${members.map(([key, value]) => `"${key}":${value}`).join(', ')}}`)
    const nested = fc.constantFrom(63, 64, 65, 123, 124, 125, 126).map((levels) => `${'{"a":'.repeat(levels - 1)}{}${'}'.repeat(levels - 1)}`)
    const long = fc.constantFrom(255, 256, 257, 4080, 4090, 8191, 8192, 8193).map((length) => JSON.stringify('é'.repeat(length >> 1) + 'x'.repeat(length & 1)))
    const member = fc.oneof(
      { weight: 3, arbitrary: fc.tuple(fc.constant('name'), fc.oneof({ weight: 8, arbitrary: fc.nat(40).map((index) => `"t${index}"`) }, { weight: 1, arbitrary: toolName.map((value) => JSON.stringify(value)) }, { weight: 1, arbitrary: raw })) },
      { weight: 2, arbitrary: fc.tuple(fc.constantFrom('title', 'description'), fc.oneof(text.map((value) => JSON.stringify(value)), long, raw)) },
      { weight: 2, arbitrary: fc.tuple(fc.constantFrom('inputSchema', 'outputSchema'), fc.oneof({ weight: 4, arbitrary: object }, { weight: 1, arbitrary: nested }, { weight: 1, arbitrary: raw })) },
      { weight: 1, arbitrary: fc.tuple(fc.constant('annotations'), fc.oneof({ weight: 4, arbitrary: object }, { weight: 1, arbitrary: nested }, { weight: 1, arbitrary: long.map((value) => `{"title":${value}}`) })) },
      { weight: 1, arbitrary: fc.tuple(fc.constantFrom('icons', 'n\\u0061me', '_meta', '\\ud800'), raw) },
    )
    const tool = fc.oneof({ weight: 12, arbitrary: fc.tuple(fc.nat(400).map((index) => `"name":"t${index}"`), fc.uniqueArray(member, { maxLength: 4, selector: ([key]) => key })).map(([name, members]) => `{${[name, ...members.filter(([key]) => key !== 'name').map(([key, value]) => `"${key}" : ${value}`)].join(',')}}`) },
      { weight: 2, arbitrary: fc.array(member, { maxLength: 5 }).map((members) => `{${members.map(([key, value]) => `"${key}":${value}`).join(',')}}`) }, { weight: 1, arbitrary: raw })
    const result = fc.tuple(fc.array(tool, { maxLength: 6 }), fc.constantFrom('', '', '', '', '', ',"nextCursor":null', ',"nextCursor":"2"', ',"nextCursor":""', ',"nextCursor":1', ',"resultType":"complete"', ',"resultType":"partial"', ',"tools":[]', ',"_meta":{}'), fc.constantFrom('', '', '', '', '', '"error":null,', '"error":{},', '"id":1,', '"result":{},', '﻿'))
      .map(([tools, rest, first]) => `{${first}"result":{"tools":[${tools.join(',')}]${rest}}}`)
    const messages = fc.oneof({ weight: 6, arbitrary: result.map((page) => [page]) }, { weight: 1, arbitrary: fc.tuple(fc.array(tool, { maxLength: 3 }), result).map(([tools, last]) => [`{"result":{"tools":[${tools.join(',')}],"nextCursor":"n"}}`, last]) }, { weight: 1, arbitrary: edited(result).map((page) => [page]) })
    const limit = fc.constantFrom(0, 2, 400, 1_000, 3_000, 10_000, 1_000_000)
    const wellFormed = fc.tuple(messages, limit).filter(([texts]) => texts.every((value) => value.isWellFormed()))
    await compare('listMcpTools', runs.lists, wellFormed, ([texts]) => listTools(texts), ([texts]) => core.listMcpTools(texts))
    await compare('reduceMcpCatalog', runs.lists, wellFormed, ([texts, bytes]) => {
      const tools = reference.reduceCatalog(listTools(texts), bytes)
      return tools.map((value: unknown) => [value, references.toolDigest(value)])
    }, ([texts, bytes]) => core.reduceMcpCatalog(core.listMcpTools(texts), bytes).map((value) => [value, core.mcpToolDigest(handles.catalogKey, entry, value)]))
    await compare('mcpToolChanged', runs.lists, fc.tuple(messages, messages, limit).filter(([left, right]) => [...left, ...right].every((value) => value.isWellFormed())), ([left, right, bytes]) => {
      const stored = reference.reduceCatalog(listTools(left), bytes); const listed = [...listTools(left).tools, ...listTools(right).tools]
      return stored.map((value: unknown) => listed.map((other) => reference.toolChanged(value, other)))
    }, ([left, right, bytes]) => {
      const stored = core.reduceMcpCatalog(core.listMcpTools(left), bytes); const listed = [...core.listMcpTools(left).tools, ...core.listMcpTools(right).tools]
      return stored.map((value) => listed.map((other) => core.mcpToolChanged(value, other)))
    })
  })

  it('writing access reasons', async () => {
    const { publicKey } = await generateAgentMessageKeyPair()
    const document = { reason: 'Synthetic reason', mcpScope: { kind: 'selected', tools: ['delete_all', 'query-run'] } } as Json
    const sizes = fc.constantFrom(4040, 4041, 4042, 4043, 4095, 4096, 4097).map((length) => ({ reason: 'x'.repeat(length), mcpScope: { kind: 'all' } }) as Json)
    // The writer trims, so a text it would change is left out. Only these two members can be given.
    const input = fc.oneof({ weight: 5, arbitrary: mutated(document, (path) => path.length === 1) }, { weight: 1, arbitrary: edited(fc.constant('Reason')).map((reason) => ({ reason, mcpScope: { kind: 'all' } }) as Json) }, { weight: 1, arbitrary: sizes })
      .filter((value: any) => typeof value.reason === 'string' && value.reason.trim() === value.reason && value.reason.isWellFormed() && !/^\p{White_Space}|\p{White_Space}$/u.test(value.reason))
    await compare('access reason', runs.small / 4, input, (value) => { reference.checkAccessReason(value); return true }, (value: any) => {
      sealMcpAccessReason(value.reason, value.mcpScope, { ...entry, grantId: ids.grantId, agentId: ids.agentId, memberKeyGeneration: 1, agentMessageKeyVersion: 1 }, publicKey)
      return true
    })
  })

  it('opening access reasons', async () => {
    const document = { reason: 'Synthetic reason', mcpScope: { kind: 'selected', tools: ['delete_all', 'query-run'] } } as Json
    const input = fc.oneof({ weight: 5, arbitrary: jsonText(mutated(document)) }, { weight: 1, arbitrary: fc.integer({ min: 4070, max: 4100 }).map((bytes) => reference.canonical(limitCases['plaintext.accessReason.plaintextBytes'](bytes).value) as string) })
    const { seal, open } = await accessReasons()
    await compare('open access reason', runs.reasons, input, (json) => { const value = reference.parseCanonical(utf8(json)); reference.checkAccessReason(value); return value }, (json) => open(seal(utf8(json))))
  })

  it('packages', async () => {
    const vector = fixture.packages.positive.find(({ name }) => name === 'header-selected')!
    const signer = { privateKey: hex(fixture.keys.vaultSigning.current.privateKeyHex), publication: fixture.keys.vaultSigning.current.publication }
    const recipient = reference.recipientKey(hex(fixture.keys.agentEncryption.privateKeyHex), 2)
    const { vaultSigningKey: _name, ...expected } = vector.expected
    const signed = new Set(['vaultSigningKeyVersion', 'vaultSigningKeyFingerprint', 'signatureSuiteId', 'producerSignature', 'encodedPackageCiphertext'])
    const container = JSON.parse(Buffer.from(vector.package.encodedPackageCiphertext, 'base64url').toString()) as Json
    const input = fc.oneof(
      mutated(vector.package as unknown as Json, ([first]) => signed.has(String(first))).map((value) => reference.signPackage(value, signer)),
      mutated(container).map((value) => reference.signPackage({ ...vector.package, encodedPackageCiphertext: Buffer.from(reference.canonical(value)).toString('base64url') }, signer)),
    )
    await compare('package', runs.packages, input, (value) => reference.openPackage(value, recipient, { ...expected, vaultSigningKey: signer.publication }),
      (value) => openMcpAccessPackageAsAgent(value, hex(fixture.keys.agentEncryption.privateKeyHex), { ...expected, vaultSigningPublication: signer.publication } as never))
    const secret = fixture.entry.memberSecrets.header.content
    const payload = mutated({ scope: vector.scope, server: secret.server, extraHeaders: secret.extraHeaders, stateKey: secret.stateKey, catalogKey: secret.catalogKey, policyKey: secret.policyKey, signInEntryId: secret.signInEntryId, secret: 'synthetic' } as unknown as Json)
    const grant = { ...vector.package, mcpEntryId: ids.entryId }
    await compare('package payload', runs.packages, payload, (changes: any) => reference.openPackage(sealed(changes), recipient, { ...expected, vaultSigningKey: signer.publication }),
      (changes: any) => openMcpAccessPackageAsAgent(sealed(changes), hex(fixture.keys.agentEncryption.privateKeyHex), { ...expected, vaultSigningPublication: signer.publication } as never))
    function sealed({ secret: keySecret, ...changes }: any) {
      const randomness = { packageDek: new Uint8Array(32).fill(1), nonce: new Uint8Array(24).fill(2), encapsulation: new Uint8Array(64).fill(3) }
      return reference.sealPackage({ grant, content: secret, keySecret: 'synthetic', scope: vector.scope, recipient, signer, randomness, mutate: (value: any) => ({ ...value, ...changes, auth: { ...value.auth, secret: keySecret } }) }).package
    }
  })

  it('submission content', async () => {
    const [oauth, header] = submissions.positive.map(({ payload }) => payload.content as unknown as Json)
    const { manifest, keys, identity } = await approver()
    await compare('submission content', runs.submissions, fc.oneof(mutated(oauth), mutated(header)), (content) => { reference.checkSubmissionContent(reference.parseCanonical(utf8(reference.canonical(content)))); return content }, async (content: any) => {
      const built = buildAgentSubmission({ ...identity, submissionKind: 1, entryType: 5, target: { kind: 'new' }, approverManifest: manifest, payload: content, label: 'Synthetic' })
      const opened = await openSubmissionAsApprover(built.submission, { ...identity, agentSigningKey: built.agentSigningKey, approverKeys: keys }) as unknown as { content: unknown }
      return opened.content
    })
    // "NFC UTF-8, 1..256 bytes", from agent-submission/v1. The reference of v3 is a generator, not a module.
    const { labelUtf8Bytes } = submissionContract.limits
    const length = fc.integer({ min: labelUtf8Bytes - 2, max: labelUtf8Bytes + 2 }).chain((bytes) => fc.constantFrom('x'.repeat(bytes), 'é'.repeat(bytes / 2), 'x' + 'é'.repeat(bytes / 2)))
    await compare('submission label', runs.submissions, fc.oneof(text, length).filter((label) => label.isWellFormed()), (label) => {
      if (label === '' || label.normalize('NFC') !== label || utf8(label).length > labelUtf8Bytes) throw new reference.McpError('payload', 'label')
      return label
    }, async (label) => {
      const built = buildAgentSubmission({ ...identity, submissionKind: 1, entryType: 5, target: { kind: 'new' }, approverManifest: manifest, payload: header as Record<string, unknown>, label })
      const opened = await openSubmissionAsApprover(built.submission, { ...identity, agentSigningKey: built.agentSigningKey, approverKeys: keys }) as unknown as { label: unknown }
      return opened.label
    })
  })
})

/**
 * The contract is the authority here, not the reference: the document at a limit is accepted and
 * the one above it refused. `limitCases` has a case for every number `contract.json` declares.
 */
describe('MCP: the core keeps the limits of the contract', async () => {
  const reasons = await accessReasons()
  const submission = await approver()
  const secretWith = (content: unknown) => parseMemberSecret(utf8(JSON.stringify({ ...fixture.entry.memberSecrets.oauth, content })))
  const listed = (responses: string[]) => { const list = core.listMcpTools(responses); if (list.skippedToolCount > 0) throw new Error('skipped'); return list }
  const openCatalog = (tools: unknown[], removedTools: unknown[] = []) => {
    const catalog = relinked({ ...positive('empty-catalog') as object, tools, removedTools } as never)
    return coreObjects.mcpCatalog.open(sealBytes('mcpCatalog', utf8(reference.canonical(catalog))))
  }
  const readers: Record<string, (value: any, purpose: string) => unknown> = {
    memberSecretContent: secretWith,
    agentDiscovery: (value) => parseAgentDiscovery(utf8(JSON.stringify(value))),
    submissionContent: async (content) => {
      const built = buildAgentSubmission({ ...submission.identity, submissionKind: 1, entryType: 5, target: { kind: 'new' }, approverManifest: submission.manifest, payload: content, label: 'Synthetic' })
      return openSubmissionAsApprover(built.submission, { ...submission.identity, agentSigningKey: built.agentSigningKey, approverKeys: submission.keys })
    },
    tool: (tool) => openCatalog([{ ...tool, change: null, toolDigest: '' }]),
    catalogTools: (tools) => openCatalog(tools.map((tool: object) => ({ ...tool, toolDigest: '' }))),
    listedTool: ({ name, annotations }) => listed([`{"result":{"tools":[${JSON.stringify({ name, annotations })}]}}`]),
    removedTools: (value) => openCatalog([], value),
    responses: listed,
    mcpGrantScope: (value) => coreObjects.mcpGrantScope.open(sealBytes('mcpGrantScope', utf8(reference.canonical(value)))),
    accessReason: (value) => reasons.open(reasons.seal(utf8(reference.canonical(value)))),
    plaintextSize(bytes, purpose) {
      try { coreObjects[purpose].open(sealBytes(purpose, new Uint8Array(bytes).fill(0x78))) } catch (error) { if (!/has an invalid encoding|does not match its declared profile/.test((error as Error).message)) throw error }
    },
  }
  const changed = (document: Json, changes: { path: Path, value?: unknown }[]) => {
    const result = clone(document)
    for (const { path, value } of changes) {
      const parent = at(result, path.slice(0, -1))
      if (value === undefined) delete parent[path.at(-1)!]
      else parent[path.at(-1)!] = clone(value)
    }
    return result
  }
  const ruleReaders: typeof readers = {
    ...readers,
    // The reader compares the copy with the MemberSecret's state key version; here it is the copy's own.
    mcpGrantScope: (value) => core.openMcpGrantScope(vaultKey, { ...context, stateKeyVersion: Number.isSafeInteger(value?.stateKeyVersion) && value.stateKeyVersion > 0 ? value.stateKeyVersion : 1 },
      sealBytes('mcpGrantScope', utf8(reference.canonical(value)))),
    memberSecret: (value) => parseMemberSecret(utf8(JSON.stringify(value))),
    listedTools: (value) => core.reduceMcpCatalog(value, 1_000_000),
  }
  it('decides every rule case as the contract says', async () => {
    const wrong: string[] = []
    for (const { name, base, changes, accepted, code } of ruleCases.cases as { name: string, base: keyof typeof ruleCases.bases, changes: { path: Path, value?: unknown }[], accepted: boolean, code?: string }[]) {
      const { kind, document } = ruleCases.bases[base]
      const read = ruleReaders[kind] ?? ((value: unknown) => coreObjects[kind].open(sealBytes(kind, utf8(reference.canonical(value)))))
      const result = await (async () => read(changed(document as Json, changes), kind))().then(() => true, (error: Error) => error.message)
      if ((result === true) !== accepted || (code !== undefined && result !== code)) wrong.push(`${name}: ${result}`)
    }
    expect(wrong).toEqual([])
  })

  // No whole document reaches these two: another limit always applies first.
  const unreachable = ['json', 'accessReasonWithoutByteLimit']
  type DocumentAt = (limit: number) => { kind: string, purpose: string, value: unknown }
  const cases = Object.entries(limitCases as Record<string, DocumentAt | DocumentAt[]>)
    .flatMap(([path, documents]) => [documents].flat().map((documentAt) => [path, documentAt] as const)).map(([path, at]) => ({ path, at, limit: path.split('.').reduce<any>((node, part) => Array.isArray(node) ? node.find(({ name }) => name === part) : node[part], reference.contract) as number }))
    .filter(({ at, limit }) => !unreachable.includes(at(limit).kind))

  it.each(cases)('$path: $limit', async ({ at, limit }) => {
    const read = async ({ kind, purpose, value }: { kind: string, purpose: string, value: unknown }) => readers[kind](value, purpose)
    await expect(read(at(limit))).resolves.not.toThrow()
    await expect(read(at(limit + 1))).rejects.toThrow()
  })
})

/** Access reasons sealed by the reference, because the writer of the core refuses a wrong one. */
async function accessReasons() {
  const [signatureContext, wrapperSuiteId] = ['PLDNV2SIG:ENCRYPTED-REASON:', 'palladin-xwing-v1']
  const u16 = (value: number) => Uint8Array.of(value >> 8, value & 0xff)
  const sized = (value: string) => reference.concat(u16(value.length), utf8(value))
  const wrapper = createKeyWrapper(wrapperRegistry, { [wrapperSuiteId]: xwingV1 })
  const signatures = createSignatureSuites(signatureRegistry, { [hybridV1.id]: hybridV1 })
  const vaultKey = importKey('vault-key', new Uint8Array(32).fill(5))
  const message = await generateAgentMessageKeyPair()
  const privateEnvelope = sealVaultDerivedKey(vaultKey, {
    protocolVersion: 2, cryptoSuiteId: 'palladin-vault-xchacha-v1', purpose: 3, scope: { organizationId: ids.organizationId, vaultId: ids.vaultId },
    resourceRevision: '1', keyVersion: 4, memberKeyGeneration: 1, binding: { wrappingVaultKeyVersion: 1 },
  } as never, message.privateKey)
  const { publication, privateKeyHex } = submissions.keys.agentSigning
  const ed25519 = new Uint8Array(32).fill(7)
  const agentSigning = { publicKey: toBase64(ed25519), keyVersion: 1, keyFingerprint: toBase64Url(fingerprint32ByteKey(ed25519, SIGNING_KEY_KIND.agentSigning)), current: publication }
  const expected = { ...entry, grantId: ids.grantId, agentId: ids.agentId, vaultAgentMessageKeySuiteId: message.keySuiteId }

  const scope = { ...entry, grantOrRequestId: ids.grantId, agentId: ids.agentId }
  const recipientFingerprint = reference.b64(xwingV1.fingerprint(message.publicKey, 4, 2))
  const descriptor = {
    protocolVersion: 2, cryptoSuiteId: 'palladin-vault-xchacha-v1', purpose: 'encryptedReason', scope, resourceRevision: '1', keyVersion: 1, memberKeyGeneration: 1,
    binding: { wrapperSuiteId, recipientKeyVersion: 4, recipientKeyFingerprint: recipientFingerprint, requestedMethods: 8 },
  }
  const aad = reference.envelopeAad(descriptor)
  const wrapped = {
    protocolVersion: 2, wrapperSuiteId, scope, resourceRevision: '1', wrappedKeyVersion: 1, memberKeyGeneration: 1,
    recipientKeyVersion: 4, recipientFingerprint, parentDescriptorHash: reference.b64(reference.sha256(aad)),
  }
  const dek = new Uint8Array(32).fill(9)
  const encodedSealedKeyPackage = wrapper.seal({ ...wrapped, purpose: 3, recipientKeyKind: 4 }, dek, { suiteId: wrapperSuiteId, keyKind: 4, keyVersion: 4, publicKey: message.publicKey }, new Uint8Array(64).fill(3)) as string
  return {
    seal(plaintext: Uint8Array) {
      const { encodedSuitePayload } = reference.sealPlaintext(dek, descriptor, plaintext, new Uint8Array(24).fill(4))
      const transcript = reference.concat(
        utf8(signatureContext), u16(2), sized(publication.signatureSuiteId), Uint8Array.of(0, 0, 0, publication.keyVersion), aad, Buffer.from(encodedSuitePayload, 'base64url'), sized(wrapperSuiteId), Buffer.from(encodedSealedKeyPackage, 'base64url'),
      )
      return {
        descriptor: { ...descriptor, purpose: 9 }, encodedSuitePayload, wrappedReasonDek: { descriptor: { ...wrapped, purpose: 3, recipientKeyKind: 4 }, encodedSealedKeyPackage },
        signatureSuiteId: publication.signatureSuiteId, agentSigningKeyVersion: publication.keyVersion,
        agentSignature: signatures.sign(publication.signatureSuiteId, hex(privateKeyHex), signatureContext, transcript, { mldsaRandomness: new Uint8Array(32) }),
      }
    },
    open: (envelope: unknown) => core.openMcpAccessReason(envelope as never, [privateEnvelope] as never, vaultKey, agentSigning, expected),
  }
}

/** A fresh approver key set, as a first administrator creates it. */
async function approver() {
  const memberId = ids.otherId
  const member = await generateRecipientKeyPairHandle()
  const memberKey = { keySuiteId: member.keySuiteId, privateKey: member.privateKey }
  const recipient = {
    memberId, memberKeyVersion: 1, memberKeySuiteId: member.keySuiteId, hasWrap: false, memberPublicKey: toBase64Url(member.publicKey),
    memberKeyFingerprint: toBase64Url(computeRecipientFingerprint(member.keySuiteId, 5, member.publicKey)),
  }
  const { organizationId, agentId } = ids
  const { manifest, wraps } = await buildApproverKeySetChange({ kind: 'bootstrap', organizationId, memberId, memberKey, challenge: { issuedAt: '2026-12-11T10:00:00Z', approverSetRevision: '1', approvers: [recipient] } })
  const keys = await openOwnApproverKeys(manifest, wraps, { organizationId, memberId, memberKeyVersion: 1, memberKey })
  return { manifest, keys, identity: { organizationId, agentId, submissionId: ids.grantId } }
}
