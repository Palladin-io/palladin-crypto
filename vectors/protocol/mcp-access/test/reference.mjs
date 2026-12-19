import crypto from 'node:crypto'
import fs from 'node:fs'
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js'
import tr46 from 'tr46'
import { WrapperError, createKeyWrapper, xwingV1 } from '../../key-wrapper/test/reference.mjs'
import { SignatureSuiteError, composite, createSignatureSuites, hybridV1 } from '../../signature-suite/test/reference.mjs'

const read = (relative) => JSON.parse(fs.readFileSync(new URL(`../../${relative}`, import.meta.url), 'utf8'))
export const contract = read('mcp-access/v1/contract.json')
const keyWrapper = createKeyWrapper(read('key-wrapper/v1/registry.json'), { [contract.suites.packageDekWrapper]: xwingV1 })
const signatures = createSignatureSuites(read('signature-suite/v1/registry.json'), { [contract.suites.packageSignature]: hybridV1 })

export { xchacha20poly1305 }

export class McpError extends Error {
  constructor(stage, detail) {
    super(`${stage}: ${detail}`)
    this.stage = stage
  }
}
const rules = contract.plaintext
const fail = (stage, detail) => { throw new McpError(stage, detail) }

export const utf8 = (value) => new Uint8Array(Buffer.from(value, 'utf8'))
export const concat = (...parts) => new Uint8Array(Buffer.concat(parts))
export const b64 = (bytes) => Buffer.from(bytes).toString('base64url')
export const hex = (bytes) => Buffer.from(bytes).toString('hex')
export const fromHex = (value) => new Uint8Array(Buffer.from(value, 'hex'))
export const sha256 = (bytes) => new Uint8Array(crypto.createHash('sha256').update(bytes).digest())
const hmac = (key, ...parts) => new Uint8Array(crypto.createHmac('sha256', key).update(concat(...parts)).digest())
const hkdf = (key, info) => new Uint8Array(crypto.hkdfSync('sha256', key, new Uint8Array(0), info, 32))
const u16 = (value) => { const out = Buffer.alloc(2); out.writeUInt16BE(value); return out }
const u32 = (value) => { const out = Buffer.alloc(4); out.writeUInt32BE(value); return out }
const u64 = (value) => { const out = Buffer.alloc(8); out.writeBigUInt64BE(BigInt(value)); return out }
const uuid = (value) => fromHex(value.replaceAll('-', ''))
const ascii16 = (value) => concat(u16(value.length), utf8(value))

/** RFC 8785: JSON.stringify is the ECMAScript serialization the RFC refers to; keys sort by UTF-16 code unit. */
export function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`
  if (value !== null && typeof value === 'object') {
    return `{${Object.keys(value).filter((key) => value[key] !== undefined).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`
  }
  return JSON.stringify(value)
}

export function fromB64(value, length, stage = 'shape') {
  const bytes = typeof value === 'string' ? new Uint8Array(Buffer.from(value, 'base64url')) : undefined
  if (!bytes || b64(bytes) !== value || (length !== undefined && bytes.length !== length)) fail(stage, 'base64url')
  return bytes
}

const compareBytes = (left, right) => Buffer.compare(Buffer.from(left), Buffer.from(right))
const ascending = (values) => values.every((value, index) => index === 0 || compareBytes(values[index - 1], value) < 0)
export const isUuid = (value) => typeof value === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value)
export const isRevision = (value) => typeof value === 'string' && /^[1-9]\d{0,19}$/.test(value) && BigInt(value) <= 0xffffffffffffffffn
export const isU32 = (value) => Number.isInteger(value) && value > 0 && value <= 0xffffffff
const ensure = (condition, detail) => { if (!condition) fail('payload', detail) }

function closed(value, required, optional = []) {
  ensure(value !== null && typeof value === 'object' && !Array.isArray(value), 'object')
  ensure(required.every((key) => Object.hasOwn(value, key)), 'missing field')
  ensure(Object.keys(value).every((key) => required.includes(key) || optional.includes(key)), 'unknown field')
  return value
}

// --- Plaintext rules -------------------------------------------------------------------------

/** Text with a meaning of its own: NFC, so that two clients compare and show the same characters. */
const structural = (value, units = Infinity) => ensure(typeof value === 'string' && value.length > 0 && value.length <= units && value.isWellFormed() && value.normalize('NFC') === value, 'structural text')
const text = (value) => ensure(typeof value === 'string' && value.length > 0 && value.isWellFormed(), 'text')
const nullable = (value, check) => { if (value !== null) check(value) }
/** Compared field by field: Date.parse takes 30 February and 24:00 and moves them to another day. */
function isInstant(value) {
  const match = typeof value === 'string' && /^(\d{4})-(\d{2})-(\d{2})T([01]\d|2[0-3]):[0-5]\d:[0-5]\d(\.\d{0,5}[1-9])?Z$/.exec(value)
  if (!match) return false
  const [year, month, day] = match.slice(1, 4).map(Number)
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0)
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
  return month >= 1 && month <= 12 && day >= 1 && day <= days[month - 1]
}
const instant = (value) => ensure(isInstant(value), 'instant')
const toolName = (value) => { ensure(typeof value === 'string' && new RegExp(rules.catalog.namePattern).test(value), 'tool name'); return value }
const key32 = (value) => fromB64(value, 32, 'payload')

/** A stored host must already be what the URL standard gives for it. */
const storedHost = (value) => ensure(typeof value === 'string' && /^[\x21-\x7e]+$/.test(value) && publicHost(`https://${value}`) === value, 'host')

const REFUSED_IN_URL = new RegExp(`[${rules.memberSecretContent.server.urlRefusedCodePoints.map((range) => range.split('-').map((point) => `\\u{${point}}`).join('-')).join('')}]`, 'u')
/**
 * The authority of an address in the one form every parser reads alike: exactly `https://`, then
 * up to the first `/` or `?`, not empty and without `@` or `%`. Undefined otherwise.
 */
function authorityOf(value) {
  const match = /^https:\/\/([^/?]*)/i.exec(value)
  return match && match[1] !== '' && !/[@%]/.test(match[1]) ? match[1] : undefined
}
const ASCII = /^[\x21-\x7e]+$/
/** `asciiAuthority`: an issuer comes from metadata and has no stored host, so it is plain ASCII. */
export function publicHost(value, { asciiAuthority = false } = {}) {
  if (typeof value !== 'string' || !value.isWellFormed() || authorityOf(value) === undefined || (asciiAuthority && !ASCII.test(authorityOf(value))) || REFUSED_IN_URL.test(value) || value.normalize('NFC') !== value
    || Buffer.byteLength(value) > rules.memberSecretContent.server.urlUtf8Bytes) return undefined
  let url
  try { url = new URL(value) } catch { return undefined }
  const name = url.hostname.replace(/\.+$/, '')
  const local = name === 'localhost' || ['.localhost', '.local', '.internal'].some((suffix) => name.endsWith(suffix))
  const literal = url.hostname.startsWith('[') || /^\d+\.\d+\.\d+\.\d+$/.test(name)
  // Node takes a host with undecodable Punycode or a broken Bidi rule; the URL standard refuses both.
  const invalid = tr46.toUnicode(url.hostname, { checkBidi: true, checkJoiners: true }).error
  return url.username || url.password || local || literal || invalid || url.hostname.length > rules.memberSecretContent.server.hostBytes ? undefined : url.hostname
}

/** `https://host[:port]` of a server URL: ASCII lowercase host, no default port, no slash. */
export const serverOrigin = (url) => publicHost(url) === undefined ? undefined : new URL(url).origin
const issuerHost = (value) => publicHost(value, { asciiAuthority: true })

/**
 * Whether `resource` names the server: its URL with the stored host, or its origin. Compared as
 * text after lowering the scheme and the ASCII letters of the host; a path of only `/` counts as
 * empty. Nothing else is normalized.
 */
export function resourceMatches(server, resource) {
  const parts = (value) => { const authority = typeof value === 'string' ? authorityOf(value) : undefined; return authority && { authority, rest: value.slice('https://'.length + authority.length) } }
  const url = parts(server.url)
  const wanted = parts(resource)
  if (!url || !wanted || typeof server.host !== 'string') return false
  const port = /:[^:]*$/.exec(url.authority)?.[0] ?? ''
  const bare = (rest) => rest === '/' ? '' : rest
  const named = `https://${wanted.authority.replace(/[A-Z]+/g, (letters) => letters.toLowerCase())}${bare(wanted.rest)}`
  return named === `https://${server.host}${port}${bare(url.rest)}` || named === serverOrigin(server.url)
}

function scopes(value) {
  ensure(Array.isArray(value) && value.every((scope) => typeof scope === 'string' && /^[\x21\x23-\x5b\x5d-\x7e]+$/.test(scope)) && ascending(value), 'scopes')
}

function headerName(value) {
  ensure(typeof value === 'string' && /^[A-Za-z0-9!#$%&'*+\-.^_`|~]+$/.test(value), 'header name')
  const { forbiddenNames, forbiddenPrefixes } = rules.memberSecretContent.extraHeaders
  const name = value.toLowerCase()
  ensure(!forbiddenNames.some((item) => item.toLowerCase() === name) && !forbiddenPrefixes.some((item) => name.startsWith(item.toLowerCase())), 'forbidden header')
  return name
}
// eslint-disable-next-line no-control-regex
const headerValue = (value) => ensure(typeof value === 'string' && value.isWellFormed() && !/[\x00-\x08\x0a-\x1f\x7f-\x9f]/.test(value), 'header value')

/** `keyFields` are the fields an API key adds to header auth: they differ between MemberSecret, package and submission. */
function connection({ server, auth, extraHeaders }, keyFields) {
  closed(server, ['url', 'host'])
  const host = publicHost(server.url)
  ensure(host !== undefined && host === server.host, 'server')
  let reserved = 'authorization'
  if (auth?.kind === 'oauth') {
    closed(auth, rules.memberSecretContent.auth.oauth.requiredFields)
    ensure(issuerHost(auth.issuer) && publicHost(auth.resource), 'issuer or resource')
    if (!resourceMatches(server, auth.resource)) fail('mcp-resource-mismatch', 'resource')
    scopes(auth.scopes)
    nullable(auth.preRegisteredClient, (client) => {
      closed(client, ['clientId', 'clientSecret', 'tokenEndpointAuthMethod'])
      text(client.clientId)
      nullable(client.clientSecret, text)
      structural(client.tokenEndpointAuthMethod, rules.textUtf16Units.tokenEndpointAuthMethod)
    })
    nullable(auth.subject, text)
    nullable(auth.accountLabel, (label) => structural(label, rules.textUtf16Units.accountLabel))
  } else {
    ensure(auth?.kind === 'header', 'auth kind')
    closed(auth, ['kind', 'headerName', 'prefix', ...keyFields])
    reserved = headerName(auth.headerName)
    headerValue(auth.prefix)
    if (keyFields.includes('keyEntryId')) ensure(isUuid(auth.keyEntryId), 'keyEntryId')
    if (keyFields.includes('secret')) { text(auth.secret); headerValue(auth.secret) }
  }
  ensure(Array.isArray(extraHeaders) && extraHeaders.length <= rules.memberSecretContent.extraHeaders.maximum, 'extraHeaders')
  const names = [reserved, ...extraHeaders.map((header) => {
    closed(header, ['name', 'value'])
    headerValue(header.value)
    return headerName(header.name)
  })]
  ensure(new Set(names).size === names.length, 'duplicate header')
}

function keys({ stateKey, catalogKey, policyKey, signInEntryId }) {
  closed(stateKey, ['version', 'value'])
  ensure(isU32(stateKey.version), 'state key version')
  key32(stateKey.value)
  key32(closed(catalogKey, ['value']).value)
  key32(closed(policyKey, ['value']).value)
  nullable(signInEntryId, (id) => ensure(isUuid(id), 'signInEntryId'))
}

export function checkMemberSecretContent(content) {
  closed(content, rules.memberSecretContent.requiredFields)
  connection(content, ['keyEntryId'])
  keys(content)
  nullable(content.notes, (notes) => ensure(typeof notes === 'string' && notes.isWellFormed(), 'notes'))
  ensure(Array.isArray(content.customFields), 'customFields')
}

/** The three MCP discovery fields follow `discoverable`; notes and custom fields stay `never`. */
export function checkFieldAccess({ discoverable, agentFieldAccess, content }) {
  const discovery = rules.agentDiscovery.fields
  const custom = content.customFields.map(({ id }) => id)
  closed(agentFieldAccess, ['memberLabel', 'agentLabel', 'description', 'icon', 'color', 'entryType', ...discovery, 'mcp.connection', 'notes', ...custom])
  for (const [field, mode] of Object.entries(agentFieldAccess)) {
    if (discovery.includes(field) || field === 'agentLabel' || field === 'entryType') ensure(mode === (discoverable ? 'discovery' : 'never'), field)
    else if (field === 'description') ensure(['never', 'discovery'].includes(mode), field)
    else if (field === 'mcp.connection') ensure(['never', 'onGrantRuntime'].includes(mode), field)
    else ensure(mode === 'never', field)
  }
}

export const projectMemberIndex = (secret) => ({
  schema: 'palladin.member-index.v1', entryType: 'mcp', memberLabel: secret.memberLabel, description: secret.description,
  icon: secret.icon, color: secret.color, username: null, urlDomain: secret.content.server.host, customIndex: [],
})

export const projectAgentDiscovery = ({ agentLabel, agentFieldAccess, description, content }) => ({
  schema: 'palladin.agent-discovery.v1', entryType: 'mcp', agentLabel, capabilities: [],
  fields: [
    ...(agentFieldAccess.description === 'discovery' && description ? [{ id: 'description', value: description }] : []),
    { id: 'mcp.authKind', value: content.auth.kind },
    { id: 'mcp.catalogKey', value: content.catalogKey.value },
    { id: 'mcp.host', value: content.server.host },
  ],
})

export function checkAgentDiscovery(discovery) {
  closed(discovery, ['schema', 'entryType', 'agentLabel', 'capabilities', 'fields'])
  ensure(discovery.schema === 'palladin.agent-discovery.v1' && discovery.entryType === 'mcp' && canonical(discovery.capabilities) === '[]' && Array.isArray(discovery.fields), 'discovery')
  discovery.fields.forEach((field) => closed(field, ['id', 'value']))
  const [description] = discovery.fields.filter(({ id }) => id === 'description')
  ensure(canonical(discovery.fields.map(({ id }) => id)) === canonical([...(description ? ['description'] : []), ...rules.agentDiscovery.fields]), 'discovery fields')
  structural(discovery.agentLabel)
  if (description) { structural(description.value); ensure(Buffer.byteLength(description.value) <= rules.agentDiscovery.descriptionUtf8Bytes, 'description') }
  const [authKind, catalogKey, host] = discovery.fields.slice(-3).map(({ value }) => value)
  ensure(['header', 'oauth'].includes(authKind), 'authKind')
  key32(catalogKey)
  storedHost(host)
}

export function checkTokenState(state) {
  closed(state, rules.tokenState.requiredFields)
  ensure(state.schema === rules.tokenState.schema && issuerHost(state.issuer), 'token state')
  ensure(typeof state.serverOrigin === 'string' && serverOrigin(state.serverOrigin) === state.serverOrigin, 'serverOrigin')
  text(state.clientId)
  nullable(state.clientSecret, text)
  text(state.accessToken)
  headerValue(state.accessToken)
  nullable(state.accessTokenExpiresAt, instant)
  nullable(state.refreshToken, text)
  nullable(state.refreshTokenExpiresAt, instant)
  instant(state.obtainedAt)
  scopes(state.scopes)
  nullable(state.subject, text)
}

const DEFINITION = ['name', 'title', 'description', 'inputSchema', 'outputSchema', 'annotations']
const REDUCIBLE = rules.catalog.reduced.allowedFields

export const fieldDigest = (field, value) => sha256(concat(utf8(contract.domains.definitionField), Uint8Array.of(DEFINITION.indexOf(field) + 1), utf8(canonical(value))))
/** Without recursion or spreading: the size and shape of the value belong to an untrusted server. */
function depth(value) {
  let deepest = 0
  const pending = [[value, 1]]
  while (pending.length > 0) {
    const [node, level] = pending.pop()
    if (node === null || typeof node !== 'object') continue
    deepest = Math.max(deepest, level)
    for (const child of Object.values(node)) pending.push([child, level + 1])
  }
  return deepest
}
const canonicalBytes = (value) => Buffer.byteLength(canonical(value))

/** A tool as the listing returns it: the full definition, with every member present. */
export function checkListedTool(tool) {
  closed(tool, DEFINITION)
  nullable(tool.title, (title) => ensure(typeof title === 'string', 'title'))
  ensure(typeof tool.description === 'string', 'description')
  for (const field of ['inputSchema', 'outputSchema', 'annotations']) {
    ensure(tool[field] === null || (typeof tool[field] === 'object' && !Array.isArray(tool[field])), field)
    ensure(depth(tool[field]) <= rules.listing.readableDepth, `${field} depth`)
  }
  checkAnnotations(tool.annotations)
  return toolName(tool.name)
}
function checkAnnotations(annotations) {
  ensure(canonicalBytes(annotations) <= rules.catalog.annotationsBytes && depth(annotations) <= rules.catalog.maximumDepth, 'annotations')
}

/** Of a full definition or a stored tool: a reduced field contributes the digest listed for it. */
export const definitionDigest = (tool) => sha256(concat(utf8(contract.domains.definition), ...DEFINITION.map((field) =>
  tool.reduced?.[field] !== undefined ? fromB64(tool.reduced[field], 32, 'payload') : fieldDigest(field, tool[field]))))

function shorten(value, limit) {
  if (value === null || Buffer.byteLength(value) <= limit) return value
  let prefix = ''
  for (const character of value) {
    if (Buffer.byteLength(prefix + character) > limit - 3) break
    prefix += character
  }
  return `${prefix}…`
}

const isCount = (value) => Number.isInteger(value) && value >= 0 && value <= 0xffffffff

/** `listed` is the result of the tool listing. */
export function reduceCatalog(listed, maxBytes) {
  const { titleUtf8Bytes, descriptionUtf8Bytes, maximumDepth } = rules.catalog
  closed(listed, ['tools', 'skippedToolCount'])
  ensure(isCount(listed.skippedToolCount) && Array.isArray(listed.tools), 'listed tools')
  listed.tools.forEach(checkListedTool)
  const full = [...listed.tools].sort((left, right) => compareBytes(left.name, right.name))
  const at = (description, dropped) => full.map((tool) => {
    const stored = { ...tool, title: shorten(tool.title, titleUtf8Bytes), description: shorten(tool.description, description) }
    for (const field of ['inputSchema', 'outputSchema']) if (dropped.includes(field) || depth(tool[field]) > maximumDepth) stored[field] = null
    const reduced = REDUCIBLE.filter((field) => canonical(stored[field]) !== canonical(tool[field]))
    return { ...stored, reduced: reduced.length === 0 ? null : Object.fromEntries(reduced.map((field) => [field, b64(fieldDigest(field, tool[field]))])) }
  })
  const schemas = ['outputSchema', 'inputSchema']
  for (const [description, dropped] of [[descriptionUtf8Bytes, []], [descriptionUtf8Bytes, ['outputSchema']], [descriptionUtf8Bytes, schemas], [512, schemas], [128, schemas]]) {
    const tools = at(description, dropped)
    if (canonicalBytes(tools) > maxBytes) continue
    ensure(ascending(tools.map(submissionTool)), 'repeated tool')
    return tools
  }
  return fail('mcp-catalog-too-large', 'bytes')
}

/** Whether a stored tool differs from the listed one, or showed a shortened text the reduction never makes from it. */
export function toolChanged(stored, listed) {
  checkListedTool(listed)
  const limits = { title: [rules.catalog.titleUtf8Bytes], description: [rules.catalog.descriptionUtf8Bytes, 512, 128] }
  return !Buffer.from(definitionDigest(stored)).equals(definitionDigest(listed))
    || Object.entries(limits).some(([field, sizes]) => stored.reduced?.[field] !== undefined
      && !sizes.some((size) => shorten(listed[field], size) !== listed[field] && shorten(listed[field], size) === stored[field]))
}

function storedDefinition(tool, additional) {
  closed(tool, [...DEFINITION, 'reduced', ...additional])
  nullable(tool.title, (title) => ensure(typeof title === 'string' && Buffer.byteLength(title) <= rules.catalog.titleUtf8Bytes, 'title'))
  ensure(typeof tool.description === 'string' && Buffer.byteLength(tool.description) <= rules.catalog.descriptionUtf8Bytes, 'description')
  for (const field of ['inputSchema', 'outputSchema', 'annotations']) {
    ensure(tool[field] === null || (typeof tool[field] === 'object' && !Array.isArray(tool[field])), field)
    ensure(depth(tool[field]) <= rules.catalog.maximumDepth, `${field} depth`)
  }
  checkAnnotations(tool.annotations)
  nullable(tool.reduced, (reduced) => {
    closed(reduced, [], REDUCIBLE)
    ensure(Object.keys(reduced).length > 0, 'empty reduced')
    for (const [field, digest] of Object.entries(reduced)) {
      key32(digest)
      ensure(digest !== b64(fieldDigest(field, null)), 'reduced digest of null')
      ensure(field.endsWith('Schema') ? tool[field] === null : tool[field]?.endsWith('…') === true, 'reduced value')
    }
  })
  return toolName(tool.name)
}
const submissionTool = (tool) => storedDefinition(tool, [])

/** What a member approved: every shown byte, also the shortened text that no digest of the definition covers. */
export const approvedToolsDigest = (tools) => b64(sha256(concat(utf8(contract.domains.approvedTools),
  utf8(canonical(tools.map((tool) => Object.fromEntries(Object.entries(tool).filter(([field]) => field !== 'change'))))))))

function checkRemovedTools(removedTools) {
  ensure(Array.isArray(removedTools) && removedTools.length <= rules.catalog.maximumRemovedTools, 'removed tools')
  for (const removed of removedTools) { closed(removed, ['name', 'at']); toolName(removed.name); instant(removed.at) }
}

function checkCatalog(catalog, { references }) {
  closed(catalog, rules.catalog.requiredFields)
  ensure(catalog.schema === rules.catalog.schema, 'catalog schema')
  structural(catalog.protocolVersion, rules.textUtf16Units.protocolVersion)
  ensure(Array.isArray(catalog.tools), 'tools')
  const names = catalog.tools.map((tool) => {
    const name = storedDefinition(tool, ['toolDigest', 'change'])
    key32(tool.toolDigest)
    nullable(tool.change, (change) => { closed(change, ['kind', 'at']); ensure(['added', 'changed'].includes(change.kind), 'change'); instant(change.at) })
    return name
  })
  ensure(names.length <= rules.catalog.maximumTools && ascending(names), 'tool order')
  ensure(isCount(catalog.skippedToolCount), 'skippedToolCount')
  checkRemovedTools(catalog.removedTools)
  if (catalog.tools.some((tool) => references.toolDigest(tool) !== tool.toolDigest)) fail('reference', 'toolDigest')
  if (catalog.catalogRef !== references.catalogRef(catalog.tools)) fail('reference', 'catalogRef')
}

function checkPolicy(policy) {
  closed(policy, rules.toolPolicy.requiredFields)
  ensure(policy.schema === rules.toolPolicy.schema && typeof policy.autoApproveToolChanges === 'boolean' && typeof policy.agentsCanReconnect === 'boolean', 'policy')
  for (const field of ['approvedCatalogRef', 'approvedToolsDigest']) {
    if (policy.autoApproveToolChanges) ensure(policy[field] === null, field)
    else key32(policy[field])
  }
  ensure(Array.isArray(policy.classifications), 'classifications')
  ensure(ascending(policy.classifications.map((item) => {
    closed(item, ['tool', 'access'])
    ensure(rules.toolPolicy.access.includes(item.access), 'access')
    return toolName(item.tool)
  })), 'classification order')
}

function checkScope(scope, fields = []) {
  closed(scope, ['kind', ...fields], ['tools'])
  ensure(rules.grantScope.kind.includes(scope.kind), 'scope kind')
  ensure((scope.kind === 'selected') === Object.hasOwn(scope, 'tools'), 'scope tools')
  if (Object.hasOwn(scope, 'tools')) ensure(Array.isArray(scope.tools) && scope.tools.length >= 1 && scope.tools.length <= rules.grantScope.maximumTools && ascending(scope.tools.map(toolName)), 'scope tools')
}

const documentChecks = {
  mcpTokenState: checkTokenState,
  mcpCatalog: checkCatalog,
  mcpToolPolicy: checkPolicy,
  mcpCatalogProposal: checkCatalog,
  mcpGrantScope: checkGrantScope,
}

/** A member's copy of the scope. `stateKeyVersion` is the one of the opened MemberSecret. */
function checkGrantScope(scope, { stateKeyVersion } = {}) {
  checkScope(scope, ['schema', 'recipient', 'expiresAt', 'stateKeyVersion'])
  ensure(scope.schema === rules.grantScope.schema, 'scope schema')
  const { recipient } = scope
  closed(recipient, rules.grantScope.recipient.fields)
  ensure(isUuid(recipient.agentId) && isU32(recipient.agentAccessEpoch) && isU32(recipient.agentKeyVersion), 'recipient')
  key32(recipient.agentKeyFingerprint)
  nullable(scope.expiresAt, instant)
  ensure(isU32(scope.stateKeyVersion), 'stateKeyVersion')
  if (stateKeyVersion !== undefined && scope.stateKeyVersion !== stateKeyVersion) fail('context', 'stateKeyVersion')
}

/** Microseconds since the epoch of an instant in the one MCP form. */
const micros = (value) => BigInt(Date.parse(value.replace(/\.\d+Z$/, 'Z'))) * 1000n + BigInt((/\.(\d+)Z$/.exec(value)?.[1] ?? '').padEnd(6, '0'))

/**
 * Every seal after the member's decision takes the recipient and the expiry from the opened copy:
 * `sealedTo` is the Agent and key the producer is about to seal for, `now` the device clock.
 */
export function checkReseal(copy, sealedTo, stateKeyVersion, now) {
  checkGrantScope(copy, { stateKeyVersion })
  const { recipient } = copy
  if (recipient.agentId !== sealedTo.agentId || recipient.agentAccessEpoch !== sealedTo.agentAccessEpoch
    || recipient.agentKeyVersion !== sealedTo.keyVersion || recipient.agentKeyFingerprint !== sealedTo.fingerprint) fail('mcp-recipient-changed', 'recipient')
  if (copy.expiresAt !== null && micros(copy.expiresAt) <= micros(now)) fail('mcp-grant-expired', 'expiresAt')
}

/** One document or a part of it, for the limit tests. */
export const checkDocument = (kind, value, references) => ({ ...documentChecks, removedTools: checkRemovedTools, tool: submissionTool })[kind](value, { references })

/** The plaintext of an access request. `sizes: false` leaves out the byte limit of the whole plaintext. */
export function checkAccessReason(value, { sizes = true } = {}) {
  const limits = rules.accessReason
  closed(value, limits.requiredFields)
  text(value.reason)
  ensure(value.reason.length <= limits.reasonUtf16Units, 'reason')
  checkScope(value.mcpScope)
  if (sizes && canonicalBytes(value) > limits.plaintextBytes) fail('size', 'reason')
}

export function checkSubmissionContent(content) {
  closed(content, ['server', 'auth', 'extraHeaders', 'signInEntryId', 'catalog'], ['apiKey', 'tokenState'])
  connection(content, [])
  ensure(content.signInEntryId === null, 'signInEntryId')
  ensure((content.auth.kind === 'header') === Object.hasOwn(content, 'apiKey'), 'apiKey')
  if (Object.hasOwn(content, 'apiKey')) { text(closed(content.apiKey, ['value']).value); headerValue(content.apiKey.value) }
  if (Object.hasOwn(content, 'tokenState')) {
    checkTokenState(content.tokenState)
    ensure(content.auth.kind === 'oauth' && content.tokenState.issuer === content.auth.issuer, 'token state issuer')
    ensure(content.tokenState.serverOrigin === serverOrigin(content.server.url), 'token state origin')
  }
  closed(content.catalog, ['protocolVersion', 'tools', 'skippedToolCount'])
  ensure(isCount(content.catalog.skippedToolCount) && Array.isArray(content.catalog.tools), 'catalog')
  structural(content.catalog.protocolVersion, rules.textUtf16Units.protocolVersion)
  const names = content.catalog.tools.map(submissionTool)
  ensure(names.length <= rules.catalog.maximumTools && ascending(names), 'tool order')
}

// --- References, classification and scope ----------------------------------------------------

export function createReferences(catalogKey, { organizationId, vaultId, entryId }) {
  const { domains } = contract
  const key = hkdf(catalogKey, concat(utf8(domains.referenceKey), uuid(organizationId), uuid(vaultId), uuid(entryId)))
  return {
    key,
    toolRef: (name) => b64(hmac(key, utf8(domains.toolRef), utf8(name)).subarray(0, 16)),
    toolDigest: (tool) => b64(hmac(key, utf8(domains.toolDigest), definitionDigest(tool))),
    catalogRef: (tools) => b64(hmac(key, utf8(domains.catalogRef), utf8(canonical(tools.map(({ name, toolDigest }) => ({ name, toolDigest })))))),
  }
}

export function toolAccess(annotations, classification) {
  ensure(annotations === null || (typeof annotations === 'object' && !Array.isArray(annotations)), 'annotations')
  ensure(classification === null || rules.toolPolicy.access.includes(classification), 'classification')
  if (classification !== null) return classification
  const { readOnlyHint, destructiveHint } = annotations ?? {}
  if (readOnlyHint === true) return 'read'
  if (destructiveHint === true) return 'destructive'
  if (destructiveHint === false) return 'write'
  return readOnlyHint === false ? 'destructive' : 'unknown'
}

export const scopeIncludes = (scope, tool, access) =>
  scope.kind === 'selected' ? scope.tools.includes(tool) : contract.classification.scopes[scope.kind].includes(access)

// --- Envelopes -------------------------------------------------------------------------------

const SCOPE_BITS = Object.fromEntries(contract.envelopeEncoding.scopeBits.map(({ bit, name }) => [name, bit]))
const SCOPE_FIELDS = { organization: 'organizationId', vault: 'vaultId', entry: 'entryId', grantOrRequest: 'grantOrRequestId', agent: 'agentId' }
/** An encrypted reason is not an MCP object, but an access request uses its envelope. */
const REASON_PURPOSE = { id: 9, name: 'encryptedReason', scope: ['organization', 'vault', 'entry', 'grantOrRequest', 'agent'] }

export function objectDescriptor(purposeName, { organizationId, vaultId, entryId, grantId, revision, keyVersion = 1 }) {
  return {
    protocolVersion: contract.protocolVersion,
    cryptoSuiteId: contract.suites.envelopes,
    purpose: purposeName,
    scope: { organizationId, vaultId, entryId, ...(grantId ? { grantOrRequestId: grantId } : {}) },
    resourceRevision: revision,
    keyVersion,
    binding: {},
  }
}

const reasonBinding = ({ wrapperSuiteId, recipientKeyVersion, recipientKeyFingerprint, requestedMethods }) =>
  concat(ascii16(wrapperSuiteId), u32(recipientKeyVersion), fromB64(recipientKeyFingerprint, 32), u16(requestedMethods))

function encodeDescriptor(magic, descriptor, forAad) {
  const purpose = [...contract.envelopePurposes, REASON_PURPOSE].find(({ name }) => name === descriptor.purpose)
  const bitmap = purpose.scope.reduce((bits, field) => bits | SCOPE_BITS[field], 0)
  return concat(
    utf8(magic), u16(descriptor.protocolVersion), ascii16(descriptor.cryptoSuiteId), u16(purpose.id), u16(bitmap),
    ...purpose.scope.map((field) => uuid(descriptor.scope[SCOPE_FIELDS[field]])),
    ...(forAad ? [u64(descriptor.resourceRevision)] : []), u32(descriptor.keyVersion),
    ...(descriptor.memberKeyGeneration === undefined ? [Uint8Array.of(0)] : [Uint8Array.of(1), u32(descriptor.memberKeyGeneration)]),
    ...(forAad && purpose === REASON_PURPOSE ? [reasonBinding(descriptor.binding)] : []),
  )
}
export const envelopeAad = (descriptor) => encodeDescriptor('PLDNENV2', descriptor, true)
export const envelopeKdfInfo = (descriptor) => encodeDescriptor('PLDNKDF2', descriptor, false)
export const envelopePayloadKey = (key, descriptor) => hkdf(key, envelopeKdfInfo(descriptor))

export function sealObject(key, descriptor, document, nonce, references) {
  documentChecks[descriptor.purpose](document, { references })
  const plaintext = utf8(canonical(document))
  if (plaintext.length > plaintextLimit(descriptor)) fail('size', 'plaintext')
  return sealPlaintext(key, descriptor, plaintext, nonce)
}
const plaintextLimit = ({ purpose }) => contract.envelopePurposes.find(({ name }) => name === purpose).plaintextBytes

/** Seals without any check, for vectors that must fail after decryption. */
export function sealPlaintext(key, descriptor, plaintext, nonce) {
  const ciphertext = xchacha20poly1305(envelopePayloadKey(key, descriptor), nonce, envelopeAad(descriptor)).encrypt(plaintext)
  return { descriptor, encodedSuitePayload: b64(concat(nonce, ciphertext)) }
}

/** `nonce[24] || ciphertext || tag[16]`. Only a failed authentication is a refusal; a wrong key or AAD length is a defect here. */
export function openSealed(key, sealed, aad) {
  if (sealed.length < 40) fail('decrypt', 'length')
  const cipher = xchacha20poly1305(key, sealed.subarray(0, 24), aad)
  try { return cipher.decrypt(sealed.subarray(24)) } catch (error) {
    if (error.message === 'invalid tag') fail('decrypt', 'payload')
    throw error
  }
}

/** `expected` is built from authenticated context; the envelope's own descriptor is only compared with it. */
export function openObject(key, expected, envelope, { references, issuer, serverOrigin: expectedOrigin, approved, stateKeyVersion } = {}) {
  if (expected.purpose === 'mcpGrantScope' && stateKeyVersion === undefined) fail('context', 'stateKeyVersion')
  if (canonical(Object.keys(envelope).sort()) !== canonical(['descriptor', 'encodedSuitePayload'])) fail('context', 'envelope')
  if (canonical(envelope.descriptor) !== canonical(expected)) fail('context', 'descriptor')
  const sealed = fromB64(envelope.encodedSuitePayload)
  if (sealed.length > plaintextLimit(expected) + 40) fail('size', 'payload')
  const plaintext = openSealed(envelopePayloadKey(key, expected), sealed, envelopeAad(expected))
  const document = parseCanonical(plaintext)
  documentChecks[expected.purpose](document, { references, stateKeyVersion })
  if (expected.purpose === 'mcpTokenState') ensure(document.issuer === issuer && document.serverOrigin === expectedOrigin, 'issuer or origin')
  if (approved !== undefined && (document.catalogRef !== approved.catalogRef || approvedToolsDigest(document.tools) !== approved.toolsDigest)) fail('approval', 'catalog')
  return document
}

/**
 * The only reader of a decrypted MCP plaintext, also for submissions: UTF-8 without a byte order
 * mark, whole Unicode text in values and keys, and exactly the bytes RFC 8785 gives for the value.
 * The last rule also refuses repeated keys, other number forms and spaces.
 */
export function parseCanonical(bytes) {
  let source
  let value
  try {
    source = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes)
    value = JSON.parse(source)
  } catch (error) { if (error instanceof SyntaxError || error.code === 'ERR_ENCODING_INVALID_ENCODED_DATA') fail('payload', 'JSON'); throw error }
  ensure(depth(value) <= rules.documentDepth, 'document depth')
  ensure(isWellFormed(value), 'unpaired surrogate')
  ensure(canonical(value) === source, 'canonical JSON')
  return value
}

/** JSON.stringify writes an unpaired surrogate as an escape, so no comparison of texts finds one. */
function isWellFormed(value) {
  const pending = [value]
  while (pending.length > 0) {
    const node = pending.pop()
    if (typeof node === 'string' && !node.isWellFormed()) return false
    if (node === null || typeof node !== 'object') continue
    for (const [key, child] of Object.entries(node)) {
      if (!key.isWellFormed()) return false
      pending.push(child)
    }
  }
  return true
}

// --- McpAccess package -----------------------------------------------------------------------

const { transportFields } = contract.package
const OUTSIDE_AAD = ['encodedPackageCiphertext', 'vaultSigningKeyVersion', 'vaultSigningKeyFingerprint', 'signatureSuiteId', 'producerSignature']
const omit = (value, fields) => Object.fromEntries(Object.entries(value).filter(([key]) => !fields.includes(key)))
const packageAad = (value) => utf8(canonical(omit(value, OUTSIDE_AAD)))

const dekDescriptor = (value, aad) => ({
  protocolVersion: contract.protocolVersion,
  wrapperSuiteId: value.wrapperSuiteId,
  purpose: contract.package.dek.wrapperPurpose,
  scope: { organizationId: value.organizationId, vaultId: value.vaultId, entryId: value.mcpEntryId, grantOrRequestId: value.grantId, agentId: value.agentId },
  resourceRevision: value.packageRevision,
  wrappedKeyVersion: 1,
  recipientKeyKind: 1,
  recipientKeyVersion: value.recipientAgentKeyVersion,
  recipientFingerprint: value.recipientAgentKeyFingerprint,
  parentDescriptorHash: b64(sha256(concat(utf8(contract.domains.packageAad), aad))),
})

export const vaultSigningKey = (privateKey, keyVersion) => ({
  privateKey,
  publication: { signatureSuiteId: contract.suites.packageSignature, keyKind: 3, keyVersion, publicKey: b64(composite.publicKey(privateKey)) },
})
const fingerprint = (publication) => b64(signatures.fingerprint(publication))
const transcript = (value) => concat(utf8(contract.domains.packageSignature), u16(contract.protocolVersion), utf8(canonical(omit(value, ['producerSignature']))))

export function signPackage(value, signer) {
  const unsigned = {
    ...omit(value, ['producerSignature']),
    vaultSigningKeyVersion: signer.publication.keyVersion,
    vaultSigningKeyFingerprint: fingerprint(signer.publication),
    signatureSuiteId: signer.publication.signatureSuiteId,
  }
  return { ...unsigned, producerSignature: producerSignature(unsigned, signer) }
}
export const producerSignature = (value, signer) =>
  signatures.sign(signer.publication.signatureSuiteId, signer.privateKey, contract.domains.packageSignature, transcript(value), { mldsaRandomness: new Uint8Array(32) })

export const xwingFingerprint = (publicKey) => xwingV1.fingerprint(publicKey, 1, contract.protocolVersion)
export const recipientKey = (seed, keyVersion) => {
  const publicKey = xwingV1.publicKeyFromPrivateKey(seed)
  return { suiteId: contract.suites.packageDekWrapper, keyKind: 1, keyVersion, publicKey, privateKey: seed, fingerprint: b64(xwingV1.fingerprint(publicKey, 1, contract.protocolVersion)) }
}

export const packageBinding = (value) => Object.fromEntries(contract.package.payload.bindingFields.map((field) => [field, value[field]]))

/** `mutate` distorts the payload after its binding was built, for vectors that must fail in the last step. */
export function sealPackage({ grant, content, keySecret, scope, recipient, signer, randomness, mutate = (payload) => payload }) {
  const transport = {
    contractVersion: contract.contractVersion, organizationId: grant.organizationId, vaultId: grant.vaultId, mcpEntryId: grant.mcpEntryId,
    grantId: grant.grantId, agentId: grant.agentId, agentAccessEpoch: grant.agentAccessEpoch, mcpRevision: grant.mcpRevision,
    packageRevision: grant.packageRevision, scopeKind: scope.kind, scopes: grant.scopes, recipientAgentKeyVersion: recipient.keyVersion,
    recipientAgentKeyFingerprint: recipient.fingerprint, wrapperSuiteId: recipient.suiteId,
  }
  const payload = mutate({
    schema: contract.package.payload.schema, binding: packageBinding(transport), scope, server: content.server,
    auth: keySecret === undefined ? content.auth : { ...content.auth, secret: keySecret }, extraHeaders: content.extraHeaders,
    stateKey: content.stateKey, catalogKey: content.catalogKey, policyKey: content.policyKey, signInEntryId: content.signInEntryId,
  })
  const aad = packageAad(transport)
  const ciphertext = xchacha20poly1305(randomness.packageDek, randomness.nonce, aad).encrypt(utf8(canonical(payload)))
  const container = {
    schema: contract.package.container.schema, contractVersion: contract.contractVersion, packageRevision: grant.packageRevision,
    encodedSealedPackageDek: keyWrapper.seal(dekDescriptor(transport, aad), randomness.packageDek, recipient, randomness.encapsulation),
    encodedSuitePayload: b64(concat(randomness.nonce, ciphertext)),
  }
  return { package: signPackage({ ...transport, encodedPackageCiphertext: b64(utf8(canonical(container))) }, signer), payload }
}

function packageShape(value) {
  const shape = (condition, detail) => { if (!condition) fail('shape', detail) }
  shape(canonical(Object.keys(value).sort()) === canonical([...transportFields].sort()), 'fields')
  shape(value.contractVersion === contract.contractVersion, 'contract version')
  shape(['organizationId', 'vaultId', 'mcpEntryId', 'grantId', 'agentId'].every((field) => isUuid(value[field])), 'UUID')
  shape(['agentAccessEpoch', 'recipientAgentKeyVersion', 'vaultSigningKeyVersion'].every((field) => isU32(value[field])), 'u32')
  shape(isRevision(value.mcpRevision) && isRevision(value.packageRevision), 'revision')
  shape(rules.grantScope.kind.includes(value.scopeKind), 'scopeKind')
  shape(value.wrapperSuiteId === contract.suites.packageDekWrapper && value.signatureSuiteId === contract.suites.packageSignature, 'suite')
  fromB64(value.recipientAgentKeyFingerprint, 32)
  fromB64(value.producerSignature, hybridV1.signatureBytes)
  shape(Array.isArray(value.scopes), 'scopes')
  shape(value.scopes.every((scope) => scope !== null && typeof scope === 'object' && canonical(Object.keys(scope).sort()) === canonical(['entryId', 'entryRevision', 'isMcp']) && typeof scope.isMcp === 'boolean' && isUuid(scope.entryId) && isRevision(scope.entryRevision)), 'scope')
  const mcp = value.scopes.filter((scope) => scope.isMcp === true)
  shape(value.scopes.length >= 1 && value.scopes.length <= 2 && ascending(value.scopes.map(({ entryId }) => entryId)), 'scopes')
  shape(mcp.length === 1 && mcp[0].entryId === value.mcpEntryId && mcp[0].entryRevision === value.mcpRevision, 'MCP scope')
}

function verifyProducer(value, publication) {
  if (value.vaultSigningKeyVersion !== publication.keyVersion || value.vaultSigningKeyFingerprint !== fingerprint(publication)) fail('signature', 'signer')
  try {
    signatures.verify({
      pinned: { ...omit(publication, ['publicKey']), fingerprint: fingerprint(publication) },
      publication,
      envelope: { signatureSuiteId: value.signatureSuiteId, signature: value.producerSignature },
      context: contract.domains.packageSignature,
      message: transcript(value),
    })
  } catch (error) { if (error instanceof SignatureSuiteError && ['malformed-signature', 'verification-failed'].includes(error.code)) fail('signature', 'producer'); throw error }
}

export function openPackage(value, recipient, expected) {
  packageShape(value)
  verifyProducer(value, expected.vaultSigningKey)
  for (const field of ['organizationId', 'vaultId', 'mcpEntryId', 'grantId', 'agentId', 'agentAccessEpoch', 'mcpRevision', 'packageRevision', 'recipientAgentKeyVersion']) {
    if (value[field] !== expected[field]) fail('context', field)
  }
  const aad = packageAad(value)
  const containerBytes = fromB64(value.encodedPackageCiphertext)
  if (containerBytes.length > contract.package.maximumCiphertextContainerBytes) fail('size', 'container')
  const container = parseCanonical(containerBytes)
  closed(container, contract.package.container.requiredFields)
  ensure(container.schema === contract.package.container.schema && container.contractVersion === contract.contractVersion && container.packageRevision === value.packageRevision, 'container')
  let dek
  try { dek = keyWrapper.open(dekDescriptor(value, aad), container.encodedSealedPackageDek, recipient) } catch (error) {
    if (error instanceof WrapperError && ['malformed-package', 'recipient-mismatch', 'open-failed'].includes(error.code)) fail('decrypt', 'package DEK')
    throw error
  }
  const plaintext = openSealed(dek, fromB64(container.encodedSuitePayload, undefined, 'payload'), aad)
  const payload = parseCanonical(plaintext)
  closed(payload, contract.package.payload.requiredFields)
  ensure(payload.schema === contract.package.payload.schema, 'payload schema')
  checkScope(payload.scope)
  connection(payload, ['keyEntryId', 'secret'])
  keys(payload)
  const keyEntry = value.scopes.find((scope) => !scope.isMcp)?.entryId
  if (canonical(payload.binding) !== canonical(packageBinding(value)) || payload.scope.kind !== value.scopeKind || payload.auth.keyEntryId !== keyEntry) fail('binding', 'payload')
  return payload
}
