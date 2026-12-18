import fs from 'node:fs'
import { canonical, contract } from './reference.mjs'

const read = (relative) => JSON.parse(fs.readFileSync(new URL(`../../${relative}`, import.meta.url), 'utf8'))
const fixture = read('mcp-access/v1/fixture.json')
const proposal = read('agent-submission/v3/fixture.json').positive[0].payload.content
const clone = (value) => structuredClone(value)

const secret = (change) => { const value = clone(fixture.entry.memberSecrets.oauth.content); change(value); return { kind: 'memberSecretContent', value } }
const host = (bytes) => `${'x'.repeat(bytes - 12)}.example.com`
const key = (field) => (bytes) => secret((content) => { content[field].value = Buffer.alloc(bytes).toString('base64url') })
const nested = (levels) => Array.from({ length: levels - 1 }).reduce((inner) => ({ a: inner }), {})
const tool = (change = {}) => ({ name: 'a', title: null, description: '', inputSchema: null, outputSchema: null, annotations: null, ...change })
const stored = (change) => ({ kind: 'tool', value: { ...tool(change), reduced: null } })
const page = (entry, rest = '') => `{"result":{"tools":[${entry}]${rest}}}`
/** Every tool of the responses must be listed: a skipped one counts as refused. */
const list = (value) => ({ kind: 'responses', value })
const responseOf = (bytes) => { const [start, end] = page('', ',"x":"@"').split('@'); return start + 'x'.repeat(bytes - start.length - end.length) + end }
const names = (count) => Array.from({ length: count }, (_, index) => `t${String(index).padStart(4, '0')}`)
const at = '2026-12-16T12:00:00Z'
/** Stored tools without their keyed digests, which the reader of this kind adds. */
const catalog = (count) => ({ kind: 'catalogTools', value: names(count).map((name) => ({ ...tool({ name }), reduced: null, change: null })) })
const reason = (length) => ({ reason: 'x'.repeat(length), mcpScope: { kind: 'all' } })

/**
 * The document at `limit` must be accepted and the one at `limit + 1` refused, for every limit the
 * contract declares. A document is data, so any implementation can be tried against the contract
 * itself: two that agree can still both be wrong. A limit that binds several documents has a list.
 */
export const limitCases = {
  'keys.McpStateKey.bytes': key('stateKey'),
  'keys.McpCatalogKey.bytes': key('catalogKey'),
  'keys.McpPolicyKey.bytes': key('policyKey'),
  // Not a document: at the limit it fails as a payload, over it already because of its size.
  ...Object.fromEntries(contract.envelopePurposes.map(({ name }) => [`envelopePurposes.${name}.plaintextBytes`, (bytes) => ({ kind: 'plaintextSize', purpose: name, value: bytes })])),
  'plaintext.documentDepth': (levels) => ({ kind: 'json', value: canonical(nested(levels)) }),
  'plaintext.textUtf16Units.accountLabel': (units) => secret((content) => { content.auth.accountLabel = 'é'.repeat(units) }),
  'plaintext.textUtf16Units.tokenEndpointAuthMethod': (units) => secret((content) => { content.auth.preRegisteredClient = { clientId: 'x', clientSecret: null, tokenEndpointAuthMethod: 'x'.repeat(units) } }),
  'plaintext.textUtf16Units.protocolVersion': (units) => { const value = clone(proposal); value.catalog.protocolVersion = 'x'.repeat(units); return { kind: 'submissionContent', value } },
  'plaintext.memberSecretContent.server.urlUtf8Bytes': (bytes) => secret((content) => { content.server.url = 'https://mcp.example.com/'.padEnd(bytes, 'x'); content.auth.resource = 'https://mcp.example.com' }),
  'plaintext.memberSecretContent.server.hostBytes': (bytes) => secret((content) => { content.server = { url: `https://${host(bytes)}/mcp`, host: host(bytes) }; content.auth.resource = `https://${host(bytes)}` }),
  'plaintext.memberSecretContent.extraHeaders.maximum': (count) => secret((content) => { content.extraHeaders = Array.from({ length: count }, (_, index) => ({ name: `X-${index}`, value: '' })) }),
  'plaintext.agentDiscovery.descriptionUtf8Bytes': (bytes) => {
    const value = clone(fixture.entry.agentDiscovery.described)
    value.fields.find(({ id }) => id === 'description').value = 'x'.repeat(bytes)
    return { kind: 'agentDiscovery', value }
  },
  'plaintext.listing.responseBytes': (bytes) => list([responseOf(bytes)]),
  'plaintext.listing.maximumResponses': (count) => list([...Array(count - 1).fill(page('', ',"nextCursor":"2"')), page('')]),
  'plaintext.listing.toolBytes': (bytes) => list([page(`{"name":"a","description":"${'x'.repeat(bytes - 5)}"}`)]),
  'plaintext.listing.readableDepth': (levels) => list([page(`{"name":"a","inputSchema":${JSON.stringify(nested(levels))}}`)]),
  'plaintext.catalog.maximumTools': [
    (count) => list([page(names(count).map((name) => `{"name":"${name}"}`).join(','))]),
    catalog,
    (count) => { const value = clone(proposal); value.catalog.tools = names(count).map((name) => ({ ...tool({ name }), reduced: null })); return { kind: 'submissionContent', value } },
  ],
  'plaintext.catalog.maximumRemovedTools': (count) => ({ kind: 'removedTools', value: names(count).map((name) => ({ name, at })) }),
  'plaintext.catalog.titleUtf8Bytes': (bytes) => stored({ title: 'x'.repeat(bytes) }),
  'plaintext.catalog.descriptionUtf8Bytes': (bytes) => stored({ description: 'x'.repeat(bytes) }),
  'plaintext.catalog.annotationsBytes': (bytes) => ({ kind: 'listedTool', value: tool({ annotations: { a: 'x'.repeat(bytes - canonical({ a: '' }).length) } }) }),
  'plaintext.catalog.maximumDepth': (levels) => stored({ inputSchema: nested(levels) }),
  'plaintext.grantScope.maximumTools': (count) => ({ kind: 'mcpGrantScope', value: { ...fixture.objects.positive.find(({ name }) => name === 'grant-scope').document, tools: names(count) } }),
  // The byte limit hides this one in a whole document, so it is checked without it.
  'plaintext.accessReason.reasonUtf16Units': (units) => ({ kind: 'accessReasonWithoutByteLimit', value: reason(units) }),
  'plaintext.accessReason.plaintextBytes': (bytes) => ({ kind: 'accessReason', value: reason(bytes - canonical(reason(0)).length) }),
}
