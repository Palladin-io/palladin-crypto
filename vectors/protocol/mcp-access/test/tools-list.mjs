import { McpError, contract, checkListedTool } from './reference.mjs'

const { listing, catalog } = contract.plaintext
const FIELDS = ['name', 'title', 'description', 'inputSchema', 'outputSchema', 'annotations']
export const bytesOf = (text) => Buffer.byteLength(text)
const fail = (stage, detail) => { throw new McpError(stage, detail) }

/** Walks a valid JSON text and calls `visit(character, index, depth)` for everything outside strings. */
function walk(text, visit) {
  let depth = 0
  for (let index = 0; index < text.length; index += 1) {
    const character = text[index]
    if (character === '"') {
      while (text[index += 1] !== '"') if (text[index] === '\\') index += 1
    } else {
      if ('}]'.includes(character)) depth -= 1
      visit(character, index, depth)
      if ('{['.includes(character)) depth += 1
    }
  }
}

/** The raw texts between the commas of one array or object. Nothing inside them is parsed. */
function parts(text) {
  const inner = text.trim().slice(1, -1)
  if (inner.trim() === '') return []
  const cuts = [-1]
  walk(inner, (character, index, depth) => { if (character === ',' && depth === 0) cuts.push(index) })
  return cuts.map((start, index) => inner.slice(start + 1, cuts[index + 1]))
}
const isObject = (text) => text.trim().startsWith('{')
const isArray = (text) => text.trim().startsWith('[')

/** Every member, also a repeated one: `[key, raw value]`. A key without a readable text is undefined. */
const members = (text) => parts(text).map((part) => {
  let colon = -1
  walk(part, (character, index, depth) => { if (character === ':' && depth === 0 && colon < 0) colon = index })
  const key = JSON.parse(part.slice(0, colon))
  return [key.isWellFormed() ? key : undefined, part.slice(colon + 1)]
})

function levels(text) {
  let deepest = 0
  walk(text, (character, _index, depth) => { if ('{['.includes(character)) deepest = Math.max(deepest, depth + 1) })
  return deepest
}

/** A value every client reads alike: no repeated key, unpaired surrogate or number outside IEEE 754. */
function read(text) {
  if (levels(text) > listing.readableDepth) fail('unreadable', 'depth')
  if (isObject(text)) {
    const entries = members(text)
    if (entries.some(([key]) => key === undefined) || new Set(entries.map(([key]) => key)).size !== entries.length) fail('unreadable', 'keys')
    return Object.fromEntries(entries.map(([key, value]) => [key, read(value)]))
  }
  if (isArray(text)) return parts(text).map(read)
  const value = JSON.parse(text)
  if (typeof value === 'string' && !value.isWellFormed()) fail('unreadable', 'surrogate')
  if (typeof value === 'number' && !Number.isFinite(value)) fail('unreadable', 'number')
  return value
}
/** Only the named refusal makes a tool skippable. Anything else is a defect of this reference and must stop it. */
function refused(stage, run) {
  try { return { value: run() } } catch (error) {
    if (error instanceof McpError && error.stage === stage) return undefined
    throw error
  }
}
const readable = (text) => refused('unreadable', () => read(text))

/** The raw value of a key, or undefined when it is absent. A repeated key refuses the list. */
function only(text, key) {
  if (text === undefined || !isObject(text)) fail('list', `${key} of a non-object`)
  const found = members(text).filter(([name]) => name === key)
  if (found.length > 1) fail('list', `repeated ${key}`)
  return found[0]?.[1]
}

function entriesOf(message, index, messages) {
  try { JSON.parse(message) } catch (error) { if (error instanceof SyntaxError) fail('list', 'JSON'); throw error }
  const error = only(message, 'error')
  if (error !== undefined && error.trim() !== 'null') fail('list', 'error')
  const result = only(message, 'result')
  const resultType = only(result, 'resultType')
  if (resultType !== undefined && readable(resultType)?.value !== 'complete') fail('list', 'resultType')
  const cursor = readable(only(result, 'nextCursor') ?? 'null')?.value
  if (index === messages.length - 1 ? cursor !== null : typeof cursor !== 'string') fail('list', 'nextCursor')
  const tools = only(result, 'tools')
  if (tools === undefined || !isArray(tools)) fail('list', 'tools')
  return parts(tools)
}

function definition(entry) {
  if (!isObject(entry)) return undefined
  const all = members(entry)
  const raw = all.filter(([key]) => FIELDS.includes(key)).map(([, value]) => bytesOf(value.trim()))
  if (raw.reduce((sum, bytes) => sum + bytes, 0) > listing.toolBytes) return undefined
  const tool = {}
  for (const field of FIELDS) {
    const values = all.filter(([key]) => key === field)
    const value = values.length === 0 ? { value: null } : readable(values[0][1])
    if (values.length > 1 || !value) return undefined
    tool[field] = value.value
  }
  tool.description ??= ''
  return refused('payload', () => checkListedTool(tool)) && tool
}

/** `messages` are the raw texts of the JSON-RPC responses to tools/list, one per page. */
export function listTools(messages) {
  if (messages.length > listing.maximumResponses || messages.reduce((sum, message) => sum + bytesOf(message), 0) > listing.responseBytes) fail('mcp-catalog-too-large', 'responses')
  if (messages.length === 0) fail('list', 'no response')
  const entries = messages.flatMap(entriesOf)
  const seen = new Set()
  for (const entry of entries.filter(isObject)) {
    const names = new Set(members(entry).filter(([key]) => key === 'name').map(([, value]) => readable(value)?.value).filter((name) => typeof name === 'string'))
    for (const name of names) { if (seen.has(name)) fail('list', 'repeated name'); seen.add(name) }
  }
  const tools = entries.map(definition).filter((tool) => tool !== undefined)
  if (tools.length > catalog.maximumTools) fail('mcp-catalog-too-large', 'tools')
  return { tools, skippedToolCount: entries.length - tools.length }
}
