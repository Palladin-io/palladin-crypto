import { toCoreJson } from './core/json'
import { call } from './core/wasm'

export const SCRIPT_EXECUTION_CONTRACT_VERSION = 1 as const
export const SCRIPT_EXECUTION_PARAMETER_MAX_COUNT = 32

interface ParameterCommon {
  /** `^[A-Za-z_][A-Za-z0-9_]*$`, at most 64 characters, NFC. */
  name: string
  /** NFC, 1–1024 characters. */
  description: string
  required: boolean
}

export type ScriptParameterDefinition =
  | ParameterCommon & { type: 'string', minLength?: number, maxLength?: number, enum?: string[] }
  | ParameterCommon & { type: 'integer', minimum?: number, maximum?: number, enum?: number[] }
  | ParameterCommon & { type: 'number', minimum?: number, maximum?: number, enum?: number[] }
  | ParameterCommon & { type: 'boolean', enum?: boolean[] }

export interface ScriptExecutionMetadataV1 {
  contractVersion: typeof SCRIPT_EXECUTION_CONTRACT_VERSION
  /** NFC, trimmed, 1–4096 characters. */
  description: string
  parameters: ScriptParameterDefinition[]
  returnResultToAgent?: boolean
}

/**
 * The validated metadata (description trimmed) or null; replaces
 * `scriptExecutionMetadataSchema.safeParse`. The rules live in the Rust core.
 */
export function parseScriptExecutionMetadata(value: unknown): ScriptExecutionMetadataV1 | null {
  const parsed = call((core) => core.parseScriptExecutionMetadata(toCoreJson(value)))
  return parsed === undefined ? null : JSON.parse(parsed) as ScriptExecutionMetadataV1
}

/** One parameter definition or null; replaces `scriptParameterDefinitionSchema.safeParse`. */
export function parseScriptParameterDefinition(value: unknown): ScriptParameterDefinition | null {
  return parseScriptExecutionMetadata({
    contractVersion: SCRIPT_EXECUTION_CONTRACT_VERSION, description: 'parameter', parameters: [value],
  })?.parameters[0] ?? null
}
