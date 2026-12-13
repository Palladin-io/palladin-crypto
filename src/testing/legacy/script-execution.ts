/** The agent's side of a script execution package over raw key bytes: test fixtures only. */
import { toCoreJson } from '../../core/json'
import { toBase64Url } from '../../encoding'
import { decodeOpenedScriptPackage } from '../../script-execution-opened'
import { testVectorsCall as call } from '../test-core'
import type {
  OpenedScriptExecutionPackageV1, ScriptExecutionEncryptedPackageV1, ScriptExecutionPackageExpectedContextV1,
} from '../../script-execution'

export interface ScriptExecutionAgentPrivateKey {
  keySuiteId: string
  privateKey: Uint8Array
}

export async function openScriptExecutionPackage(
  encryptedPackage: ScriptExecutionEncryptedPackageV1,
  recipientAgentKey: ScriptExecutionAgentPrivateKey,
  expectedContext: ScriptExecutionPackageExpectedContextV1,
): Promise<OpenedScriptExecutionPackageV1> {
  const { vaultSigningPublicKey, ...expected } = expectedContext
  const output = call((core) => core.scriptOpenPackage(
    toCoreJson(encryptedPackage), recipientAgentKey.keySuiteId, recipientAgentKey.privateKey,
    toCoreJson({ ...expected, ...(vaultSigningPublicKey instanceof Uint8Array ? { vaultSigningPublicKey: toBase64Url(vaultSigningPublicKey) } : {}) }),
  ))
  return decodeOpenedScriptPackage(output)
}
