import { fileURLToPath } from 'node:url'

const production = fileURLToPath(new URL('../core/generated/palladin_crypto_wasm.js', import.meta.url))
const testVectors = fileURLToPath(new URL('../core/generated-test/palladin_crypto_wasm.js', import.meta.url))

/**
 * Tests run the package on the `test-vectors` core build: the same code plus fixed-input
 * operations and key byte import/export, which the published core does not have.
 */
export function testVectorsCore() {
  return {
    name: 'palladin-test-vectors-core',
    enforce: 'pre',
    async resolveId(source, importer, options) {
      const resolved = await this.resolve(source, importer, { ...options, skipSelf: true })
      return resolved?.id === production ? testVectors : null
    },
  }
}
