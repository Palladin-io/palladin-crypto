import { copyFileSync } from 'node:fs'
import { defineConfig } from 'tsup'

/**
 * `@palladin/crypto-testing`: the `test-vectors` core build (caller-chosen nonces and
 * randomness) for consumers' fixture tests. A separate devDependency package so that no
 * `@palladin/crypto` entry point exposes these operations.
 */
export default defineConfig({
  entry: { index: 'src/test-vectors.ts' },
  outDir: 'testing/dist',
  format: ['esm', 'cjs'],
  dts: true,
  clean: true,
  target: 'es2022',
  onSuccess: async () => {
    for (const file of ['LICENSE', 'NOTICE']) copyFileSync(file, `testing/${file}`)
  },
})
