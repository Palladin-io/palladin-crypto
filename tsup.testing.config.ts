import { defineConfig } from 'tsup'

/**
 * `@palladin/crypto-testing`: the `test-vectors` core build (caller-chosen nonces and
 * randomness) for consumers' fixture tests. A separate, private package so that no published
 * `@palladin/crypto` entry point exposes these operations.
 */
export default defineConfig({
  entry: { index: 'src/test-vectors.ts' },
  outDir: 'testing/dist',
  format: ['esm', 'cjs'],
  dts: true,
  clean: true,
  target: 'es2022',
})
