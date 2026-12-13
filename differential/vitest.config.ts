import { fileURLToPath } from 'node:url'
import { defineConfig } from 'vitest/config'
import { testVectorsCore } from '../src/testing/vitest-core.mjs'

export default defineConfig({
  plugins: [testVectorsCore()],
  test: {
    environment: 'node',
    setupFiles: [fileURLToPath(new URL('../src/testing/init-core.mjs', import.meta.url))],
    include: ['differential/**/*.diff.test.ts'],
    testTimeout: 1_800_000,
    hookTimeout: 120_000,
  },
})
