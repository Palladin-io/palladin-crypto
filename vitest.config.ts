import { defineConfig } from 'vitest/config'
import { testVectorsCore } from './src/testing/vitest-core.mjs'

export default defineConfig({
  plugins: [testVectorsCore()],
  test: {
    environment: 'node',
    setupFiles: ['./src/testing/init-core.mjs'],
    include: ['src/**/*.test.ts', 'scripts/**/*.test.ts'],
  },
})
