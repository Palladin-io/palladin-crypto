import { defineConfig } from 'vitest/config'

export default defineConfig({
  test: {
    environment: 'node',
    setupFiles: ['./src/testing/init-core.mjs'],
    include: ['src/**/*.test.ts', 'scripts/**/*.test.ts'],
  },
})
