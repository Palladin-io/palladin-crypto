import { describe, expect, it, vi } from 'vitest'

async function freshLoader() {
  vi.resetModules()
  return import('./wasm')
}

async function moduleBytes(): Promise<Uint8Array> {
  // @ts-expect-error The package ships no Node type declarations; tests run in Node.
  const { readFileSync } = await import('node:fs')
  return readFileSync(new URL('./generated/palladin_crypto_wasm_bg.wasm', import.meta.url)) as Uint8Array
}

describe('core loading', () => {
  it('refuses synchronous use before init and initializes once from the given bytes', async () => {
    const loader = await freshLoader()
    expect(() => loader.core()).toThrow('await init()')
    const bytes = await moduleBytes()
    const first = loader.init(bytes)
    expect(loader.init(bytes)).toBe(first)
    await first
    expect(loader.core().coreVersion()).toMatch(/^\d+\.\d+\.\d+/)
    await expect(loader.init()).resolves.toBeUndefined()
  })

  it('allows a retry after a failed load', async () => {
    const loader = await freshLoader()
    await expect(loader.init(new Uint8Array([0, 97, 115, 109]))).rejects.toThrow()
    await loader.init(await moduleBytes())
    expect(loader.core().coreVersion()).toBeTruthy()
  })
})
