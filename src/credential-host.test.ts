import { describe, expect, it } from 'vitest'
import { credentialHost, isSameCredentialHost } from './credential-host'

describe('credential hosts', () => {
  it('matches the platform WHATWG URL parser for non-canonical spellings of one host', () => {
    for (const spelling of ['EXAMPLE.com', 'https://Example.COM:443/login', '%65xample.com', 'https://Bücher.example/', 'BÜCHER.example', 'http://0x7f.1/', 'example.com.']) {
      expect(credentialHost(spelling)).toBe(new URL(spelling.includes('://') ? spelling : `https://${spelling}`).hostname)
    }
    expect(isSameCredentialHost('bücher.example', 'https://xn--bcher-kva.example/x')).toBe(true)
    expect(isSameCredentialHost('example.com.', 'example.com')).toBe(false)
    expect(credentialHost('mailto:someone')).toBeNull()
  })

  it('takes a host only from an http(s) URL or a bare host', () => {
    for (const text of ['mailto:user@example.com', 'javascript:alert(1)//@example.com', 'foo://Example.COM/x']) {
      expect(credentialHost(text)).toBeNull()
    }
    expect(credentialHost('example.com:8443/login')).toBe('example.com')
  })
})
