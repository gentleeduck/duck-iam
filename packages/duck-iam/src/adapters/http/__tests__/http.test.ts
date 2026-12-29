import { beforeEach, describe, expect, it, vi } from 'vitest'
import { IamEngine } from '../../../core/engine'
import { hasIamErrorCode } from '../../../core/errors'
import type { AccessControl, IamAdapter } from '../../../core/types'
import { IamHttpAdapter, iamHttpAdapter } from '../index'

function throwsBaseUrlInvalid(
  fn: () => unknown,
  reason: 'unparseable' | 'bad-scheme' | 'has-query-or-fragment' | 'host-not-allowed' | 'private-host',
): boolean {
  try {
    fn()
    return false
  } catch (err) {
    return hasIamErrorCode(err, 'IAM_HTTP_BASE_URL_INVALID') && err.meta.reason === reason
  }
}

async function toErr(p: Promise<unknown>): Promise<unknown> {
  return p.then(
    () => undefined,
    (e: unknown) => e,
  )
}

async function rejectsWithResponseStatus(p: Promise<unknown>, status: number): Promise<boolean> {
  const err = await toErr(p)
  return hasIamErrorCode(err, 'IAM_HTTP_RESPONSE_ERROR') && err.meta.status === status
}

async function rejectsWithIdInvalid(
  p: Promise<unknown>,
  reason: 'empty' | 'separator' | 'dot-segment' | 'too-long',
  field?: string,
): Promise<boolean> {
  const err = await toErr(p)
  if (!hasIamErrorCode(err, 'IAM_HTTP_ID_INVALID')) return false
  const meta = err.meta
  return meta.reason === reason && (field === undefined || meta.field === field)
}

async function rejectsWithCircuitOpen(p: Promise<unknown>, state: 'open' | 'half-open-busy'): Promise<boolean> {
  const err = await toErr(p)
  return hasIamErrorCode(err, 'IAM_HTTP_CIRCUIT_OPEN') && err.meta.state === state
}

type A = 'read' | 'write'
type R = 'post'
type Ro = 'editor'
type S = 'org-1'

interface RecordedCall {
  url: string
  init: RequestInit | undefined
}

function jsonResponse(body: unknown, ok = true, status = 200): Response {
  return {
    ok,
    status,
    text: async () => (typeof body === 'string' ? body : JSON.stringify(body)),
    json: async () => body,
  } as unknown as Response
}

function makeFetch(handler: (url: string, init?: RequestInit) => Response | Promise<Response>) {
  const calls: RecordedCall[] = []
  const fetch = vi.fn(async (url: string, init?: RequestInit) => {
    calls.push({ url, init })
    return handler(url, init)
  })
  return { fetch: fetch as unknown as typeof globalThis.fetch, calls }
}

describe('IamHttpAdapter', () => {
  describe('config', () => {
    it('strips trailing slash from baseUrl', async () => {
      const { fetch, calls } = makeFetch(() => jsonResponse([]))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://api.example.com/access/', fetch })
      await adapter.listPolicies()
      expect(calls[0]?.url).toBe('https://api.example.com/access/policies')
    })

    it('merges static headers with content-type', async () => {
      const { fetch, calls } = makeFetch(() => jsonResponse([]))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        baseUrl: 'https://api.example.com',
        fetch,
        headers: { authorization: 'Bearer xyz' },
      })
      await adapter.listPolicies()
      const headers = calls[0]?.init?.headers as Record<string, string>
      expect(headers['Content-Type']).toBe('application/json')
      expect(headers.authorization).toBe('Bearer xyz')
    })

    it('supports async header function', async () => {
      const { fetch, calls } = makeFetch(() => jsonResponse([]))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        baseUrl: 'https://api.example.com',
        fetch,
        headers: async () => ({ 'x-tenant': 't1' }),
      })
      await adapter.listPolicies()
      const headers = calls[0]?.init?.headers as Record<string, string>
      expect(headers['x-tenant']).toBe('t1')
    })

    it('throws on non-ok response with status + body', async () => {
      const { fetch } = makeFetch(() => jsonResponse('boom', false, 500))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://api.example.com', fetch })
      const err = await toErr(adapter.listPolicies())
      if (!hasIamErrorCode(err, 'IAM_HTTP_RESPONSE_ERROR')) throw new Error('expected IAM_HTTP_RESPONSE_ERROR')
      expect(err.meta.status).toBe(500)
      expect(err.meta.body).toBe('boom')
    })

    it('rejects non-http(s) baseUrl scheme', () => {
      expect(
        throwsBaseUrlInvalid(
          () => new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'ftp://api.example.com/iam' }),
          'bad-scheme',
        ),
      ).toBe(true)
    })

    it('rejects baseUrl with query string or fragment', () => {
      expect(
        throwsBaseUrlInvalid(
          () => new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://api.example.com/iam?x=1' }),
          'has-query-or-fragment',
        ),
      ).toBe(true)
      expect(
        throwsBaseUrlInvalid(
          () => new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://api.example.com/iam#frag' }),
          'has-query-or-fragment',
        ),
      ).toBe(true)
    })

    it('rejects a bare trailing `?` or `#` that `URL` parses back to an empty search/hash', () => {
      // `new URL('https://h/iam?').search` is `''`, so checking only the parsed URL lets a trailing bare `?`
      // or `#` - what a URL builder emits for empty params - through.
      expect(
        throwsBaseUrlInvalid(
          () => new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://api.example.com/iam?' }),
          'has-query-or-fragment',
        ),
      ).toBe(true)
      expect(
        throwsBaseUrlInvalid(
          () => new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://api.example.com/iam#' }),
          'has-query-or-fragment',
        ),
      ).toBe(true)
    })

    it('rejects malformed baseUrl', () => {
      expect(throwsBaseUrlInvalid(() => new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'not a url' }), 'unparseable')).toBe(
        true,
      )
    })

    it('rejects private/loopback host by default', () => {
      for (const baseUrl of [
        'http://127.0.0.1/iam',
        'http://10.0.0.5/iam',
        'http://192.168.1.1/iam',
        'http://172.16.0.1/iam',
        'http://169.254.169.254/iam',
        'http://[::1]/iam',
      ]) {
        expect(throwsBaseUrlInvalid(() => new IamHttpAdapter<A, R, Ro, S>({ baseUrl }), 'private-host')).toBe(true)
      }
    })

    it('rejects IPv4-mapped IPv6 loopback', () => {
      // Node canonicalises `[::ffff:127.0.0.1]` to `[::ffff:7f00:1]`, so the hex tail must be caught too.
      // Canonical hex tail emitted by `new URL()`. RFC1918 mapped via ::ffff:. Fully expanded form.
      for (const baseUrl of [
        'http://[::ffff:127.0.0.1]/iam',
        'http://[::ffff:7f00:1]/iam',
        'http://[::ffff:c0a8:1]/iam',
        'http://[0:0:0:0:0:ffff:7f00:1]/iam',
      ]) {
        expect(throwsBaseUrlInvalid(() => new IamHttpAdapter<A, R, Ro, S>({ baseUrl }), 'private-host')).toBe(true)
      }
    })

    it('rejects deprecated IPv4-compatible IPv6 loopback (`::a.b.c.d`)', () => {
      // Node normalises `http://[::127.0.0.1]` to the hex tail `[::7f00:1]` before this ever sees it, so the
      // hex form is what actually needs catching; the textual form is exercised too since it costs nothing.
      for (const baseUrl of ['http://[::7f00:1]/iam', 'http://[::127.0.0.1]/iam']) {
        expect(throwsBaseUrlInvalid(() => new IamHttpAdapter<A, R, Ro, S>({ baseUrl }), 'private-host')).toBe(true)
      }
    })

    it('accepts IPv4-mapped IPv6 loopback when allowPrivateHosts: true', async () => {
      const { fetch } = makeFetch(() => jsonResponse([]))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        allowPrivateHosts: true,
        baseUrl: 'http://[::ffff:127.0.0.1]/iam',
        fetch,
      })
      await expect(adapter.listPolicies()).resolves.toEqual([])
    })

    it('rejects IPv6 unspecified `::`', () => {
      expect(
        throwsBaseUrlInvalid(() => new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'http://[::]/iam' }), 'private-host'),
      ).toBe(true)
    })

    it('accepts IPv6 unspecified when allowPrivateHosts: true', async () => {
      const { fetch } = makeFetch(() => jsonResponse([]))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        allowPrivateHosts: true,
        baseUrl: 'http://[::]/iam',
        fetch,
      })
      await expect(adapter.listPolicies()).resolves.toEqual([])
    })

    it('rejects IPv4 unspecified 0.0.0.0', () => {
      // Covered by the `a === 0` arm; pinned explicitly so a refactor cannot drop it.
      expect(
        throwsBaseUrlInvalid(() => new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'http://0.0.0.0/iam' }), 'private-host'),
      ).toBe(true)
    })

    it('accepts 0.0.0.0 when allowPrivateHosts: true', async () => {
      const { fetch } = makeFetch(() => jsonResponse([]))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        allowPrivateHosts: true,
        baseUrl: 'http://0.0.0.0/iam',
        fetch,
      })
      await expect(adapter.listPolicies()).resolves.toEqual([])
    })

    it('accepts private host when allowPrivateHosts: true', async () => {
      const { fetch } = makeFetch(() => jsonResponse([]))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        baseUrl: 'http://127.0.0.1/iam',
        fetch,
        allowPrivateHosts: true,
      })
      await expect(adapter.listPolicies()).resolves.toEqual([])
    })

    it('rejects baseUrl whose host is not in allowedHosts', () => {
      expect(
        throwsBaseUrlInvalid(
          () =>
            new IamHttpAdapter<A, R, Ro, S>({
              baseUrl: 'https://evil.example.com/iam',
              allowedHosts: ['api.example.com'],
            }),
          'host-not-allowed',
        ),
      ).toBe(true)
    })

    it('accepts baseUrl whose host is in allowedHosts', async () => {
      const { fetch, calls } = makeFetch(() => jsonResponse([]))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        baseUrl: 'https://api.example.com',
        fetch,
        allowedHosts: ['api.example.com'],
      })
      await adapter.listPolicies()
      expect(calls[0]?.url).toBe('https://api.example.com/policies')
    })

    it('matches allowedHosts case-insensitively when entry is uppercase', async () => {
      const { fetch, calls } = makeFetch(() => jsonResponse([]))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        baseUrl: 'https://api.example.com',
        fetch,
        allowedHosts: ['API.EXAMPLE.COM'],
      })
      await adapter.listPolicies()
      expect(calls[0]?.url).toBe('https://api.example.com/policies')
    })

    it('matches allowedHosts case-insensitively when URL host is mixed case', async () => {
      const { fetch, calls } = makeFetch(() => jsonResponse([]))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        baseUrl: 'https://API.Example.COM',
        fetch,
        allowedHosts: ['api.example.com'],
      })
      await adapter.listPolicies()
      // The request URL keeps the caller's baseUrl casing; only the allowlist comparison is normalised.
      expect(calls[0]?.url).toBe('https://API.Example.COM/policies')
    })

    it('bare-host allowedHosts entry matches port-bearing URL', async () => {
      const { fetch, calls } = makeFetch(() => jsonResponse([]))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        baseUrl: 'https://api.example.com:8080',
        fetch,
        allowedHosts: ['api.example.com'],
      })
      await adapter.listPolicies()
      expect(calls[0]?.url).toBe('https://api.example.com:8080/policies')
    })

    it('host:port allowedHosts entry matches only that exact port', async () => {
      const { fetch, calls } = makeFetch(() => jsonResponse([]))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        baseUrl: 'https://api.example.com:8080',
        fetch,
        allowedHosts: ['api.example.com:8080'],
      })
      await adapter.listPolicies()
      expect(calls[0]?.url).toBe('https://api.example.com:8080/policies')

      expect(
        throwsBaseUrlInvalid(
          () =>
            new IamHttpAdapter<A, R, Ro, S>({
              baseUrl: 'https://api.example.com:9090',
              allowedHosts: ['api.example.com:8080'],
            }),
          'host-not-allowed',
        ),
      ).toBe(true)
    })

    it('rejects 6to4 IPv6 wrapping loopback', () => {
      // 2002:7f00:0001:: carries inner 127.0.0.1 via 6to4. Compact form Node may emit.
      for (const baseUrl of ['http://[2002:7f00:0001::]/iam', 'http://[2002:7f00:1::]/iam']) {
        expect(throwsBaseUrlInvalid(() => new IamHttpAdapter<A, R, Ro, S>({ baseUrl }), 'private-host')).toBe(true)
      }
    })

    it('rejects 6to4 IPv6 wrapping RFC1918', () => {
      // 2002:c0a8:0001:: carries inner 192.168.0.1.
      expect(
        throwsBaseUrlInvalid(
          () => new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'http://[2002:c0a8:0001::]/iam' }),
          'private-host',
        ),
      ).toBe(true)
    })

    it('accepts 6to4 loopback when allowPrivateHosts: true', async () => {
      const { fetch } = makeFetch(() => jsonResponse([]))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        allowPrivateHosts: true,
        baseUrl: 'http://[2002:7f00:1::]/iam',
        fetch,
      })
      await expect(adapter.listPolicies()).resolves.toEqual([])
    })

    it('rejects NAT64 well-known prefix wrapping loopback', () => {
      // 64:ff9b::/96 well-known NAT64 prefix; last 32 bits hold the inner v4.
      // `64:ff9b::7f00:1` -> 127.0.0.1. Dotted-quad tail spelling (also valid input form).
      for (const baseUrl of ['http://[64:ff9b::7f00:1]/iam', 'http://[64:ff9b::127.0.0.1]/iam']) {
        expect(throwsBaseUrlInvalid(() => new IamHttpAdapter<A, R, Ro, S>({ baseUrl }), 'private-host')).toBe(true)
      }
    })

    it('accepts NAT64 loopback when allowPrivateHosts: true', async () => {
      const { fetch } = makeFetch(() => jsonResponse([]))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        allowPrivateHosts: true,
        baseUrl: 'http://[64:ff9b::7f00:1]/iam',
        fetch,
      })
      await expect(adapter.listPolicies()).resolves.toEqual([])
    })

    it('canonical NAT64 form `[64:ff9b::7f00:1]` still rejects loopback', () => {
      // The canonical WHATWG form `new URL` emits must reject, independent of the `0064:ff9b:` slicing branch.
      expect(
        throwsBaseUrlInvalid(
          () => new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'http://[64:ff9b::7f00:1]/iam' }),
          'private-host',
        ),
      ).toBe(true)
    })

    it('rejects the other IPv4 ranges outside the public internet', () => {
      for (const baseUrl of [
        'http://100.64.0.1/iam',
        'http://100.100.100.200/iam',
        'http://100.127.255.255/iam',
        'http://192.0.0.1/iam',
        'http://192.0.2.1/iam',
        'http://198.18.0.1/iam',
        'http://198.19.255.255/iam',
        'http://198.51.100.1/iam',
        'http://203.0.113.1/iam',
        'http://224.0.0.1/iam',
        'http://239.255.255.255/iam',
        'http://240.0.0.1/iam',
        'http://255.255.255.255/iam',
      ]) {
        expect(
          throwsBaseUrlInvalid(() => new IamHttpAdapter<A, R, Ro, S>({ baseUrl }), 'private-host'),
          baseUrl,
        ).toBe(true)
      }
    })

    it('rejects the other IPv6 ranges outside the public internet', () => {
      for (const baseUrl of [
        'http://[fc00::1]/iam',
        'http://[fdff:ffff::1]/iam',
        'http://[fe80::1]/iam',
        'http://[febf::1]/iam',
        'http://[fec0::1]/iam',
        'http://[feff::1]/iam',
        'http://[ff02::1]/iam',
        'http://[100::1]/iam',
        'http://[2001:0:4136:e378:8000:63bf:3fff:fdd2]/iam',
        'http://[2001:2::1]/iam',
        'http://[2001:db8::1]/iam',
        'http://[3fff::1]/iam',
        'http://[5f00::1]/iam',
      ]) {
        expect(
          throwsBaseUrlInvalid(() => new IamHttpAdapter<A, R, Ro, S>({ baseUrl }), 'private-host'),
          baseUrl,
        ).toBe(true)
      }
    })

    it('rejects an IPv6 form that carries an IPv4, whichever IPv4 it carries', () => {
      // The SIIT form `::ffff:0:a.b.c.d` first: a translator carries it inward as NAT64 does.
      for (const baseUrl of [
        'http://[::ffff:0:7f00:1]/iam',
        'http://[::ffff:0:808:808]/iam',
        'http://[::ffff:808:808]/iam',
        'http://[::808:808]/iam',
        'http://[2002:808:808::]/iam',
        'http://[64:ff9b::808:808]/iam',
        'http://[64:ff9b:1::808:808]/iam',
      ]) {
        expect(
          throwsBaseUrlInvalid(() => new IamHttpAdapter<A, R, Ro, S>({ baseUrl }), 'private-host'),
          baseUrl,
        ).toBe(true)
      }
    })

    it('accepts the public addresses at the edges of those ranges', () => {
      for (const baseUrl of [
        'http://100.63.255.255/iam',
        'http://100.128.0.0/iam',
        'http://198.17.255.255/iam',
        'http://198.20.0.0/iam',
        'http://223.255.255.255/iam',
        'http://[2001:4860:4860::8888]/iam',
        'http://[2606:4700:4700::1111]/iam',
      ]) {
        expect(() => new IamHttpAdapter<A, R, Ro, S>({ baseUrl }), baseUrl).not.toThrow()
      }
    })

    it('takes a name of four labels for a name, not an IPv4 address', () => {
      expect(() => new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://iam.eu.example.com' })).not.toThrow()
    })

    it('accepts a CGNAT or site-local literal when allowPrivateHosts: true', () => {
      for (const baseUrl of ['http://100.64.0.1/iam', 'http://[fec0::1]/iam']) {
        expect(() => new IamHttpAdapter<A, R, Ro, S>({ allowPrivateHosts: true, baseUrl }), baseUrl).not.toThrow()
      }
    })

    it('matches allowedHosts when URL has trailing FQDN dot', async () => {
      const { fetch, calls } = makeFetch(() => jsonResponse([]))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        baseUrl: 'https://api.example.com./iam',
        fetch,
        allowedHosts: ['api.example.com'],
      })
      await adapter.listPolicies()
      expect(calls[0]?.url).toBe('https://api.example.com./iam/policies')
    })

    it('matches when allowlist entry has trailing dot but URL does not', async () => {
      const { fetch, calls } = makeFetch(() => jsonResponse([]))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        baseUrl: 'https://api.example.com',
        fetch,
        allowedHosts: ['api.example.com.'],
      })
      await adapter.listPolicies()
      expect(calls[0]?.url).toBe('https://api.example.com/policies')
    })

    it('matches unicode allowlist entry against punycode URL host', async () => {
      // Node's URL parser returns the punycode form for Unicode inputs.
      // An allowlist entry authored in Unicode must still match.
      const { fetch, calls } = makeFetch(() => jsonResponse([]))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        baseUrl: 'https://xn--mnchen-3ya.de/iam',
        fetch,
        allowedHosts: ['münchen.de'],
      })
      await adapter.listPolicies()
      expect(calls[0]?.url).toBe('https://xn--mnchen-3ya.de/iam/policies')
    })

    // Encoding alone is not enough: `%2F` is decoded before routing by several
    // real servers, so an id holding a separator is refused rather than encoded.
    it('refuses a subject id holding a path separator', async () => {
      const { fetch, calls } = makeFetch(() => jsonResponse([]))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://x', fetch })
      expect(await rejectsWithIdInvalid(adapter.getSubjectRoles('..//etc/passwd'), 'separator')).toBe(true)
      expect(calls).toHaveLength(0)
    })

    it('refuses a policy id holding a path separator', async () => {
      const { fetch, calls } = makeFetch(() => jsonResponse(null, false, 404))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://x', fetch })
      expect(await rejectsWithIdInvalid(adapter.getPolicy('..//internal-admin'), 'separator')).toBe(true)
      expect(calls).toHaveLength(0)
    })

    it('still encodes a separator-free id into the path', async () => {
      const { fetch, calls } = makeFetch(() => jsonResponse([]))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://x', fetch })
      await adapter.getSubjectRoles('etc passwd')
      expect(calls[0]?.url).toBe('https://x/subjects/etc%20passwd/roles')
    })

    it('warns once when allowedHosts is omitted', () => {
      const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
      try {
        // The latch is module-level and earlier tests may have tripped it, so assert at most one warning.
        new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://a.example.com' })
        new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://b.example.com' })
        new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://c.example.com' })
        const allowedHostsCalls = warn.mock.calls.filter((c) => String(c[0] ?? '').includes('allowedHosts'))
        expect(allowedHostsCalls.length).toBeLessThanOrEqual(1)
      } finally {
        warn.mockRestore()
      }
    })

    // `redirect: 'error'` is refused by workerd at every compat date, so every request failed on Workers. With
    // `'manual'` the adapter sees the redirect and refuses it itself. Without `cache: 'no-store'`, Next's Data Cache
    // under `fetchCache = 'default-cache'` kept the store's answers, so a revoke never reached the checks.
    it('sends redirect: manual and cache: no-store on every request, reads and writes', async () => {
      const { fetch, calls } = makeFetch(() => jsonResponse([]))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://x', fetch })
      await adapter.listPolicies()
      await adapter.assignRole('alice', 'editor')
      await adapter.revokeRole('alice', 'editor', 'org-1')
      expect(calls).toHaveLength(3)
      for (const call of calls) {
        expect(call.init?.redirect).toBe('manual')
        expect(call.init?.cache).toBe('no-store')
      }
    })

    it('refuses a 3xx answer without following it or sending it again, read or write', async () => {
      const { fetch, calls } = makeFetch(
        () =>
          ({
            body: null,
            headers: new Headers({ location: 'http://169.254.169.254/latest' }),
            ok: false,
            status: 302,
            text: async () => '',
            type: 'basic',
          }) as unknown as Response,
      )
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ backoffMs: 1, baseUrl: 'https://x', fetch, retries: 2 })
      const read = await toErr(adapter.getSubjectRoles('alice'))
      expect(hasIamErrorCode(read, 'IAM_HTTP_REDIRECT_REFUSED') && read.meta.status).toBe(302)
      const write = await toErr(adapter.assignRole('alice', 'editor'))
      expect(hasIamErrorCode(write, 'IAM_HTTP_REDIRECT_REFUSED') && write.meta.status).toBe(302)
      expect(calls.map((c) => c.url)).toEqual(['https://x/subjects/alice/roles', 'https://x/subjects/alice/roles'])
    })

    it.each([
      ['an opaqueredirect, which a browser gives a redirect under manual', 'opaqueredirect'],
      ['a status of 0', 'opaque'],
    ])('refuses %s', async (_name, type) => {
      const { fetch } = makeFetch(() => ({ ok: false, status: 0, text: async () => '', type }) as unknown as Response)
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://x', fetch, retries: 0 })
      const err = await toErr(adapter.getSubjectAttributes('alice'))
      expect(hasIamErrorCode(err, 'IAM_HTTP_REDIRECT_REFUSED') && err.meta.status).toBe(0)
    })

    // workerd before compat date 2024-11-11 throws on the `cache` field, in `new Request` as in `fetch`, before
    // anything is sent. The adapter asks once, with a `Request` it never sends, and leaves the field out there.
    it('leaves cache out where the platform Request refuses the field, and asks only once', async () => {
      const original = globalThis.Request
      let built = 0
      class NoCacheRequest {
        constructor(_url: string, init?: { cache?: string }) {
          built++
          if (init?.cache !== undefined)
            throw new Error("The 'cache' field on 'RequestInitializerDict' is not implemented.")
        }
      }
      globalThis.Request = NoCacheRequest as unknown as typeof globalThis.Request
      try {
        const { fetch, calls } = makeFetch(() => jsonResponse([]))
        const adapter = new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://x', fetch })
        await adapter.listPolicies()
        await adapter.listRoles()
        expect(calls.map((c) => [c.init?.cache, c.init?.redirect])).toEqual([
          [undefined, 'manual'],
          [undefined, 'manual'],
        ])
        expect(built).toBe(1)
      } finally {
        globalThis.Request = original
      }
    })

    it('uses globalThis.fetch when no fetch supplied', async () => {
      const original = globalThis.fetch
      const stub = vi.fn(async () => jsonResponse([]))
      globalThis.fetch = stub as unknown as typeof globalThis.fetch
      try {
        const adapter = new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://api.example.com' })
        await adapter.listPolicies()
        expect(stub).toHaveBeenCalledOnce()
      } finally {
        globalThis.fetch = original
      }
    })
  })

  describe('IamAdapter.IPolicyStore', () => {
    const policy: AccessControl.IPolicy<A, R, Ro> = { id: 'p1', name: 'P', algorithm: 'deny-overrides', rules: [] }

    it('listPolicies GET /policies', async () => {
      const { fetch, calls } = makeFetch(() => jsonResponse([policy]))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://x', fetch })
      const out = await adapter.listPolicies()
      expect(out).toEqual([policy])
      expect(calls[0]?.url).toBe('https://x/policies')
    })

    it('getPolicy GET /policies/:id', async () => {
      const { fetch, calls } = makeFetch(() => jsonResponse(policy))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://x', fetch })
      const out = await adapter.getPolicy('p1')
      expect(out).toEqual(policy)
      expect(calls[0]?.url).toBe('https://x/policies/p1')
    })

    it('getPolicy returns null on 404', async () => {
      const { fetch } = makeFetch(() => jsonResponse('not found', false, 404))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://x', fetch })
      await expect(adapter.getPolicy('missing')).resolves.toBeNull()
    })

    it('getPolicy still throws on 5xx', async () => {
      const { fetch } = makeFetch(() => jsonResponse('boom', false, 503))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://x', fetch })
      expect(await rejectsWithResponseStatus(adapter.getPolicy('p1'), 503)).toBe(true)
    })

    it('getPolicy and getRole throw on a 403, which does not say the row is missing', async () => {
      const { fetch } = makeFetch(() => jsonResponse('forbidden', false, 403))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://x', fetch })
      expect(await rejectsWithResponseStatus(adapter.getPolicy('p1'), 403)).toBe(true)
      expect(await rejectsWithResponseStatus(adapter.getRole('r1'), 403)).toBe(true)
    })

    it('savePolicy PUT /policies', async () => {
      const { fetch, calls } = makeFetch(() => jsonResponse({ ok: true }))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://x', fetch })
      await adapter.savePolicy(policy)
      expect(calls[0]?.url).toBe('https://x/policies')
      expect(calls[0]?.init?.method).toBe('PUT')
      // The body is the normalised policy, so the remote server stores the same shape as every other adapter.
      expect(JSON.parse(String(calls[0]?.init?.body))).toEqual({ ...policy, version: 1 })
    })

    it('deletePolicy DELETE /policies/:id', async () => {
      const { fetch, calls } = makeFetch(() => jsonResponse({ ok: true }))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://x', fetch })
      await adapter.deletePolicy('p1')
      expect(calls[0]?.url).toBe('https://x/policies/p1')
      expect(calls[0]?.init?.method).toBe('DELETE')
    })
  })

  describe('IamAdapter.IRoleStore', () => {
    const role: AccessControl.IRole<A, R, Ro, S> = { id: 'editor', name: 'Editor', permissions: [] }

    it('listRoles GET /roles', async () => {
      const { fetch, calls } = makeFetch(() => jsonResponse([role]))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://x', fetch })
      const out = await adapter.listRoles()
      expect(out).toEqual([role])
      expect(calls[0]?.url).toBe('https://x/roles')
    })

    it('getRole GET /roles/:id', async () => {
      const { fetch, calls } = makeFetch(() => jsonResponse(role))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://x', fetch })
      await adapter.getRole('editor')
      expect(calls[0]?.url).toBe('https://x/roles/editor')
    })

    it('getRole returns null on 404', async () => {
      const { fetch } = makeFetch(() => jsonResponse('not found', false, 404))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://x', fetch })
      await expect(adapter.getRole('missing')).resolves.toBeNull()
    })

    it('saveRole PUT /roles', async () => {
      const { fetch, calls } = makeFetch(() => jsonResponse({ ok: true }))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://x', fetch })
      await adapter.saveRole(role)
      expect(calls[0]?.init?.method).toBe('PUT')
      expect(calls[0]?.init?.body).toBe(JSON.stringify(role))
    })

    it('deleteRole DELETE /roles/:id', async () => {
      const { fetch, calls } = makeFetch(() => jsonResponse({ ok: true }))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://x', fetch })
      await adapter.deleteRole('editor')
      expect(calls[0]?.url).toBe('https://x/roles/editor')
      expect(calls[0]?.init?.method).toBe('DELETE')
    })
  })

  describe('IamAdapter.ISubjectStore', () => {
    it('getSubjectRoles GET /subjects/:id/roles', async () => {
      const { fetch, calls } = makeFetch(() => jsonResponse(['editor']))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://x', fetch })
      const out = await adapter.getSubjectRoles('user-1')
      expect(out).toEqual(['editor'])
      expect(calls[0]?.url).toBe('https://x/subjects/user-1/roles')
    })

    it('getSubjectScopedRoles GET /subjects/:id/scoped-roles', async () => {
      const scoped = [{ role: 'editor', scope: 'org-1' }]
      const { fetch, calls } = makeFetch(() => jsonResponse(scoped))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://x', fetch })
      const out = await adapter.getSubjectScopedRoles('user-1')
      expect(out).toEqual(scoped)
      expect(calls[0]?.url).toBe('https://x/subjects/user-1/scoped-roles')
    })

    it('assignRole POST with body', async () => {
      const { fetch, calls } = makeFetch(() => jsonResponse({ ok: true }))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://x', fetch })
      await adapter.assignRole('user-1', 'editor', 'org-1')
      expect(calls[0]?.url).toBe('https://x/subjects/user-1/roles')
      expect(calls[0]?.init?.method).toBe('POST')
      expect(JSON.parse(calls[0]?.init?.body as string)).toEqual({ roleId: 'editor', scope: 'org-1' })
    })

    it('assignRole rejects a roleId the read path could never fetch back', async () => {
      // roleId travels in the body here but in the URL path on revokeRole (`segment`, which rejects `/`); an
      // id with a slash would assign cleanly and then fail every revokeRole. Reject it symmetrically, up front.
      const { fetch } = makeFetch(() => jsonResponse({ ok: true }))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://x', fetch })
      expect(
        await rejectsWithIdInvalid(adapter.assignRole('user-1', 'editor/admin' as Ro, 'org-1'), 'separator', 'role id'),
      ).toBe(true)
      expect(fetch).not.toHaveBeenCalled()
    })

    it('revokeRole DELETE without scope', async () => {
      const { fetch, calls } = makeFetch(() => jsonResponse({ ok: true }))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://x', fetch })
      await adapter.revokeRole('user-1', 'editor')
      expect(calls[0]?.url).toBe('https://x/subjects/user-1/roles/editor')
      expect(calls[0]?.init?.method).toBe('DELETE')
    })

    // The read parser drops an empty scope, so every adapter refuses `''`; `undefined` is the one spelling of "global".
    it('revokeRole DELETE refuses an empty-string scope', async () => {
      const { fetch, calls } = makeFetch(() => jsonResponse({ ok: true }))
      const adapter = new IamHttpAdapter({ baseUrl: 'https://x', fetch })
      await expect(adapter.revokeRole('user-1', 'editor', '')).rejects.toThrow('IAM_SCOPE_INVALID')
      expect(calls).toHaveLength(0)
    })

    it('revokeRole DELETE encodes scope query', async () => {
      const { fetch, calls } = makeFetch(() => jsonResponse({ ok: true }))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://x', fetch })
      await adapter.revokeRole('user-1', 'editor', 'org one' as S)
      expect(calls[0]?.url).toBe('https://x/subjects/user-1/roles/editor?scope=org%20one')
    })

    it('getSubjectAttributes GET', async () => {
      const { fetch, calls } = makeFetch(() => jsonResponse({ team: 'A' }))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://x', fetch })
      const out = await adapter.getSubjectAttributes('user-1')
      expect(out).toEqual({ team: 'A' })
      expect(calls[0]?.url).toBe('https://x/subjects/user-1/attributes')
    })

    it('setSubjectAttributes PATCH with body', async () => {
      const { fetch, calls } = makeFetch(() => jsonResponse({ ok: true }))
      const adapter = new IamHttpAdapter<A, R, Ro, S>({ baseUrl: 'https://x', fetch })
      await adapter.setSubjectAttributes('user-1', { team: 'A' })
      expect(calls[0]?.init?.method).toBe('PATCH')
      expect(JSON.parse(calls[0]?.init?.body as string)).toEqual({ team: 'A' })
    })
  })

  describe('retry + circuit breaker (N8)', () => {
    it('retries on 5xx and succeeds within budget', async () => {
      let calls = 0
      const fetch = vi.fn(async () => {
        calls++
        return calls < 3 ? jsonResponse('boom', false, 503) : jsonResponse([])
      }) as unknown as typeof globalThis.fetch
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        baseUrl: 'https://x',
        fetch,
        retries: 3,
        backoffMs: 1,
        timeoutMs: 0,
      })
      const out = await adapter.listPolicies()
      expect(out).toEqual([])
      expect(calls).toBe(3)
    })

    it('does not retry on 4xx', async () => {
      let calls = 0
      const fetch = vi.fn(async () => {
        calls++
        return jsonResponse('nope', false, 403)
      }) as unknown as typeof globalThis.fetch
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        baseUrl: 'https://x',
        fetch,
        retries: 3,
        backoffMs: 1,
        timeoutMs: 0,
      })
      expect(await rejectsWithResponseStatus(adapter.listPolicies(), 403)).toBe(true)
      expect(calls).toBe(1)
    })

    it('opens the circuit after N consecutive transient failures and rejects fast', async () => {
      const fetch = vi.fn(async () => jsonResponse('boom', false, 503)) as unknown as typeof globalThis.fetch
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        baseUrl: 'https://x',
        fetch,
        retries: 0,
        timeoutMs: 0,
        circuitBreakerThreshold: 2,
        circuitBreakerCooldownMs: 1_000,
      })
      expect(await rejectsWithResponseStatus(adapter.listPolicies(), 503)).toBe(true)
      expect(await rejectsWithResponseStatus(adapter.listPolicies(), 503)).toBe(true)
      // Third attempt: circuit open, rejects before fetch is touched.
      const beforeCalls = (fetch as unknown as { mock: { calls: unknown[] } }).mock.calls.length
      expect(await rejectsWithCircuitOpen(adapter.listPolicies(), 'open')).toBe(true)
      const afterCalls = (fetch as unknown as { mock: { calls: unknown[] } }).mock.calls.length
      expect(afterCalls).toBe(beforeCalls)
    })

    it('closes the circuit on the first half-open success', async () => {
      let nextResponseOk = false
      const fetch = vi.fn(async () =>
        nextResponseOk ? jsonResponse([]) : jsonResponse('boom', false, 503),
      ) as unknown as typeof globalThis.fetch
      // Cooldown must exceed inter-await wall time on busy CI; tight pairs flake.
      const adapter = new IamHttpAdapter<A, R, Ro, S>({
        baseUrl: 'https://x',
        fetch,
        retries: 0,
        timeoutMs: 0,
        circuitBreakerThreshold: 1,
        circuitBreakerCooldownMs: 200,
      })
      expect(await rejectsWithResponseStatus(adapter.listPolicies(), 503)).toBe(true) // open
      expect(await rejectsWithCircuitOpen(adapter.listPolicies(), 'open')).toBe(true) // still open
      await new Promise((r) => setTimeout(r, 250)) // cooldown elapses
      nextResponseOk = true
      const out = await adapter.listPolicies() // half-open probe succeeds -> closed
      expect(out).toEqual([])
      const out2 = await adapter.listPolicies() // closed, normal traffic
      expect(out2).toEqual([])
    })
  })
})

/** Every text an error carries: its message, stack, own fields, meta and causes, as a logger or Sentry would send. */
function everyText(value: unknown, seen = new WeakSet<object>()): string {
  if (value === null || value === undefined) return ''
  if (typeof value !== 'object') return String(value)
  if (seen.has(value)) return ''
  seen.add(value)
  const parts: string[] = []
  if (value instanceof Error) parts.push(value.name, value.message, value.stack ?? '')
  for (const key of Object.getOwnPropertyNames(value)) {
    const field: unknown = Reflect.get(value, key)
    if (key !== 'stack' && key !== 'message') parts.push(key, everyText(field, seen))
  }
  return parts.join(' ')
}

// Node's fetch refuses a URL with a user and a password in it, and quotes the whole URL in its TypeError. That error
// reached onError, which the production guide sends to Sentry, and lastError, which the /healthz samples answer.
describe('a user and password in baseUrl', () => {
  const baseUrl = 'https://svc:S3cr3t-pw@api.example.com/iam'
  const nodeFetch = vi.fn(async (url: string) => {
    throw new TypeError(`Request cannot be constructed from a URL that includes credentials: ${url}`)
  }) as unknown as typeof globalThis.fetch

  it('are quoted in no error, onError report or lastError a failed request gives', async () => {
    const adapter = new IamHttpAdapter({ allowedHosts: ['api.example.com'], baseUrl, fetch: nodeFetch, retries: 0 })
    const direct = await toErr(adapter.listPolicies())
    expect(direct).toBeInstanceOf(TypeError)
    expect((direct as Error).message).toBe(
      'Request cannot be constructed from a URL that includes credentials: https://api.example.com/iam/policies',
    )
    const reported: unknown[] = []
    const engine = new IamEngine({ adapter, hooks: { onError: (err) => void reported.push(err) } })
    expect(await engine.can('alice', 'read', { attributes: {}, type: 'post' })).toBe(false)
    const health = await engine.healthCheck()
    expect(reported.length).toBeGreaterThan(0)
    for (const text of [everyText(direct), ...reported.map((e) => everyText(e)), String(health.lastError)]) {
      expect(text).not.toContain('S3cr3t-pw')
      expect(text).not.toContain('svc:')
    }
  })

  it('are quoted in no cause, and the codes a retry reads are kept', async () => {
    const url = 'https://svc:S3cr3t-pw@api.example.com/iam/subjects/alice/roles'
    let calls = 0
    const fetch = vi.fn(async () => {
      calls++
      const cause = Object.assign(new Error(`connect ECONNREFUSED ${url}`), { code: 'ECONNREFUSED' })
      throw new TypeError('fetch failed', { cause })
    }) as unknown as typeof globalThis.fetch
    const adapter = new IamHttpAdapter({ allowedHosts: ['api.example.com'], backoffMs: 1, baseUrl, fetch, retries: 1 })
    const err = await toErr(adapter.assignRole('alice', 'editor'))
    // A refused connection never reached the server, so the write was sent again, as without a password.
    expect(calls).toBe(2)
    expect(Reflect.get(Reflect.get(err as object, 'cause') as object, 'code')).toBe('ECONNREFUSED')
    expect(everyText(err)).not.toContain('S3cr3t-pw')
  })

  it('leave the code of an adapter error as it was, a short password inside it too', async () => {
    const fetch = vi.fn(async () => new Response('nope', { status: 418 })) as unknown as typeof globalThis.fetch
    const adapter = new IamHttpAdapter({
      allowedHosts: ['api.example.com'],
      baseUrl: 'https://u:IAM@api.example.com',
      fetch,
    })
    const err = await toErr(adapter.listPolicies())
    expect(hasIamErrorCode(err, 'IAM_HTTP_RESPONSE_ERROR') && err.meta.status).toBe(418)
  })

  // Review: a baseUrl written with one slash or none after the scheme holds no `//` to find the user and password by.
  it.each([
    ['one slash', 'https:/svc:S3cr3t-pw@api.example.com/iam'],
    ['no slash', 'https:svc:S3cr3t-pw@api.example.com/iam'],
    ['a backslash', 'https:\\\\svc:S3cr3t-pw@api.example.com/iam'],
    ['a leading space', ' https://svc:S3cr3t-pw@api.example.com/iam'],
  ])('are quoted in no error when baseUrl has %s after the scheme', async (_name, given) => {
    const adapter = new IamHttpAdapter({
      allowedHosts: ['api.example.com'],
      baseUrl: given,
      fetch: nodeFetch,
      retries: 0,
    })
    const reported: unknown[] = []
    const engine = new IamEngine({ adapter, hooks: { onError: (err) => void reported.push(err) } })
    expect(await engine.can('alice', 'read', { attributes: {}, type: 'post' })).toBe(false)
    const health = await engine.healthCheck()
    expect(reported.length).toBeGreaterThan(0)
    for (const text of [...reported.map((e) => everyText(e)), String(health.lastError)]) {
      expect(text).not.toContain('S3cr3t-pw')
    }
  })

  it.each([
    ['one slash', 'https:/svc:S3cr3t-pw@exa mple.com/iam'],
    ['no slash', 'https:svc:S3cr3t-pw@exa mple.com/iam'],
    ['no scheme', 'svc:S3cr3t-pw@exa mple.com/iam'],
    ['a second @ in the password', 'https://svc:S3cr@t-pw@exa mple.com/iam'],
  ])('are not quoted when baseUrl cannot be used and has %s', (_name, given) => {
    let caught: unknown
    try {
      new IamHttpAdapter({ baseUrl: given })
    } catch (err) {
      caught = err
    }
    expect(hasIamErrorCode(caught, 'IAM_HTTP_BASE_URL_INVALID')).toBe(true)
    expect(everyText(caught)).not.toMatch(/S3cr|t-pw/)
  })

  // Review: the scrub stopped four levels down and handed back what lay below as it was.
  it('are quoted in no cause five deep, nor in an error that is its own cause', async () => {
    const url = 'https://svc:S3cr3t-pw@api.example.com/iam/policies'
    const deep = vi.fn(async () => {
      let err: Error = new Error(`connect ECONNREFUSED ${url}`)
      for (let i = 0; i < 5; i++) err = new Error(`level ${i}`, { cause: err })
      throw new TypeError('fetch failed', { cause: err })
    }) as unknown as typeof globalThis.fetch
    const looped = vi.fn(async () => {
      const err = new TypeError(`fetch failed for ${url}`)
      Object.assign(err, { cause: err, errors: [err, { url }] })
      throw err
    }) as unknown as typeof globalThis.fetch
    for (const fetch of [deep, looped]) {
      const adapter = new IamHttpAdapter({ allowedHosts: ['api.example.com'], baseUrl, fetch, retries: 0 })
      const reported: unknown[] = []
      const engine = new IamEngine({ adapter, hooks: { onError: (err) => void reported.push(err) } })
      expect(await engine.can('alice', 'read', { attributes: {}, type: 'post' })).toBe(false)
      const health = await engine.healthCheck()
      expect(reported.length).toBeGreaterThan(0)
      for (const text of [...reported.map((e) => everyText(e)), String(health.lastError)]) {
        expect(text).not.toContain('S3cr3t-pw')
      }
    }
  })

  it('keep the name and message of an abort the platform gives, read off its prototype', async () => {
    const fetch = vi.fn(async (url: string) => {
      throw new DOMException(`The operation was aborted: ${url}`, 'AbortError')
    }) as unknown as typeof globalThis.fetch
    const adapter = new IamHttpAdapter({ allowedHosts: ['api.example.com'], baseUrl, fetch, retries: 0 })
    const err = (await toErr(adapter.listPolicies())) as Error
    expect(err.name).toBe('AbortError')
    expect(err.message).toBe('The operation was aborted: https://api.example.com/iam/policies')
  })

  it('are not quoted when baseUrl cannot be parsed', () => {
    let meta: unknown
    try {
      new IamHttpAdapter({ baseUrl: 'https://svc:S3cr3t-pw@exa mple.com/iam' })
    } catch (err) {
      expect(hasIamErrorCode(err, 'IAM_HTTP_BASE_URL_INVALID') && err.meta.reason).toBe('unparseable')
      meta = (err as { meta: unknown }).meta
    }
    expect(JSON.stringify(meta)).not.toContain('S3cr3t-pw')
    expect(JSON.stringify(meta)).toContain('exa mple.com')
  })
})

// The engine moved a grant over HTTP as a DELETE and then a POST. Between the two the subject held neither grant, so a
// ban was lifted, and a POST that failed after the DELETE had landed left it lifted.
describe('updateAssignmentScope over HTTP', () => {
  const BANNED: AccessControl.IRole = { id: 'banned', name: 'B', permissions: [] }
  const BAN: AccessControl.IPolicy = {
    algorithm: 'deny-overrides',
    id: 'p-ban',
    name: 'p-ban',
    rules: [
      {
        actions: ['*'],
        conditions: { all: [{ field: 'action', operator: 'eq', value: 'read' }] },
        effect: 'deny',
        id: 'ban',
        priority: 100,
        resources: ['*'],
      },
    ],
    targets: { roles: ['banned'] },
  }
  const GRANT_ALL: AccessControl.IRole = { id: 'member', name: 'M', permissions: [{ action: '*', resource: '*' }] }

  /** A server holding `alice`'s grants, and every request that was not a read. */
  function server(answerMove: (body: unknown) => Response | undefined = () => undefined) {
    const held = [
      { role: 'banned', scope: 'org-1' },
      { role: 'member', scope: 'org-1' },
    ]
    const writes: Array<{ method: string; path: string; body?: unknown }> = []
    const fetch = vi.fn(async (input: string, init?: RequestInit) => {
      const { pathname } = new URL(input)
      const method = init?.method ?? 'GET'
      const body: unknown = typeof init?.body === 'string' ? JSON.parse(init.body) : undefined
      if (method !== 'GET') writes.push({ method, path: pathname, ...(body !== undefined && { body }) })
      if (method === 'PATCH' && pathname.startsWith('/subjects/')) {
        const given = answerMove(body)
        if (given) return given
        const { fromScope, toScope } = body as { fromScope: string | null; toScope: string | null }
        const roleId = decodeURIComponent(pathname.split('/')[4] ?? '')
        const at = held.findIndex((g) => g.role === roleId && (g.scope ?? null) === fromScope)
        if (at === -1) return jsonResponse({ moved: false })
        held.splice(at, 1)
        if (!held.some((g) => g.role === roleId && (g.scope ?? null) === toScope)) {
          held.push({ role: roleId, ...(toScope !== null && { scope: toScope }) } as { role: string; scope: string })
        }
        return jsonResponse({ moved: true })
      }
      if (method !== 'GET') return jsonResponse({})
      if (pathname === '/subjects/alice/scoped-roles') return jsonResponse(held.filter((g) => g.scope !== undefined))
      if (pathname === '/subjects/alice/roles') return jsonResponse([])
      if (pathname === '/subjects/alice/attributes') return jsonResponse({})
      if (pathname === '/roles') return jsonResponse([BANNED, GRANT_ALL])
      if (pathname === '/policies') return jsonResponse([BAN])
      return jsonResponse({ error: 'not found' }, false, 404)
    }) as unknown as typeof globalThis.fetch
    const adapter = new IamHttpAdapter({ allowedHosts: ['iam.example.com'], baseUrl: 'https://iam.example.com', fetch })
    return { adapter, held, writes }
  }

  it('moves a grant in one PATCH, and never as a DELETE and a POST', async () => {
    const { adapter, writes } = server()
    const engine = new IamEngine({ adapter })
    await engine.admin.updateAssignmentScope('alice', 'banned', 'org-1', 'org-2')
    expect(writes).toEqual([
      { body: { fromScope: 'org-1', toScope: 'org-2' }, method: 'PATCH', path: '/subjects/alice/roles/banned' },
    ])
    expect(await engine.can('alice', 'read', { attributes: {}, type: 'post' }, undefined, 'org-2')).toBe(false)
  })

  it('answers what the server says it did, and sends null for no scope', async () => {
    const { adapter, writes } = server()
    expect(await adapter.updateAssignmentScope('alice', 'member', 'org-1', undefined)).toBe(true)
    expect(await adapter.updateAssignmentScope('alice', 'member', 'org-9', 'org-2')).toBe(false)
    expect(writes.map((w) => w.body)).toEqual([
      { fromScope: 'org-1', toScope: null },
      { fromScope: 'org-9', toScope: 'org-2' },
    ])
  })

  it.each([
    ['an empty body', () => new Response(null, { status: 204 })],
    ['a moved that is not a boolean', () => jsonResponse({ moved: 'yes' })],
    ['an array', () => jsonResponse([true])],
  ])('throws when the server answers %s, since the subject holds the old grant or the new one', async (_n, answer) => {
    const { adapter } = server(answer)
    const err = await toErr(adapter.updateAssignmentScope('alice', 'banned', 'org-1', 'org-2'))
    expect(hasIamErrorCode(err, 'IAM_ENGINE_SCOPE_MOVE_FAILED') && err.meta.reason).toBe('unread')
  })

  it('throws, and sends nothing more, when the server has no move', async () => {
    const { adapter, held, writes } = server(() => jsonResponse({ error: 'no route' }, false, 404))
    const engine = new IamEngine({ adapter })
    expect(
      await rejectsWithResponseStatus(engine.admin.updateAssignmentScope('alice', 'banned', 'org-1', 'org-2'), 404),
    ).toBe(true)
    expect(writes.map((w) => w.method)).toEqual(['PATCH'])
    expect(held).toContainEqual({ role: 'banned', scope: 'org-1' })
  })

  // Review: a grant stored before 6.0.1 whose revoke URL is too long for the new limit. The move must not revoke it and
  // then fail to grant the new one, and must not leave a grant it could not revoke either.
  it('refuses a move to a grant it could not revoke, and sends nothing', async () => {
    const { adapter, writes } = server()
    const engine = new IamEngine({ adapter })
    const cjk = '\u4e2d'.repeat(1000)
    const err = await toErr(engine.admin.updateAssignmentScope('alice', 'banned', 'org-1', cjk))
    expect(hasIamErrorCode(err, 'IAM_HTTP_ID_INVALID') && err.meta.reason).toBe('url-too-long')
    expect(writes).toEqual([])
    expect(await engine.can('alice', 'read', { attributes: {}, type: 'post' }, undefined, 'org-1')).toBe(false)
  })

  it('moves a grant whose revoke URL is too long to one it can revoke, in one PATCH', async () => {
    const { adapter, held, writes } = server()
    const cjk = '\u4e2d'.repeat(1000)
    held.push({ role: 'member', scope: cjk })
    expect(await adapter.updateAssignmentScope('alice', 'member', cjk, 'org-3')).toBe(true)
    expect(writes.map((w) => w.method)).toEqual(['PATCH'])
    expect(held).toContainEqual({ role: 'member', scope: 'org-3' })
  })

  it.each([
    ['an empty to-scope', 'org-1', '', 'IAM_SCOPE_INVALID'],
    ['a to-scope of *', 'org-1', '*', 'IAM_SCOPE_INVALID'],
    ['an empty from-scope', '', 'org-2', 'IAM_SCOPE_INVALID'],
    ['half of a surrogate pair in the from-scope', 'org\uD800', 'org-2', 'IAM_HTTP_ID_INVALID'],
  ])('refuses %s before sending', async (_n, from, to, code) => {
    const { adapter, writes } = server()
    const err = await toErr(adapter.updateAssignmentScope('alice', 'banned', from, to))
    expect((err as { code?: string }).code).toBe(code)
    expect(writes).toEqual([])
  })
})

describe('iamHttpAdapter factory', () => {
  it('returns a working IamHttpAdapter bound to the configured baseUrl', async () => {
    const { fetch, calls } = makeFetch(() => jsonResponse([]))
    const adapter = iamHttpAdapter({ allowedHosts: ['api.example.com'], baseUrl: 'https://api.example.com', fetch })
    expect(adapter).toBeInstanceOf(IamHttpAdapter)
    expect(await adapter.listPolicies()).toEqual([])
    expect(calls[0]?.url).toBe('https://api.example.com/policies')
  })

  it('propagates constructor validation (bad scheme still rejected)', () => {
    expect(throwsBaseUrlInvalid(() => iamHttpAdapter({ baseUrl: 'ftp://api.example.com' }), 'bad-scheme')).toBe(true)
  })
})

// The docs say the adapter refuses a response over 4 MiB; it refused one of exactly 4 MiB too.
describe('IamHttpAdapter response size cap', () => {
  const MIB4 = 4 * 1024 * 1024
  /** A JSON list of one role id, `bytes` long in all. */
  const listOf = (bytes: number): string => `["${'a'.repeat(bytes - 4)}"]`
  const adapterAnswering = (text: string) =>
    new IamHttpAdapter<A, R, Ro, S>({
      baseUrl: 'https://api.example.com',
      fetch: (async () => new Response(text, { status: 200 })) as unknown as typeof globalThis.fetch,
      retries: 0,
    })

  it('reads a response of exactly 4 MiB', async () => {
    const roles = await adapterAnswering(listOf(MIB4)).getSubjectRoles('u')
    expect(roles).toHaveLength(1)
  })

  it('refuses a response one byte over 4 MiB', async () => {
    const err = await toErr(adapterAnswering(listOf(MIB4 + 1)).getSubjectRoles('u'))
    expect(hasIamErrorCode(err, 'IAM_HTTP_RESPONSE_TOO_LARGE')).toBe(true)
  })
})

// URL.host drops the scheme's default port, so an entry naming it never matched and construction refused its own host.
describe('IamHttpAdapter allowedHosts entry naming the default port', () => {
  it.each([
    ['https://api.example.com', 'api.example.com:443'],
    ['https://api.example.com:443', 'api.example.com:443'],
    ['http://api.example.com', 'api.example.com:80'],
    ['http://api.example.com/iam', 'API.EXAMPLE.COM:80'],
  ])('takes %s for the entry %s', (baseUrl, entry) => {
    expect(() => new IamHttpAdapter<A, R, Ro, S>({ allowedHosts: [entry], baseUrl })).not.toThrow()
  })

  it.each([
    ['http://api.example.com', 'api.example.com:443'],
    ['https://api.example.com', 'api.example.com:80'],
    ['https://api.example.com:8443', 'api.example.com:443'],
  ])('still refuses %s for the entry %s', (baseUrl, entry) => {
    expect(
      throwsBaseUrlInvalid(
        () => new IamHttpAdapter<A, R, Ro, S>({ allowedHosts: [entry], baseUrl }),
        'host-not-allowed',
      ),
    ).toBe(true)
  })
})
