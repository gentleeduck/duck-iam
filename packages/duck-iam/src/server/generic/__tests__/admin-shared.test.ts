import { afterEach, describe, expect, it, vi } from 'vitest'
import type { IamAdminAudit } from '../index'
import {
  type IamAdminAuthzAnswer,
  iamDefaultCsrfCheck,
  iamFireAdminMutation,
  iamRunAdminAuthz,
  iamWithAdminAudit,
} from '../index'

function event(overrides: Partial<IamAdminAudit.IEvent> = {}): IamAdminAudit.IEvent {
  return {
    action: 'update',
    method: 'PUT',
    path: '/admin/policies/p-1',
    success: true,
    target: 'policy',
    ts: 1,
    ...overrides,
  }
}

afterEach(() => {
  vi.restoreAllMocks()
})

describe('iamDefaultCsrfCheck', () => {
  /** A request as Express and Nest hand it over. */
  const express = (method: string, headers: Record<string, string | string[]> = {}) => ({ headers, method })
  const JSON_TYPE = { 'content-type': 'application/json' }

  it('allows a request with no sec-fetch-site and no origin header (non-browser caller)', () => {
    expect(iamDefaultCsrfCheck(express('GET'))).toBe(true)
    expect(iamDefaultCsrfCheck(express('POST', JSON_TYPE))).toBe(true)
  })

  it('rejects cross-site and cross-origin on a Record-shaped headers bag (express/nest)', () => {
    expect(iamDefaultCsrfCheck(express('GET', { 'sec-fetch-site': 'cross-site' }))).toBe(false)
    expect(iamDefaultCsrfCheck(express('GET', { 'sec-fetch-site': 'cross-origin' }))).toBe(false)
  })

  // SECURITY: a page on a sibling subdomain is same-site, so any subdomain that serves user content, or that someone
  // takes over, could act as the signed-in admin.
  it('allows same-origin and none, and refuses same-site and any other value', () => {
    expect(iamDefaultCsrfCheck(express('GET', { 'sec-fetch-site': 'same-origin' }))).toBe(true)
    expect(iamDefaultCsrfCheck(express('GET', { 'sec-fetch-site': 'none' }))).toBe(true)
    expect(iamDefaultCsrfCheck(express('GET', { 'sec-fetch-site': 'same-site' }))).toBe(false)
    expect(iamDefaultCsrfCheck(express('GET', { 'sec-fetch-site': 'Same-Origin' }))).toBe(false)
  })

  // SECURITY: a browser that sends no Sec-Fetch-Site still sends Origin with a POST, so that is held to the Host.
  it('without sec-fetch-site, refuses an origin that is not the host', () => {
    const post = (headers: Record<string, string>) => iamDefaultCsrfCheck(express('POST', { ...JSON_TYPE, ...headers }))
    expect(post({ host: 'admin.example.com', origin: 'https://admin.example.com' })).toBe(true)
    expect(post({ host: 'admin.example.com:8443', origin: 'https://admin.example.com:8443' })).toBe(true)
    expect(post({ host: 'ADMIN.example.com', origin: 'https://admin.example.com' })).toBe(true)
    expect(post({ host: 'admin.example.com:443', origin: 'https://admin.example.com' })).toBe(true)
    expect(post({ host: 'admin.example.com', origin: 'https://evil.example.com' })).toBe(false)
    expect(post({ host: 'admin.example.com', origin: 'https://admin.example.com:8443' })).toBe(false)
    expect(post({ host: 'admin.example.com', origin: 'null' })).toBe(false)
    expect(post({ host: 'admin.example.com', origin: 'not a url' })).toBe(false)
    expect(post({ origin: 'https://admin.example.com' })).toBe(false)
  })

  // SECURITY: Node 18.0 to 18.16, which the package supports, has no `URL.canParse`. The check threw a TypeError there,
  // so every browser request without Sec-Fetch-Site was refused with 403, even from the app's own origin.
  describe('on a runtime with no URL.canParse, as Node 18.0 to 18.16', () => {
    const post = (headers: Record<string, string>) => iamDefaultCsrfCheck(express('POST', { ...JSON_TYPE, ...headers }))
    const withoutCanParse = <T>(run: () => T): T => {
      const saved = Object.getOwnPropertyDescriptor(URL, 'canParse')
      Reflect.deleteProperty(URL, 'canParse')
      try {
        return run()
      } finally {
        if (saved) Object.defineProperty(URL, 'canParse', saved)
      }
    }

    it('admits an origin that is the host, and refuses one that is not', () => {
      withoutCanParse(() => {
        expect(post({ host: 'admin.example.com', origin: 'https://admin.example.com' })).toBe(true)
        expect(
          post({ host: 'app:3000', origin: 'https://admin.example.com', 'x-forwarded-host': 'admin.example.com' }),
        ).toBe(true)
        expect(post({ host: 'admin.example.com', origin: 'https://evil.example.com' })).toBe(false)
        expect(post({ host: 'exa mple.com', origin: 'https://admin.example.com' })).toBe(false)
      })
    })

    it('reads the host from an absolute request URL', () => {
      withoutCanParse(() => {
        const req = { headers: { ...JSON_TYPE, origin: 'https://admin.example.com' }, method: 'POST' }
        expect(iamDefaultCsrfCheck({ ...req, url: 'https://admin.example.com/admin/roles' })).toBe(true)
        expect(iamDefaultCsrfCheck({ ...req, url: 'https://evil.example.com/admin/roles' })).toBe(false)
        expect(iamDefaultCsrfCheck({ ...req, url: '/admin/roles' })).toBe(false)
      })
    })

    it('control: the runtime in this test has URL.canParse back afterwards', () => {
      expect(typeof URL.canParse).toBe('function')
    })
  })

  // A browser cannot send X-Forwarded-Host to another site without a CORS preflight, so only a proxy sets it.
  it('without sec-fetch-site, takes the host a proxy forwarded as well', () => {
    const post = (headers: Record<string, string>) => iamDefaultCsrfCheck(express('POST', { ...JSON_TYPE, ...headers }))
    const proxied = { host: 'app:3000', origin: 'https://admin.example.com' }
    expect(post(proxied)).toBe(false)
    expect(post({ ...proxied, 'x-forwarded-host': 'admin.example.com' })).toBe(true)
    expect(post({ ...proxied, 'x-forwarded-host': 'admin.example.com, app:3000' })).toBe(true)
    expect(post({ ...proxied, 'x-forwarded-host': 'other.example.com' })).toBe(false)
  })

  // SECURITY: an HTML form or `navigator.sendBeacon` sends a body to another site with no CORS preflight, but never as
  // JSON. Hono and Next read such a body as JSON all the same, and Express and Nest take a form for one.
  it.each(['POST', 'PUT', 'PATCH', 'post'])('refuses a %s whose body is not JSON', (method) => {
    const req = (contentType?: string) =>
      express(method, {
        'sec-fetch-site': 'same-origin',
        ...(contentType !== undefined && { 'content-type': contentType }),
      })
    expect(iamDefaultCsrfCheck(req('application/json'))).toBe(true)
    expect(iamDefaultCsrfCheck(req('Application/JSON; charset=utf-8'))).toBe(true)
    for (const type of [
      // Refused: Express's and Nest's default body parser reads `application/json` alone, so a `+json` write was taken
      // on Hono and Next and refused on Express and Nest. One request gets one answer on every framework.
      'application/merge-patch+json',
      'text/plain',
      'application/x-www-form-urlencoded',
      'multipart/form-data; boundary=x',
      undefined,
    ]) {
      expect(iamDefaultCsrfCheck(req(type)), String(type)).toBe(false)
    }
  })

  it('asks no content type of a GET, HEAD or OPTIONS, nor of a DELETE from a browser', () => {
    for (const method of ['GET', 'HEAD', 'OPTIONS', 'DELETE', 'get']) {
      expect(iamDefaultCsrfCheck(express(method, { 'sec-fetch-site': 'same-origin' })), method).toBe(true)
    }
  })

  // SECURITY: a method override, as Hono's methodOverride in query mode, replays a no-cors HEAD from a page as DELETE,
  // and takes the `_method` query off first. A HEAD carries no Origin, and a browser sends no Sec-Fetch-Site over plain
  // HTTP or before 2023, so the check took the DELETE for a caller that is no browser, and it revoked a role. No page
  // can send `Content-Type: application/json` without a preflight, so such a DELETE must say it.
  describe('a DELETE with neither sec-fetch-site nor origin', () => {
    it.each([
      ['an Express request', express('DELETE')],
      ['a fetch Request', new Request('https://admin.example.com/subjects/u1/roles/admin', { method: 'DELETE' })],
      [
        'a hono context',
        {
          req: { header: () => undefined, method: 'DELETE', url: 'https://admin.example.com/subjects/u1/roles/admin' },
        },
      ],
      ['a body a form sends', express('DELETE', { 'content-type': 'application/x-www-form-urlencoded' })],
      ['a text/plain body', express('DELETE', { 'content-type': 'text/plain' })],
      ['an unknown method', express('PURGE')],
    ])('is refused as %s that does not say it is JSON', (_label, req) => {
      expect(iamDefaultCsrfCheck(req)).toBe(false)
    })

    it('control: passes once it says it is JSON, as a client that is no browser can', () => {
      expect(iamDefaultCsrfCheck(express('DELETE', JSON_TYPE))).toBe(true)
      expect(
        iamDefaultCsrfCheck(
          new Request('https://admin.example.com/subjects/u1/roles/admin', { headers: JSON_TYPE, method: 'DELETE' }),
        ),
      ).toBe(true)
    })

    it("control: the app's own page sends one with no type", () => {
      expect(iamDefaultCsrfCheck(express('DELETE', { 'sec-fetch-site': 'same-origin' }))).toBe(true)
      expect(
        iamDefaultCsrfCheck(express('DELETE', { host: 'admin.example.com', origin: 'https://admin.example.com' })),
      ).toBe(true)
    })
  })

  it('takes a request whose method it cannot read for a POST', () => {
    expect(iamDefaultCsrfCheck({ headers: {} })).toBe(false)
    expect(iamDefaultCsrfCheck({ headers: JSON_TYPE })).toBe(true)
    expect(iamDefaultCsrfCheck({})).toBe(false)
    expect(iamDefaultCsrfCheck(undefined)).toBe(false)
  })

  // SECURITY: a header that is missed reads as "not a browser", which is let through.
  it('finds the header among others, in any letter case', () => {
    expect(iamDefaultCsrfCheck(express('GET', { host: 'app.test', 'Sec-Fetch-Site': 'cross-site' }))).toBe(false)
    expect(iamDefaultCsrfCheck(express('GET', { host: 'app.test', 'Sec-Fetch-Site': 'same-origin' }))).toBe(true)
    expect(iamDefaultCsrfCheck(express('POST', { Host: 'app.test', Origin: 'https://evil.test', ...JSON_TYPE }))).toBe(
      false,
    )
  })

  it('reads the first entry of an array-shaped header value (node req.headers)', () => {
    expect(iamDefaultCsrfCheck(express('GET', { 'sec-fetch-site': ['cross-site', 'same-origin'] }))).toBe(false)
    expect(iamDefaultCsrfCheck(express('GET', { 'sec-fetch-site': ['same-origin'] }))).toBe(true)
  })

  it('reads a fetch-API Request (next)', () => {
    const next = (headers: Record<string, string>, method = 'GET') =>
      new Request('https://admin.example.com/api/admin/roles', { headers, method })
    expect(iamDefaultCsrfCheck(next({ 'sec-fetch-site': 'cross-site' }))).toBe(false)
    expect(iamDefaultCsrfCheck(next({ 'sec-fetch-site': 'same-origin' }))).toBe(true)
    expect(iamDefaultCsrfCheck(next({}))).toBe(true)
    expect(iamDefaultCsrfCheck(next({ 'sec-fetch-site': 'same-origin', 'content-type': 'text/plain' }, 'POST'))).toBe(
      false,
    )
    // With no Host header, the request's own URL names the host.
    expect(iamDefaultCsrfCheck(next({ ...JSON_TYPE, origin: 'https://admin.example.com' }, 'POST'))).toBe(true)
    expect(iamDefaultCsrfCheck(next({ ...JSON_TYPE, origin: 'https://evil.example.com' }, 'POST'))).toBe(false)
  })

  it('reads a hono context via c.req', () => {
    const ctx = (headers: Record<string, string>, method = 'GET') => ({
      req: { header: (n: string) => headers[n], method, url: 'https://admin.example.com/admin/roles' },
    })
    expect(iamDefaultCsrfCheck(ctx({ 'sec-fetch-site': 'cross-site' }))).toBe(false)
    expect(iamDefaultCsrfCheck(ctx({ 'sec-fetch-site': 'same-origin' }))).toBe(true)
    expect(iamDefaultCsrfCheck(ctx({}))).toBe(true)
    expect(iamDefaultCsrfCheck(ctx({ 'sec-fetch-site': 'same-origin', 'content-type': 'text/plain' }, 'POST'))).toBe(
      false,
    )
    expect(iamDefaultCsrfCheck(ctx({ ...JSON_TYPE, origin: 'https://evil.example.com' }, 'POST'))).toBe(false)
    expect(iamDefaultCsrfCheck(ctx({ ...JSON_TYPE, origin: 'https://admin.example.com' }, 'POST'))).toBe(true)
  })
})

describe('iamRunAdminAuthz', () => {
  // SECURITY: a caller that skips iamResolveCsrfCheck and passes `''` or `0` must not turn the check off.
  it.each([
    ['an empty string', ''],
    ['zero', 0],
    ['NaN', Number.NaN],
    ['true', true],
  ])('refuses as CSRF when the check is %s, which is no function', async (_label, check) => {
    const authorize = vi.fn(() => ({ id: 'admin' }))
    expect(await iamRunAdminAuthz({}, check as never, authorize)).toEqual({ phase: 'forbidden' })
    expect(authorize).not.toHaveBeenCalled()
  })

  it('returns phase:forbidden and never calls authorize when the CSRF check fails', async () => {
    const authorize = vi.fn(() => true)
    const res = await iamRunAdminAuthz({}, () => false, authorize)
    expect(res).toEqual({ phase: 'forbidden' })
    expect(authorize).not.toHaveBeenCalled()
  })

  it('skips the CSRF phase when csrfCheck is null', async () => {
    const res = await iamRunAdminAuthz({}, null, () => ({ id: 'admin' }))
    expect(res).toEqual({ phase: 'ok', actor: { id: 'admin' } })
  })

  it('returns phase:unauthorized for every falsy authorize result', async () => {
    // `0` is outside `IamAdminAuthzAnswer`, but an untyped JavaScript caller can still return it and must be refused.
    for (const falsy of [false, null, undefined, 0, ''] as IamAdminAuthzAnswer[]) {
      expect(await iamRunAdminAuthz({}, null, () => falsy)).toEqual({ phase: 'unauthorized' })
    }
  })

  it('returns phase:ok carrying the authorize return value as actor', async () => {
    const actor = { id: 'u-1', role: 'admin' }
    expect(
      await iamRunAdminAuthz(
        {},
        () => true,
        async () => actor,
      ),
    ).toEqual({ phase: 'ok', actor })
  })

  it('returns phase:error wrapping a thrown Error', async () => {
    const boom = new TypeError('db down')
    const res = await iamRunAdminAuthz({}, null, () => {
      throw boom
    })
    expect(res).toEqual({ phase: 'error', error: boom })
  })

  it('wraps a non-Error throw into an Error for phase:error', async () => {
    const res = await iamRunAdminAuthz({}, null, () => {
      throw 'nope'
    })
    expect(res.phase).toBe('error')
    if (res.phase !== 'error') throw new Error('unreachable')
    expect(res.error).toBeInstanceOf(Error)
    expect(res.error.message).toBe('nope')
  })

  it('passes the request through to both csrfCheck and authorize', async () => {
    const req = { headers: { 'sec-fetch-site': 'same-origin' } }
    const csrf = vi.fn(() => true)
    const authorize = vi.fn(() => true)
    await iamRunAdminAuthz(req, csrf, authorize)
    expect(csrf).toHaveBeenCalledWith(req)
    expect(authorize).toHaveBeenCalledWith(req)
  })

  it('awaits an async csrfCheck instead of treating its pending Promise as truthy', async () => {
    // A Promise is truthy, so a csrfCheck that resolves to false must still be awaited to be refused.
    const authorize = vi.fn(() => true)
    const res = await iamRunAdminAuthz({}, async () => false, authorize)
    expect(res).toEqual({ phase: 'forbidden' })
    expect(authorize).not.toHaveBeenCalled()
  })

  it('refuses when an async csrfCheck rejects, matching a synchronous throw', async () => {
    const authorize = vi.fn(() => true)
    const res = await iamRunAdminAuthz(
      {},
      async () => {
        throw new Error('boom')
      },
      authorize,
    )
    expect(res).toEqual({ phase: 'forbidden' })
    expect(authorize).not.toHaveBeenCalled()
  })

  // SECURITY: any truthy answer passed, so `'yes'`, `{ valid: false }`, a Response, or `iamDefaultCsrfCheck` itself
  // returned uncalled let a request another site sent through to `authorize`.
  it.each([
    ['the text yes', 'yes'],
    ['an object that says no', { valid: false }],
    ['a Response', new Response(null, { status: 403 })],
    ['the default check, uncalled', iamDefaultCsrfCheck],
    ['the number 1', 1],
  ])('refuses as CSRF when the check answers %s, and says so once', async (_label, answer) => {
    vi.resetModules()
    const fresh = await import('../index')
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
    const authorize = vi.fn(() => ({ id: 'admin' }))
    expect(await fresh.iamRunAdminAuthz({}, () => answer as never, authorize)).toEqual({ phase: 'forbidden' })
    expect(await fresh.iamRunAdminAuthz({}, () => answer as never, authorize)).toEqual({ phase: 'forbidden' })
    expect(authorize).not.toHaveBeenCalled()
    expect(warn).toHaveBeenCalledTimes(1)
    expect(String(warn.mock.calls[0]?.[0])).toContain('csrfCheck')
  })

  it('proceeds when an async csrfCheck resolves to true', async () => {
    const res = await iamRunAdminAuthz(
      {},
      async () => true,
      () => ({ id: 'admin' }),
    )
    expect(res).toEqual({ phase: 'ok', actor: { id: 'admin' } })
  })
})

describe('iamWithAdminAudit', () => {
  const ctxOf = (over: Partial<Parameters<typeof iamWithAdminAudit>[0]> = {}) => ({
    action: 'update' as const,
    actor: { id: 'admin' },
    method: 'PUT',
    path: '/admin/policies/p-1',
    target: 'policy' as const,
    ...over,
  })

  it('returns the handler value and reports success:true', async () => {
    const hook = vi.fn()
    const out = await iamWithAdminAudit(ctxOf({ onAdminMutation: hook }), async () => 'done')
    expect(out).toBe('done')
    await Promise.resolve()
    expect(hook).toHaveBeenCalledTimes(1)
    expect(hook.mock.calls[0]?.[0]).toMatchObject({
      action: 'update',
      actor: { id: 'admin' },
      error: undefined,
      method: 'PUT',
      path: '/admin/policies/p-1',
      success: true,
      target: 'policy',
    })
  })

  it('re-throws the handler error and reports success:false with the class name', async () => {
    const hook = vi.fn()
    await expect(
      iamWithAdminAudit(ctxOf({ onAdminMutation: hook }), async () => {
        throw new TypeError('secret=hunter2')
      }),
    ).rejects.toThrow('secret=hunter2')
    expect(hook.mock.calls[0]?.[0]).toMatchObject({ error: 'TypeError', success: false })
  })

  // SECURITY: a change that was refused must never read as one that happened.
  it('reports success:false for a handler that returns a refusal instead of throwing', async () => {
    const hook = vi.fn()
    const refusal = new Response(null, { status: 409 })
    const out = await iamWithAdminAudit(ctxOf({ onAdminMutation: hook }), async () => refusal)
    expect(out).toBe(refusal)
    expect(hook.mock.calls[0]?.[0]).toMatchObject({ error: 'HTTP 409', success: false })
  })

  it('reports success:true for a handler that returns an ordinary response', async () => {
    const hook = vi.fn()
    await iamWithAdminAudit(ctxOf({ onAdminMutation: hook }), async () => new Response(null, { status: 204 }))
    expect(hook.mock.calls[0]?.[0]).toMatchObject({ error: undefined, success: true })
  })

  it('includeErrorMessage:true swaps the class name for the message', async () => {
    const hook = vi.fn()
    await expect(
      iamWithAdminAudit(ctxOf({ includeErrorMessage: true, onAdminMutation: hook }), async () => {
        throw new TypeError('boom')
      }),
    ).rejects.toThrow('boom')
    expect(hook.mock.calls[0]?.[0]).toMatchObject({ error: 'boom' })
  })

  // SECURITY: any truthy value turned it on, so `'false'` from an env var put driver messages, credentials included,
  // into the audit event.
  it.each([['false'], [1], ['yes']])('includeErrorMessage %j keeps the class name', async (value) => {
    const hook = vi.fn()
    await expect(
      iamWithAdminAudit(ctxOf({ includeErrorMessage: value as never, onAdminMutation: hook }), async () => {
        throw new Error('password=hunter2')
      }),
    ).rejects.toThrow()
    expect(hook.mock.calls[0]?.[0]?.error).toBe('Error')
  })

  it('applies redactPath before the hook sees the event', async () => {
    const hook = vi.fn()
    await iamWithAdminAudit(
      ctxOf({ onAdminMutation: hook, redactPath: (p) => p.replace(/\/[^/]+$/, '/:id') }),
      async () => 1,
    )
    expect(hook.mock.calls[0]?.[0]).toMatchObject({ path: '/admin/policies/:id' })
  })

  it('is a no-op-safe wrapper when no hook is supplied', async () => {
    await expect(iamWithAdminAudit(ctxOf(), async () => 42)).resolves.toBe(42)
  })
})

describe('iamWithAdminAudit hook timing', () => {
  const ctxOf = (onAdminMutation: IamAdminAudit.Hook) => ({
    action: 'update' as const,
    actor: { id: 'admin' },
    method: 'PUT',
    onAdminMutation,
    path: '/admin/policies/p-1',
    target: 'policy' as const,
  })

  it('calls the hook before the wrapped call resolves', async () => {
    const order: string[] = []
    await iamWithAdminAudit(
      ctxOf(() => void order.push('hook')),
      async () => 'done',
    )
    order.push('resolved')
    expect(order).toEqual(['hook', 'resolved'])
  })

  it('does not wait for the promise the hook returns', async () => {
    const outcome = await Promise.race([
      iamWithAdminAudit(
        ctxOf(() => new Promise<void>(() => undefined)),
        async () => 'done',
      ),
      new Promise((resolve) => setTimeout(() => resolve('still waiting'), 50)),
    ])
    expect(outcome).toBe('done')
  })

  it('runs work after an await on an already-settled value before the call resolves', async () => {
    const order: string[] = []
    await iamWithAdminAudit(
      ctxOf(async () => {
        await Promise.resolve()
        order.push('after-await')
      }),
      async () => 'done',
    )
    order.push('resolved')
    expect(order).toEqual(['after-await', 'resolved'])
  })

  it('CONTROL: work behind a timer runs after the call resolves', async () => {
    const order: string[] = []
    await iamWithAdminAudit(
      ctxOf(() => {
        setTimeout(() => order.push('after-timer'), 0)
      }),
      async () => 'done',
    )
    order.push('resolved')
    await new Promise((resolve) => setTimeout(resolve, 20))
    expect(order).toEqual(['resolved', 'after-timer'])
  })
})

describe('iamFireAdminMutation', () => {
  it('does nothing when no hook is supplied', () => {
    expect(() => iamFireAdminMutation(undefined, event())).not.toThrow()
  })

  it('invokes the hook with the event', () => {
    const hook = vi.fn()
    iamFireAdminMutation(hook, event())
    expect(hook).toHaveBeenCalledTimes(1)
    expect(hook.mock.calls[0]?.[0]).toMatchObject({ path: '/admin/policies/p-1' })
  })

  it('routes a synchronous hook throw to onAuditHookError instead of propagating', () => {
    const boom = new Error('hook exploded')
    const sink = vi.fn()
    expect(() =>
      iamFireAdminMutation(
        () => {
          throw boom
        },
        event(),
        { onAuditHookError: sink },
      ),
    ).not.toThrow()
    expect(sink).toHaveBeenCalledTimes(1)
    expect(sink.mock.calls[0]?.[0]).toBe(boom)
  })

  it('routes an async hook rejection to onAuditHookError', async () => {
    const boom = new Error('async hook exploded')
    const sink = vi.fn()
    iamFireAdminMutation(() => Promise.reject(boom), event(), { onAuditHookError: sink })
    await Promise.resolve()
    await Promise.resolve()
    expect(sink).toHaveBeenCalledTimes(1)
    expect(sink.mock.calls[0]?.[0]).toBe(boom)
  })

  it('falls back to console.error when no onAuditHookError is configured', () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => {})
    iamFireAdminMutation(() => {
      throw new Error('hook exploded')
    }, event())
    expect(spy).toHaveBeenCalledTimes(1)
    expect(spy.mock.calls[0]?.[0]).toContain('onAdminMutation hook threw')
  })

  it('treats a throwing redactPath as a hook error and never calls the hook', () => {
    const hook = vi.fn()
    const sink = vi.fn()
    const boom = new Error('bad redactor')
    iamFireAdminMutation(hook, event(), {
      onAuditHookError: sink,
      redactPath: () => {
        throw boom
      },
    })
    expect(hook).not.toHaveBeenCalled()
    expect(sink).toHaveBeenCalledTimes(1)
    expect(sink.mock.calls[0]?.[0]).toBe(boom)
  })

  // SECURITY: an async `redactPath`, from plain JavaScript or a cast, was not awaited. The hook got its promise for the
  // path, and a promise that rejected went unhandled, which stops the process.
  describe('an async redactPath', () => {
    /** Runs `run`, waits out the microtasks, and reports the rejections nobody handled meanwhile. */
    async function unhandledDuring(run: () => void): Promise<unknown[]> {
      const unhandled: unknown[] = []
      const record = (reason: unknown) => {
        unhandled.push(reason)
      }
      process.on('unhandledRejection', record)
      try {
        run()
        await new Promise((resolve) => setTimeout(resolve, 5))
      } finally {
        process.off('unhandledRejection', record)
      }
      return unhandled
    }

    it('is awaited, and the hook sees the path it resolves to', async () => {
      const hook = vi.fn()
      const redactPath = async (p: string) => p.replace(/\/[^/]+$/, '/:id')
      expect(
        await unhandledDuring(() => iamFireAdminMutation(hook, event(), { redactPath: redactPath as never })),
      ).toEqual([])
      expect(hook).toHaveBeenCalledOnce()
      expect(hook.mock.calls[0]?.[0]).toMatchObject({ path: '/admin/policies/:id' })
    })

    it('that rejects is a hook error, never calls the hook, and leaves nothing unhandled', async () => {
      const hook = vi.fn()
      const sink = vi.fn()
      const boom = new Error('redactor store down')
      const run = () =>
        iamFireAdminMutation(hook, event(), {
          onAuditHookError: sink,
          redactPath: (async () => Promise.reject(boom)) as never,
        })
      expect(await unhandledDuring(run)).toEqual([])
      expect(hook).not.toHaveBeenCalled()
      expect(sink).toHaveBeenCalledOnce()
      expect(sink.mock.calls[0]?.[0]).toBe(boom)
    })

    it('control: a synchronous one still redacts before the hook runs, in the same turn', () => {
      const hook = vi.fn()
      iamFireAdminMutation(hook, event(), { redactPath: (p) => p.replace(/\/[^/]+$/, '/:id') })
      expect(hook.mock.calls[0]?.[0]).toMatchObject({ path: '/admin/policies/:id' })
    })
  })

  it('last-resort-logs when onAuditHookError itself throws', () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => {})
    expect(() =>
      iamFireAdminMutation(
        () => {
          throw new Error('hook exploded')
        },
        event(),
        {
          onAuditHookError: () => {
            throw new Error('sink exploded')
          },
        },
      ),
    ).not.toThrow()
    expect(spy.mock.calls[0]?.[0]).toContain('onAuditHookError sink threw')
  })

  // SECURITY: an async sink, as one that writes the failure to a store does, rejected with nobody to handle it, and
  // Node stops the process on that by default: one failing audit write took the server down.
  it('last-resort-logs when an async onAuditHookError rejects, and leaves nothing unhandled', async () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => {})
    const unhandled: unknown[] = []
    const record = (reason: unknown) => {
      unhandled.push(reason)
    }
    process.on('unhandledRejection', record)
    try {
      iamFireAdminMutation(() => Promise.reject(new Error('audit store down')), event(), {
        onAuditHookError: async () => {
          throw new Error('sink store down too')
        },
      })
      await new Promise((resolve) => setTimeout(resolve, 5))
      expect(unhandled).toEqual([])
      expect(spy).toHaveBeenCalledOnce()
      expect(spy.mock.calls[0]?.[0]).toContain('onAuditHookError sink threw')
    } finally {
      process.off('unhandledRejection', record)
    }
  })
})
