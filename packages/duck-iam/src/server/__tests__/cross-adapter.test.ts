import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../adapters/memory'
import { IamEngine } from '../../core/engine'
import type { IamRequest } from '../../core/types'
import { iamGuard as expressGuard, iamAccessMiddleware as expressMiddleware } from '../express'
import {
  createIamSubjectCan,
  generateIamPermissionMap,
  IAM_UNKNOWN_RESOURCE,
  iamActionForMethod,
  iamDefaultResource,
  iamIsSubjectId,
} from '../generic'
import { iamGuard as honoGuard, iamAccessMiddleware as honoMiddleware } from '../hono'
import { IamAuthorize, iamNestAccessGuard, type NestRequest } from '../nest'
import { checkIamAccess, createIamNextMiddleware, getIamPermissions, withIamAccess } from '../next'

// Drives one hostile-request table through all five integrations and compares the (action, resource, environment,
// scope) tuples they hand a recording engine, so one policy means the same thing behind each.

const USER = 'u1'

/** What an integration actually asked the engine. */
interface RecordedCall {
  action: string
  hasEnvironment: boolean
  resourceId: string | undefined
  resourceType: string
  scope: string | undefined
  subjectId: string
}

/**
 * Records the tuple instead of deciding it.
 * NOTE: subclasses the real engine so a change to `can()`'s signature breaks this file.
 */
class RecordingEngine extends IamEngine {
  readonly calls: RecordedCall[] = []

  /** @param verdict - The answer every recorded check returns. */
  constructor(private readonly verdict: boolean = true) {
    super({ adapter: new IamMemoryAdapter({}), cacheTTL: 0 })
  }

  override async can(
    subjectId: string,
    action: string,
    resource: IamRequest.IResource,
    environment?: IamRequest.IAccessRequest['environment'],
    scope?: string,
  ): Promise<boolean> {
    this.calls.push({
      action,
      hasEnvironment: environment !== undefined,
      resourceId: resource.id,
      resourceType: resource.type,
      scope,
      subjectId,
    })
    return this.verdict
  }
}

/** Paths a router and a naive authorization check read differently, plus plain controls. */
const HOSTILE_REQUESTS = [
  { method: 'GET', path: '/posts/42' },
  { method: 'DELETE', path: '/posts/../admin/secret' },
  { method: 'POST', path: '//admin' },
  { method: 'GET', path: '/%61dmin' },
  { method: 'GET', path: '/posts/%252e%252e/admin' },
  { method: 'GET', path: '/' },
  { method: 'PATCH', path: '/posts/' },
  { method: 'GET', path: '/%zz' },
  { method: 'PROPFIND', path: '/posts/42' },
] as const

function expressRes() {
  return {
    body: undefined as unknown,
    json(body: unknown) {
      this.body = body
    },
    status(code: number) {
      this.statusCode = code
      return this
    },
    statusCode: 0,
  }
}

function honoCtx(path: string, method: string) {
  return {
    get: () => USER,
    json: (data: unknown, status = 200) => new Response(JSON.stringify(data), { status }),
    req: {
      header: () => undefined,
      method,
      param: () => undefined,
      path,
      url: `https://example.com${path}`,
    },
    set: () => undefined,
    text: (data: string, status = 200) => new Response(data, { status }),
  }
}

/** A route method carrying `@IamAuthorize({ infer: true })`, the inferring path. */
function inferringHandler() {
  const handler = function route() {
    return null
  }
  IamAuthorize({ infer: true })({}, 'route', { configurable: true, value: handler, writable: true })
  return handler
}

function nestCtx(request: NestRequest, handler: () => null) {
  return { getHandler: () => handler, switchToHttp: () => ({ getRequest: () => request }) }
}

describe('the path-deriving integrations build the same tuple', () => {
  // Positive control: a table with one constant answer would satisfy every three-way equality below.
  it('the table produces more than one answer, including a refusal', () => {
    const types = new Set(HOSTILE_REQUESTS.map((r) => iamDefaultResource(r.path).type))
    const actions = new Set(HOSTILE_REQUESTS.map((r) => iamActionForMethod(r.method)))
    expect(types.size).toBeGreaterThan(3)
    expect(types.has(IAM_UNKNOWN_RESOURCE)).toBe(true)
    expect(actions.size).toBeGreaterThan(3)
  })

  for (const { method, path } of HOSTILE_REQUESTS) {
    it(`express, hono and nest agree on ${method} ${path}`, async () => {
      const expected = { action: iamActionForMethod(method), resourceType: iamDefaultResource(path).type }

      const express = new RecordingEngine()
      await expressMiddleware(express, { getUserId: () => USER })({ method, path }, expressRes(), vi.fn())

      const hono = new RecordingEngine()
      await honoMiddleware(hono)(honoCtx(path, method), async () => undefined)

      // No `request.route`: the fallback branch, which platform-fastify takes.
      const nest = new RecordingEngine()
      await iamNestAccessGuard(nest, { getUserId: () => USER })(
        nestCtx({ method, params: {}, path }, inferringHandler()),
      )

      const tuples = [express, hono, nest].map((engine) => ({
        action: engine.calls[0]?.action,
        resourceType: engine.calls[0]?.resourceType,
      }))
      expect(tuples).toEqual([expected, expected, expected])
    })
  }
})

describe('createIamNextMiddleware refuses exactly what the others call `unknown`', () => {
  for (const { method, path } of HOSTILE_REQUESTS) {
    it(`${method} ${path}`, async () => {
      const engine = new RecordingEngine()
      // A catch-all rule, so the result depends on the residue check, not a prefix match.
      const mw = createIamNextMiddleware(engine, {
        getUserId: () => USER,
        rules: [{ pattern: '/', resource: 'any' }],
      })

      const req = new Request(`https://example.com${path}`, { method })
      // INFO: `new Request(...)` resolves dot segments, so expect from the path the middleware actually sees.
      const seenPath = new URL(req.url).pathname
      const res = await mw(req)

      if (iamDefaultResource(seenPath).type === IAM_UNKNOWN_RESOURCE) {
        expect(res?.status).toBe(403)
        // Refused before the engine, so a permissive rule cannot rescue it.
        expect(engine.calls).toEqual([])
        return
      }
      expect(res).toBeNull()
      expect(engine.calls[0]?.action).toBe(iamActionForMethod(method))
    })
  }
})

describe('nest route templates agree with the shared resource helper', () => {
  const TEMPLATES: ReadonlyArray<{ expected: string; template: string }> = [
    { expected: 'posts', template: '/posts/:id' },
    { expected: 'posts', template: 'posts' },
    // SECURITY: `'*'` is the engine's wildcard sentinel; returned as-is it would match every `resources: ['*']` allow.
    { expected: IAM_UNKNOWN_RESOURCE, template: '/*' },
    // A wildcard after the first segment only routes under `/files`; a non-literal first segment leaves it unnamed.
    { expected: 'files', template: '/files/*path' },
    { expected: IAM_UNKNOWN_RESOURCE, template: '/*path' },
    { expected: IAM_UNKNOWN_RESOURCE, template: '/%61dmin' },
    // Every segment is a parameter: nothing is named, so nothing is claimed.
    { expected: 'root', template: '/:id' },
    { expected: 'root', template: '/' },
  ]

  for (const { expected, template } of TEMPLATES) {
    it(`template ${template} authorizes against ${expected}`, async () => {
      const engine = new RecordingEngine()
      await iamNestAccessGuard(engine, { getUserId: () => USER })(
        nestCtx(
          // Express 4 hands an unnamed `*` over as `params[0]`; the guard refuses a wildcard it cannot read.
          {
            method: 'GET',
            params: /\*(?![A-Za-z_$])/.test(template) ? { 0: 'x' } : {},
            path: '/should-not-be-read',
            route: { path: template },
          },
          inferringHandler(),
        ),
      )
      expect(engine.calls[0]?.resourceType).toBe(expected)
    })
  }
})

describe('every integration passes a defined environment', () => {
  // Without one, a rule on `environment.ip`, `.userAgent` or `.hour` never fires in that integration.
  it('all five hand `can` an environment object', async () => {
    const express = new RecordingEngine()
    await expressMiddleware(express, { getUserId: () => USER })(
      { method: 'GET', path: '/posts/42' },
      expressRes(),
      vi.fn(),
    )

    const hono = new RecordingEngine()
    await honoMiddleware(hono)(honoCtx('/posts/42', 'GET'), async () => undefined)

    const nest = new RecordingEngine()
    await iamNestAccessGuard(nest, { getUserId: () => USER })(
      nestCtx({ method: 'GET', params: {}, path: '/posts/42' }, inferringHandler()),
    )

    const nextRoute = new RecordingEngine()
    await withIamAccess(nextRoute, 'read', 'posts', async () => new Response('ok'), { getUserId: () => USER })(
      new Request('https://example.com/posts/42'),
      { params: { id: '42' } },
    )

    const nextMw = new RecordingEngine()
    await createIamNextMiddleware(nextMw, {
      getUserId: () => USER,
      rules: [{ pattern: '/posts', resource: 'posts' }],
    })(new Request('https://example.com/posts/42'))

    const engines = [express, hono, nest, nextRoute, nextMw]
    expect(engines.map((e) => e.calls.length)).toEqual([1, 1, 1, 1, 1])
    expect(engines.map((e) => e.calls[0]?.hasEnvironment)).toEqual([true, true, true, true, true])
  })
})

// SECURITY: the scope is its own argument. One put in the environment is read by no grant and no rule on `scope`, so
// the check ran unscoped, and a deny the scope carried was lost. Every server path refuses it, from a getEnvironment
// that answers at once and from one that answers a promise, rather than check without it.
describe('every integration refuses a scope inside the environment', () => {
  const scoped = { scope: 'org-1' } as never
  const ANSWERS: [string, () => unknown][] = [
    ['at once', () => scoped],
    ['as a promise', async () => scoped],
  ]

  /** Each runner answers the status the integration sent, or `'allowed'` when the request went through. */
  const RUNNERS: [string, (engine: IamEngine, getEnvironment: () => unknown) => Promise<unknown>][] = [
    [
      'express iamAccessMiddleware',
      async (engine, getEnvironment) => {
        const res = expressRes()
        let passed = false
        await expressMiddleware(engine, { getEnvironment: getEnvironment as never, getUserId: () => USER })(
          { method: 'GET', path: '/posts/42' },
          res as never,
          () => {
            passed = true
          },
        )
        return passed ? 'allowed' : res.statusCode
      },
    ],
    [
      'express iamGuard',
      async (engine, getEnvironment) => {
        const res = expressRes()
        let passed = false
        const guard = expressGuard(engine, 'read', 'posts', {
          getEnvironment: getEnvironment as never,
          getUserId: () => USER,
        })
        await guard(
          { method: 'GET', params: {}, path: '/posts', route: { path: '/posts', stack: [{ handle: guard }] } } as never,
          res as never,
          () => {
            passed = true
          },
        )
        return passed ? 'allowed' : res.statusCode
      },
    ],
    [
      'hono iamAccessMiddleware',
      async (engine, getEnvironment) => {
        let passed = false
        const res = await honoMiddleware(engine, { getEnvironment: getEnvironment as never })(
          honoCtx('/posts/42', 'GET') as never,
          async () => {
            passed = true
          },
        )
        return passed ? 'allowed' : res?.status
      },
    ],
    [
      'hono iamGuard',
      async (engine, getEnvironment) => {
        let passed = false
        const res = await honoGuard(engine, 'read', 'posts', { getEnvironment: getEnvironment as never })(
          honoCtx('/posts', 'GET') as never,
          async () => {
            passed = true
          },
        )
        return passed ? 'allowed' : res?.status
      },
    ],
    [
      'nest iamNestAccessGuard',
      async (engine, getEnvironment) => {
        const allowed = await iamNestAccessGuard(engine, {
          getEnvironment: getEnvironment as never,
          getUserId: () => USER,
        })(nestCtx({ method: 'GET', params: {}, path: '/posts', route: { path: '/posts' } }, inferringHandler()))
        return allowed ? 'allowed' : 'refused'
      },
    ],
    [
      'next withIamAccess',
      async (engine, getEnvironment) => {
        const res = await withIamAccess(engine, 'read', 'posts', async () => new Response('ok'), {
          getEnvironment: getEnvironment as never,
          getUserId: () => USER,
        })(new Request('https://example.com/posts'), { params: {} })
        return res.status === 200 ? 'allowed' : res.status
      },
    ],
    [
      'next createIamNextMiddleware',
      async (engine, getEnvironment) => {
        const res = await createIamNextMiddleware(engine, {
          getEnvironment: getEnvironment as never,
          getUserId: () => USER,
          rules: [{ pattern: '/posts', resource: 'posts' }],
        })(new Request('https://example.com/posts'))
        return res === null ? 'allowed' : res.status
      },
    ],
  ]

  for (const [name, run] of RUNNERS) {
    for (const [answer, getEnvironment] of ANSWERS) {
      it(`${name} refuses one answered ${answer}, and never checks without it`, async () => {
        const engine = new RecordingEngine()
        // A 500 through onError, or for Nest a refusal through its onError.
        expect(await run(engine, getEnvironment)).toBe(name.startsWith('nest') ? 'refused' : 500)
        expect(engine.calls).toEqual([])
      })
    }

    it(`control: ${name} lets an environment without one through`, async () => {
      const engine = new RecordingEngine()
      expect(await run(engine, () => ({ ip: '10.0.0.1' }))).toBe('allowed')
      expect(engine.calls).toHaveLength(1)
    })
  }

  it.each([
    ['createIamSubjectCan', (engine: IamEngine) => createIamSubjectCan(engine, USER, scoped)('read', 'posts')],
    [
      'generateIamPermissionMap',
      (engine: IamEngine) => generateIamPermissionMap(engine, USER, [{ action: 'read', resource: 'posts' }], scoped),
    ],
    [
      'getIamPermissions',
      (engine: IamEngine) => getIamPermissions(engine, USER, [{ action: 'read', resource: 'posts' }], scoped),
    ],
    [
      'checkIamAccess',
      (engine: IamEngine) => checkIamAccess(engine, USER, 'read', 'posts', undefined, undefined, scoped),
    ],
  ])('%s refuses one, and never checks without it', async (_name, check) => {
    const engine = new RecordingEngine()
    const permissions = vi.spyOn(engine, 'permissions')
    await expect((async () => check(engine))()).rejects.toMatchObject({ code: 'IAM_VALIDATION_FAILED' })
    expect(engine.calls).toEqual([])
    expect(permissions).not.toHaveBeenCalled()
  })
})

describe('a throwing getUserId stays inside the integration', () => {
  // `adapter-failure-mode-parity.test.ts` covers the other entry points; these are the remaining two.
  const boom = () => {
    throw new Error('idp down')
  }

  it('hono guard routes it to onError', async () => {
    const onError = vi.fn((_err: Error) => new Response(null, { status: 500 }))
    const res = await honoGuard(new RecordingEngine(), 'read', 'posts', { getUserId: boom, onError })(
      honoCtx('/posts/42', 'GET'),
      async () => undefined,
    )
    expect(res?.status).toBe(500)
    expect(onError.mock.calls[0]?.[0]?.message).toBe('idp down')
  })

  it('createIamNextMiddleware routes it to onError', async () => {
    const onError = vi.fn((_err: Error) => Response.json({ error: 'Internal server error' }, { status: 500 }))
    const mw = createIamNextMiddleware(new RecordingEngine(), {
      getUserId: boom,
      onError,
      rules: [{ pattern: '/posts', resource: 'posts' }],
    })
    const res = await mw(new Request('https://example.com/posts/42'))
    expect(res?.status).toBe(500)
    expect(onError.mock.calls[0]?.[0]?.message).toBe('idp down')
  })
})

describe('the authz try wraps the check, not the downstream handler', () => {
  // A route's own error must reach the app's `app.onError`, not turn into an authorization-shaped 500.
  const routeBlewUp = async () => {
    throw new Error('route blew up')
  }

  it('hono middleware lets a route error past onError', async () => {
    const onError = vi.fn((_err: Error) => new Response(null, { status: 500 }))
    const mw = honoMiddleware(new RecordingEngine(), { onError })
    await expect(mw(honoCtx('/posts/42', 'GET'), routeBlewUp)).rejects.toThrow('route blew up')
    expect(onError).not.toHaveBeenCalled()
  })

  it('hono guard lets a route error past onError', async () => {
    const onError = vi.fn((_err: Error) => new Response(null, { status: 500 }))
    const guard = honoGuard(new RecordingEngine(), 'read', 'posts', { getUserId: () => USER, onError })
    await expect(guard(honoCtx('/posts/42', 'GET'), routeBlewUp)).rejects.toThrow('route blew up')
    expect(onError).not.toHaveBeenCalled()
  })

  // Control: `onError` still fires for a failure inside the check.
  it('hono still routes an evaluation error to onError', async () => {
    const onError = vi.fn((_err: Error) => new Response(null, { status: 500 }))
    const mw = honoMiddleware(new RecordingEngine(), {
      getUserId: () => {
        throw new Error('idp down')
      },
      onError,
    })
    const res = await mw(honoCtx('/posts/42', 'GET'), routeBlewUp)
    expect(res?.status).toBe(500)
    expect(onError.mock.calls[0]?.[0]?.message).toBe('idp down')
  })

  // `withIamAccess` calls the route handler itself, so both spellings have to behave the same: an unawaited
  // `return handler(...)` inside the try caught only the synchronous one, making the answer depend on `async`.
  const routeBlewUpSync = () => {
    throw new Error('route blew up')
  }
  for (const [spelling, route] of [
    ['async', routeBlewUp],
    ['sync', routeBlewUpSync],
  ] as const) {
    it(`next withIamAccess lets a ${spelling} route error past onError`, async () => {
      const onError = vi.fn((_err: Error) => new Response(null, { status: 500 }))
      const wrapped = withIamAccess(new RecordingEngine(), 'read', 'posts', route, { getUserId: () => USER, onError })
      await expect(wrapped(new Request('https://example.com/posts/42'), { params: {} })).rejects.toThrow(
        'route blew up',
      )
      expect(onError).not.toHaveBeenCalled()
    })
  }

  // Control: `onError` still fires for a failure inside the check, and the route is never reached.
  it('next withIamAccess still routes an evaluation error to onError', async () => {
    const onError = vi.fn((_err: Error) => new Response(null, { status: 500 }))
    const route = vi.fn(routeBlewUp)
    const wrapped = withIamAccess(new RecordingEngine(), 'read', 'posts', route, {
      getUserId: () => {
        throw new Error('idp down')
      },
      onError,
    })
    const res = await wrapped(new Request('https://example.com/posts/42'), { params: {} })
    expect(res.status).toBe(500)
    expect(onError.mock.calls[0]?.[0]?.message).toBe('idp down')
    expect(route).not.toHaveBeenCalled()
  })

  // Express is absent on purpose: its downstream is the framework's own `next`, and Express wraps each layer
  // dispatch in its own try, so a route's throw is turned into `next(err)` before it could reach this one.
})

describe('express never offers `next` to an error hook', () => {
  // SECURITY: calling `next()` from the hook would fail open exactly when the check did not complete.
  const boom = () => {
    throw new Error('idp down')
  }

  it('calls onError with (err, req, res) and nothing else', async () => {
    const onError = vi.fn()
    const next = vi.fn()
    await expressMiddleware(new RecordingEngine(), { getUserId: boom, onError })(
      { method: 'GET', path: '/posts/42' },
      expressRes(),
      next,
    )
    expect(onError).toHaveBeenCalledOnce()
    expect(onError.mock.calls[0]?.length).toBe(3)
    expect(next).not.toHaveBeenCalled()
  })
})

describe('createIamNextMiddleware answers through its hooks', () => {
  // An app that renders its own sign-in redirect or problem+json needs every refusal to go through a hook.
  it('routes the 401 through onUnauthorized', async () => {
    const onUnauthorized = vi.fn(() => new Response(null, { status: 302 }))
    const mw = createIamNextMiddleware(new RecordingEngine(), {
      getUserId: () => null,
      onUnauthorized,
      rules: [{ pattern: '/posts', resource: 'posts' }],
    })
    expect((await mw(new Request('https://example.com/posts/42')))?.status).toBe(302)
    expect(onUnauthorized).toHaveBeenCalledOnce()
  })

  it('routes the 403 through onDenied', async () => {
    const onDenied = vi.fn(() => new Response(null, { status: 418 }))
    const mw = createIamNextMiddleware(new RecordingEngine(false), {
      getUserId: () => USER,
      onDenied,
      rules: [{ pattern: '/posts', resource: 'posts' }],
    })
    expect((await mw(new Request('https://example.com/posts/42')))?.status).toBe(418)
    expect(onDenied).toHaveBeenCalledOnce()
  })

  it('routes the double-encoded-path refusal through onDenied too', async () => {
    const onDenied = vi.fn(() => new Response(null, { status: 418 }))
    const mw = createIamNextMiddleware(new RecordingEngine(), {
      getUserId: () => USER,
      onDenied,
      rules: [{ pattern: '/', resource: 'any' }],
    })
    expect((await mw(new Request('https://example.com/posts/%252e%252e/admin')))?.status).toBe(418)
    expect(onDenied).toHaveBeenCalledOnce()
  })
})

// SECURITY: `iamIsSubjectId` is the only layer refusing a blank id; `engine.can` checks `length === 0`, not `trim()`.
// The blank and non-string rows are what a `userId == null` guard would let through.
describe('no integration lets a blank or non-string subject id reach the engine', () => {
  const REFUSED: readonly [string, unknown][] = [
    ['a whitespace-only string', '   '],
    ['the empty string', ''],
    ['a tab and a newline', '\t\n'],
    ['a number', 42],
    ['a boolean', true],
    ['an object', {}],
    ['an array', []],
    ['null', null],
    ['undefined', undefined],
  ]

  // `unknown`, not `Promise<unknown>`: express returns `void`, the others a promise, and `await` handles both.
  const ENTRY_POINTS: readonly [string, (engine: RecordingEngine, getUserId: () => never) => unknown][] = [
    [
      'express middleware',
      (e, g) => expressMiddleware(e, { getUserId: g })({ method: 'GET', path: '/posts/42' }, expressRes(), vi.fn()),
    ],
    [
      'express guard',
      (e, g) => {
        const guard = expressGuard(e, 'read', 'posts', { getUserId: g })
        // On a route of its own: a guard on none reads the path as the id and checks it with no id too.
        const route = { path: '/posts/42', stack: [{ handle: guard }] }
        return guard({ method: 'GET', params: {}, path: '/posts/42', route }, expressRes(), vi.fn())
      },
    ],
    [
      'hono middleware',
      (e, g) => honoMiddleware(e, { getUserId: g })(honoCtx('/posts/42', 'GET'), async () => undefined),
    ],
    [
      'hono guard',
      (e, g) => honoGuard(e, 'read', 'posts', { getUserId: g })(honoCtx('/posts/42', 'GET'), async () => undefined),
    ],
    [
      'nest guard',
      (e, g) =>
        iamNestAccessGuard(e, { getUserId: g })(
          nestCtx({ method: 'GET', params: {}, path: '/posts/42' }, inferringHandler()),
        ),
    ],
    [
      'next withIamAccess',
      (e, g) =>
        withIamAccess(e, 'read', 'posts', async () => new Response('ok'), { getUserId: g })(
          new Request('https://example.com/posts/42'),
          { params: { id: '42' } },
        ),
    ],
    [
      'next middleware',
      (e, g) =>
        createIamNextMiddleware(e, { getUserId: g, rules: [{ pattern: '/posts', resource: 'posts' }] })(
          new Request('https://example.com/posts/42'),
        ),
    ],
  ]

  for (const [entry, run] of ENTRY_POINTS) {
    for (const [label, value] of REFUSED) {
      it(`${entry} refuses ${label} without asking the engine`, async () => {
        const engine = new RecordingEngine()
        try {
          await run(engine, (() => value) as never)
        } catch {
          // The nest guard rejects (401) instead of resolving `false` for this case; either way, what matters
          // here is that the engine was never consulted.
        }
        expect(engine.calls).toEqual([])
      })
    }

    it(`${entry} still asks the engine for a real subject id`, async () => {
      // Positive control: an integration that refused every request would satisfy every row above.
      const engine = new RecordingEngine()
      await run(engine, (() => USER) as never)
      expect(engine.calls.map((c) => c.subjectId)).toEqual([USER])
    })
  }
})

describe('iamIsSubjectId itself', () => {
  it('accepts a non-blank string and nothing else', () => {
    for (const ok of ['u1', ' u1 ', '0', 'false']) expect(iamIsSubjectId(ok)).toBe(true)
    for (const bad of ['', '   ', '\t\n', 42, 0, true, false, null, undefined, {}, [], ['u1']]) {
      expect(iamIsSubjectId(bad)).toBe(false)
    }
  })
})

// SECURITY: Hono and Next went on to the route when a hook gave no response, as one that only logs does. The types ask
// for a `Response`, so such a hook takes plain JavaScript or a cast. The request now stops because the check said no.
describe('a hook that answers nothing still stops the request', () => {
  // The types forbid both, so each stands for a hook written in plain JavaScript.
  const silent: Record<string, () => Response> = {
    'a sync': () => undefined as unknown as Response,
    'an async': (async () => undefined) as unknown as () => Response,
  }
  const boom = () => {
    throw new Error('idp down')
  }

  for (const [kind, hook] of Object.entries(silent)) {
    it(`hono middleware and guard: ${kind} onDenied that answers nothing`, async () => {
      const next = vi.fn(async () => undefined)
      const denied = new RecordingEngine(false)
      const mw = await honoMiddleware(denied, { onDenied: hook })(honoCtx('/posts/42', 'GET'), next)
      const guard = await honoGuard(denied, 'read', 'posts', { onDenied: hook })(honoCtx('/posts/42', 'GET'), next)
      expect([mw?.status, guard?.status]).toEqual([403, 403])
      expect(await mw?.json()).toEqual({ error: 'Forbidden' })
      expect(next).not.toHaveBeenCalled()
    })

    it(`hono middleware and guard: ${kind} onError that answers nothing`, async () => {
      const next = vi.fn(async () => undefined)
      const opts = { getUserId: boom, onError: hook }
      const mw = await honoMiddleware(new RecordingEngine(), opts)(honoCtx('/posts/42', 'GET'), next)
      const guard = await honoGuard(new RecordingEngine(), 'read', 'posts', opts)(honoCtx('/posts/42', 'GET'), next)
      expect([mw?.status, guard?.status]).toEqual([500, 500])
      expect(next).not.toHaveBeenCalled()
    })

    it(`createIamNextMiddleware: ${kind} hook that answers nothing, in each phase`, async () => {
      const rules = [{ pattern: '/admin', resource: 'admin' }]
      const statusOf = async (opts: Partial<Parameters<typeof createIamNextMiddleware>[1]>, path = '/admin') => {
        const mw = createIamNextMiddleware(new RecordingEngine(false), { getUserId: () => USER, rules, ...opts })
        return (await mw(new Request(`https://example.com${path}`)))?.status
      }
      expect(await statusOf({ onDenied: hook })).toBe(403)
      // Refused before any check: the path reads two ways.
      expect(await statusOf({ onDenied: hook }, '/admin/..%2fpublic')).toBe(403)
      expect(await statusOf({ onDenied: hook }, '/admin/%2561')).toBe(403)
      expect(await statusOf({ getUserId: () => null, onUnauthorized: hook })).toBe(401)
      expect(await statusOf({ getUserId: boom, onError: hook })).toBe(500)
    })

    it(`withIamAccess: ${kind} onError that answers nothing`, async () => {
      const handler = vi.fn(async () => new Response('ok'))
      const res = await withIamAccess(new RecordingEngine(), 'read', 'posts', handler, {
        getUserId: boom,
        onError: hook,
      })(new Request('https://example.com/posts/42'), { params: { id: '42' } })
      expect(res.status).toBe(500)
      expect(handler).not.toHaveBeenCalled()
    })
  }

  it('control: a hook that answers keeps its own response', async () => {
    const teapot = () => new Response('no', { status: 418 })
    const mw = createIamNextMiddleware(new RecordingEngine(false), {
      getUserId: () => USER,
      onDenied: teapot,
      rules: [{ pattern: '/admin', resource: 'admin' }],
    })
    expect((await mw(new Request('https://example.com/admin')))?.status).toBe(418)
    const hono = await honoMiddleware(new RecordingEngine(false), { onDenied: teapot })(
      honoCtx('/posts/42', 'GET'),
      async () => undefined,
    )
    expect(hono?.status).toBe(418)
  })
})
