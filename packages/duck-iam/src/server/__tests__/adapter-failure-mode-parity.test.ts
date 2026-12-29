import { Logger } from '@nestjs/common'
import { BaseExceptionFilter } from '@nestjs/core'
import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../adapters/memory'
import { IamEngine } from '../../core/engine'
import { iamGuard as expressGuard, iamAccessMiddleware as expressMiddleware } from '../express'
import { iamExtractEnvironment, iamResourceIdOf } from '../generic'
import { iamGuard as honoGuard, iamAccessMiddleware as honoMiddleware, iamBindAdminRouter } from '../hono'
import { createIamAdminOperations, IamAuthorize, iamNestAccessGuard } from '../nest'
import { createIamAdminHandlers, createIamNextMiddleware, withIamAccess } from '../next'

// `getUserId` often does I/O, so its failure must reach each adapter's own `onError`.
// INFO: Express 4 does not catch a rejected middleware promise, so the client would hang.
const boom = () => {
  throw new Error('idp down')
}

function engine() {
  // Typed for 'delete' as well, which no role grants, so the guards below are denied.
  const adapter = new IamMemoryAdapter<'read' | 'delete', 'post', 'viewer'>({
    assignments: { u1: ['viewer'] },
    roles: [{ id: 'viewer', name: 'Viewer', permissions: [{ action: 'read', resource: 'post' }] }],
  })
  return new IamEngine({ adapter, cacheTTL: 0 })
}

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

function honoContext() {
  return {
    get: () => undefined,
    json: (data: unknown, status = 200) => Response.json(data, { status }),
    req: {
      header: () => undefined,
      method: 'GET',
      param: () => undefined,
      path: '/post',
      url: 'https://example.com/post',
    },
    set: () => undefined,
    text: (data: string, status = 200) => new Response(data, { status }),
  }
}

describe('a throwing getUserId denies through the adapter, not the framework', () => {
  it('express middleware answers 500 instead of rejecting', async () => {
    const mw = expressMiddleware(engine(), { getUserId: boom })
    const res = expressRes()
    const next = vi.fn()
    await expect(
      mw({ method: 'GET', path: '/post' } as Parameters<typeof mw>[0], res as Parameters<typeof mw>[1], next),
    ).resolves.toBeUndefined()
    expect(res.statusCode).toBe(500)
    expect(next).not.toHaveBeenCalled()
  })

  it('express guard answers 500 instead of rejecting', async () => {
    const mw = expressGuard(engine(), 'read', 'post', { getUserId: boom })
    const res = expressRes()
    await expect(
      mw({ method: 'GET', path: '/post' } as Parameters<typeof mw>[0], res as Parameters<typeof mw>[1], vi.fn()),
    ).resolves.toBeUndefined()
    expect(res.statusCode).toBe(500)
  })

  it('hono routes it to onError', async () => {
    const onError = vi.fn((_err: Error) => new Response(null, { status: 500 }))
    const mw = honoMiddleware(engine(), { getUserId: boom, onError })
    await mw(honoContext(), async () => undefined)
    expect(onError).toHaveBeenCalledOnce()
    expect(onError.mock.calls[0]?.[0]?.message).toBe('idp down')
  })

  it('nest routes it to onError and denies', async () => {
    const onError = vi.fn(() => false)
    const guard = iamNestAccessGuard(engine(), { getUserId: boom, onError })
    const handler = function route() {
      return null
    }
    IamAuthorize({ action: 'read', resource: 'post' })({} as never, 'route', {
      configurable: true,
      value: handler,
      writable: true,
    })
    const ctx = {
      getHandler: () => handler,
      switchToHttp: () => ({ getRequest: () => ({ method: 'GET', params: {}, path: '/post' }) }),
    }
    expect(await guard(ctx)).toBe(false)
    expect(onError).toHaveBeenCalledOnce()
  })

  it('next routes it to onError', async () => {
    const onError = vi.fn(() => Response.json({ error: 'Internal server error' }, { status: 500 }))
    const wrapped = withIamAccess(engine(), 'read', 'post', async () => new Response('ok'), {
      getUserId: boom,
      onError,
    })
    const res = await wrapped(new Request('https://example.com/post'), { params: {} })
    expect(res.status).toBe(500)
    expect(onError).toHaveBeenCalledOnce()
  })

  // Control: a `getUserId` that returns null is still a 401, not a 500.
  it('still answers 401 when getUserId returns null', async () => {
    const mw = expressMiddleware(engine(), { getUserId: () => null })
    const res = expressRes()
    await mw({ method: 'GET', path: '/post' } as Parameters<typeof mw>[0], res as Parameters<typeof mw>[1], vi.fn())
    expect(res.statusCode).toBe(401)
  })
})

// An error can name a host or quote a query, and whoever sent the request must not read it.
describe('without an onError, the answer to a failure says nothing about it', () => {
  type Answer = { body: unknown; status: number }
  const express = async (mw: ReturnType<typeof expressMiddleware>): Promise<Answer> => {
    const res = expressRes()
    await mw({ method: 'GET', path: '/post' } as Parameters<typeof mw>[0], res as Parameters<typeof mw>[1], vi.fn())
    return { body: res.body, status: res.statusCode }
  }
  const fetched = async (res: Response | null | undefined | void): Promise<Answer> =>
    res ? { body: await res.json(), status: res.status } : { body: undefined, status: 0 }
  const request = () => new Request('https://example.com/post')
  const proceed = async () => undefined

  it.each<[string, () => Promise<Answer>]>([
    ['express middleware', () => express(expressMiddleware(engine(), { getUserId: boom }))],
    ['express guard', () => express(expressGuard(engine(), 'read', 'post', { getUserId: boom }))],
    [
      'hono middleware',
      async () => fetched(await honoMiddleware(engine(), { getUserId: boom })(honoContext(), proceed)),
    ],
    [
      'hono guard',
      async () => fetched(await honoGuard(engine(), 'read', 'post', { getUserId: boom })(honoContext(), proceed)),
    ],
    [
      'next route handler',
      async () => {
        const route = withIamAccess(engine(), 'read', 'post', async () => new Response('ok'), { getUserId: boom })
        return fetched(await route(request(), { params: {} }))
      },
    ],
    [
      'next middleware',
      async () => {
        const rules = [{ pattern: '/post', resource: 'post' }]
        return fetched(await createIamNextMiddleware(engine(), { getUserId: boom, rules })(request()))
      },
    ],
  ])('%s', async (_name, answer) => {
    expect(await answer()).toEqual({ body: { error: 'Internal server error' }, status: 500 })
  })
})

// The nest guard's `canActivate` can only return `boolean`; Nest maps a plain `false` to its own default
// `ForbiddenException` (403), so unlike the other three adapters it cannot answer 401 without throwing.
describe('nest access guard answers 401, not a bare false, when getUserId returns null', () => {
  const handler = function route() {
    return null
  }
  IamAuthorize({ action: 'read', resource: 'post' })({} as never, 'route', {
    configurable: true,
    value: handler,
    writable: true,
  })
  const ctx = {
    getHandler: () => handler,
    switchToHttp: () => ({ getRequest: () => ({ method: 'GET', params: {}, path: '/post' }) }),
  }

  it('rejects with a 401-shaped error instead of resolving false', async () => {
    const guard = iamNestAccessGuard(engine(), { getUserId: () => null })
    const err = await guard(ctx).catch((e: unknown) => e)
    expect(err).toMatchObject({ message: 'Unauthorized', status: 401, statusCode: 401 })
  })

  it('honors a custom onUnauthorized', async () => {
    const onUnauthorized = vi.fn(() => Object.assign(new Error('nope'), { statusCode: 419 }))
    const guard = iamNestAccessGuard(engine(), { getUserId: () => null, onUnauthorized })
    const err = await guard(ctx).catch((e: unknown) => e)
    expect(onUnauthorized).toHaveBeenCalledOnce()
    expect(err).toMatchObject({ message: 'nope', statusCode: 419 })
  })

  // Control: a real subject id still resolves normally, never a rejection.
  it('still resolves normally for a real subject id', async () => {
    const guard = iamNestAccessGuard(engine(), { getUserId: () => 'u1' })
    await expect(guard(ctx)).resolves.toBe(true)
  })
})

// SECURITY: `env.ip` feeds `matches` conditions, so every IP source goes through the same caps.
describe('iamExtractEnvironment caps every IP source', () => {
  it('drops an oversized req.ip', () => {
    expect(iamExtractEnvironment({ ip: 'x'.repeat(100_000) }, { trustProxy: true }).ip).toBeUndefined()
  })

  it('takes the leftmost hop of a comma-joined req.ip', () => {
    expect(iamExtractEnvironment({ ip: '1.1.1.1, 2.2.2.2' }, { trustProxy: true }).ip).toBe('1.1.1.1')
  })

  // Control: an ordinary address still passes through untouched.
  it('keeps a normal req.ip', () => {
    expect(iamExtractEnvironment({ ip: '203.0.113.7' }, { trustProxy: true }).ip).toBe('203.0.113.7')
  })

  // Without `trustProxy` the ip is undefined on every integration, so IP rules cannot differ between them.
  it('reports no ip at all unless the app opts in', () => {
    expect(iamExtractEnvironment({ ip: '203.0.113.7' }).ip).toBeUndefined()
  })
})

/** What Nest itself answers for a thrown error. Which fields its filter reads has changed between releases. */
function nestAnswerTo(thrown: unknown): { body: unknown; status: unknown } {
  Logger.overrideLogger(false)
  const reply = vi.fn()
  const filter = new BaseExceptionFilter({ end: vi.fn(), isHeadersSent: () => false, reply } as never)
  filter.catch(thrown, { getArgByIndex: () => ({}) } as never)
  const [, body, status] = reply.mock.calls[0] ?? []
  return { body, status }
}

describe('nest answers a thrown refusal with the status it carries', () => {
  const rejection = (call: Promise<unknown>): Promise<unknown> =>
    call.then(
      () => undefined,
      (err: unknown) => err,
    )

  it('401 when the guard sees no subject', async () => {
    const handler = function route() {
      return null
    }
    IamAuthorize({ action: 'read', resource: 'post' })({} as never, 'route', {
      configurable: true,
      value: handler,
      writable: true,
    })
    const thrown = await rejection(
      iamNestAccessGuard(engine(), { getUserId: () => null })({
        getHandler: () => handler,
        switchToHttp: () => ({ getRequest: () => ({ method: 'GET', params: {}, path: '/post' }) }),
      }),
    )
    expect(nestAnswerTo(thrown)).toEqual({ body: { message: 'Unauthorized', statusCode: 401 }, status: 401 })
  })

  it('401 when an admin call is not authorized', async () => {
    const ops = createIamAdminOperations(engine(), { authorize: () => false, csrfCheck: false })
    const thrown = await rejection(ops.listPolicies({ method: 'GET' }))
    expect(nestAnswerTo(thrown)).toEqual({ body: { message: 'Unauthorized', statusCode: 401 }, status: 401 })
  })

  it('403 when an admin call fails the CSRF check', async () => {
    const ops = createIamAdminOperations(engine(), { authorize: () => ({ id: 'root' }), csrfCheck: () => false })
    const thrown = await rejection(ops.listPolicies({ method: 'GET' }))
    expect(nestAnswerTo(thrown)).toMatchObject({ body: { statusCode: 403 }, status: 403 })
  })

  it('400 when an admin call carries a malformed document', async () => {
    const ops = createIamAdminOperations(engine(), { authorize: () => ({ id: 'root' }), csrfCheck: false })
    const thrown = await rejection(ops.savePolicy({ method: 'PUT' }, { id: 'p1' } as never))
    expect(nestAnswerTo(thrown)).toEqual({ body: { message: 'Invalid policy', statusCode: 400 }, status: 400 })
  })

  it('500 without the original message when authorize throws', async () => {
    const ops = createIamAdminOperations(engine(), { authorize: boom, csrfCheck: false })
    const thrown = await rejection(ops.listPolicies({ method: 'GET' }))
    expect(nestAnswerTo(thrown)).toEqual({ body: { message: 'Internal server error', statusCode: 500 }, status: 500 })
  })

  // SECURITY: Nest's filter logs every error that is no HttpException as an unhandled ERROR with its stack, so each
  // signed-out request to an `@IamAuthorize` route, which anyone can send, wrote one: the logs could be filled at will.
  it.each<[string, number, () => Promise<unknown>]>([
    [
      'the guard seeing no subject',
      401,
      () => {
        const handler = function route() {
          return null
        }
        IamAuthorize({ action: 'read', resource: 'post' })({} as never, 'route', {
          configurable: true,
          value: handler,
          writable: true,
        })
        return iamNestAccessGuard(engine(), { getUserId: () => null })({
          getHandler: () => handler,
          switchToHttp: () => ({ getRequest: () => ({ method: 'GET', params: {}, path: '/post' }) }),
        })
      },
    ],
    [
      'an admin call that is not authorized',
      401,
      () =>
        createIamAdminOperations(engine(), { authorize: () => false, csrfCheck: false }).listPolicies({
          method: 'GET',
        }),
    ],
    [
      'an admin call that fails the CSRF check',
      403,
      () =>
        createIamAdminOperations(engine(), { authorize: () => ({ id: 'root' }), csrfCheck: () => false }).listPolicies({
          method: 'GET',
        }),
    ],
    [
      'an admin call that carries a malformed document',
      400,
      () =>
        createIamAdminOperations(engine(), { authorize: () => ({ id: 'root' }), csrfCheck: false }).savePolicy(
          { method: 'PUT' },
          { id: 'p1' } as never,
        ),
    ],
  ])('%s is answered %i and not logged as an unhandled error', async (_label, status, call) => {
    const logged = vi.spyOn((BaseExceptionFilter as unknown as { logger: Logger }).logger, 'error')
    try {
      const answer = nestAnswerTo(await rejection(call()))
      expect(answer.status).toBe(status)
      expect(logged).not.toHaveBeenCalled()
    } finally {
      logged.mockRestore()
    }
  })

  it('control: a 500 is still logged, with its cause', async () => {
    const logged = vi.spyOn((BaseExceptionFilter as unknown as { logger: Logger }).logger, 'error')
    try {
      const ops = createIamAdminOperations(engine(), { authorize: boom, csrfCheck: false })
      expect(nestAnswerTo(await rejection(ops.listPolicies({ method: 'GET' }))).status).toBe(500)
      expect(logged).toHaveBeenCalledOnce()
    } finally {
      logged.mockRestore()
    }
  })

  // Control: an authorized call still resolves, so the cases above do not pass because every call throws.
  it('resolves when authorize passes', async () => {
    const allowed = createIamAdminOperations(engine(), { authorize: () => ({ id: 'root' }), csrfCheck: false })
    await expect(allowed.listPolicies({ method: 'GET' })).resolves.toBeDefined()
  })
})

// A mutation's failure already goes through `onError`; a read is the same request to the caller.
describe('nest maps a failed admin read like the other adapters', () => {
  const failure = new Error('connection to db-7 refused')
  const brokenEngine = () => {
    const broken = engine()
    broken.admin.listPolicies = () => Promise.reject(failure)
    broken.admin.listRoles = () => Promise.reject(failure)
    return broken
  }

  it.each(['listPolicies', 'listRoles'] as const)(
    '%s answers a fixed 500 and keeps the original as cause',
    async (read) => {
      const ops = createIamAdminOperations(brokenEngine(), { authorize: () => ({ id: 'root' }), csrfCheck: false })
      const thrown = await ops[read]({ method: 'GET' }).catch((err: unknown) => err)
      expect(thrown).toMatchObject({ cause: failure, message: 'Internal server error', statusCode: 500 })
    },
  )

  it.each(['listPolicies', 'listRoles'] as const)('%s hands the failure to a custom onError', async (read) => {
    const onError = vi.fn(() => new Error('mapped'))
    const ops = createIamAdminOperations(brokenEngine(), {
      authorize: () => ({ id: 'root' }),
      csrfCheck: false,
      onError,
    })
    const request = { method: 'GET' }
    await expect(ops[read](request)).rejects.toThrow('mapped')
    expect(onError).toHaveBeenCalledExactlyOnceWith(failure, request)
  })
})

// SECURITY: on Hono and Next a throwing onDenied or onUnauthorized skipped the package's onError, so the hook's message
// went to the app's own error handler, which may echo it to the client. It reaches onError now, as on Express, and an
// onError that throws as well gets the fixed 500.
describe('a throwing onDenied or onUnauthorized goes to onError on Hono and Next', () => {
  const leak = () => {
    throw new Error('db password=hunter2')
  }
  const deniedFor = (userId: string) => ({ getUserId: () => userId })
  const nextReq = () => new Request('https://example.com/post', { method: 'DELETE' })

  const cases: [string, (onError: (err: Error) => Response) => () => Promise<Response | null | undefined>][] = [
    [
      'hono middleware onDenied',
      (onError) => () =>
        honoMiddleware(engine(), { ...deniedFor('u1'), onDenied: leak, onError })(
          { ...honoContext(), req: { ...honoContext().req, method: 'DELETE' } },
          async () => undefined,
        ),
    ],
    [
      'hono guard onDenied',
      (onError) => () =>
        honoGuard(engine(), 'delete', 'post', { ...deniedFor('u1'), onDenied: leak, onError })(
          honoContext(),
          async () => undefined,
        ),
    ],
    [
      'next middleware onDenied',
      (onError) => () =>
        createIamNextMiddleware(engine(), {
          ...deniedFor('u1'),
          onDenied: leak,
          onError,
          rules: [{ action: 'delete', pattern: '/post', resource: 'post' }],
        })(nextReq()),
    ],
    [
      'next middleware onUnauthorized',
      (onError) => () =>
        createIamNextMiddleware(engine(), {
          getUserId: () => null,
          onError,
          onUnauthorized: leak,
          rules: [{ action: 'delete', pattern: '/post', resource: 'post' }],
        })(nextReq()),
    ],
  ]

  it.each(cases)('%s reaches onError with the error', async (_name, run) => {
    const onError = vi.fn((_err: Error) => new Response(null, { status: 503 }))
    const res = await run(onError)()
    expect(res?.status).toBe(503)
    expect(onError).toHaveBeenCalledTimes(1)
    expect(onError.mock.calls[0]?.[0]).toBeInstanceOf(Error)
  })

  it.each(cases)('%s with an onError that throws too answers the fixed 500, and logs', async (_name, run) => {
    const error = vi.spyOn(console, 'error').mockImplementation(() => undefined)
    try {
      const res = await run(() => {
        throw new Error('onError down')
      })()
      expect(res?.status).toBe(500)
      expect(await res?.text()).not.toContain('hunter2')
      expect(error).toHaveBeenCalled()
    } finally {
      error.mockRestore()
    }
  })
})

describe('a throwing onUnauthorized in the Hono and Next admin routers goes to onError', () => {
  const leak = () => {
    throw new Error('db password=hunter2')
  }

  it('hono', async () => {
    const handlers: Record<string, (c: never) => Promise<Response>> = {}
    const record = (method: string) => (path: string, h: (c: never) => Promise<Response>) => {
      handlers[`${method} ${path}`] = h
    }
    const router = { delete: record('DELETE'), get: record('GET'), post: record('POST'), put: record('PUT') }
    const onError = vi.fn((_err: Error) => new Response(null, { status: 503 }))
    iamBindAdminRouter(router as never, engine(), { authorize: () => false, onError, onUnauthorized: leak })
    const res = await handlers['GET /roles']!(honoContext() as never)
    expect(res.status).toBe(503)
    expect(onError).toHaveBeenCalledTimes(1)
  })

  it('next', async () => {
    const onError = vi.fn((_err: Error) => new Response(null, { status: 503 }))
    const h = createIamAdminHandlers(engine(), { authorize: () => false, onError, onUnauthorized: leak })
    const res = await h.listRoles(new Request('https://example.com/roles'))
    expect(res.status).toBe(503)
    expect(onError).toHaveBeenCalledTimes(1)
  })
})

// SECURITY: `iamResourceIdOf`, the helper the docs give for an id of the app's own, refuses a path it cannot read one way
// with `IAM_VALIDATION_FAILED`. On Nest, whose `onError` may answer `true` to allow, that refusal went to `onError` and
// took its answer, so an app that lets requests through while the store is down let any client through unchecked.
// The other integrations' `onError` answers the response, and the handler never runs.
describe("a request refusal from the app's own extractor denies whatever onError answers", () => {
  /** A list id, as a catch-all route hands one over, that holds a `..` segment. */
  const LIST_ID = ['x', '..', 'secret']
  const allows = (() => true) as never

  function nestCtx(handlerMeta: object) {
    const handler = function route() {
      return null
    }
    IamAuthorize(handlerMeta as never)({}, 'route', { configurable: true, value: handler, writable: true })
    return {
      getHandler: () => handler,
      switchToHttp: () => ({
        getRequest: () => ({ headers: {}, method: 'GET', params: { postId: LIST_ID }, user: { id: 'u1' } }),
      }),
    }
  }

  it.each([
    [
      'getResourceId',
      { getResourceId: (req: { params?: { postId?: unknown } }) => iamResourceIdOf(req.params?.postId as never) },
    ],
    [
      'getResourceAttributes',
      {
        getResourceAttributes: (req: { params?: { postId?: unknown } }) => ({
          id: iamResourceIdOf(req.params?.postId as never) ?? null,
        }),
        getResourceId: () => '42',
      },
    ],
    [
      'getScope',
      { getScope: (req: { params?: { postId?: unknown } }) => iamResourceIdOf(req.params?.postId as never) },
    ],
  ])('nest, from %s', async (_label, opts) => {
    const e = engine()
    const can = vi.spyOn(e, 'can')
    const onError = vi.fn(() => true)
    const guard = iamNestAccessGuard(e, { ...(opts as object), onError })
    expect(await guard(nestCtx({ action: 'read', resource: 'post' }) as never)).toBe(false)
    expect(onError).toHaveBeenCalledOnce()
    expect(can).not.toHaveBeenCalled()
  })

  it('control: nest, a failure of the same extractor is still decided by onError', async () => {
    const guard = iamNestAccessGuard(engine(), { getResourceId: boom, onError: () => true })
    expect(await guard(nestCtx({ action: 'read', resource: 'post' }) as never)).toBe(true)
  })

  it('express iamGuard', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    try {
      const guard = expressGuard(engine(), 'read', 'post', {
        getResourceId: (req) => iamResourceIdOf(req.params?.postId as never),
        getUserId: () => 'u1',
        onError: allows,
      })
      // A response that reports nothing sent, so a silent onError gets the default answer once its time is up.
      const res = Object.assign(expressRes(), { headersSent: false })
      const next = vi.fn()
      const done = guard({ headers: {}, params: { postId: LIST_ID } } as never, res as never, next)
      await vi.advanceTimersByTimeAsync(2000)
      await done
      expect(next).not.toHaveBeenCalled()
      expect(res.statusCode).toBe(500)
    } finally {
      vi.useRealTimers()
    }
  })

  it('express iamAccessMiddleware', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    try {
      const mw = expressMiddleware(engine(), {
        getResource: (req) => ({ attributes: {}, id: iamResourceIdOf(req.params?.postId as never), type: 'post' }),
        getUserId: () => 'u1',
        onError: allows,
      })
      const res = Object.assign(expressRes(), { headersSent: false })
      const next = vi.fn()
      const done = mw(
        { headers: {}, method: 'GET', params: { postId: LIST_ID }, path: '/post' } as never,
        res as never,
        next,
      )
      await vi.advanceTimersByTimeAsync(2000)
      await done
      expect(next).not.toHaveBeenCalled()
      expect(res.statusCode).toBe(500)
    } finally {
      vi.useRealTimers()
    }
  })

  it('hono iamGuard and iamAccessMiddleware', async () => {
    for (const gate of [
      honoGuard(engine(), 'read', 'post', {
        getResourceId: () => iamResourceIdOf(LIST_ID),
        getUserId: () => 'u1',
        onError: allows,
      }),
      honoMiddleware(engine(), {
        getResource: () => ({ attributes: {}, id: iamResourceIdOf(LIST_ID), type: 'post' }),
        getUserId: () => 'u1',
        onError: allows,
      }),
    ]) {
      const next = vi.fn(async () => {})
      const response = await gate(honoContext() as never, next)
      expect(next).not.toHaveBeenCalled()
      expect(response?.status).toBe(500)
    }
  })

  it('next withIamAccess and createIamNextMiddleware', async () => {
    const handler = vi.fn(async () => Response.json({ ok: true }))
    const wrapped = withIamAccess(engine(), 'read', 'post', handler, {
      getResourceId: () => iamResourceIdOf(LIST_ID),
      getUserId: () => 'u1',
      onError: allows,
    })
    expect((await wrapped(new Request('https://x.test/post'), { params: {} })).status).toBe(500)
    expect(handler).not.toHaveBeenCalled()
    const mw = createIamNextMiddleware(engine(), {
      getResourceId: () => iamResourceIdOf(LIST_ID),
      getUserId: () => 'u1',
      onError: allows,
      rules: [{ action: 'read', pattern: '/post', resource: 'post' }],
    })
    expect((await mw(new Request('https://x.test/post')))?.status).toBe(500)
  })
})

// SECURITY: an id a file system may fold further than lower case does, such as `ſecret.txt`, is refused. The refusal
// ran after `getResourceAttributes`, so a loader that failed on such an id, as one that cannot find it does, turned it
// into a failure, which Nest's `onError` may answer `true` to. It runs right after the default read now, before any
// extractor of the app's own.
describe('a default-read id a file system folds further is refused before any extractor runs', () => {
  const ID = 'ſecret.txt'
  const notFound = () => {
    throw new Error('no such row')
  }
  const isRefusal = (err: unknown) =>
    (err as { code?: string }).code === 'IAM_VALIDATION_FAILED' &&
    (err as { meta?: { kind?: string } }).meta?.kind === 'request'

  it('nest', async () => {
    const handler = function route() {
      return null
    }
    IamAuthorize({ action: 'read', resource: 'post' })({}, 'route', {
      configurable: true,
      value: handler,
      writable: true,
    })
    const loader = vi.fn(notFound)
    const scope = vi.fn(() => undefined)
    const onError = vi.fn((_err: Error) => true)
    const guard = iamNestAccessGuard(engine(), { getResourceAttributes: loader, getScope: scope, onError })
    const ctx = {
      getHandler: () => handler,
      switchToHttp: () => ({
        getRequest: () => ({ headers: {}, method: 'GET', params: { id: ID }, user: { id: 'u1' } }),
      }),
    }
    expect(await guard(ctx as never)).toBe(false)
    expect(loader).not.toHaveBeenCalled()
    expect(scope).not.toHaveBeenCalled()
    expect(isRefusal(onError.mock.calls[0]?.[0])).toBe(true)
  })

  it('express iamGuard', async () => {
    const loader = vi.fn(notFound)
    const onError = vi.fn((_err: Error, _req: unknown, res: { headersSent: boolean }) => {
      res.headersSent = true
    })
    const guard = expressGuard(engine(), 'read', 'post', {
      getResourceAttributes: loader,
      getUserId: () => 'u1',
      onError: onError as never,
    })
    const res = Object.assign(expressRes(), { headersSent: false })
    const next = vi.fn()
    const route = { path: '/posts/:id', stack: [{ handle: guard }] }
    await guard({ headers: {}, params: { id: ID }, route } as never, res as never, next)
    expect(next).not.toHaveBeenCalled()
    expect(loader).not.toHaveBeenCalled()
    expect(isRefusal(onError.mock.calls[0]?.[0])).toBe(true)
  })

  it('hono iamGuard', async () => {
    const loader = vi.fn(notFound)
    const onError = vi.fn((_err: Error, c: { json(data: unknown, status: number): Response }) => c.json({}, 500))
    const guard = honoGuard(engine(), 'read', 'post', {
      getResourceAttributes: loader,
      getUserId: () => 'u1',
      onError: onError as never,
    })
    const c = honoContext()
    c.req.param = ((name: string) => (name === 'id' ? ID : undefined)) as never
    const next = vi.fn(async () => {})
    expect((await guard(c as never, next))?.status).toBe(500)
    expect(next).not.toHaveBeenCalled()
    expect(loader).not.toHaveBeenCalled()
    expect(isRefusal(onError.mock.calls[0]?.[0])).toBe(true)
  })

  it('next withIamAccess', async () => {
    const loader = vi.fn(notFound)
    const onError = vi.fn((_err: Error) => Response.json({}, { status: 500 }))
    const handler = vi.fn(async () => Response.json({ ok: true }))
    const wrapped = withIamAccess(engine(), 'read', 'post', handler, {
      getResourceAttributes: loader,
      getUserId: () => 'u1',
      onError,
    })
    expect((await wrapped(new Request('https://x.test/posts/x'), { params: { id: ID } })).status).toBe(500)
    expect(handler).not.toHaveBeenCalled()
    expect(loader).not.toHaveBeenCalled()
    expect(isRefusal(onError.mock.calls[0]?.[0])).toBe(true)
  })
})
