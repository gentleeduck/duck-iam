import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../adapters/memory'
import { IamEngine } from '../../core/engine'
import type { AccessControl, IamPrimitives } from '../../core/types'
import { iamGuard as expressGuard, iamAccessMiddleware as expressMiddleware } from '../express'
import { createIamSubjectCan } from '../generic'
import { iamGuard as honoGuard, iamAccessMiddleware as honoMiddleware } from '../hono'
import { IamAuthorize, iamNestAccessGuard } from '../nest'
import { checkIamAccess, createIamNextMiddleware, withIamAccess } from '../next'

// A guard runs before the handler loads the row, so the resource it evaluates carries whatever the caller supplies
// and nothing else. Every integration must offer a way to supply it, and must agree about what happens without one.

const ARCHIVED: IamPrimitives.Attributes = { archived: true }

const POLICY: AccessControl.IPolicy = {
  algorithm: 'deny-overrides',
  description: '',
  id: 'posts',
  name: 'posts',
  rules: [
    {
      actions: ['read'],
      conditions: { all: [{ field: 'resource.attributes.archived', operator: 'eq', value: true }] },
      effect: 'deny',
      id: 'deny-archived',
      priority: 100,
      resources: ['post'],
    },
    {
      actions: ['read'],
      conditions: { all: [{ field: 'action', operator: 'eq', value: 'read' }] },
      effect: 'allow',
      id: 'allow-read',
      priority: 1,
      resources: ['post'],
    },
  ],
  version: 1,
}

async function makeEngine() {
  const adapter = new IamMemoryAdapter()
  await adapter.saveRole({
    description: '',
    id: 'reader',
    inherits: [],
    name: 'reader',
    permissions: [{ action: 'read', resource: 'post' }],
  })
  await adapter.assignRole('u1', 'reader')
  await adapter.savePolicy(POLICY)
  return new IamEngine({ adapter, cacheTTL: 0, mode: 'production' })
}

function expressRes() {
  let status = 0
  return {
    get status() {
      return status
    },
    res: {
      json: () => {},
      status(code: number) {
        status = code
        return this
      },
    },
  }
}

function nestCtx() {
  const handler = function read() {}
  IamAuthorize({ action: 'read', resource: 'post' })({} as never, 'read', {
    configurable: true,
    value: handler,
    writable: true,
  })
  return {
    getHandler: () => handler,
    switchToHttp: () => ({
      getRequest: () => ({ headers: {}, method: 'GET', params: { id: '42' }, user: { id: 'u1' } }),
    }),
  }
}

/** Each entry answers "did this surface let the read through?", with and without the row's attributes. */
const SURFACES: { name: string; run: (engine: IamEngine, attrs?: IamPrimitives.Attributes) => Promise<boolean> }[] = [
  {
    name: 'express iamGuard',
    run: async (engine, attrs) => {
      let nexted = false
      const { res } = expressRes()
      const guard = expressGuard(engine, 'read', 'post', {
        getUserId: () => 'u1',
        ...(attrs ? { getResourceAttributes: () => attrs } : {}),
      })
      // On the route that holds the guard, as Express hands it over: the guard reads the id from no other route.
      const route = { path: '/posts/:id', stack: [{ handle: guard }] }
      await guard({ headers: {}, params: { id: '42' }, route } as never, res as never, () => {
        nexted = true
      })
      return nexted
    },
  },
  {
    name: 'express iamAccessMiddleware',
    run: async (engine, attrs) => {
      let nexted = false
      const { res } = expressRes()
      await expressMiddleware(engine, {
        getAction: () => 'read',
        // The only surface that takes them synchronously: whatever an earlier middleware attached.
        getResource: () => ({ attributes: attrs ?? {}, id: '42', type: 'post' }),
        getUserId: () => 'u1',
      })({ headers: {}, method: 'GET', params: { id: '42' }, url: '/posts/42' } as never, res as never, () => {
        nexted = true
      })
      return nexted
    },
  },
  {
    name: 'hono iamGuard',
    run: async (engine, attrs) => {
      let nexted = false
      const c = {
        json: (data: unknown, code?: number) => ({ code, data }) as unknown as Response,
        req: { header: () => undefined, method: 'GET', param: (n: string) => (n === 'id' ? '42' : undefined) },
      }
      await honoGuard(engine, 'read', 'post', {
        getUserId: () => 'u1',
        ...(attrs ? { getResourceAttributes: () => attrs } : {}),
      })(c as never, async () => {
        nexted = true
      })
      return nexted
    },
  },
  {
    name: 'nest iamNestAccessGuard',
    run: async (engine, attrs) =>
      iamNestAccessGuard(engine, attrs ? { getResourceAttributes: () => attrs } : {})(nestCtx() as never),
  },
  {
    name: 'next withIamAccess',
    run: async (engine, attrs) => {
      let ran = false
      const wrapped = withIamAccess(
        engine,
        'read',
        'post',
        async () => {
          ran = true
          return Response.json({ ok: true })
        },
        { getUserId: () => 'u1', ...(attrs ? { getResourceAttributes: () => attrs } : {}) },
      )
      await wrapped(new Request('https://x.test/posts/42'), { params: { id: '42' } })
      return ran
    },
  },
  {
    name: 'next createIamNextMiddleware',
    run: async (engine, attrs) => {
      const mw = createIamNextMiddleware(engine, {
        getUserId: () => 'u1',
        rules: [{ action: 'read', pattern: '/posts', resource: 'post' }],
        ...(attrs ? { getResourceAttributes: () => attrs } : {}),
      })
      return (await mw(new Request('https://x.test/posts/42'))) === null
    },
  },
  {
    name: 'next checkIamAccess',
    run: (engine, attrs) => checkIamAccess(engine, 'u1', 'read', 'post', '42', undefined, undefined, attrs),
  },
  {
    name: 'generic createIamSubjectCan',
    run: (engine, attrs) => createIamSubjectCan(engine, 'u1')('read', 'post', '42', undefined, attrs),
  },
]

describe('a guard and the row it has not loaded', () => {
  it.each(SURFACES)('$name lets the archived post through when nothing names it', async ({ run }) => {
    const engine = await makeEngine()
    expect(await run(engine)).toBe(true)
  })

  it.each(SURFACES)('$name refuses once the attributes are supplied', async ({ run }) => {
    const engine = await makeEngine()
    expect(await run(engine, ARCHIVED)).toBe(false)
  })

  it('the deny is the engine’s, not the integration’s', async () => {
    const engine = await makeEngine()
    expect(await engine.can('u1', 'read', { attributes: ARCHIVED, id: '42', type: 'post' })).toBe(false)
    expect(await engine.can('u1', 'read', { attributes: {}, id: '42', type: 'post' })).toBe(true)
  })
})

// SECURITY: the middleware pages said a getResource cannot load the row, and showed one of the app's own adding what
// the request already carried. `getResourceAttributes` loads the row by the type and id the middleware read from the
// path, async allowed, so a deny on what the row holds applies.
describe('an access middleware loading the row with getResourceAttributes', () => {
  function honoCtx(path: string) {
    return {
      get: (key: string) => (key === 'userId' ? 'u1' : undefined),
      json: (body: unknown, status: number) => Response.json(body, { status }),
      req: { header: () => undefined, method: 'GET', path, routePath: '/*', url: `https://x.test${path}` },
    }
  }
  const surfaces = [
    {
      name: 'express',
      run: async (path: string, load: (req: unknown, ctx: { resourceId: string | undefined }) => unknown) => {
        const mw = expressMiddleware(await makeEngine(), {
          getResourceAttributes: load as never,
          getUserId: () => 'u1',
        })
        const answer = expressRes()
        const next = vi.fn()
        await mw({ method: 'GET', path } as never, Object.assign(answer.res, { headersSent: false }) as never, next)
        return next.mock.calls.length > 0 ? 'passed' : `refused ${answer.status}`
      },
    },
    {
      name: 'hono',
      run: async (path: string, load: (req: unknown, ctx: { resourceId: string | undefined }) => unknown) => {
        const mw = honoMiddleware(await makeEngine(), { getResourceAttributes: load as never })
        const next = vi.fn(async () => {})
        const answer = await mw(honoCtx(path) as never, next)
        return next.mock.calls.length > 0 ? 'passed' : `refused ${answer?.status}`
      },
    },
  ]

  it.each(surfaces)('$name refuses the archived post the loader finds', async ({ run }) => {
    const load = vi.fn(async (_req: unknown, ctx: { resourceId: string | undefined }) =>
      ctx.resourceId === '7' ? ARCHIVED : {},
    )
    expect(await run('/post/7', load)).toBe('refused 403')
    expect(load.mock.calls[0]?.[1]).toMatchObject({ action: 'read', resource: 'post', resourceId: '7' })
  })

  it.each(surfaces)('control: $name lets another post through', async ({ run }) => {
    expect(await run('/post/8', async () => ({}))).toBe('passed')
  })

  it.each(surfaces)('$name refuses the request when the loader fails', async ({ run }) => {
    expect(
      await run('/post/7', async () => {
        throw new Error('store down')
      }),
    ).toBe('refused 500')
  })

  it('express refuses getResourceAttributes beside a getResource of the app at setup', async () => {
    const engine = await makeEngine()
    expect(() =>
      expressMiddleware(engine, {
        getResource: () => ({ attributes: {}, id: undefined, type: 'post' }),
        getResourceAttributes: () => ({}),
      }),
    ).toThrow(
      expect.objectContaining({
        code: 'IAM_SERVER_OPTION_INVALID',
        meta: expect.objectContaining({ reason: 'ignored-beside-getResource' }),
      }),
    )
  })

  it('hono refuses getResourceAttributes beside a getResource of the app at setup', async () => {
    const engine = await makeEngine()
    expect(() =>
      honoMiddleware(engine, {
        getResource: () => ({ attributes: {}, id: undefined, type: 'post' }),
        getResourceAttributes: () => ({}),
      }),
    ).toThrow(
      expect.objectContaining({
        code: 'IAM_SERVER_OPTION_INVALID',
        meta: expect.objectContaining({ reason: 'ignored-beside-getResource' }),
      }),
    )
  })
})

// SECURITY: a guard's getResourceAttributes answers the bag itself, while a middleware's getResource answers a resource
// that holds it, so code copied from one to the other nests the bag under `attributes`, or puts it beside `type`. The
// engine then reads no attribute, and a deny on one, such as a locked post, never fires. Each integration says so
// once.
describe('attributes answered in the wrong place are reported once', () => {
  const NESTED = { attributes: ARCHIVED }
  const guards = [
    {
      name: 'express iamGuard',
      run: async (answer: unknown) => {
        const guard = expressGuard(await makeEngine(), 'read', 'post', {
          getResourceAttributes: () => answer as never,
          getResourceId: () => '7',
          getUserId: () => 'u1',
        })
        await guard({ headers: {}, params: {} } as never, expressRes().res as never, vi.fn())
      },
    },
    {
      name: 'hono iamGuard',
      run: async (answer: unknown) => {
        const guard = honoGuard(await makeEngine(), 'read', 'post', {
          getResourceAttributes: () => answer as never,
          getResourceId: () => '7',
          getUserId: () => 'u1',
        })
        const c = {
          get: () => undefined,
          json: (b: unknown, s: number) => Response.json(b, { status: s }),
          req: { header: () => undefined, method: 'GET', param: () => undefined, path: '/post/7' },
        }
        await guard(c as never, async () => {})
      },
    },
    {
      name: 'nest',
      run: async (answer: unknown) => {
        const guard = iamNestAccessGuard(await makeEngine(), {
          getResourceAttributes: () => answer as never,
          getResourceId: () => '7',
        })
        await guard(nestCtx() as never)
      },
    },
    {
      name: 'next withIamAccess',
      run: async (answer: unknown) => {
        const wrapped = withIamAccess(await makeEngine(), 'read', 'post', async () => Response.json({}), {
          getResourceAttributes: () => answer as never,
          getResourceId: () => '7',
          getUserId: () => 'u1',
        })
        await wrapped(new Request('https://x.test/post/7'), { params: {} })
      },
    },
    {
      name: 'express iamAccessMiddleware',
      run: async (answer: unknown) => {
        const mw = expressMiddleware(await makeEngine(), {
          getResourceAttributes: () => answer as never,
          getUserId: () => 'u1',
        })
        const res = Object.assign(expressRes().res, { headersSent: false })
        await mw({ method: 'GET', path: '/post/7' } as never, res as never, vi.fn())
      },
    },
    {
      name: 'hono iamAccessMiddleware',
      run: async (answer: unknown) => {
        const mw = honoMiddleware(await makeEngine(), { getResourceAttributes: () => answer as never })
        const c = {
          get: (key: string) => (key === 'userId' ? 'u1' : undefined),
          json: (b: unknown, s: number) => Response.json(b, { status: s }),
          req: {
            header: () => undefined,
            method: 'GET',
            path: '/post/7',
            routePath: '/*',
            url: 'https://x.test/post/7',
          },
        }
        await mw(c as never, async () => {})
      },
    },
    {
      name: 'next middleware',
      run: async (answer: unknown) => {
        const mw = createIamNextMiddleware(await makeEngine(), {
          getResourceAttributes: () => answer as never,
          getUserId: () => 'u1',
          rules: [{ action: 'read', pattern: '/post', resource: 'post' }],
        })
        await mw(new Request('https://x.test/post/7'))
      },
    },
  ]

  /** The notices `warn` was handed that hold `text`. */
  const saying = (warn: { mock: { calls: unknown[][] } }, text: string) =>
    warn.mock.calls.filter((c) => String(c[0]).includes(text)).length

  // Controls first: each notice is said once a process, so a control after it could not fail.
  it.each(guards)('control: $name says nothing of a bag answered as it is', async ({ run }) => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    try {
      await run(ARCHIVED)
      await run({ attributes: 'a field named attributes', locked: true })
      await run({ attributes: { locked: true }, locked: true })
      expect(saying(warn, 'under `attributes`')).toBe(0)
    } finally {
      warn.mockRestore()
    }
  })

  it.each(guards)('$name reports a bag nested under attributes, once', async ({ run }) => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    try {
      await run(NESTED)
      await run(NESTED)
      expect(saying(warn, 'under `attributes`')).toBe(1)
    } finally {
      warn.mockRestore()
    }
  })

  const honoMiddlewareCtx = () => ({
    get: (key: string) => (key === 'userId' ? 'u1' : undefined),
    json: (b: unknown, s: number) => Response.json(b, { status: s }),
    req: { header: () => undefined, method: 'GET', path: '/post/7', routePath: '/*', url: 'https://x.test/post/7' },
  })
  const middlewares = [
    {
      name: 'express',
      run: async (build: typeof expressMiddleware, resource: unknown) => {
        const mw = build(await makeEngine(), { getResource: () => resource as never, getUserId: () => 'u1' })
        const res = Object.assign(expressRes().res, { headersSent: false })
        await mw({ method: 'GET', path: '/post/7' } as never, res as never, vi.fn())
      },
      load: async () => (await import('../express')).iamAccessMiddleware,
    },
    {
      name: 'hono',
      run: async (build: typeof honoMiddleware, resource: unknown) => {
        const mw = build(await makeEngine(), { getResource: () => resource as never })
        await mw(honoMiddlewareCtx() as never, async () => {})
      },
      load: async () => (await import('../hono')).iamAccessMiddleware,
    },
  ] as const

  it.each(middlewares)('control: $name middleware says nothing of a resource of type, id and attributes', async (m) => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    try {
      await m.run(m.name === 'express' ? (expressMiddleware as never) : (honoMiddleware as never), {
        attributes: { archived: true },
        id: '7',
        type: 'post',
      })
      expect(saying(warn, 'beside type, id and attributes')).toBe(0)
    } finally {
      warn.mockRestore()
    }
  })

  it.each(middlewares)('$name middleware reports a resource with an attribute beside type, once', async (m) => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    try {
      const build = m.name === 'express' ? (expressMiddleware as never) : (honoMiddleware as never)
      await m.run(build, { archived: true, id: '7', type: 'post' })
      await m.run(build, { archived: true, id: '7', type: 'post' })
      expect(saying(warn, 'beside type, id and attributes')).toBe(1)
      expect(saying(warn, '"archived"')).toBe(1)
    } finally {
      warn.mockRestore()
    }
  })

  it.each(middlewares)('$name middleware reports it for a getResource that answers a promise too', async (m) => {
    // A fresh copy of the module, whose notice has not been said yet.
    vi.resetModules()
    const build = await m.load()
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    try {
      await m.run(build as never, Promise.resolve({ archived: true, id: '7', type: 'post' }))
      expect(saying(warn, 'beside type, id and attributes')).toBe(1)
    } finally {
      warn.mockRestore()
    }
  })
})
