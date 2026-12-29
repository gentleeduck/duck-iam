import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../adapters/memory'
import { IamEngine } from '../../core/engine'
import { iamGuard as expressGuard, iamAccessMiddleware as expressMiddleware, iamAdminRouter } from '../express'
import { createIamSubjectCan } from '../generic'
import { iamGuard as honoGuard, iamAccessMiddleware as honoMiddleware, iamBindAdminRouter } from '../hono'
import { createIamAdminOperations, createIamEngineProvider, IamAuthorize, iamNestAccessGuard } from '../nest'
import { createIamAdminHandlers, createIamNextMiddleware, withIamAccess } from '../next'

// Half of this file is the type check: an engine in development mode has a type of its own, and every helper has to
// take it as it is.

const USER = 'u1'
const PATH = '/posts/42'
const URL_OF_IT = `https://example.com${PATH}`

const engine = new IamEngine({
  adapter: new IamMemoryAdapter<'read' | 'delete', 'posts'>({
    assignments: { [USER]: ['reader'] },
    roles: [{ id: 'reader', name: 'Reader', permissions: [{ action: 'read', resource: 'posts' }] }],
  }),
  mode: 'development',
})

type Method = 'GET' | 'DELETE'
const actionOf = (method: Method) => (method === 'GET' ? 'read' : 'delete')
const getUserId = () => USER

const expressRes = () => ({
  json: () => undefined,
  status() {
    return this
  },
})

const honoCtx = (method: Method) => ({
  get: () => USER,
  json: (data: unknown, status = 200) => new Response(JSON.stringify(data), { status }),
  req: { header: () => undefined, method, param: () => undefined, path: PATH, url: URL_OF_IT },
  set: () => undefined,
  text: (data: string, status = 200) => new Response(data, { status }),
})

/** Every gate, reduced to whether the request got past it. */
const GATES: readonly [string, (method: Method) => Promise<boolean>][] = [
  [
    'express middleware',
    async (method) => {
      const next = vi.fn()
      await expressMiddleware(engine, { getUserId })({ method, path: PATH }, expressRes(), next)
      return next.mock.calls.length > 0
    },
  ],
  [
    'express guard',
    async (method) => {
      const next = vi.fn()
      const guard = expressGuard(engine, actionOf(method), 'posts', { getUserId })
      // On the route that holds it, as Express hands it over: a guard on no route of its own is refused.
      await guard(
        { method, params: {}, path: PATH, route: { path: PATH, stack: [{ handle: guard }] } },
        expressRes(),
        next,
      )
      return next.mock.calls.length > 0
    },
  ],
  [
    'hono middleware',
    async (method) => {
      const next = vi.fn(async () => undefined)
      await honoMiddleware(engine)(honoCtx(method), next)
      return next.mock.calls.length > 0
    },
  ],
  [
    'hono guard',
    async (method) => {
      const next = vi.fn(async () => undefined)
      await honoGuard(engine, actionOf(method), 'posts')(honoCtx(method), next)
      return next.mock.calls.length > 0
    },
  ],
  [
    'nest guard',
    async (method) => {
      const handler = () => null
      IamAuthorize({ action: actionOf(method), resource: 'posts' })({}, 'route', {
        configurable: true,
        value: handler,
        writable: true,
      })
      const request = { method, params: {}, path: PATH }
      return iamNestAccessGuard(engine, { getUserId })({
        getHandler: () => handler,
        switchToHttp: () => ({ getRequest: () => request }),
      })
    },
  ],
  [
    'next withIamAccess',
    async (method) => {
      const route = withIamAccess(engine, actionOf(method), 'posts', async () => new Response('ok'), { getUserId })
      return (await route(new Request(URL_OF_IT, { method }), { params: { id: '42' } })).ok
    },
  ],
  [
    'next middleware',
    async (method) => {
      const middleware = createIamNextMiddleware(engine, {
        getUserId,
        rules: [{ pattern: '/posts', resource: 'posts' }],
      })
      return (await middleware(new Request(URL_OF_IT, { method }))) === null
    },
  ],
  ['createIamSubjectCan', (method) => createIamSubjectCan(engine, USER)(actionOf(method), 'posts', '42')],
]

// SECURITY: `check()` answers an object in this mode, truthy for a refusal too, so a gate built on it would let
// everyone in.
describe.each(GATES)('%s with an engine in development mode', (_name, letsThrough) => {
  it('lets a granted request through', async () => {
    expect(await letsThrough('GET')).toBe(true)
  })

  it('refuses the others', async () => {
    expect(await letsThrough('DELETE')).toBe(false)
  })
})

describe('the admin helpers with an engine in development mode', () => {
  const options = { authorize: () => ({ id: 'root' }), csrfCheck: false } as const

  it('mount on express and hono', () => {
    const router = { delete: vi.fn(), get: vi.fn(), post: vi.fn(), put: vi.fn() }
    iamAdminRouter(engine, options)(() => router)
    iamBindAdminRouter(router, engine, options)
    expect(router.get.mock.calls.map(([path]) => path)).toEqual(['/policies', '/roles', '/policies', '/roles'])
  })

  it('list the roles in next and nest', async () => {
    const response = await createIamAdminHandlers(engine, options).listRoles(new Request(URL_OF_IT), { params: {} })
    const roles = await createIamAdminOperations(engine, options).listRoles({ method: 'GET' })
    expect(await response.json()).toEqual(roles)
    expect(roles).toHaveLength(1)
  })

  it('come from a nest provider with explain() still callable', async () => {
    const provided = await createIamEngineProvider(() => engine).useFactory()
    const trace = await provided.explain(USER, 'read', { attributes: {}, type: 'posts' })
    expect(trace.decision.allowed).toBe(true)
  })
})
