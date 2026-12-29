import { Context, Hono, type MiddlewareHandler } from 'hono'
import { methodOverride } from 'hono/method-override'
import { Hono as QuickHono } from 'hono/quick'
import { Hono as TinyHono } from 'hono/tiny'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { IamEngine } from '../../../core/engine'
import { hasIamErrorCode } from '../../../core/errors'
import type { AccessControl } from '../../../core/types'
import { IAM_UNKNOWN_RESOURCE } from '../../generic'
import { iamAccessMiddleware, iamBindAdminRouter, iamGuard } from '../index'

type Action = 'read' | 'create' | 'update' | 'delete'
type ResourceType = 'post' | 'comment'
type RoleId = 'viewer' | 'editor'
type Scope = 'org-1'

const viewerRole: AccessControl.IRole<Action, ResourceType, RoleId, Scope> = {
  id: 'viewer',
  name: 'Viewer',
  permissions: [{ action: 'read', resource: 'post' }],
}
const editorRole: AccessControl.IRole<Action, ResourceType, RoleId, Scope> = {
  id: 'editor',
  name: 'Editor',
  inherits: ['viewer'],
  permissions: [
    { action: 'create', resource: 'post' },
    { action: 'delete', resource: 'post' },
  ],
}

function makeEngine() {
  const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
    roles: [viewerRole, editorRole],
    assignments: { 'user-viewer': ['viewer'], 'user-editor': ['editor'] },
  })
  return new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 0 })
}

interface RecordedJson {
  data: unknown
  status: number
}

function makeContext(opts: {
  method?: string
  path?: string
  url?: string
  headers?: Record<string, string>
  state?: Record<string, unknown>
  params?: Record<string, string>
}) {
  const json: RecordedJson[] = []
  const state = opts.state ?? {}
  return {
    json,
    ctx: {
      req: {
        method: opts.method ?? 'GET',
        path: opts.path ?? '/',
        url: opts.url ?? `https://example.com${opts.path ?? '/'}`,
        header(name: string) {
          return opts.headers?.[name.toLowerCase()] ?? opts.headers?.[name]
        },
        param(name: string) {
          return opts.params?.[name]
        },
      },
      get(key: string) {
        return state[key]
      },
      set(key: string, value: unknown) {
        state[key] = value
      },
      json(data: unknown, status = 200) {
        json.push({ data, status })
        return new Response(JSON.stringify(data), { status })
      },
      text(_data: string, status = 200) {
        return new Response(_data, { status })
      },
    },
  }
}

describe('iamAccessMiddleware (hono)', () => {
  let engine: IamEngine<Action, ResourceType, RoleId, Scope>

  beforeEach(() => {
    engine = makeEngine()
  })

  it('returns 401 when userId missing', async () => {
    const mw = iamAccessMiddleware(engine)
    const { ctx, json } = makeContext({ method: 'GET', path: '/post' })
    const next = vi.fn(async () => undefined)
    await mw(ctx, next)
    expect(json[0]?.status).toBe(401)
    expect(next).not.toHaveBeenCalled()
  })

  it('reads userId from context state first', async () => {
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const mw = iamAccessMiddleware(engine)
    const { ctx } = makeContext({ method: 'GET', path: '/post', state: { userId: 'user-state' } })
    await mw(
      ctx,
      vi.fn(async () => undefined),
    )
    expect(can.mock.calls[0]?.[0]).toBe('user-state')
    can.mockRestore()
  })

  it('does NOT default to spoofable x-user-id header', async () => {
    const mw = iamAccessMiddleware(engine)
    const { ctx } = makeContext({ method: 'GET', path: '/post', headers: { 'x-user-id': 'spoofed-admin' } })
    const res = await mw(
      ctx,
      vi.fn(async () => undefined),
    )
    // No upstream `c.set('userId', ...)`, so the default getUserId returns null and the middleware fails closed.
    expect(res?.status).toBe(401)
  })

  it('honours c.set(userId) from upstream auth middleware', async () => {
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const mw = iamAccessMiddleware(engine)
    const { ctx } = makeContext({ method: 'GET', path: '/post' })
    ctx.set('userId', 'trusted-user')
    await mw(
      ctx,
      vi.fn(async () => undefined),
    )
    expect(can.mock.calls[0]?.[0]).toBe('trusted-user')
    can.mockRestore()
  })

  it('calls next when allowed', async () => {
    const mw = iamAccessMiddleware(engine, { getUserId: () => 'user-viewer' })
    const { ctx } = makeContext({ method: 'GET', path: '/post' })
    const next = vi.fn(async () => undefined)
    await mw(ctx, next)
    expect(next).toHaveBeenCalledOnce()
  })

  it('returns 403 default when denied', async () => {
    const mw = iamAccessMiddleware(engine, { getUserId: () => 'user-viewer' })
    const { ctx, json } = makeContext({ method: 'DELETE', path: '/post' })
    await mw(
      ctx,
      vi.fn(async () => undefined),
    )
    expect(json[0]?.status).toBe(403)
  })

  it('infers action from method', async () => {
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const mw = iamAccessMiddleware(engine, { getUserId: () => 'u' })
    const { ctx } = makeContext({ method: 'PATCH', path: '/post' })
    await mw(
      ctx,
      vi.fn(async () => undefined),
    )
    expect(can.mock.calls[0]?.[1]).toBe('update')
    can.mockRestore()
  })

  // SECURITY: `cf-connecting-ip` is client-writable and hono has no socket address to fall back on, so it is opt-in.
  it('ignores cf-connecting-ip unless trustCloudflareHeaders is set', async () => {
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const mw = iamAccessMiddleware(engine, { getUserId: () => 'u' })
    const { ctx } = makeContext({
      method: 'GET',
      path: '/post',
      headers: { 'cf-connecting-ip': '1.2.3.4', 'user-agent': 'curl' },
    })
    await mw(
      ctx,
      vi.fn(async () => undefined),
    )
    expect(can.mock.calls[0]?.[3]?.ip).toBeUndefined()
    expect(can.mock.calls[0]?.[3]?.userAgent).toBe('curl')
    can.mockRestore()
  })

  it('uses cf-connecting-ip once trustCloudflareHeaders is set', async () => {
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const mw = iamAccessMiddleware(engine, { getUserId: () => 'u', trustCloudflareHeaders: true })
    const { ctx } = makeContext({
      method: 'GET',
      path: '/post',
      headers: { 'cf-connecting-ip': '1.2.3.4', 'user-agent': 'curl' },
    })
    await mw(
      ctx,
      vi.fn(async () => undefined),
    )
    expect(can.mock.calls[0]?.[3]?.ip).toBe('1.2.3.4')
    can.mockRestore()
  })

  // SECURITY: without a trusted proxy in front, the client writes this header itself.
  it('ignores x-forwarded-for unless trustCloudflareHeaders is set', async () => {
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const mw = iamAccessMiddleware(engine, { getUserId: () => 'u' })
    const { ctx } = makeContext({
      method: 'GET',
      path: '/post',
      headers: { 'x-forwarded-for': '5.6.7.8' },
    })
    await mw(
      ctx,
      vi.fn(async () => undefined),
    )
    expect(can.mock.calls[0]?.[3]?.ip).toBeUndefined()
    can.mockRestore()
  })

  // SECURITY: `cf-connecting-ip` missing means the request did not come through Cloudflare, and the client wrote any
  // `X-Forwarded-For` it carries. Read as the fallback, the client picked the address an IP rule saw.
  it.each([
    ['x-forwarded-for', { 'x-forwarded-for': '5.6.7.8' }],
    ['x-real-ip', { 'x-real-ip': '5.6.7.8' }],
  ])('reads no %s once trustCloudflareHeaders is set and cf-connecting-ip is missing', async (_name, headers) => {
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    for (const mw of [
      iamAccessMiddleware(engine, { getUserId: () => 'u', trustCloudflareHeaders: true }),
      iamGuard(engine, 'read', 'post', { getUserId: () => 'u', trustCloudflareHeaders: true }),
    ]) {
      const { ctx } = makeContext({ headers, method: 'GET', path: '/post' })
      await mw(
        ctx,
        vi.fn(async () => undefined),
      )
    }
    expect(can.mock.calls.map((call) => call[3]?.ip)).toEqual([undefined, undefined])
    can.mockRestore()
  })

  it('gives cf-connecting-ip in the one spelling of its address', async () => {
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const mw = iamAccessMiddleware(engine, { getUserId: () => 'u', trustCloudflareHeaders: true })
    const { ctx } = makeContext({
      method: 'GET',
      path: '/post',
      headers: { 'cf-connecting-ip': '::FFFF:5.6.7.8' },
    })
    await mw(
      ctx,
      vi.fn(async () => undefined),
    )
    expect(can.mock.calls[0]?.[3]?.ip).toBe('5.6.7.8')
    can.mockRestore()
  })

  // SECURITY: anything but `true` read as off, so `'true'` from an env file gave no ip and an IP deny never fired.
  it.each([['true'], [1], [null]])('refuses trustCloudflareHeaders %j at setup', (value) => {
    for (const setup of [
      () => iamAccessMiddleware(engine, { getUserId: () => 'u', trustCloudflareHeaders: value as never }),
      () => iamGuard(engine, 'read', 'post', { getUserId: () => 'u', trustCloudflareHeaders: value as never }),
    ]) {
      expect(setup).toThrow(
        expect.objectContaining({
          code: 'IAM_SERVER_OPTION_INVALID',
          meta: expect.objectContaining({ option: 'trustCloudflareHeaders', reason: 'not-a-boolean' }),
        }),
      )
    }
  })

  // SECURITY: the option is read only by the default `getEnvironment`, so beside an app's own it did nothing, and the IP
  // the app's function gives, often none, is what an IP rule saw.
  it('refuses trustCloudflareHeaders: true beside a getEnvironment of the app', () => {
    const getEnvironment = () => ({})
    for (const setup of [
      () => iamAccessMiddleware(engine, { getEnvironment, getUserId: () => 'u', trustCloudflareHeaders: true }),
      () => iamGuard(engine, 'read', 'post', { getEnvironment, getUserId: () => 'u', trustCloudflareHeaders: true }),
    ]) {
      expect(setup).toThrow(
        expect.objectContaining({
          code: 'IAM_SERVER_OPTION_INVALID',
          meta: expect.objectContaining({ option: 'trustCloudflareHeaders', reason: 'ignored-beside-getEnvironment' }),
        }),
      )
    }
    // Control: false beside it says nothing either way, and is taken.
    expect(() =>
      iamAccessMiddleware(engine, { getEnvironment, getUserId: () => 'u', trustCloudflareHeaders: false }),
    ).not.toThrow()
  })

  it('onError handles engine throw', async () => {
    vi.spyOn(engine, 'can').mockRejectedValue(new Error('boom'))
    const onError = vi.fn((_e, c) => c.json({ err: true }, 599))
    const mw = iamAccessMiddleware(engine, { getUserId: () => 'u', onError })
    const { ctx, json } = makeContext({ method: 'GET', path: '/post' })
    await mw(
      ctx,
      vi.fn(async () => undefined),
    )
    expect(json[0]?.status).toBe(599)
    expect(onError).toHaveBeenCalledOnce()
  })

  it('getScope passed to engine', async () => {
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const mw = iamAccessMiddleware<Action, ResourceType, RoleId, Scope>(engine, {
      getUserId: () => 'u',
      getScope: () => 'org-1',
    })
    const { ctx } = makeContext({ method: 'GET', path: '/post' })
    await mw(
      ctx,
      vi.fn(async () => undefined),
    )
    expect(can.mock.calls[0]?.[4]).toBe('org-1')
    can.mockRestore()
  })
})

// SECURITY: `c.req.path` is the whole path, mount point included. Read whole, `app.use('/api/*', ...)` checked every
// request as the type `api`, with the real type as its id, so a deny on `admin` never fired. These run a real Hono app.
describe('iamAccessMiddleware under a mount point (hono)', () => {
  const ok = (c: Context) => c.text('ok')
  const pass: MiddlewareHandler = async (_c, next) => {
    await next()
  }

  /** The `type/id` the middleware asks the engine about for `method path`, in the app `build` makes around it. */
  async function checked(build: (mw: MiddlewareHandler) => Hono, path: string, method = 'GET'): Promise<string> {
    const engine = makeEngine()
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    // `as never` only bridges hono's context generics to the structural `HonoContext`.
    await build(iamAccessMiddleware(engine, { getUserId: () => 'u' }) as never).request(path, { method })
    const resource = can.mock.calls[0]?.[2]
    return `${resource?.type}/${resource?.id}`
  }

  it('app.use("/api/*") checks the path below /api, as Express does below app.use("/api")', async () => {
    expect(await checked((mw) => new Hono().use('/api/*', mw).get('/api/admin/:id', ok), '/api/admin/1')).toBe(
      'admin/1',
    )
  })

  it('app.route("/api", sub) with the middleware inside sub checks the path below /api', async () => {
    const app = (mw: MiddlewareHandler) => new Hono().route('/api', new Hono().use('*', mw).get('/admin/:id', ok))
    expect(await checked(app, '/api/admin/1')).toBe('admin/1')
  })

  it('basePath("/api") checks the path below /api', async () => {
    const app = (mw: MiddlewareHandler) => new Hono().basePath('/api').use('*', mw).get('/admin/:id', ok)
    expect(await checked(app, '/api/admin/1')).toBe('admin/1')
  })

  it('a base path inside a routed app adds to the mount point', async () => {
    const sub = (mw: MiddlewareHandler) => new Hono().basePath('/v1').use('*', mw).get('/admin/:id', ok)
    expect(await checked((mw) => new Hono().route('/api', sub(mw)), '/api/v1/admin/1')).toBe('admin/1')
  })

  it('a parameter in the mount point covers one segment', async () => {
    const app = (mw: MiddlewareHandler) => new Hono().use('/orgs/:orgId/*', mw).get('/orgs/:orgId/posts/:id', ok)
    expect(await checked(app, '/orgs/acme/posts/1')).toBe('posts/1')
    expect(await checked(app, '/orgs/v1.2/posts/1')).toBe('posts/1')
  })

  // INFO: Hono registers `app.all(path, ...)` exactly as it registers `app.use(path, ...)`: one route for every method.
  it('app.all("/api/*") mounts at /api, as app.use("/api/*") does', async () => {
    expect(await checked((mw) => new Hono().all('/api/*', mw).get('/api/admin/:id', ok), '/api/admin/1')).toBe(
      'admin/1',
    )
  })

  // SECURITY: Hono registers one route per handler, so `app.all('/files/*', guard, h)` is two routes for every method
  // on `/files/*`, the shape of `app.use('/files/*', guard)`. Read as a mount point, the file name the caller sent was
  // the type, and a deny on `files` that 6.0.0 enforced never fired. The handler's own route follows the guard's.
  it('a wildcard route for every method with its handler checks the path below the base path of its app, as 6.0.0 did', async () => {
    const all = (mw: MiddlewareHandler) => new Hono().all('/files/*', mw, ok)
    expect(await checked(all, '/files/report.pdf')).toBe('files/report.pdf')
    expect(await checked(all, '/files/2026/plan.txt')).toBe('files/2026')
    expect(await checked((mw) => new Hono().on('ALL', '/files/*', mw, ok), '/files/report.pdf')).toBe(
      'files/report.pdf',
    )
    expect(await checked((mw) => new Hono().all('/files/*', mw, pass, ok), '/files/report.pdf')).toBe(
      'files/report.pdf',
    )
    const sub = (mw: MiddlewareHandler) => new Hono().route('/api', new Hono().all('/files/*', mw, ok))
    expect(await checked(sub, '/api/files/report.pdf')).toBe('files/report.pdf')
  })

  // SECURITY: a route below the mount point that matched too shows the middleware is mounted there, however many
  // handlers share its pattern, so the path below it is read and a deny on `admin` fires.
  it('middleware mounted for every method beside other middleware checks the path below its mount point', async () => {
    const together = (mw: MiddlewareHandler) => new Hono().use('/api/*', mw, pass).get('/api/admin/:id', ok)
    expect(await checked(together, '/api/admin/1')).toBe('admin/1')
    const first = (mw: MiddlewareHandler) => new Hono().use('/api/*', mw).use('/api/*', pass).get('/api/admin/:id', ok)
    expect(await checked(first, '/api/admin/1')).toBe('admin/1')
    const second = (mw: MiddlewareHandler) => new Hono().use('/api/*', pass).use('/api/*', mw).get('/api/admin/:id', ok)
    expect(await checked(second, '/api/admin/1')).toBe('admin/1')
    const orgs = (mw: MiddlewareHandler) =>
      new Hono().use('/orgs/:orgId/*', mw, pass).get('/orgs/:id/posts/:postId', ok)
    expect(await checked(orgs, '/orgs/acme/posts/1')).toBe('posts/1')
  })

  // WARN: the limit. Followed only by a route for every method on its own pattern, middleware mounted with `app.use()`
  // has the very shape of `app.all(path, guard, h)`, and Hono keeps nothing that tells the two apart. It reads as a
  // route of its own, as 6.0.0 read it; `getResource` is the way out.
  it('middleware followed only by a route for every method on its pattern reads as 6.0.0 did', async () => {
    expect(await checked((mw) => new Hono().use('/api/*', mw).all('/api/*', ok), '/api/admin/1')).toBe('api/admin')
  })

  // INFO: the way out of the limit. On a sub-app or under a base path, the mount point is the base path of its app, so
  // the two readings are one and no route after it is read: it reads below its mount point whatever follows it.
  it('mounted on a sub-app or under a base path, it reads below its mount point in front of a proxy too', async () => {
    const routed = (mw: MiddlewareHandler) => new Hono().route('/api', new Hono().use('*', mw)).all('/api/*', ok)
    expect(await checked(routed, '/api/admin/1')).toBe('admin/1')
    const based = (mw: MiddlewareHandler) => {
      const app = new Hono()
      app.basePath('/api').use('*', mw)
      return app.all('/api/*', ok)
    }
    expect(await checked(based, '/api/admin/1')).toBe('admin/1')
    const orgs = (mw: MiddlewareHandler) =>
      new Hono().route('/orgs/:orgId', new Hono().use('*', mw, pass)).get('/orgs/acme/posts', ok)
    expect(await checked(orgs, '/orgs/acme/posts')).toBe('posts/undefined')
  })

  // SECURITY: a twin is a route for every method on the very same pattern and base path. Taken for one, a later
  // `sub.all('*')` under `app.route('/api', sub)`, which is `/api/*` on the base path `/api`, a route of one method, or
  // middleware on another pattern would make `app.use('/api/*', mw)` read `/api/admin/1` as `api`, and a deny on
  // `admin` would not fire.
  it('a later route on another base path, for one method, or on another pattern is not a twin', async () => {
    const routed = (mw: MiddlewareHandler) => new Hono().use('/api/*', mw).route('/api', new Hono().all('*', ok))
    expect(await checked(routed, '/api/admin/1')).toBe('admin/1')
    expect(await checked((mw) => new Hono().use('/api/*', mw).get('/api/*', ok), '/api/admin/1')).toBe('admin/1')
    expect(await checked((mw) => new Hono().use('/api/*', mw).use(pass), '/api/admin/1')).toBe('admin/1')
  })

  // WARN: the routes that matched the request decide, so the reading can change with the method. A route below the
  // mount point for another method did not match, and a fallback for every method then reads as the limit above.
  it('decides by the routes that matched the request', async () => {
    const get = (mw: MiddlewareHandler) => new Hono().use('/api/*', mw).get('/api/admin/:id', ok)
    expect(await checked(get, '/api/admin/1', 'POST')).toBe('admin/1')
    const fallback = (mw: MiddlewareHandler) => new Hono().use('/api/*', mw).get('/api/admin/:id', ok).all('/api/*', ok)
    expect(await checked(fallback, '/api/admin/1')).toBe('admin/1')
    expect(await checked(fallback, '/api/admin/1', 'DELETE')).toBe('api/admin')
  })

  // WARN: a `:param` segment matches any `:param` segment, and a literal one only itself, so neither lies below the
  // other, and such a later route leaves the reading to the rest. After `app.use('/orgs/:orgId/*', mw, logger)` that is
  // the limit the Hono page names, with a sub-app as the way out.
  it('a literal segment and a parameter do not lie below each other', async () => {
    const orgs = (mw: MiddlewareHandler) => new Hono().use('/orgs/:orgId/*', mw, pass).get('/orgs/acme/posts', ok)
    expect(await checked(orgs, '/orgs/acme/posts')).toBe('orgs/acme')
    const files = (mw: MiddlewareHandler) => new Hono().all('/files/*', mw, ok).get('/:type/:id', ok)
    expect(await checked(files, '/files/report.pdf')).toBe('files/report.pdf')
  })

  // WARN: the other way round. `app.all(path, guard, h)` registers what `app.use(path, guard, logger)` registers, so a
  // route below it that matched the same request makes it a mount point too, even one that never runs. Those requests
  // read below the pattern, where 6.0.0 read `files`; the docs name the shape, and a route of one method or
  // `getResource` is the way out.
  it('a wildcard route for every method with its handler reads below its pattern where a route below it matched too', async () => {
    const app = (mw: MiddlewareHandler) => new Hono().all('/files/*', mw, ok).get('/files/:name/meta', ok)
    expect(await checked(app, '/files/report.pdf/meta')).toBe('report.pdf/meta')
    expect(await checked(app, '/files/report.pdf')).toBe('files/report.pdf')
    // The handler answers first, so the later route never runs here, but it matched.
    const named = (mw: MiddlewareHandler) => new Hono().all('/files/*', mw, ok).get('/files/:name', ok)
    expect(await checked(named, '/files/report.pdf')).toBe('report.pdf/undefined')
    expect(await checked(named, '/files/report.pdf', 'POST')).toBe('files/report.pdf')
  })

  // SECURITY: a route of one method is route-level use, and Express's `app.get('/files/*splat', mw, h)` checks
  // `files/<name>`. Read as a mount point, the next segment the caller sent was the type, so a deny on `files` never
  // fired, where 6.0.0 enforced it.
  it('a wildcard route of one method checks the path below the base path of its app, as an Express route does', async () => {
    const files = (mw: MiddlewareHandler) => new Hono().get('/files/*', mw, ok)
    expect(await checked(files, '/files/report.pdf')).toBe('files/report.pdf')
    expect(await checked(files, '/files/2026/plan.txt')).toBe('files/2026')
    const sub = (mw: MiddlewareHandler) => new Hono().route('/api', new Hono().get('/files/*', mw, ok))
    expect(await checked(sub, '/api/files/report.pdf')).toBe('files/report.pdf')
  })

  // Hono's docs register middleware for one method as `app.post('/posts/*', basicAuth())`. It has the shape of the
  // wildcard route above, so it is read the same way, which is how 6.0.0 read it.
  it('middleware registered for one method checks the path below the base path of its app, as before', async () => {
    const engine = makeEngine()
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const app = new Hono()
      .post('/api/*', iamAccessMiddleware(engine, { getUserId: () => 'u' }) as never)
      .post('/api/admin/:id', ok)
    await app.request('/api/admin/1', { method: 'POST' })
    expect(can.mock.calls[0]?.[1]).toBe('create')
    expect(can.mock.calls[0]?.[2]).toMatchObject({ id: 'admin', type: 'api' })
    const on = (mw: MiddlewareHandler) => new Hono().on(['GET'], '/api/*', mw).get('/api/admin/:id', ok)
    expect(await checked(on, '/api/admin/1')).toBe('api/admin')
  })

  // SECURITY: read as `root`, the home page's type, a grant on one area's index page opened every other area's.
  it('the mount point itself is refused, not read as the root', async () => {
    expect(await checked((mw) => new Hono().use('/api/*', mw).get('/api', ok), '/api')).toBe(
      `${IAM_UNKNOWN_RESOURCE}/undefined`,
    )
  })

  it('a middleware the app wraps in its own function keeps the mount point', async () => {
    const app = (mw: MiddlewareHandler) => new Hono().use('/api/*', (c, next) => mw(c, next)).get('/api/admin/:id', ok)
    expect(await checked(app, '/api/admin/1')).toBe('admin/1')
  })

  it('mounted on every path, it checks the whole path, as before', async () => {
    expect(await checked((mw) => new Hono().use('*', mw).get('/api/admin/:id', ok), '/api/admin/1')).toBe('api/admin')
    expect(await checked((mw) => new Hono().use(mw).get('/api/admin/:id', ok), '/api/admin/1')).toBe('api/admin')
  })

  // INFO: an Express route checks the path below the mount point of its router; on the app, the whole path.
  it('on one route, it checks the path below the base path of its app, as an Express route does', async () => {
    expect(await checked((mw) => new Hono().get('/api/admin/:id', mw, ok), '/api/admin/1')).toBe('api/admin')
    const sub = (mw: MiddlewareHandler) => new Hono().get('/admin/:id', mw, ok)
    expect(await checked((mw) => new Hono().route('/api', sub(mw)), '/api/admin/1')).toBe('admin/1')
  })

  // SECURITY: a regular expression can match more than one segment, so where the mount point ends is unknown.
  it('refuses a mount point it cannot lay over the path', async () => {
    const app = (mw: MiddlewareHandler) => new Hono().use('/:tenant{[a-z]+}/*', mw).get('*', ok)
    expect(await checked(app, '/acme/posts/1')).toBe(`${IAM_UNKNOWN_RESOURCE}/undefined`)
  })

  it('still refuses an ambiguous path, in the mount point as well', async () => {
    const api = (mw: MiddlewareHandler) => new Hono().use('/api/*', mw).get('*', ok)
    expect(await checked(api, '/api/%252e%252e/admin/1')).toBe(`${IAM_UNKNOWN_RESOURCE}/undefined`)
    const orgs = (mw: MiddlewareHandler) => new Hono().use('/orgs/:orgId/*', mw).get('*', ok)
    expect(await checked(orgs, '/orgs/%252e%252e/posts/1')).toBe(`${IAM_UNKNOWN_RESOURCE}/undefined`)
  })

  /** An engine where `u` reads everything but the type `denied`. */
  function engineDenying(denied: string) {
    const adapter = new IamMemoryAdapter({
      assignments: { u: ['reader'] },
      policies: [
        {
          algorithm: 'deny-overrides',
          id: 'p',
          name: 'p',
          rules: [
            {
              actions: ['*'],
              conditions: { all: [] },
              effect: 'deny',
              id: `no-${denied}`,
              priority: 10,
              resources: [denied],
            },
          ],
        },
      ],
      roles: [{ id: 'reader', name: 'Reader', permissions: [{ action: 'read', resource: '*' }] }],
    })
    return new IamEngine({ adapter, cacheTTL: 0 })
  }

  it('a deny on a type applies under the mount point', async () => {
    const app = new Hono()
      .use('/api/*', iamAccessMiddleware(engineDenying('admin'), { getUserId: () => 'u' }) as never)
      .get('/api/:type/:id', ok)
    expect((await app.request('/api/admin/1')).status).toBe(403)
    expect((await app.request('/api/posts/1')).status).toBe(200)
  })

  it('a deny on a type applies to a wildcard route of one method, as in 6.0.0', async () => {
    const app = new Hono().get(
      '/files/*',
      iamAccessMiddleware(engineDenying('files'), { getUserId: () => 'u' }) as never,
      ok,
    )
    expect((await app.request('/files/report.pdf')).status).toBe(403)
    expect((await app.request('/files/2026/plan.txt')).status).toBe(403)
  })

  it('a deny on a type applies to a wildcard route for every method with its handler, as in 6.0.0', async () => {
    const app = new Hono().all(
      '/files/*',
      iamAccessMiddleware(engineDenying('files'), { getUserId: () => 'u' }) as never,
      ok,
    )
    expect((await app.request('/files/report.pdf')).status).toBe(403)
    expect((await app.request('/files/report.pdf', { method: 'POST' })).status).toBe(403)
  })

  // SECURITY: a context that carries Hono's `routeIndex` comes from a router, which may have mounted it. Without the
  // route that is running, the mount point is unknown, so the request is refused rather than read as a whole path.
  it('refuses a Hono request whose running route it cannot read', async () => {
    const engine = makeEngine()
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const { ctx } = makeContext({ method: 'GET', path: '/post/1' })
    const routed = { ...ctx, req: { ...ctx.req, routeIndex: 0 } }
    await iamAccessMiddleware(engine, { getUserId: () => 'u' })(
      routed,
      vi.fn(async () => undefined),
    )
    expect(can.mock.calls[0]?.[2]?.type).toBe(IAM_UNKNOWN_RESOURCE)
  })

  /**
   * The `type/id` checked for `path` where Hono hands over `routes` as a Hono 4 with no match-result getter does, as
   * `c.req.matchedRoutes`, with the middleware's own route first.
   */
  async function checkedAmong(path: string, routes: readonly object[], method = 'GET'): Promise<string> {
    const engine = makeEngine()
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const { ctx } = makeContext({ method, path })
    const handler = () => undefined
    // A route handed over twice stays one record, as it would from Hono.
    const records = new Map(routes.map((route) => [route, { handler, ...route }]))
    const req = { ...ctx.req, matchedRoutes: routes.map((route) => records.get(route)), routeIndex: 0 }
    await iamAccessMiddleware(engine, { getUserId: () => 'u' })(
      { ...ctx, req },
      vi.fn(async () => undefined),
    )
    const resource = can.mock.calls[0]?.[2]
    return `${resource?.type}/${resource?.id}`
  }

  // INFO: hono is not a peer dependency, so any release can be in use, and a Hono 4 before the base path was recorded
  // on each route hands over only `method` and `path`. Refused, every route of its own was 403 after the upgrade.
  it('reads the whole path of a route of its own where Hono records no base path, as 6.0.0 did', async () => {
    const files = [
      { method: 'GET', path: '/files/*' },
      { method: 'GET', path: '/files/*' },
    ]
    expect(await checkedAmong('/files/report.pdf', files)).toBe('files/report.pdf')
    const posts = [
      { method: 'POST', path: '/posts/*' },
      { method: 'POST', path: '/posts/:id' },
    ]
    expect(await checkedAmong('/posts/1', posts, 'POST')).toBe('posts/1')
    const admin = [
      { method: 'GET', path: '/api/admin/:id' },
      { method: 'GET', path: '/api/admin/:id' },
    ]
    expect(await checkedAmong('/api/admin/1', admin)).toBe('api/admin')
    const all = [
      { method: 'ALL', path: '/files/*' },
      { method: 'ALL', path: '/files/*' },
    ]
    expect(await checkedAmong('/files/report.pdf', all)).toBe('files/report.pdf')
  })

  it('takes the mount point from the pattern where Hono records no base path', async () => {
    const api = [
      { method: 'ALL', path: '/api/*' },
      { method: 'GET', path: '/api/admin/:id' },
    ]
    expect(await checkedAmong('/api/admin/1', api)).toBe('admin/1')
  })

  it('refuses a base path that is there but is not text', async () => {
    const refused = `${IAM_UNKNOWN_RESOURCE}/undefined`
    expect(await checkedAmong('/files/report.pdf', [{ basePath: 1, method: 'GET', path: '/files/*' }])).toBe(refused)
    const all = [
      { basePath: null, method: 'ALL', path: '/files/*' },
      { basePath: null, method: 'ALL', path: '/files/*' },
    ]
    expect(await checkedAmong('/files/report.pdf', all)).toBe(refused)
  })

  // SECURITY: what matched after the middleware decides how it reads the path, so one it cannot read is refused.
  it('refuses where a route that matched after it cannot be read', async () => {
    const routes = [{ basePath: '/', method: 'ALL', path: '/api/*' }, { method: 'GET' }]
    expect(await checkedAmong('/api/admin/1', routes)).toBe(`${IAM_UNKNOWN_RESOURCE}/undefined`)
  })

  // INFO: where its mount point is the base path of its app, as on a sub-app, the two readings are one, so no route
  // after it is read, and one it cannot read does not get the request refused.
  it('reads no route after it where its mount point is the base path of its app', async () => {
    const routes = [{ basePath: '/api', method: 'ALL', path: '/api/*' }, { method: 'GET' }]
    expect(await checkedAmong('/api/admin/1', routes)).toBe('admin/1')
  })

  // SECURITY: a route is not its own twin. No Hono installed here hands one over twice, but taken for its own twin,
  // `app.use('/api/*', mw)` alone would read `/api/admin/1` as `api`.
  it('a route that matched twice is not its own twin', async () => {
    const use = { basePath: '/', method: 'ALL', path: '/api/*' }
    expect(await checkedAmong('/api/admin/1', [use, use])).toBe('admin/1')
  })

  // INFO: what depends only on a route is worked out once per route, so a later check splits no pattern.
  it('works out what a route reads once, not on every check', async () => {
    const engine = makeEngine()
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const app = new Hono()
      .use('/api/*', iamAccessMiddleware(engine, { getUserId: () => 'u' }) as never, pass)
      .get('/api/admin/:id', ok)
    await app.request('/api/admin/1')
    const split = vi.spyOn(String.prototype, 'split')
    let receivers: string[] = []
    try {
      await app.request('/api/admin/2')
      receivers = split.mock.contexts.map(String)
    } finally {
      split.mockRestore()
    }
    expect(can.mock.calls.map((call) => `${call[2]?.type}/${call[2]?.id}`)).toEqual(['admin/1', 'admin/2'])
    expect(receivers).not.toContain('/api/*')
    expect(receivers).not.toContain('/api/admin/:id')
  })

  // INFO: no allocation per check. The path below the mount point is read from the whole path at a segment offset, not
  // copied out of it, and a segment a `:param` covered is checked with the rest of the path.
  it('reads the path below a mount point without copying it', async () => {
    const engine = makeEngine()
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const mw = iamAccessMiddleware(engine, { getUserId: () => 'u' })
    const copies: number[] = []
    const measured: MiddlewareHandler = async (c, next) => {
      const slice = vi.spyOn(String.prototype, 'slice')
      let receivers: unknown[] = []
      try {
        await mw(c as never, async () => undefined)
        receivers = [...slice.mock.contexts]
      } finally {
        slice.mockRestore()
      }
      copies.push(receivers.filter((self) => String(self) === c.req.path).length)
      await next()
    }
    const app = new Hono().use('/api/*', measured).use('/orgs/:orgId/*', measured).get('*', ok)
    await app.request('/api/admin/1')
    await app.request('/orgs/v1.2/posts/1')
    expect(can.mock.calls.map((call) => `${call[2]?.type}/${call[2]?.id}`)).toEqual(['admin/1', 'posts/1'])
    expect(copies).toEqual([0, 0])
  })

  // INFO: `hono/tiny` matches with the PatternRouter and `hono/quick` with the LinearRouter. Each hands over what
  // matched in the shape the default router does, so each shape reads the same.
  it.each<[string, typeof Hono]>([
    ['hono/tiny', TinyHono],
    ['hono/quick', QuickHono],
  ])('reads each shape the same with %s', async (_preset, Preset) => {
    expect(await checked((mw) => new Preset().use('/api/*', mw).get('/api/admin/:id', ok), '/api/admin/1')).toBe(
      'admin/1',
    )
    const together = (mw: MiddlewareHandler) => new Preset().use('/api/*', mw, pass).get('/api/admin/:id', ok)
    expect(await checked(together, '/api/admin/1')).toBe('admin/1')
    const orgs = (mw: MiddlewareHandler) => new Preset().use('/orgs/:orgId/*', mw).get('/orgs/:orgId/posts/:id', ok)
    expect(await checked(orgs, '/orgs/acme/posts/1')).toBe('posts/1')
    expect(await checked((mw) => new Preset().all('/files/*', mw, ok), '/files/report.pdf')).toBe('files/report.pdf')
    expect(await checked((mw) => new Preset().get('/files/*', mw, ok), '/files/report.pdf')).toBe('files/report.pdf')
    const sub = (mw: MiddlewareHandler) => new Preset().route('/api', new Preset().all('/files/*', mw, ok))
    expect(await checked(sub, '/api/files/report.pdf')).toBe('files/report.pdf')
    expect(await checked((mw) => new Preset().use('/api/*', mw).all('/api/*', ok), '/api/admin/1')).toBe('api/admin')
    const routed = (mw: MiddlewareHandler) => new Preset().route('/api', new Preset().use('*', mw)).all('/api/*', ok)
    expect(await checked(routed, '/api/admin/1')).toBe('admin/1')
  })

  // INFO: as the Hono page says. A unit test that builds a Context this way goes through `app.request()` instead.
  it("refuses a Context built with Hono's own class outside app.request(), which has routeIndex but no route", async () => {
    const engine = makeEngine()
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const c = new Context(new Request('http://x/posts/1'))
    expect(c.req.routeIndex).toBe(0)
    await iamAccessMiddleware(engine, { getUserId: () => 'u' })(
      c as never,
      vi.fn(async () => undefined),
    )
    expect(can.mock.calls[0]?.[2]?.type).toBe(IAM_UNKNOWN_RESOURCE)
  })
})

describe('iamGuard (hono)', () => {
  let engine: IamEngine<Action, ResourceType, RoleId, Scope>

  beforeEach(() => {
    engine = makeEngine()
  })

  it('401 when no user', async () => {
    const mw = iamGuard(engine, 'delete', 'post')
    const { ctx, json } = makeContext({ method: 'DELETE', path: '/post/1' })
    await mw(
      ctx,
      vi.fn(async () => undefined),
    )
    expect(json[0]?.status).toBe(401)
  })

  it('next() when allowed', async () => {
    const mw = iamGuard(engine, 'delete', 'post', { getUserId: () => 'user-editor' })
    const { ctx } = makeContext({ method: 'DELETE', path: '/post/1', params: { id: '1' } })
    const next = vi.fn(async () => undefined)
    await mw(ctx, next)
    expect(next).toHaveBeenCalledOnce()
  })

  it('403 when denied', async () => {
    const mw = iamGuard(engine, 'delete', 'post', { getUserId: () => 'user-viewer' })
    const { ctx, json } = makeContext({ method: 'DELETE', path: '/post/1', params: { id: '1' } })
    await mw(
      ctx,
      vi.fn(async () => undefined),
    )
    expect(json[0]?.status).toBe(403)
  })

  it('passes resource id from param("id")', async () => {
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const mw = iamGuard(engine, 'delete', 'post', { getUserId: () => 'u' })
    const { ctx } = makeContext({ method: 'DELETE', path: '/post/42', params: { id: '42' } })
    await mw(
      ctx,
      vi.fn(async () => undefined),
    )
    expect(can.mock.calls[0]?.[2]?.id).toBe('42')
    can.mockRestore()
  })

  it('onError invoked on throw', async () => {
    vi.spyOn(engine, 'can').mockRejectedValue(new Error('boom'))
    const onError = vi.fn((_e, c) => c.json({ err: true }, 599))
    const mw = iamGuard(engine, 'delete', 'post', { getUserId: () => 'u', onError })
    const { ctx, json } = makeContext({ method: 'DELETE', path: '/post/1' })
    await mw(
      ctx,
      vi.fn(async () => undefined),
    )
    expect(json[0]?.status).toBe(599)
  })
})

describe('iamBindAdminRouter (hono)', () => {
  it('refuses construction without an authorize callback', () => {
    const engine = makeEngine()
    const fakeRouter = { get: vi.fn(), put: vi.fn(), post: vi.fn(), delete: vi.fn() }
    try {
      iamBindAdminRouter(fakeRouter, engine, undefined as never)
      throw new Error('expected IAM_SERVER_ADMIN_AUTHORIZE_REQUIRED')
    } catch (err) {
      if (!hasIamErrorCode(err, 'IAM_SERVER_ADMIN_AUTHORIZE_REQUIRED')) throw err
      expect(err.meta.framework).toBe('hono')
    }
  })

  it('gates handlers behind authorize and dispatches when allowed', async () => {
    const engine = makeEngine()
    type Handler = (c: unknown) => Promise<Response> | Response
    const handlers: Record<string, Handler> = {}
    const router = {
      get: vi.fn((path: string, h: Handler) => {
        handlers[`GET ${path}`] = h
      }),
      put: vi.fn((path: string, h: Handler) => {
        handlers[`PUT ${path}`] = h
      }),
      post: vi.fn((path: string, h: Handler) => {
        handlers[`POST ${path}`] = h
      }),
      delete: vi.fn((path: string, h: Handler) => {
        handlers[`DELETE ${path}`] = h
      }),
    }
    iamBindAdminRouter(router, engine, { authorize: () => true })

    const ctxAllow = {
      req: { method: 'GET', param: () => undefined, json: async () => [] },
      json: (data: unknown, status?: number) => ({ data, status: status ?? 200 }) as unknown as Response,
    }
    const res = (await handlers['GET /policies']!(ctxAllow)) as unknown as { status: number }
    expect(res.status).toBe(200)
  })

  it('returns 401 when authorize rejects', async () => {
    const engine = makeEngine()
    type Handler = (c: unknown) => Promise<Response> | Response
    const handlers: Record<string, Handler> = {}
    const router = {
      get: vi.fn((path: string, h: Handler) => {
        handlers[`GET ${path}`] = h
      }),
      put: vi.fn(),
      post: vi.fn(),
      delete: vi.fn(),
    }
    iamBindAdminRouter(router, engine, { authorize: () => false })
    const ctxDeny = {
      req: { method: 'GET', param: () => undefined, json: async () => ({}) },
      json: (data: unknown, status?: number) => ({ data, status: status ?? 200 }) as unknown as Response,
    }
    const res = (await handlers['GET /policies']!(ctxDeny)) as unknown as { status: number; data: unknown }
    expect(res.status).toBe(401)
    expect((res.data as { error: string }).error).toBe('Unauthorized')
  })

  it('csrfCheck rejecting blocks mutation with 403, authorize never called', async () => {
    const engine = makeEngine()
    let authorizeCalled = false
    type Handler = (c: unknown) => Promise<Response> | Response
    const handlers: Record<string, Handler> = {}
    const router = {
      get: vi.fn(),
      put: vi.fn((path: string, h: Handler) => {
        handlers[`PUT ${path}`] = h
      }),
      post: vi.fn(),
      delete: vi.fn(),
    }
    iamBindAdminRouter(router, engine, {
      authorize: () => {
        authorizeCalled = true
        return true
      },
      csrfCheck: (c) =>
        (c as { req: { header: (n: string) => string | undefined } }).req.header('sec-fetch-site') !== 'cross-site',
    })
    const ctx = {
      req: {
        param: () => undefined,
        json: async () => ({ id: 'p1', name: 'P', algorithm: 'deny-overrides', rules: [] }),
        header: (n: string) => (n === 'sec-fetch-site' ? 'cross-site' : undefined),
      },
      json: (data: unknown, status?: number) => ({ data, status: status ?? 200 }) as unknown as Response,
    }
    const res = (await handlers['PUT /policies']!(ctx)) as unknown as { status: number; data: unknown }
    expect(res.status).toBe(403)
    expect(authorizeCalled).toBe(false)
  })

  // SECURITY: pins the default gate itself; the case above only shows a supplied `csrfCheck` is honoured.
  it('the default csrfCheck blocks a cross-site mutation with no csrfCheck supplied', async () => {
    const engine = makeEngine()
    let authorizeCalled = false
    type Handler = (c: unknown) => Promise<Response> | Response
    const handlers: Record<string, Handler> = {}
    const router = {
      get: vi.fn(),
      put: vi.fn((path: string, h: Handler) => {
        handlers[`PUT ${path}`] = h
      }),
      post: vi.fn(),
      delete: vi.fn(),
    }
    iamBindAdminRouter(router, engine, {
      authorize: () => {
        authorizeCalled = true
        return true
      },
    })
    const ctx = {
      req: {
        param: () => undefined,
        json: async () => ({ id: 'p1', name: 'P', algorithm: 'deny-overrides', rules: [] }),
        header: (n: string) => (n === 'sec-fetch-site' ? 'cross-site' : undefined),
      },
      json: (data: unknown, status?: number) => ({ data, status: status ?? 200 }) as unknown as Response,
    }
    const res = (await handlers['PUT /policies']!(ctx)) as unknown as { status: number }
    expect(res.status).toBe(403)
    expect(authorizeCalled).toBe(false)
  })

  it('a same-origin mutation still gets through the default check', async () => {
    // Positive control - a default that refused everything would pass above.
    const engine = makeEngine()
    type Handler = (c: unknown) => Promise<Response> | Response
    const handlers: Record<string, Handler> = {}
    const router = {
      get: vi.fn(),
      put: vi.fn((path: string, h: Handler) => {
        handlers[`PUT ${path}`] = h
      }),
      post: vi.fn(),
      delete: vi.fn(),
    }
    iamBindAdminRouter(router, engine, { authorize: () => true })
    const ctx = {
      req: {
        param: () => undefined,
        json: async () => ({ id: 'p1', name: 'P', algorithm: 'deny-overrides', rules: [] }),
        header: (n: string) => ({ 'content-type': 'application/json', 'sec-fetch-site': 'same-origin' })[n],
        method: 'PUT',
      },
      json: (data: unknown, status?: number) => ({ data, status: status ?? 200 }) as unknown as Response,
    }
    const res = (await handlers['PUT /policies']!(ctx)) as unknown as { status: number }
    expect(res.status).toBe(200)
  })

  describe('onAdminMutation', () => {
    const flushMicrotasks = () => new Promise((r) => setTimeout(r, 0))

    type Handler = (c: unknown) => Promise<Response> | Response

    const makeRouterRec = () => {
      const handlers: Record<string, Handler> = {}
      const record = (key: string) => (path: string, h: Handler) => {
        handlers[`${key} ${path}`] = h
      }
      return {
        handlers,
        router: {
          get: vi.fn(record('GET')),
          put: vi.fn(record('PUT')),
          post: vi.fn(record('POST')),
          delete: vi.fn(record('DELETE')),
        },
      }
    }

    const makeMutCtx = (opts: { method: string; path: string; body?: unknown; paramId?: string }) => ({
      req: {
        method: opts.method,
        path: opts.path,
        param: (name: string) => (name === 'id' ? opts.paramId : undefined),
        header: (name: string) => (name === 'content-type' ? 'application/json' : undefined),
        json: async () => opts.body ?? {},
      },
      json: (data: unknown, status?: number) => ({ data, status: status ?? 200 }) as unknown as Response,
    })

    it('fires on PUT /policies with action:replace, target:policy, success:true', async () => {
      const engine = makeEngine()
      const { router, handlers } = makeRouterRec()
      const events: unknown[] = []
      iamBindAdminRouter(router, engine, {
        authorize: (() => ({ id: 'admin-1' })) as never,
        onAdminMutation: (e) => {
          events.push(e)
        },
      })
      await handlers['PUT /policies']!(
        makeMutCtx({
          method: 'PUT',
          path: '/policies',
          body: { id: 'p1', name: 'P', algorithm: 'deny-overrides', rules: [] },
        }),
      )
      await flushMicrotasks()
      expect(events).toHaveLength(1)
      const ev = events[0] as {
        action: string
        target: string
        success: boolean
        method: string
        path: string
        actor: unknown
      }
      expect(ev.action).toBe('replace')
      expect(ev.target).toBe('policy')
      expect(ev.success).toBe(true)
      expect(ev.method).toBe('PUT')
      expect(ev.path).toBe('/policies')
      expect(ev.actor).toEqual({ id: 'admin-1' })
    })

    it('fires with success:false and error message when handler throws', async () => {
      const engine = makeEngine()
      const { router, handlers } = makeRouterRec()
      const events: unknown[] = []
      iamBindAdminRouter(router, engine, {
        authorize: () => true,
        onAdminMutation: (e) => {
          events.push(e)
        },
      })
      const original = engine.admin.savePolicy
      engine.admin.savePolicy = async () => {
        throw new Error('save-failed')
      }
      await handlers['PUT /policies']!(makeMutCtx({ method: 'PUT', path: '/policies', body: {} }))
      await flushMicrotasks()
      engine.admin.savePolicy = original
      expect(events).toHaveLength(1)
      const ev = events[0] as { success: boolean; error?: string }
      expect(ev.success).toBe(false)
      // Default `event.error` is the class name, not `err.message`.
      expect(ev.error).toBe('Error')
    })

    it('does NOT fire on GET (read) requests', async () => {
      const engine = makeEngine()
      const { router, handlers } = makeRouterRec()
      const events: unknown[] = []
      iamBindAdminRouter(router, engine, {
        authorize: () => true,
        onAdminMutation: (e) => {
          events.push(e)
        },
      })
      await handlers['GET /policies']!(makeMutCtx({ method: 'GET', path: '/policies' }))
      await handlers['GET /roles']!(makeMutCtx({ method: 'GET', path: '/roles' }))
      await flushMicrotasks()
      expect(events).toHaveLength(0)
    })

    it('hook is fire-and-forget - a throwing hook does not affect the response', async () => {
      const engine = makeEngine()
      const { router, handlers } = makeRouterRec()
      const errSpy = vi.spyOn(console, 'error').mockImplementation(() => undefined)
      iamBindAdminRouter(router, engine, {
        authorize: () => true,
        onAdminMutation: () => {
          throw new Error('hook-explode')
        },
      })
      const res = (await handlers['PUT /policies']!(
        makeMutCtx({
          method: 'PUT',
          path: '/policies',
          body: { id: 'p2', name: 'P', algorithm: 'deny-overrides', rules: [] },
        }),
      )) as unknown as { status: number; data: { ok?: boolean } }
      expect(res.status).toBe(200)
      expect(res.data.ok).toBe(true)
      expect(errSpy).toHaveBeenCalled()
      errSpy.mockRestore()
    })

    it('redactPath rewrites event.path before the hook is called', async () => {
      const engine = makeEngine()
      const { router, handlers } = makeRouterRec()
      const events: Array<{ path: string }> = []
      iamBindAdminRouter(router, engine, {
        authorize: () => true,
        onAdminMutation: (e) => {
          events.push(e)
        },
        redactPath: (p) => p.replace(/\/[^/]+$/, '/:id'),
      })
      await handlers['DELETE /subjects/:id/roles/:roleId']!(
        makeMutCtx({
          method: 'DELETE',
          path: '/subjects/user-secret-42/roles/role-tenant-acme',
          paramId: 'user-secret-42',
        }),
      )
      await flushMicrotasks()
      expect(events).toHaveLength(1)
      expect(events[0]!.path).toBe('/subjects/user-secret-42/roles/:id')
      expect(events[0]!.path).not.toMatch(/role-tenant-acme/)
    })

    it('onAuditHookError receives thrown error and event', async () => {
      const engine = makeEngine()
      const { router, handlers } = makeRouterRec()
      const errSpy = vi.spyOn(console, 'error').mockImplementation(() => undefined)
      const captured: Array<{ err: unknown; event: { action: string; target: string } }> = []
      const boom = new Error('hook-boom')
      iamBindAdminRouter(router, engine, {
        authorize: () => true,
        onAdminMutation: () => {
          throw boom
        },
        onAuditHookError: (err, event) => {
          captured.push({ err, event })
        },
      })
      await handlers['PUT /policies']!(
        makeMutCtx({
          method: 'PUT',
          path: '/policies',
          body: { id: 'p3', name: 'P', algorithm: 'deny-overrides', rules: [] },
        }),
      )
      await flushMicrotasks()
      expect(captured).toHaveLength(1)
      expect(captured[0]!.err).toBe(boom)
      expect(captured[0]!.event.action).toBe('replace')
      expect(captured[0]!.event.target).toBe('policy')
      expect(errSpy).not.toHaveBeenCalled()
      errSpy.mockRestore()
    })

    it('event.error defaults to the error class name, not err.message', async () => {
      const engine = makeEngine()
      const { router, handlers } = makeRouterRec()
      const events: Array<{ success: boolean; error?: string }> = []
      iamBindAdminRouter(router, engine, {
        authorize: () => true,
        onAdminMutation: (e) => {
          events.push(e)
        },
      })
      class PolicyValidationError extends Error {
        constructor() {
          super('SELECT * FROM pg_users WHERE password = ...')
        }
      }
      const original = engine.admin.savePolicy
      engine.admin.savePolicy = async () => {
        throw new PolicyValidationError()
      }
      await handlers['PUT /policies']!(makeMutCtx({ method: 'PUT', path: '/policies', body: {} }))
      await flushMicrotasks()
      engine.admin.savePolicy = original
      expect(events).toHaveLength(1)
      expect(events[0]!.success).toBe(false)
      expect(events[0]!.error).toBe('PolicyValidationError')
      expect(events[0]!.error).not.toMatch(/password/)
    })

    it('includeErrorMessage:true restores err.message', async () => {
      const engine = makeEngine()
      const { router, handlers } = makeRouterRec()
      const events: Array<{ error?: string }> = []
      iamBindAdminRouter(router, engine, {
        authorize: () => true,
        includeErrorMessage: true,
        onAdminMutation: (e) => {
          events.push(e)
        },
      })
      const original = engine.admin.savePolicy
      engine.admin.savePolicy = async () => {
        throw new Error('full-detailed-message')
      }
      await handlers['PUT /policies']!(makeMutCtx({ method: 'PUT', path: '/policies', body: {} }))
      await flushMicrotasks()
      engine.admin.savePolicy = original
      expect(events[0]!.error).toBe('full-detailed-message')
    })
  })
})

/** Runs `run` and reports the rejections nobody handled meanwhile: Node stops the process on one. */
async function unhandledDuring(run: () => Promise<unknown>): Promise<unknown[]> {
  const unhandled: unknown[] = []
  const record = (reason: unknown) => {
    unhandled.push(reason)
  }
  process.on('unhandledRejection', record)
  try {
    await run()
    // Node reports an unhandled rejection once the microtasks have run; a timer comes after that.
    await new Promise((resolve) => setTimeout(resolve, 5))
  } finally {
    process.off('unhandledRejection', record)
  }
  return unhandled
}

/** An extractor that is async in plain JavaScript, or through a cast, and answers `value`. */
const resolving = (value: unknown) => async () => {
  await Promise.resolve()
  return value
}

/** An extractor that is async and fails, as a lookup against a store that is down does. */
const rejecting = async () => {
  await Promise.resolve()
  throw new Error('lookup failed')
}

type HonoGate = ReturnType<typeof iamAccessMiddleware>

/**
 * The extractors each gate takes, the value an async one answers, and where that value lands among `engine.can`'s
 * arguments: `(subject, action, resource, environment, scope)`.
 */
const ASYNC_EXTRACTORS: [
  string,
  (opts: Record<string, unknown>) => HonoGate,
  string,
  unknown,
  (args: unknown[]) => unknown,
][] = [
  [
    'iamAccessMiddleware getAction',
    ({ engine, ...o }) => iamAccessMiddleware(engine as never, o),
    'getAction',
    'read',
    (a) => a[1],
  ],
  [
    'iamAccessMiddleware getResource',
    ({ engine, ...o }) => iamAccessMiddleware(engine as never, o),
    'getResource',
    { attributes: {}, id: '1', type: 'post' },
    (a) => a[2],
  ],
  [
    'iamAccessMiddleware getEnvironment',
    ({ engine, ...o }) => iamAccessMiddleware(engine as never, o),
    'getEnvironment',
    { ip: '10.0.0.1' },
    (a) => a[3],
  ],
  [
    'iamAccessMiddleware getScope',
    ({ engine, ...o }) => iamAccessMiddleware(engine as never, o),
    'getScope',
    'org-1',
    (a) => a[4],
  ],
  [
    'iamGuard getScope',
    ({ engine, ...o }) => iamGuard(engine as never, 'read', 'post', o),
    'getScope',
    'org-1',
    (a) => a[4],
  ],
  [
    'iamGuard getResourceId',
    ({ engine, ...o }) => iamGuard(engine as never, 'read', 'post', o),
    'getResourceId',
    '7',
    (a) => (a[2] as { id?: string }).id,
  ],
  [
    'iamGuard getEnvironment',
    ({ engine, ...o }) => iamGuard(engine as never, 'read', 'post', o),
    'getEnvironment',
    { ip: '10.0.0.1' },
    (a) => a[3],
  ],
]

/** A request `user-viewer` may make: viewers read posts. */
const viewerRead = () =>
  makeContext({ method: 'GET', params: { id: '1' }, path: '/post/1', state: { userId: 'user-viewer' } })

// SECURITY: the gates read these extractors without awaiting them. An async one, from plain JavaScript or a cast, handed
// the engine a promise for an action, resource, environment or scope, and a promise that rejected went unhandled, which
// stops the process. Only `getUserId` was awaited.
describe('a Hono extractor that is async in plain JavaScript is awaited', () => {
  it.each(ASYNC_EXTRACTORS)('%s that resolves hands the engine its value', async (_name, gate, key, value, arg) => {
    const engine = makeEngine()
    const can = vi.spyOn(engine, 'can')
    const { ctx } = viewerRead()
    await gate({ engine, [key]: resolving(value) })(
      ctx as never,
      vi.fn(async () => undefined),
    )
    expect(can).toHaveBeenCalledOnce()
    expect(arg(can.mock.calls[0] ?? [])).toEqual(value)
  })

  it.each(ASYNC_EXTRACTORS)('%s that rejects reaches onError', async (_name, gate, key) => {
    const onError = vi.fn((_err: Error, c: { json(d: unknown, s: number): Response }) => c.json({ error: 'down' }, 503))
    const next = vi.fn(async () => undefined)
    const { ctx, json } = viewerRead()
    const run = () => gate({ engine: makeEngine(), [key]: rejecting, onError })(ctx as never, next)
    expect(await unhandledDuring(run)).toEqual([])
    expect(onError).toHaveBeenCalledOnce()
    expect(onError.mock.calls[0]?.[0]?.message).toBe('lookup failed')
    expect(next).not.toHaveBeenCalled()
    expect(json[0]?.status).toBe(503)
  })

  it('an extractor that throws after an async one answered leaves no rejection unhandled', async () => {
    const onError = vi.fn((_err: Error, c: { json(d: unknown, s: number): Response }) => c.json({ error: 'down' }, 503))
    const gate = iamAccessMiddleware(makeEngine(), {
      getAction: rejecting as never,
      getResource: () => {
        throw new Error('no resource')
      },
      onError: onError as never,
    })
    const { ctx } = viewerRead()
    expect(
      await unhandledDuring(() =>
        gate(
          ctx as never,
          vi.fn(async () => undefined),
        ),
      ),
    ).toEqual([])
    expect(onError.mock.calls[0]?.[0]?.message).toBe('no resource')
  })

  // SECURITY: the scope was left out of the answers marked as handled when a check of an earlier one threw, so a
  // getScope that rejected went unhandled, which stops the process.
  it('a getScope that rejects while an earlier answer cannot be read leaves no rejection unhandled', async () => {
    const onError = vi.fn((_err: Error, c: { json(d: unknown, s: number): Response }) => c.json({ error: 'down' }, 503))
    const unreadable = {
      get then() {
        throw new Error('no then')
      },
    }
    const gate = iamAccessMiddleware(makeEngine(), {
      getAction: (() => unreadable) as never,
      getScope: rejecting as never,
      onError: onError as never,
    })
    const { ctx } = viewerRead()
    expect(
      await unhandledDuring(() =>
        gate(
          ctx as never,
          vi.fn(async () => undefined),
        ),
      ),
    ).toEqual([])
    expect(onError.mock.calls[0]?.[0]?.message).toBe('no then')
  })

  it('control: a synchronous extractor still lets an allowed request through', async () => {
    const engine = makeEngine()
    const can = vi.spyOn(engine, 'can')
    const next = vi.fn(async () => undefined)
    const { ctx } = viewerRead()
    await iamAccessMiddleware(engine, { getScope: () => 'org-1' })(ctx as never, next)
    expect(can.mock.calls[0]?.[4]).toBe('org-1')
    expect(next).toHaveBeenCalledOnce()
  })
})

// SECURITY: Hono's methodOverride in query mode replays a HEAD as the method `_method` names, with the query taken off
// and the headers kept. A no-cors HEAD from a page carries no Origin, and with no Sec-Fetch-Site, over plain HTTP or in
// an older browser, the default CSRF check took the DELETE for a caller that is no browser, so the page revoked a role.
describe('a HEAD a method override replays as DELETE', () => {
  function mounted() {
    const adapter = new IamMemoryAdapter({
      assignments: { u1: ['editor'] },
      roles: [{ id: 'editor', name: 'Editor', permissions: [{ action: 'read', resource: 'post' }] }],
    })
    const app = new Hono()
    app.use('*', methodOverride({ app, query: '_method' }))
    const admin = new Hono()
    iamBindAdminRouter(admin, new IamEngine({ adapter, cacheTTL: 0 }), { authorize: () => ({ id: 'admin' }) })
    app.route('/admin', admin)
    return { adapter, app }
  }

  it('revokes nothing when the page sends it with its cookies', async () => {
    const { adapter, app } = mounted()
    const res = await app.request('https://app.example.com/admin/subjects/u1/roles/editor?_method=DELETE', {
      headers: { cookie: 'session=admin' },
      method: 'HEAD',
    })
    expect(res.status).toBe(403)
    expect(await adapter.getSubjectRoles('u1')).toEqual(['editor'])
  })

  it('control: a DELETE that says it is JSON, as a client that is no browser sends, revokes', async () => {
    const { adapter, app } = mounted()
    const res = await app.request('https://app.example.com/admin/subjects/u1/roles/editor', {
      headers: { 'content-type': 'application/json' },
      method: 'DELETE',
    })
    expect(res.status).toBe(200)
    expect(await adapter.getSubjectRoles('u1')).toEqual([])
  })
})
