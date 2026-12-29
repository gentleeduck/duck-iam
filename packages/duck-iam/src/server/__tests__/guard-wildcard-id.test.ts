import { IncomingMessage, ServerResponse } from 'node:http'
import { PassThrough } from 'node:stream'
import { Hono } from 'hono'
import { Hono as TinyHono } from 'hono/tiny'
import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../adapters/memory'
import { IamEngine } from '../../core/engine'
import { iamPatternMayMatchSlash } from '../../shared/resource-id'
import { iamGuard as expressGuard, type Req } from '../express'
import { iamGuard as honoGuard } from '../hono'
import { withIamAccess } from '../next'

// SECURITY: a route that matches a whole path, such as `/files/*`, names the file in its wildcard. The Express and Hono
// guards read only `params.id`, so on Express 4's `/files/*`, Express 5's `/files/*rest` and Hono's `/files/*` the check
// ran with no id, and a deny on `secret.txt` never fired. A wildcard the guard cannot read now refuses the request,
// rather than letting it be checked with no id.

/** An engine that lets `u` read every file but `denied`. */
function secretEngine(denied = 'secret.txt') {
  const adapter = new IamMemoryAdapter({
    assignments: { u: ['reader'] },
    policies: [
      {
        algorithm: 'deny-overrides',
        id: 'files',
        name: 'files',
        rules: [
          {
            actions: ['read'],
            conditions: { all: [{ field: 'resource.id', operator: 'eq', value: denied }] },
            effect: 'deny',
            id: 'no-secret',
            priority: 10,
            resources: ['file'],
          },
          {
            actions: ['read'],
            conditions: { all: [{ field: 'action', operator: 'eq', value: 'read' }] },
            effect: 'allow',
            id: 'read',
            priority: 1,
            resources: ['file'],
          },
        ],
      },
    ],
    roles: [{ id: 'reader', name: 'Reader', permissions: [{ action: 'read', resource: 'file' }] }],
  })
  return new IamEngine({ adapter, cacheTTL: 0 })
}

/**
 * The status the Express guard answers, and the ids it checked, for a request Express hands over as `req`. A route
 * given is the one running the guard, as Express's own route holds it in its stack.
 */
async function viaExpress(req: Partial<Req>, denied?: string): Promise<{ status: number; ids: unknown[] }> {
  const engine = secretEngine(denied)
  const can = vi.spyOn(engine, 'can')
  const res = {
    headersSent: false,
    json() {
      this.headersSent = true
    },
    status(code: number) {
      this.statusCode = code
      return this
    },
    statusCode: 200,
  }
  let passed = false
  const guard = expressGuard(engine, 'read', 'file', { getUserId: () => 'u' })
  const route = req.route === undefined ? {} : { route: { ...(req.route as object), stack: [{ handle: guard }] } }
  await guard({ method: 'GET', ...req, ...route } as Req, res, () => {
    passed = true
  })
  return { ids: can.mock.calls.map((c) => c[2]?.id), status: passed ? 200 : res.statusCode }
}

describe('the Express guard reads the id a wildcard route matched', () => {
  it.each([
    ['Express 4 `/files/*`', { 0: 'secret.txt' }, '/files/*'],
    ['Express 4 `*` mid-path', { 0: 'secret.txt' }, '/files/*/raw'],
    ['Express 4 `/orgs/:org/files/*`', { 0: 'secret.txt', org: 'acme' }, '/orgs/:org/files/*'],
    ['Express 4 catch-all `*`', { 0: '/secret.txt' }, '*'],
    ['Express 5 `/files/*rest`', { rest: ['secret.txt'] }, '/files/*rest'],
    ['Express 5 `/files{/*rest}`', { rest: ['secret.txt'] }, '/files{/*rest}'],
    ['Express 5 `/files/*id`', { id: ['secret.txt'] }, '/files/*id'],
  ])('%s meets a deny on the file', async (_label, params, path) => {
    expect(await viaExpress({ params: params as never, route: { path } })).toEqual({ ids: ['secret.txt'], status: 403 })
  })

  it('control: another file under the same route is allowed, checked as itself', async () => {
    expect(await viaExpress({ params: { 0: 'docs/plan.txt' }, route: { path: '/files/*' } })).toEqual({
      ids: ['docs/plan.txt'],
      status: 200,
    })
  })

  it('names no file for the bare directory', async () => {
    expect(await viaExpress({ params: { 0: '' }, route: { path: '/files/*' } })).toEqual({
      ids: [undefined],
      status: 200,
    })
    expect(await viaExpress({ params: {}, route: { path: '/files{/*rest}' } })).toEqual({
      ids: [undefined],
      status: 200,
    })
  })

  it.each([
    ['two Express 4 wildcards', { 0: 'a', 1: 'secret.txt' }, '/files/*/v/*'],
    ['two Express 5 wildcards', { a: ['x'], b: ['secret.txt'] }, '/files/*a/v/*b'],
    ['an Express 4 named wildcard the guard cannot tell from a regex', { rest: 'secret.txt' }, '/files/:rest(*)'],
    ['an Express 4 wildcard beside an unnamed group', { 0: 'v1', 1: 'secret.txt' }, '/(v\\d+)/files/*'],
  ])('refuses %s, and never checks it with no id', async (_label, params, path) => {
    expect(await viaExpress({ params: params as never, route: { path } })).toEqual({ ids: [], status: 500 })
  })

  it('refuses a wildcard that names the file in more than one way', async () => {
    expect(await viaExpress({ params: { 0: 'a/../secret.txt' }, route: { path: '/files/*' } })).toEqual({
      ids: [],
      status: 500,
    })
  })

  it.each([
    ['a route that names `:id`', { id: 'secret.txt', rest: 'x' }, '/files/:id/:rest'],
    ['a route with no wildcard', {}, '/files'],
    ['a RegExp route that names its group `id`', { id: 'secret.txt' }, /^\/files\/(?<id>.*)$/],
    ['an Express 4 parameter whose pattern stays in one segment', { name: '12' }, '/files/:name(\\d+)'],
    ['an Express 4 unnamed group that stays in one segment', { 0: 'v1' }, '/(v\\d+)/posts'],
  ])('control: %s reads as before', async (_label, params, path) => {
    const { ids } = await viaExpress({ params: params as never, route: { path } })
    expect(ids).toEqual([(params as { id?: string }).id])
  })

  it('refuses a request with no route and no path to read, and never checks it with no id', async () => {
    expect(await viaExpress({ params: {} })).toEqual({ ids: [], status: 500 })
  })

  // SECURITY: a route given as a list or a RegExp, or a parameter whose pattern spans segments, was read as a route
  // with no wildcard, so it was checked with no id and a deny on `secret.txt` never fired.
  it.each([
    ['a list of routes with one wildcard name', { rest: ['secret.txt'] }, ['/files/*rest', '/docs/*rest']],
    ['an Express 4 parameter whose pattern spans segments', { path: 'secret.txt' }, '/files/:path(.+)'],
  ])('%s meets a deny on the file', async (_label, params, path) => {
    expect(await viaExpress({ params: params as never, route: { path } })).toEqual({ ids: ['secret.txt'], status: 403 })
  })

  it('a wildcard mounted with `app.use`, which Express 5 hands over as a list, meets a deny on the file', async () => {
    expect(await viaExpress({ params: { rest: ['secret.txt'] } as never })).toEqual({
      ids: ['secret.txt'],
      status: 403,
    })
  })

  it.each([
    ['a list of routes whose wildcards differ', { rest: ['secret.txt'] }, ['/files/*rest', '/docs/*other']],
    ['a list of routes only one of which has a wildcard', { rest: ['secret.txt'] }, ['/files/*rest', '/docs']],
    [
      'an Express 4 list of routes, which numbers its wildcards across them',
      { 0: 'secret.txt', 1: undefined },
      ['/files/*', '/docs/*'],
    ],
    ['a RegExp route', { 0: 'secret.txt' }, /^\/files\/(.*)$/],
    ['an Express 4 wildcard with text before it', { 0: 'secret.txt' }, '/files/report-*'],
    ['an Express 4 wildcard with text after it', { 0: 'secret' }, '/files/*.txt'],
    ['an Express 5 wildcard with text before it', { rest: ['secret.txt'] }, '/files/report-*rest'],
    ['an Express 4 parameter with a wildcard after it', { path: 'secret.txt' }, '/files/:path*'],
    ['an Express 4 unnamed group that spans segments', { 0: 'secret.txt' }, '/files/(.+)'],
    ['two Express 4 parameters whose patterns span segments', { a: 'x', b: 'secret.txt' }, '/files/:a(.+)/v/:b(.+)'],
    ['a matched route whose path is not text', { rest: ['secret.txt'] }, 42],
  ])('refuses %s, and never checks it with no id', async (_label, params, path) => {
    expect(await viaExpress({ params: params as never, route: { path } as never })).toEqual({ ids: [], status: 500 })
  })

  it('refuses a matched route with no path, and never checks it with no id', async () => {
    expect(await viaExpress({ params: { rest: ['secret.txt'] } as never, route: {} as never })).toEqual({
      ids: [],
      status: 500,
    })
  })

  // SECURITY: outside a route there is no template to tell `app.use('/orgs/:org')` from `app.use('/files/:path(.+)')`
  // or a RegExp mount with a named group, which cover the file's path, so such a parameter cannot be placed.
  it.each([
    ['an Express 4 wildcard mounted with `app.use`', { 0: 'secret.txt' }],
    ['two lists with no route to tell them apart', { a: ['x'], b: ['secret.txt'] }],
    ['an Express 4 `app.use(/files/:path(.+))`', { path: 'secret.txt' }],
    ['a RegExp mount with a named group', { path: 'docs/secret.txt' }],
    ['a list beside a named parameter', { org: 'acme', rest: ['secret.txt'] }],
  ])('refuses %s, and never checks it with no id', async (_label, params) => {
    expect(await viaExpress({ params: params as never })).toEqual({ ids: [], status: 500 })
  })
})

// SECURITY: a guard mounted with `app.use` in front of `express.static` matches no route and gets no parameter, so it
// checked the file type with no id, and a deny on one file never applied. It now reads the path below the mount, as
// Hono's guard reads past its `/*`. Checked with no id as well, as before, so reading it can only deny more.
describe('the Express guard in front of a handler with no route reads the path below the mount', () => {
  it.each([
    ['`app.use(/files, guard, express.static(dir))`', '/secret.txt', '/files'],
    ['a guard used on the whole app', '/secret.txt', ''],
    ['a trailing slash', '/secret.txt/', '/files'],
  ])('%s meets a deny on the file', async (_label, path, baseUrl) => {
    expect(await viaExpress({ baseUrl, params: {}, path })).toEqual({ ids: ['secret.txt'], status: 403 })
  })

  it('control: another file is allowed, and checked as itself and with no id', async () => {
    expect(await viaExpress({ baseUrl: '/files', params: {}, path: '/docs/plan.txt' })).toEqual({
      ids: ['docs/plan.txt', undefined],
      status: 200,
    })
  })

  // SECURITY: `express.static` serves `index.html` for a path that ends in `/`. Checked as the directory alone, a deny on
  // that file was skipped. It is checked as well, and both must be allowed.
  it.each([
    ['the mount itself', '/', 'index.html', [undefined, 'index.html']],
    ['a directory below it', '/docs/', 'docs/index.html', ['docs', 'docs/index.html']],
  ])('checks the index file of %s, and a deny on it holds', async (_label, path, denied, ids) => {
    expect(await viaExpress({ baseUrl: '/files', params: {}, path }, denied)).toEqual({
      ids: ids.filter((id) => id !== undefined),
      status: 403,
    })
  })

  it('control: the mount itself, with its index file allowed, is checked as that file and with no id', async () => {
    expect(await viaExpress({ baseUrl: '/files', params: {}, path: '/' })).toEqual({
      ids: ['index.html', undefined],
      status: 200,
    })
  })

  // SECURITY: a file system that folds case, as macOS's and Windows' do, serves `secret.txt` for `/SECRET.TXT`.
  it.each([
    ['in capitals', '/SECRET.TXT'],
    ['in mixed case', '/Secret.txt'],
  ])('a file name %s meets a deny on the file', async (_label, path) => {
    const { status, ids } = await viaExpress({ baseUrl: '/files', params: {}, path })
    expect(status).toBe(403)
    expect(ids).toContain('secret.txt')
  })

  // SECURITY: under `app.use('/posts/:id', guard)` the guard read the id for every path below it, so
  // `/posts/42/comments` was checked as the post 42, whatever the handler below opens.
  it('a mount parameter `id` is read for the mount itself', async () => {
    expect(await viaExpress({ baseUrl: '/files/secret.txt', params: { id: 'secret.txt' }, path: '/' })).toEqual({
      ids: ['secret.txt'],
      status: 403,
    })
  })

  // The mount names another part of the path beside `:id`, which the handler may open, as `app.use('/f/:id/*rest')`.
  it.each([
    ['a wildcard', { id: 'a', rest: ['secret.txt'] }],
    ['a second named part', { id: 'a', name: 'secret.txt' }],
  ])('refuses a mount parameter `id` beside %s, and never checks it with no id', async (_label, params) => {
    expect(await viaExpress({ baseUrl: '/files/a/secret.txt', params: params as never, path: '/' })).toEqual({
      ids: [],
      status: 500,
    })
  })

  // SECURITY: the index file was checked with the attributes loaded for the directory, so a deny on its own attributes,
  // such as its classification, missed. They are loaded for it.
  it.each([
    ['a deny on them holds', 'docs/index.html', false],
    ['control: they are allowed', 'none', true],
  ])('loads the attributes of the index file, and %s', async (_label, secret, allowed) => {
    const adapter = new IamMemoryAdapter({
      assignments: { u: ['reader'] },
      policies: [
        {
          algorithm: 'deny-overrides',
          id: 'classified',
          name: 'classified',
          rules: [
            {
              actions: ['read'],
              conditions: { all: [{ field: 'resource.attributes.classification', operator: 'eq', value: 'secret' }] },
              effect: 'deny',
              id: 'no-secret',
              priority: 10,
              resources: ['file'],
            },
            {
              actions: ['read'],
              conditions: { all: [{ field: 'action', operator: 'eq', value: 'read' }] },
              effect: 'allow',
              id: 'read',
              priority: 1,
              resources: ['file'],
            },
          ],
        },
      ],
      roles: [{ id: 'reader', name: 'Reader', permissions: [{ action: 'read', resource: 'file' }] }],
    })
    const engine = new IamEngine({ adapter, cacheTTL: 0 })
    const loaded: unknown[] = []
    const res = {
      headersSent: false,
      json() {
        this.headersSent = true
      },
      status: () => res,
      statusCode: 200,
    }
    let passed = false
    await expressGuard(engine, 'read', 'file', {
      getResourceAttributes: (_req, { resourceId }) => {
        loaded.push(resourceId)
        return { classification: resourceId === secret ? 'secret' : 'open' }
      },
      getUserId: () => 'u',
    })({ baseUrl: '/files', method: 'GET', params: {}, path: '/docs/' } as Req, res as never, () => {
      passed = true
    })
    expect(passed).toBe(allowed)
    expect(loaded).toEqual(['docs', 'docs/index.html'])
  })

  it('refuses a mount parameter `id` with a path below the mount, and never checks it with no id', async () => {
    expect(await viaExpress({ baseUrl: '/files/a', params: { id: 'a' }, path: '/secret.txt' })).toEqual({
      ids: [],
      status: 500,
    })
  })

  it.each([
    ['a path still encoded, which express.static decodes into another file', '/a%2Fsecret.txt'],
    ['a path with a `..` segment', '/a/../secret.txt'],
  ])('refuses %s, and never checks it with no id', async (_label, path) => {
    expect(await viaExpress({ baseUrl: '/files', params: {}, path })).toEqual({ ids: [], status: 500 })
  })

  // An id-keyed allow, such as one for public files alone, was never met with no id, and is not met now either.
  it('allows nothing the check with no id refused', async () => {
    const adapter = new IamMemoryAdapter({
      assignments: { u: ['reader'] },
      policies: [
        {
          algorithm: 'deny-overrides',
          id: 'public-only',
          name: 'public only',
          rules: [
            {
              actions: ['read'],
              conditions: { all: [{ field: 'resource.id', operator: 'neq', value: 'public.txt' }] },
              effect: 'deny',
              id: 'only-public',
              priority: 10,
              resources: ['file'],
            },
          ],
        },
      ],
      roles: [{ id: 'reader', name: 'Reader', permissions: [{ action: 'read', resource: 'file' }] }],
    })
    const engine = new IamEngine({ adapter, cacheTTL: 0 })
    const res = { headersSent: false, json() {}, status: () => res, statusCode: 200 }
    let passed = false
    await expressGuard(engine, 'read', 'file', { getUserId: () => 'u' })(
      { baseUrl: '/files', method: 'GET', params: {}, path: '/public.txt' } as Req,
      res as never,
      () => {
        passed = true
      },
    )
    expect(passed).toBe(false)
  })
})

// SECURITY: under `Router({ mergeParams: true })` a parent's `:id` was read before the child route's own wildcard, so
// on `/orgs/:id/files` with `router.get('/*rest')` the org id was checked as the file id, which the client picks. With
// both, the guard cannot tell which names the resource, and refuses.
describe('the Express guard on a route of its own under a parent :id', () => {
  it.each([
    ['Express 5 `/*rest`', { id: 'acme', rest: ['secret.txt'] }, '/*rest'],
    ['Express 4 `/*`', { 0: 'secret.txt', id: 'acme' }, '/*'],
  ])('refuses %s beside a merged id, and never checks the parent id', async (_label, params, path) => {
    expect(await viaExpress({ params: params as never, route: { path } })).toEqual({ ids: [], status: 500 })
  })

  // The route names `:id`, and another part of it spans segments: the handler may open either.
  it.each([
    ['Express 5 `/:id/*rest`', { id: 'acme', rest: ['secret.txt'] }, '/:id/*rest'],
    ['Express 4 `/:id/*`', { 0: 'secret.txt', id: 'acme' }, '/:id/*'],
  ])('refuses %s, and never checks it with no id', async (_label, params, path) => {
    expect(await viaExpress({ params: params as never, route: { path } })).toEqual({ ids: [], status: 500 })
  })

  it.each([
    ['a child route with no wildcard', { id: 'secret.txt' }, '/meta'],
    ['a route that names `:id` beside a one-segment parameter', { id: 'secret.txt', rest: 'x' }, '/:id/:rest'],
    ['a route that names `*id` itself', { id: ['secret.txt'] }, '/files/*id'],
  ])('control: %s reads the id', async (_label, params, path) => {
    expect(await viaExpress({ params: params as never, route: { path } })).toEqual({ ids: ['secret.txt'], status: 403 })
  })
})

type ExpressApp = (req: IncomingMessage, res: ServerResponse) => void

/** Runs a GET of `url` through a real Express app, as Node hands a request over, with no port. */
function throughExpress(app: ExpressApp, url: string): Promise<{ body: string; status: number }> {
  const socket = new PassThrough()
  socket.resume()
  const req = new IncomingMessage(socket as never)
  req.method = 'GET'
  req.url = url
  req.headers = { host: 'localhost' }
  req.push(null)
  const res = new ServerResponse(req)
  res.assignSocket(socket as never)
  let body = ''
  const end = res.end.bind(res)
  res.end = ((chunk?: unknown, ...rest: unknown[]) => {
    if (typeof chunk === 'string' || Buffer.isBuffer(chunk)) body += chunk.toString()
    return Reflect.apply(end, res, [chunk, ...rest])
  }) as never
  return new Promise((resolve, reject) => {
    res.on('finish', () => resolve({ body, status: res.statusCode }))
    res.on('error', reject)
    app(req, res)
  })
}

/** A real Express app whose `files` serve their name, guarded by the Express guard, with `before` run first. */
async function filesApp(mount: (app: never, guard: never, serve: never) => void): Promise<ExpressApp> {
  const { default: express } = await import('express')
  const app = express()
  const guard = expressGuard(secretEngine(), 'read', 'file', { getUserId: () => 'u' })
  mount(
    app as never,
    guard as never,
    ((req: { path: string }, res: { send(body: string): void }) => {
      res.send(`file ${req.path}`)
    }) as never,
  )
  return app as unknown as ExpressApp
}

// SECURITY: Express leaves `req.route` set by a route that ran before and called `next`, such as a catch-all logger. The
// guard took it for a route of its own, read no id from it, and a deny on the file behind `app.use` never applied. A
// route is the guard's own only when the guard is in its stack.
describe('the Express guard in a real Express app', () => {
  type App = {
    all(path: string, h: unknown): void
    get(path: string, ...h: unknown[]): void
    use(path: string, ...h: unknown[]): void
  }
  const passOn = (_req: unknown, _res: unknown, next: () => void): void => next()

  it.each([
    ['`app.use` in front of the files', (app: App, guard: unknown, serve: unknown) => app.use('/files', guard, serve)],
    [
      '`app.use` after a catch-all route that calls next',
      (app: App, guard: unknown, serve: unknown) => {
        app.all('/{*any}', passOn)
        app.use('/files', guard, serve)
      },
    ],
    [
      'a route of its own after a catch-all route that calls next',
      (app: App, guard: unknown, serve: unknown) => {
        app.all('/{*any}', passOn)
        app.get('/files/*rest', guard, serve)
      },
    ],
  ])('%s meets a deny on the file', async (_label, mount) => {
    const app = await filesApp(mount as never)
    expect((await throughExpress(app, '/files/secret.txt')).status).toBe(403)
    expect((await throughExpress(app, '/files/plan.txt')).status).toBe(200)
  })
})

// The hint "name the parameter id" on a mount parameter made the guard check the org id as the file id.
describe('the Express guard hint for a parameter it cannot place', () => {
  it('says to pass getResourceId, not to name the parameter id', async () => {
    const engine = secretEngine()
    const onError = vi.fn()
    const res = { headersSent: false, json() {}, status: () => res, statusCode: 200 }
    await expressGuard(engine, 'read', 'file', { getUserId: () => 'u', onError })(
      { method: 'GET', params: { org: 'acme', rest: ['secret.txt'] } } as never,
      res as never,
      () => undefined,
    )
    const message = String(onError.mock.calls[0]?.[0]?.meta?.issues ?? onError.mock.calls[0]?.[0])
    expect(message).toContain('pass getResourceId')
    expect(message).not.toContain('name the parameter id')
  })
})

/** The status a Hono app answers for `path`, and the ids its guard checked. */
async function viaHono(
  build: (app: Hono, guard: ReturnType<typeof honoGuard>) => Hono,
  path: string,
  App: typeof Hono = Hono,
): Promise<{ status: number; ids: unknown[] }> {
  const engine = secretEngine()
  const can = vi.spyOn(engine, 'can')
  const guard = honoGuard(engine, 'read', 'file', { getUserId: () => 'u' })
  const res = await build(new App(), guard).request(path)
  return { ids: can.mock.calls.map((c) => c[2]?.id), status: res.status }
}

describe('the Hono guard reads the id a wildcard route matched, as Hono gives `*` no parameter', () => {
  const ok = () => new Response('ok')

  it('`app.get(/files/*)` meets a deny on the file', async () => {
    expect(await viaHono((app, g) => app.get('/files/*', g, ok), '/files/secret.txt')).toEqual({
      ids: ['secret.txt'],
      status: 403,
    })
  })

  it('a sub-app under a base path meets it too', async () => {
    const build = (app: Hono, g: ReturnType<typeof honoGuard>) => app.route('/api', new Hono().get('/files/*', g, ok))
    expect(await viaHono(build, '/api/files/secret.txt')).toEqual({ ids: ['secret.txt'], status: 403 })
  })

  it('a guard used on the mount point meets it too', async () => {
    expect(await viaHono((app, g) => app.use('/files/*', g).get('/files/*', ok), '/files/secret.txt')).toEqual({
      ids: ['secret.txt'],
      status: 403,
    })
  })

  it('a route with a parameter before the wildcard reads past it', async () => {
    expect(await viaHono((app, g) => app.get('/orgs/:org/files/*', g, ok), '/orgs/acme/files/secret.txt')).toEqual({
      ids: ['secret.txt'],
      status: 403,
    })
  })

  it('control: another file is allowed, checked as itself', async () => {
    expect(await viaHono((app, g) => app.get('/files/*', g, ok), '/files/docs/plan.txt')).toEqual({
      ids: ['docs/plan.txt'],
      status: 200,
    })
  })

  it('refuses a wildcard mid-path, which the guard cannot lay over the path, and never checks it with no id', async () => {
    expect(await viaHono((app, g) => app.get('/files/*/raw', g, ok), '/files/secret.txt/raw')).toEqual({
      ids: [],
      status: 500,
    })
  })

  // The URL parser resolves `%2e%2e` before Hono sees the path, so the handler opens `secret.txt` too.
  it('a path with encoded dots meets the deny on the file it resolves to', async () => {
    expect(await viaHono((app, g) => app.get('/files/*', g, ok), '/files/a/%2e%2e/secret.txt')).toEqual({
      ids: ['secret.txt'],
      status: 403,
    })
  })

  it('refuses a path still encoded, which a handler may decode into another file', async () => {
    expect(await viaHono((app, g) => app.get('/files/*', g, ok), '/files/a%2Fsecret.txt')).toEqual({
      ids: [],
      status: 500,
    })
  })

  it.each([
    ['a route that names `:id`', '/files/:id', '/files/secret.txt', 'secret.txt'],
    ['a route with no wildcard', '/files', '/files', undefined],
    ['a parameter whose pattern stays in one segment', '/files/:name{[a-z.]+}', '/files/secret.txt', undefined],
  ])('control: %s reads as before', async (_label, route, path, id) => {
    expect((await viaHono((app, g) => app.get(route, g, ok), path)).ids).toEqual([id])
  })

  // SECURITY: a parameter whose pattern matches a `/` covers a path as `*` does, so it was checked with no id.
  it('a parameter whose pattern spans segments meets a deny on the file', async () => {
    const build = (app: Hono, g: ReturnType<typeof honoGuard>) => app.get('/files/:path{.+}', g, ok)
    expect(await viaHono(build, '/files/secret.txt')).toEqual({ ids: ['secret.txt'], status: 403 })
    expect(await viaHono(build, '/files/docs/plan.txt')).toEqual({ ids: ['docs/plan.txt'], status: 200 })
  })

  // Hono reads a pattern from its first `{` to its last `}`, so a quantifier such as `{2}` stays inside it.
  it('a parameter whose pattern holds braces is read as Hono reads it', async () => {
    const spanning = (app: Hono, g: ReturnType<typeof honoGuard>) => app.get('/files/:path{[a-z]{2}.+}', g, ok)
    expect(await viaHono(spanning, '/files/secret.txt')).toEqual({ ids: ['secret.txt'], status: 403 })
    const oneSegment = (app: Hono, g: ReturnType<typeof honoGuard>) => app.get('/files/:name{[a-z]{2}}', g, ok)
    expect(await viaHono(oneSegment, '/files/ab')).toEqual({ ids: [undefined], status: 200 })
  })

  // SECURITY: the routers disagree on `:path*`: the default one takes `path*` as the name of a one-segment parameter,
  // and `hono/tiny` matches `/files/x/secret.txt` with it too. Read as a one-segment parameter, it was checked with no id.
  it.each([
    ['the default router', Hono, '/files/secret.txt'],
    ['`hono/tiny`', TinyHono as typeof Hono, '/files/secret.txt'],
    ['`hono/tiny`, past one segment', TinyHono as typeof Hono, '/files/x/secret.txt'],
  ])(
    'refuses a parameter name with a `*` in it under %s, and never checks it with no id',
    async (_label, App, path) => {
      expect(await viaHono((app, g) => app.get('/files/:path*', g, ok), path, App)).toEqual({ ids: [], status: 500 })
    },
  )

  it('an optional parameter at the end whose pattern spans segments is read, and names no file when absent', async () => {
    const build = (app: Hono, g: ReturnType<typeof honoGuard>) => app.get('/files/:path{.+}?', g, ok)
    expect(await viaHono(build, '/files/docs/secret.txt')).toEqual({ ids: ['docs/secret.txt'], status: 200 })
    expect(await viaHono(build, '/files/secret.txt')).toEqual({ ids: ['secret.txt'], status: 403 })
    expect(await viaHono(build, '/files')).toEqual({ ids: [undefined], status: 200 })
  })

  it.each([
    ['two parameters whose patterns span segments', '/two/:a{.+}/v/:b{.+}', '/two/x/v/secret.txt'],
    ['a parameter with a `?` in its name before a wildcard', '/files/:dir?/*', '/files/a/secret.txt'],
    ['a wildcard with text before it', '/files/report-*', '/files/report-secret.txt'],
    ['a wildcard beside a parameter whose pattern spans segments', '/files/:dir{.+}/*', '/files/a/secret.txt'],
  ])('refuses %s, and never checks it with no id', async (_label, route, path) => {
    expect(await viaHono((app, g) => app.get(route, g, ok), path)).toEqual({ ids: [], status: 500 })
  })

  // SECURITY: a route the guard could not find was read as one with no wildcard, so it was checked with no id.
  it('refuses a request whose running route it cannot find, and never checks it with no id', async () => {
    const build = (app: Hono, g: ReturnType<typeof honoGuard>) =>
      app.get(
        '/files/*',
        (c, next) => {
          c.req.routeIndex = 99
          return g(c, next)
        },
        ok,
      )
    expect(await viaHono(build, '/files/secret.txt')).toEqual({ ids: [], status: 500 })
  })
})

/** The status a Next route handler answers for the params Next hands over, and the ids its guard checked. */
async function viaNext(params: Record<string, unknown>): Promise<{ status: number; ids: unknown[] }> {
  const engine = secretEngine()
  const can = vi.spyOn(engine, 'can')
  let ran = false
  const handler = withIamAccess(
    engine,
    'read',
    'file',
    async () => {
      ran = true
      return Response.json({})
    },
    { getUserId: () => 'u' },
  )
  const res = await handler(new Request('https://x.test/files/secret.txt'), { params } as never)
  return { ids: can.mock.calls.map((c) => c[2]?.id), status: ran ? 200 : res.status }
}

// SECURITY: Next hands a catch-all segment over as a list under the folder's own name, `[...path]` as `params.path`.
// Read only as `params.id`, it was checked with no id, and a deny on `secret.txt` never fired.
describe('Next withIamAccess reads the id a catch-all route of any name matched', () => {
  it('`[...path]` meets a deny on the file', async () => {
    expect(await viaNext({ path: ['secret.txt'] })).toEqual({ ids: ['secret.txt'], status: 403 })
  })

  it('control: another file under the same route is allowed, checked as itself', async () => {
    expect(await viaNext({ path: ['docs', 'plan.txt'] })).toEqual({ ids: ['docs/plan.txt'], status: 200 })
  })

  it.each([
    ['the bare directory under `[[...path]]`', {}],
    ['a segment that is not a catch-all', { slug: 'secret.txt' }],
  ])('control: %s names no file', async (_label, params) => {
    expect(await viaNext(params)).toEqual({ ids: [undefined], status: 200 })
  })

  it('refuses two lists, and never checks it with no id', async () => {
    expect(await viaNext({ a: ['x'], b: ['secret.txt'] })).toEqual({ ids: [], status: 500 })
  })
})

// A parameter's own pattern decides whether it covers a path as a wildcard does. The reader errs towards yes.
describe('a parameter pattern that can match a `/` spans segments', () => {
  it.each([
    '.+',
    '.*',
    '[^]+',
    '[\\s\\S]+',
    '[^.]+',
    '[!-~]+',
    '[\\.-z]+',
    'a/b',
    '[a-z/]+',
    '\\/',
    '\\D+',
    '[\\D]+',
    '[^\\D]+',
    '\\x2f',
    '[\\u002f]',
    '\\57',
  ])('%s spans', (pattern) => {
    expect(iamPatternMayMatchSlash(pattern)).toBe(true)
  })

  it.each(['\\d+', '[0-9]+', '[a-z.-]+', '[\\w.-]+', '[^/]+', '[^/.]+', 'v\\d+', '(json|xml)', '[0-9a-f]{24}', '\\.'])(
    'control: %s stays in one segment',
    (pattern) => {
      expect(iamPatternMayMatchSlash(pattern)).toBe(false)
    },
  )
})
