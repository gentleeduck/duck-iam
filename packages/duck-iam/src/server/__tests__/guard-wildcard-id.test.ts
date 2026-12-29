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
  })

  // SECURITY: nothing on the request proves the route matched its own bare directory rather than being left set by an
  // earlier route on a mount's request, so an optional wildcard that matched nothing is refused.
  it('refuses an optional wildcard that matched nothing, and never checks it with no id', async () => {
    expect(await viaExpress({ params: {}, path: '/files', route: { path: '/files{/*rest}' } })).toEqual({
      ids: [],
      status: 500,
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
  it('an Express 4 parameter whose pattern spans segments meets a deny on the file', async () => {
    expect(await viaExpress({ params: { path: 'secret.txt' }, route: { path: '/files/:path(.+)' } })).toEqual({
      ids: ['secret.txt'],
      status: 403,
    })
  })

  // SECURITY: a list of routes cannot say which of them matched, so its wildcard is not read.
  it('refuses a list of routes with a wildcard, and never checks it with no id', async () => {
    const route = { path: ['/files/*rest', '/docs/*rest'] }
    expect(await viaExpress({ params: { rest: ['secret.txt'] } as never, route })).toEqual({ ids: [], status: 500 })
  })

  it('refuses a wildcard mounted with `app.use`, which Express 5 hands over as a list, and never checks it', async () => {
    expect(await viaExpress({ params: { rest: ['secret.txt'] } as never })).toEqual({ ids: [], status: 500 })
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

// SECURITY: a guard mounted with `app.use` in front of `express.static` runs on no route and gets no parameter, so it
// checked the file type with no id, and a deny on one file never applied. The handler below the mount may open any
// part of the path, so the guard refuses the request: such a guard needs getResourceId.
describe('the Express guard on no route of its own refuses the request', () => {
  it.each([
    ['`app.use(/files, guard, express.static(dir))`', { baseUrl: '/files', params: {}, path: '/secret.txt' }],
    ['a guard used on the whole app', { baseUrl: '', params: {}, path: '/secret.txt' }],
    ['the mount itself', { baseUrl: '/files', params: {}, path: '/' }],
    ['a mount that hands over `:id`', { baseUrl: '/files/secret.txt', params: { id: 'secret.txt' }, path: '/' }],
    [
      'a mount that hands over `:id` beside a wildcard',
      { baseUrl: '/files/a/secret.txt', params: { id: 'a', rest: ['secret.txt'] }, path: '/' },
    ],
  ])('refuses %s, and never checks it with no id', async (_label, req) => {
    expect(await viaExpress(req as never)).toEqual({ ids: [], status: 500 })
  })

  it('says to pass getResourceId', async () => {
    const onError = vi.fn()
    const res = { headersSent: false, json() {}, status: () => res, statusCode: 200 }
    await expressGuard(secretEngine(), 'read', 'file', { getUserId: () => 'u', onError })(
      { baseUrl: '/files', method: 'GET', params: {}, path: '/secret.txt' } as Req,
      res as never,
      () => undefined,
    )
    expect(String(onError.mock.calls[0]?.[0]?.meta?.issues)).toContain('pass getResourceId')
  })

  it('control: a getResourceId the app passes is read on a mount', async () => {
    const engine = secretEngine()
    const can = vi.spyOn(engine, 'can')
    const res = { headersSent: false, json() {}, status: () => res, statusCode: 200 }
    await expressGuard(engine, 'read', 'file', { getResourceId: (req) => req.path?.slice(1), getUserId: () => 'u' })(
      { baseUrl: '/files', method: 'GET', params: {}, path: '/secret.txt' } as Req,
      res as never,
      () => undefined,
    )
    expect(can.mock.calls.map((c) => c[2]?.id)).toEqual(['secret.txt'])
  })
})

// SECURITY: Express routes in any case, and a file system that folds case serves `secret.txt` for `SECRET.TXT`, so a
// deny on `secret.txt` held only for the id as sent. An id with an upper-case letter is checked in lower case too.
describe('the Express guard checks a route id in either case', () => {
  it.each([
    ['a route `:id`', { id: 'SECRET.TXT' }, '/files/:id', ['SECRET.TXT', 'secret.txt']],
    ['a route wildcard', { rest: ['Secret.txt'] }, '/files/*rest', ['Secret.txt', 'secret.txt']],
  ])('%s in capitals meets a deny on the file in lower case', async (_label, params, path, ids) => {
    expect(await viaExpress({ params: params as never, route: { path } })).toEqual({ ids, status: 403 })
  })

  // SECURITY: a file system folds more than lower case does, so an id it may fold into another name is refused.
  it.each([
    ['a long s', 'ſecret.txt'],
    ['a name in decomposed form', 'cafe\u0301.txt'],
    ['a ligature', 'ﬁle.txt'],
    ['a sharp s, which upper case spells ss', 'straße.txt'],
    ['a capital sharp s', 'STRA\u1E9EE.txt'],
    ['a capital sharp s in lower case around it', 'pa\u1E9Ewords.txt'],
    ['a zero-width non-joiner', 'se\u200Ccret.txt'],
    ['a zero-width joiner', 'se\u200Dcret.txt'],
    ['a byte order mark', 'se\uFEFFcret.txt'],
    ['a soft hyphen', 'se\u00ADcret.txt'],
  ])('refuses an id with %s, and never checks it', async (_label, id) => {
    expect(await viaExpress({ params: { id }, route: { path: '/files/:id' } })).toEqual({ ids: [], status: 500 })
  })

  it('control: a non-ASCII id that folds no further than lower case is checked in both cases', async () => {
    expect(await viaExpress({ params: { id: 'Ärger.txt' }, route: { path: '/files/:id' } })).toEqual({
      ids: ['Ärger.txt', 'ärger.txt'],
      status: 200,
    })
    expect(await viaExpress({ params: { id: 'café.txt' }, route: { path: '/files/:id' } })).toEqual({
      ids: ['café.txt'],
      status: 200,
    })
  })

  it('control: another file in capitals is allowed, checked in both cases', async () => {
    expect(await viaExpress({ params: { id: 'Plan.txt' }, route: { path: '/files/:id' } })).toEqual({
      ids: ['Plan.txt', 'plan.txt'],
      status: 200,
    })
  })

  /** A guard whose loader marks the file `secret` classified, on an engine that denies a classified file. */
  async function classified(
    load: (id: string | undefined) => Record<string, string>,
  ): Promise<{ loaded: unknown[]; passed: boolean; status: number }> {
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
      status(code: number) {
        this.statusCode = code
        return this
      },
      statusCode: 200,
    }
    let passed = false
    const guard = expressGuard(engine, 'read', 'file', {
      getResourceAttributes: (_req, { resourceId }) => {
        loaded.push(resourceId)
        return load(resourceId)
      },
      getUserId: () => 'u',
    })
    const route = { path: '/files/:id', stack: [{ handle: guard }] }
    await guard({ method: 'GET', params: { id: 'SECRET.TXT' }, route } as Req, res as never, () => {
      passed = true
    })
    return { loaded, passed, status: passed ? 200 : res.statusCode }
  }

  // SECURITY: checked with the attributes loaded for the id as sent, a deny on the lower-case file's own attributes
  // missed. They are loaded for each id checked.
  it('loads the attributes of the lower-case id, and a deny on them holds', async () => {
    const { loaded, passed } = await classified((id) => ({ classification: id === 'secret.txt' ? 'secret' : 'open' }))
    expect(passed).toBe(false)
    expect(loaded).toEqual(['SECRET.TXT', 'secret.txt'])
  })

  it('refuses the request when the loader fails for the lower-case id', async () => {
    const { passed, status } = await classified((id) => {
      if (id === 'secret.txt') throw new Error('lookup failed')
      return {}
    })
    expect(passed).toBe(false)
    expect(status).toBe(500)
  })

  it('control: a custom getResourceId is checked as it answers', async () => {
    const engine = secretEngine()
    const can = vi.spyOn(engine, 'can')
    const res = { headersSent: false, json() {}, status: () => res, statusCode: 200 }
    await expressGuard(engine, 'read', 'file', { getResourceId: () => 'Plan.txt', getUserId: () => 'u' })(
      { method: 'GET', params: {} } as Req,
      res as never,
      () => undefined,
    )
    expect(can.mock.calls.map((c) => c[2]?.id)).toEqual(['Plan.txt'])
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

/** A real Express app that `mount` lays out with the Express guard and a handler that answers the path it was sent. */
async function filesApp(mount: (app: never, guard: never, serve: never) => unknown): Promise<ExpressApp> {
  const { default: express } = await import('express')
  const app = express()
  const guard = expressGuard(secretEngine(), 'read', 'file', { getUserId: () => 'u' })
  await mount(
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
// route is the guard's own only when it holds the guard and every parameter of its template is there.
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
      '`app.use` in front of express.static',
      async (app: App, guard: unknown) => {
        const { default: express } = await import('express')
        app.use('/files', guard, express.static(import.meta.dirname))
      },
    ],
    [
      '`app.use` after a catch-all route that calls next',
      (app: App, guard: unknown, serve: unknown) => {
        app.all('/{*any}', passOn)
        app.use('/files', guard, serve)
      },
    ],
  ])('refuses %s, even for a file it allows', async (_label, mount) => {
    const app = await filesApp(mount as never)
    expect((await throughExpress(app, '/files/secret.txt')).status).toBe(500)
    expect((await throughExpress(app, '/files/plan.txt')).status).toBe(500)
  })

  // SECURITY: with an optional wildcard the stale route's parameters are all there when it matched nothing, so the
  // mount passed for the route's bare directory. Its path is not the route's own.
  it('refuses a guard both on a route with an optional wildcard and mounted, where the mount runs it', async () => {
    const app = await filesApp((app: App, guard: unknown, serve: unknown) => {
      app.get('/files{/*rest}', guard, passOn)
      app.use('/files', guard, serve)
    })
    expect((await throughExpress(app, '/files/plan.txt')).status).toBe(500)
  })

  it('refuses the bare directory of a route with an optional wildcard, and reads a file below it', async () => {
    const app = await filesApp((app: App, guard: unknown, serve: unknown) => app.get('/files{/*rest}', guard, serve))
    expect((await throughExpress(app, '/files')).status).toBe(500)
    expect((await throughExpress(app, '/files/secret.txt')).status).toBe(403)
    expect((await throughExpress(app, '/files/plan.txt')).status).toBe(200)
  })

  // The stale route holds the guard too, but its wildcard is not among the mount's parameters.
  it('refuses a guard both on a route and mounted, where the mount runs it', async () => {
    const app = await filesApp((app: App, guard: unknown, serve: unknown) => {
      app.get('/files/*rest', guard, passOn)
      app.use('/files', guard, serve)
    })
    expect((await throughExpress(app, '/files/secret.txt')).status).toBe(403)
    expect((await throughExpress(app, '/files/plan.txt')).status).toBe(500)
  })

  it.each([
    ['a route of its own', (app: App, guard: unknown, serve: unknown) => app.get('/files/*rest', guard, serve)],
    [
      'a route of its own after a catch-all route that calls next',
      (app: App, guard: unknown, serve: unknown) => {
        app.all('/{*any}', passOn)
        app.get('/files/*rest', guard, serve)
      },
    ],
    ['a route `:id`', (app: App, guard: unknown, serve: unknown) => app.get('/files/:id', guard, serve)],
  ])('control: %s reads the id and meets a deny on the file, in either case', async (_label, mount) => {
    const app = await filesApp(mount as never)
    expect((await throughExpress(app, '/files/secret.txt')).status).toBe(403)
    expect((await throughExpress(app, '/files/SECRET.TXT')).status).toBe(403)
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

  it('`app.all(/files/*, guard, handler)`, which registers the guard and its twin, meets it too', async () => {
    expect(await viaHono((app, g) => app.all('/files/*', g, ok), '/files/secret.txt')).toEqual({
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

// SECURITY: on `app.use('/posts/*', guard)` the route below the mount handles the request, and may open any part of
// the path: read whole, `held/comments` under `/posts/:id/comments` missed a deny on the post `held`. The guard cannot
// tell which part names the resource, so it refuses the request: such a guard needs getResourceId.
describe('the Hono guard mounted with `app.use` refuses the request', () => {
  const ok = () => new Response('ok')

  it.each([
    [
      'a route below the mount',
      (app: Hono, g: ReturnType<typeof honoGuard>) => app.use('/files/*', g).get('/files/:id/comments', ok),
    ],
    [
      'a route on the mount, as serveStatic',
      (app: Hono, g: ReturnType<typeof honoGuard>) => app.use('/files/*', g).get('/files/*', ok),
    ],
    ['a guard used on the whole app', (app: Hono, g: ReturnType<typeof honoGuard>) => app.use(g).get('/files/*', ok)],
    ['`app.use(*)`', (app: Hono, g: ReturnType<typeof honoGuard>) => app.use('*', g).get('/files/*', ok)],
    [
      'a mount that names `:id`',
      (app: Hono, g: ReturnType<typeof honoGuard>) => app.use('/files/:id/*', g).get('/files/:id/:name', ok),
    ],
  ])('refuses %s, even for a file it allows, and never checks it', async (_label, build) => {
    expect(await viaHono(build, '/files/secret.txt/comments')).toEqual({ ids: [], status: 500 })
    expect(await viaHono(build, '/files/plan.txt/comments')).toEqual({ ids: [], status: 500 })
  })

  // SECURITY: every route after the guard's matched this request too, whatever its method or pattern, and any of them
  // but the guard's own twin may be the handler that opens another part of the path.
  it.each([
    [
      'a route of one method with a route after it',
      (app: Hono, g: ReturnType<typeof honoGuard>) => app.get('/files/*', g, ok).get('/files/:id/comments', ok),
    ],
    [
      'a guard on `app.on` in front of a route',
      (app: Hono, g: ReturnType<typeof honoGuard>) => app.on(['GET'], '/files/*', g).get('/files/:id/comments', ok),
    ],
    [
      'a route of one method followed by another method on the same pattern',
      (app: Hono, g: ReturnType<typeof honoGuard>) => app.get('/files/*', g).all('/files/*', ok),
    ],
  ])('refuses %s, and never checks it', async (_label, build) => {
    expect(await viaHono(build, '/files/plan.txt/comments')).toEqual({ ids: [], status: 500 })
  })

  it('control: a getResourceId the app passes is read on a mount', async () => {
    const engine = secretEngine()
    const guard = honoGuard(engine, 'read', 'file', {
      getResourceId: (c) => c.req.path.split('/')[2],
      getUserId: () => 'u',
    })
    const app = new Hono().use('/files/*', guard).get('/files/:id/comments', ok)
    expect((await app.request('/files/secret.txt/comments')).status).toBe(403)
    expect((await app.request('/files/plan.txt/comments')).status).toBe(200)
  })

  it('control: `app.use(/files/:id)`, which matches that path alone, reads the id', async () => {
    const build = (app: Hono, g: ReturnType<typeof honoGuard>) => app.use('/files/:id', g).get('/files/:id', ok)
    expect(await viaHono(build, '/files/secret.txt')).toEqual({ ids: ['secret.txt'], status: 403 })
  })

  // The hint "end the route in /*" made the id `secret.txt/meta`, which a deny on `secret.txt` written with `eq` skips.
  it('the hint for a wildcard mid-path does not say to end the route in /*', async () => {
    const onError = vi.fn((_err: unknown) => new Response(null, { status: 500 }))
    const guard = honoGuard(secretEngine(), 'read', 'file', { getUserId: () => 'u', onError })
    await new Hono().get('/files/*/raw', guard, ok).request('/files/secret.txt/raw')
    const err = onError.mock.calls[0]?.[0] as { meta?: { issues?: unknown } } | undefined
    const message = String(err?.meta?.issues ?? err)
    expect(message).toContain('pass getResourceId')
    expect(message).not.toContain('end the route in /*')
  })
})

// SECURITY: a route that names `:id` beside a part that spans segments, as `app.get('/files/:id/*')`, read the id
// alone, and the handler may open the rest of the path.
describe('the Hono guard on a route that names `:id` beside a part that spans segments', () => {
  const ok = () => new Response('ok')

  it.each([
    ['`app.get(/files/:id/*)`', (app: Hono, g: ReturnType<typeof honoGuard>) => app.get('/files/:id/*', g, ok)],
    [
      'a parameter whose pattern spans segments',
      (app: Hono, g: ReturnType<typeof honoGuard>) => app.get('/files/:id/:path{.+}', g, ok),
    ],
  ])('refuses %s, and never checks it with no id', async (_label, build) => {
    expect(await viaHono(build, '/files/a/secret.txt')).toEqual({ ids: [], status: 500 })
  })

  // SECURITY: a file system that folds case serves `secret.txt` for `/files/SECRET.TXT`.
  it.each([
    ['`app.get(/files/:id)`', '/files/:id', '/files/SECRET.TXT', ['SECRET.TXT', 'secret.txt']],
    ['`app.get(/files/*)`', '/files/*', '/files/Secret.txt', ['Secret.txt', 'secret.txt']],
  ])('%s in capitals meets a deny on the file in lower case', async (_label, route, path, ids) => {
    expect(await viaHono((app, g) => app.get(route, g, ok), path)).toEqual({ ids, status: 403 })
  })

  it.each([
    ['`app.get(/files/:id/*)` on the id alone', '/files/:id/*', '/files/secret.txt'],
    ['`app.get(/files/:id)`', '/files/:id', '/files/secret.txt'],
    ['`app.get(/files/:id{.+})`, whose id spans segments itself', '/files/:id{.+}', '/files/secret.txt'],
  ])('control: %s reads the id', async (_label, route, path) => {
    expect(await viaHono((app, g) => app.get(route, g, ok), path)).toEqual({ ids: ['secret.txt'], status: 403 })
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

  // SECURITY: `[id]/[...rest]` read the id alone, and the handler may open the rest of the path.
  it('refuses `[id]` beside a catch-all, and never checks it with no id', async () => {
    expect(await viaNext({ id: 'a', rest: ['secret.txt'] })).toEqual({ ids: [], status: 500 })
  })

  // SECURITY: a file system that folds case serves `secret.txt` for `SECRET.TXT`.
  it.each([
    ['`[id]`', { id: 'SECRET.TXT' }, ['SECRET.TXT', 'secret.txt']],
    ['`[...path]`', { path: ['Secret.txt'] }, ['Secret.txt', 'secret.txt']],
  ])('%s in capitals meets a deny on the file in lower case', async (_label, params, ids) => {
    expect(await viaNext(params)).toEqual({ ids, status: 403 })
  })

  it('loads the attributes of the lower-case id, and a deny on them holds', async () => {
    const engine = secretEngine()
    const loaded: unknown[] = []
    const handler = withIamAccess(engine, 'read', 'file', async () => Response.json({}), {
      getResourceAttributes: (_req, { resourceId }) => {
        loaded.push(resourceId)
        return {}
      },
      getUserId: () => 'u',
    })
    const res = await handler(new Request('https://x.test/files/SECRET.TXT'), { params: { id: 'SECRET.TXT' } } as never)
    expect(res.status).toBe(403)
    expect(loaded).toEqual(['SECRET.TXT', 'secret.txt'])
  })

  it.each([
    ['`[id]` beside a segment that is not a catch-all', { id: 'secret.txt', org: 'acme' }],
    ['`[...id]` itself', { id: ['secret.txt'] }],
  ])('control: %s reads the id', async (_label, params) => {
    expect(await viaNext(params)).toEqual({ ids: ['secret.txt'], status: 403 })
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
