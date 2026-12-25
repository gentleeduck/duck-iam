import { Hono } from 'hono'
import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../adapters/memory'
import { IamEngine } from '../../core/engine'
import { iamGuard as expressGuard, type Req } from '../express'
import { iamGuard as honoGuard } from '../hono'

// SECURITY: a route that matches a whole path, such as `/files/*`, names the file in its wildcard. The Express and Hono
// guards read only `params.id`, so on Express 4's `/files/*`, Express 5's `/files/*rest` and Hono's `/files/*` the check
// ran with no id, and a deny on `secret.txt` never fired. A wildcard the guard cannot read now refuses the request,
// rather than letting it be checked with no id.

/** An engine that lets `u` read every file but `secret.txt`. */
function secretEngine() {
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
            conditions: { all: [{ field: 'resource.id', operator: 'eq', value: 'secret.txt' }] },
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

/** The status the Express guard answers, and the ids it checked, for a request Express hands over as `req`. */
async function viaExpress(req: Partial<Req>): Promise<{ status: number; ids: unknown[] }> {
  const engine = secretEngine()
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
  await expressGuard(engine, 'read', 'file', { getUserId: () => 'u' })({ method: 'GET', ...req } as Req, res, () => {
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
    ['no route, as `app.use` gives', { 0: 'x' }, undefined],
  ])('control: %s reads as before', async (_label, params, path) => {
    const { ids } = await viaExpress({ params: params as never, ...(path === undefined ? {} : { route: { path } }) })
    expect(ids).toEqual([(params as { id?: string }).id])
  })
})

/** The status a Hono app answers for `path`, and the ids its guard checked. */
async function viaHono(
  build: (app: Hono, guard: ReturnType<typeof honoGuard>) => Hono,
  path: string,
): Promise<{ status: number; ids: unknown[] }> {
  const engine = secretEngine()
  const can = vi.spyOn(engine, 'can')
  const guard = honoGuard(engine, 'read', 'file', { getUserId: () => 'u' })
  const res = await build(new Hono(), guard).request(path)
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
  ])('control: %s reads as before', async (_label, route, path, id) => {
    expect((await viaHono((app, g) => app.get(route, g, ok), path)).ids).toEqual([id])
  })
})
