import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { definePolicy } from '../../../core/builder/policy'
import { defineRole } from '../../../core/builder/role'
import { defineRule } from '../../../core/builder/rule'
import { IamEngine } from '../../../core/engine'
import { iamAccessMiddleware } from '../index'

// SECURITY: through the real middleware, a wildcard grant must not match the `unknown` sentinel on an ambiguous path
// like `/posts/../admin/secret`. The wildcard role is the point: a role naming its resources never shows the hole.
async function wildcardEngine() {
  const adapter = new IamMemoryAdapter<string, string, string, string>()
  await adapter.saveRole(defineRole<'admin', string, string>('admin').name('Admin').grant('*', '*').build())
  await adapter.assignRole('admin-1', 'admin')
  await adapter.savePolicy(
    definePolicy<string, string>('wildcard')
      .name('Admins may do anything')
      .addRule(defineRule<string, string>('anything').allow().on('*').of('*').build())
      .build(),
  )
  return new IamEngine<string, string, string, string>({ adapter, cacheTTL: 0 })
}

interface MockRes {
  statusCode: number
  body: unknown
  status(code: number): MockRes
  json(body: unknown): void
}

function makeRes(): MockRes {
  const res: MockRes = {
    statusCode: 0,
    body: undefined,
    status(code) {
      this.statusCode = code
      return this
    },
    json(body) {
      this.body = body
    },
  }
  return res
}

async function run(path: string, method = 'GET') {
  const engine = await wildcardEngine()
  const mw = iamAccessMiddleware(engine, { getUserId: () => 'admin-1' })
  const res = makeRes()
  const next = vi.fn()
  await mw({ method, path } as unknown as Parameters<typeof mw>[0], res as unknown as Parameters<typeof mw>[1], next)
  return { called: next.mock.calls.length > 0, status: res.statusCode }
}

describe('iamAccessMiddleware refuses a path it cannot map, even for a wildcard admin', () => {
  it.each([
    ['/posts/../admin/secret'],
    ['/posts/%2e%2e/admin/secret'],
    ['/posts%5C..%5Cadmin'],
    ['/posts\\..\\admin'],
    ['/./admin'],
  ])('denies %s', async (path) => {
    const { called, status } = await run(path)
    expect(called).toBe(false)
    expect(status).toBe(403)
  })

  it('denies a method it cannot map to an action', async () => {
    const { called, status } = await run('/posts/1', 'PROPFIND')
    expect(called).toBe(false)
    expect(status).toBe(403)
  })

  it('still lets the same admin through on an ordinary request', async () => {
    const { called, status } = await run('/posts/1')
    expect(called).toBe(true)
    expect(status).toBe(0)
  })

  it.each([['GET'], ['POST'], ['PUT'], ['PATCH'], ['DELETE']])('still maps %s for an ordinary path', async (method) => {
    const { called } = await run('/posts/1', method)
    expect(called).toBe(true)
  })
})

// SECURITY: Express matches routes regardless of case unless the app sets `case sensitive routing`, so `/ADMIN/1` runs
// the `/admin/:id` handler. The check has to read the resource the handler serves, or a deny on `admin` is skipped
// wherever a broader grant applies.
async function denyAdminEngine() {
  const adapter = new IamMemoryAdapter<string, string, string, string>()
  await adapter.saveRole(defineRole<'viewer', string, string>('viewer').name('Viewer').grant('read', '*').build())
  await adapter.assignRole('u1', 'viewer')
  await adapter.savePolicy(
    definePolicy<string, string>('guarded')
      .name('Everyone reads everything but admin and the secret post')
      .addRule(defineRule<string, string>('reader').allow().on('read').of('*').build())
      .addRule(defineRule<string, string>('no-admin').deny().on('read').of('admin').build())
      .addRule(
        defineRule<string, string>('no-secret')
          .deny()
          .on('read')
          .of('posts')
          .when((w) => w.eq('resource.id', 'SECRET'))
          .build(),
      )
      .build(),
  )
  return new IamEngine<string, string, string, string>({ adapter, cacheTTL: 0 })
}

async function runAs(path: string, app?: { get(setting: string): unknown }) {
  const engine = await denyAdminEngine()
  const mw = iamAccessMiddleware(engine, { getUserId: () => 'u1' })
  const res = makeRes()
  const next = vi.fn()
  const req = { method: 'GET', path, ...(app && { app }) }
  await mw(req as unknown as Parameters<typeof mw>[0], res as unknown as Parameters<typeof mw>[1], next)
  return { called: next.mock.calls.length > 0, status: res.statusCode }
}

describe('iamAccessMiddleware refuses a resource in a case Express may route elsewhere', () => {
  it.each([['/ADMIN/1'], ['/Admin/1'], ['/aDmIn']])(
    'denies %s, which Express serves from the admin routes',
    async (path) => {
      expect(await runAs(path)).toEqual({ called: false, status: 403 })
    },
  )

  it('denies an upper-case resource the viewer could read, since it cannot tell which route serves it', async () => {
    expect(await runAs('/posts/1')).toEqual({ called: true, status: 0 })
    expect(await runAs('/POSTS/1')).toEqual({ called: false, status: 403 })
  })

  it('keeps the case of the id, which the handler gets as it was sent', async () => {
    expect(await runAs('/posts/SECRET')).toEqual({ called: false, status: 403 })
    expect(await runAs('/posts/secret')).toEqual({ called: true, status: 0 })
  })

  // A router made with `express.Router()` ignores case even inside an app that sets `case sensitive routing`.
  it('denies it also where the app routes by case, since a router mounted in it may not', async () => {
    const app = { get: (setting: string) => setting === 'case sensitive routing' }
    expect(await runAs('/ADMIN/1', app)).toEqual({ called: false, status: 403 })
    expect(await runAs('/admin/1', app)).toEqual({ called: false, status: 403 })
  })
})

// SECURITY: Express serves a literal route in any case, so `/users/EXPORT` runs the `/users/export` handler. The id
// the check read kept the case the client sent, so a deny on the id `export` never fired. The check now asks the
// engine about the id in lower case as well, and both must allow.
async function denyExportEngine() {
  const adapter = new IamMemoryAdapter<string, string, string, string>()
  await adapter.saveRole(defineRole<'viewer', string, string>('viewer').name('Viewer').grant('read', '*').build())
  await adapter.assignRole('u1', 'viewer')
  await adapter.savePolicy(
    definePolicy<string, string>('guarded')
      .name('Everyone reads users, but not the export of every row')
      .addRule(defineRule<string, string>('reader').allow().on('read').of('*').build())
      .addRule(
        defineRule<string, string>('no-export')
          .deny()
          .on('read')
          .of('users')
          .when((w) => w.eq('resource.id', 'export'))
          .build(),
      )
      .build(),
  )
  return new IamEngine<string, string, string, string>({ adapter, cacheTTL: 0 })
}

async function runExport(path: string, opts: Parameters<typeof iamAccessMiddleware>[1] = {}) {
  const engine = await denyExportEngine()
  const can = vi.spyOn(engine, 'can')
  const mw = iamAccessMiddleware(engine, { getUserId: () => 'u1', ...opts })
  const res = makeRes()
  const next = vi.fn()
  await mw({ method: 'GET', path } as never, res as never, next)
  return { called: next.mock.calls.length > 0, ids: can.mock.calls.map((c) => c[2]?.id), status: res.statusCode }
}

describe('iamAccessMiddleware applies a deny on a literal id in whatever case the client sends it', () => {
  it.each([['/users/EXPORT'], ['/users/Export'], ['/users/eXpOrT']])(
    'denies %s, which Express serves from the /users/export route',
    async (path) => {
      expect(await runExport(path)).toMatchObject({ called: false, status: 403 })
    },
  )

  it('control: the lower-case path is denied too, with one check', async () => {
    expect(await runExport('/users/export')).toEqual({ called: false, ids: ['export'], status: 403 })
  })

  it('control: another id in mixed case is allowed, after a check in each case', async () => {
    expect(await runExport('/users/AbC')).toEqual({ called: true, ids: ['AbC', 'abc'], status: 0 })
  })

  it('control: a lower-case id costs one check', async () => {
    expect(await runExport('/users/42')).toEqual({ called: true, ids: ['42'], status: 0 })
  })

  // NOTE: an ASCII id is scanned for an upper-case letter in place, so a lower-case one allocates no copy. An id with
  // any other character is compared with its lower case, as every letter outside ASCII has its own rules.
  it.each([
    ['/users/\u00c4bc', ['\u00c4bc', '\u00e4bc']],
    ['/users/a\u00c4bc', ['a\u00c4bc', 'a\u00e4bc']],
    ['/users/\u00e9XPORT', ['\u00e9XPORT', '\u00e9xport']],
  ])('checks %s in each case, as an upper-case letter outside ASCII reads', async (path, ids) => {
    expect(await runExport(path)).toEqual({ called: true, ids, status: 0 })
  })

  it('control: a lower-case id outside ASCII costs one check', async () => {
    expect(await runExport('/users/\u00e4bc')).toEqual({ called: true, ids: ['\u00e4bc'], status: 0 })
  })

  // SECURITY: an extractor that answers a promise takes the path that awaits the answers first, and the second check
  // must run there too, or an async `getScope` brings the deny on `export` back to missing.
  it.each([
    ['getScope', { getScope: async () => undefined }],
    ['getEnvironment', { getEnvironment: async () => ({}) }],
    ['getAction', { getAction: async () => 'read' }],
  ] as const)('denies /users/EXPORT with an async %s, after a check in each case', async (_label, opts) => {
    expect(await runExport('/users/EXPORT', opts as never)).toEqual({
      called: false,
      ids: ['EXPORT', 'export'],
      status: 403,
    })
  })

  it('control: an async extractor on a lower-case id costs one check', async () => {
    const opts = { getScope: async () => undefined }
    expect(await runExport('/users/42', opts as never)).toEqual({ called: true, ids: ['42'], status: 0 })
  })

  it('control: a getResource of the app is checked as it answers, once', async () => {
    const getResource = () => ({ attributes: {}, id: 'Export', type: 'users' })
    expect(await runExport('/users/EXPORT', { getResource })).toEqual({ called: true, ids: ['Export'], status: 0 })
  })
})

// SECURITY: the pages showed a `getResource` of the app's own for adding attributes, which drops both checks above: an
// upper-case type is read as it was sent, and an upper-case id only as sent. `getResourceAttributes` loads them for the
// resource the default read from the path, and keeps both checks.
describe('iamAccessMiddleware keeps its case checks with getResourceAttributes', () => {
  it.each([['/ADMIN/1'], ['/Admin/1']])('denies %s', async (path) => {
    const engine = await denyAdminEngine()
    const loader = vi.fn(() => ({}))
    const mw = iamAccessMiddleware(engine, { getResourceAttributes: loader, getUserId: () => 'u1' })
    const res = makeRes()
    const next = vi.fn()
    await mw({ method: 'GET', path } as never, res as never, next)
    expect({ called: next.mock.calls.length > 0, status: res.statusCode }).toEqual({ called: false, status: 403 })
    // The type the engine refuses is not loaded.
    expect(loader).not.toHaveBeenCalled()
  })

  it.each([['/users/EXPORT'], ['/users/Export']])('denies %s, checking the id in lower case too', async (path) => {
    const loader = vi.fn((_req: unknown, ctx: { resourceId: string | undefined }) => ({ row: ctx.resourceId ?? '' }))
    expect(await runExport(path, { getResourceAttributes: loader })).toMatchObject({
      called: false,
      ids: [path.slice('/users/'.length), 'export'],
      status: 403,
    })
    // Each id is checked with its own row.
    expect(loader.mock.calls.map((c) => c[1].resourceId)).toEqual([path.slice('/users/'.length), 'export'])
  })

  it('refuses an id a file system folds further before it loads anything', async () => {
    const loader = vi.fn(() => {
      throw new Error('no such row')
    })
    const onError = vi.fn((_err: Error, _req: unknown, res: MockRes) => {
      res.status(500).json({})
    })
    const { called, status } = await runExport('/users/\u017fecret', {
      getResourceAttributes: loader,
      onError: onError as never,
    })
    expect({ called, status }).toEqual({ called: false, status: 500 })
    expect(loader).not.toHaveBeenCalled()
    expect((onError.mock.calls[0]?.[0] as { code?: string }).code).toBe('IAM_VALIDATION_FAILED')
  })

  it('control: a lower-case id is loaded and checked once', async () => {
    const loader = vi.fn(() => ({}))
    expect(await runExport('/users/42', { getResourceAttributes: loader })).toEqual({
      called: true,
      ids: ['42'],
      status: 0,
    })
    expect(loader).toHaveBeenCalledOnce()
  })
})
