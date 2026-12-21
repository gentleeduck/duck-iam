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
