import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../adapters/memory'
import { IamEngine } from '../../core/engine'
import type { AccessControl } from '../../core/types'
import { iamAdminRouter } from '../express'
import { iamBindAdminRouter } from '../hono'
import { createIamAdminOperations } from '../nest'
import { createIamAdminHandlers } from '../next'

// Drives one malformed admin request through all four admin routers' real entry points and requires one answer:
// the same status and the same length limit, whichever adapter is mounted.
type Action = 'read' | 'create'
type ResourceType = 'post'
type RoleId = 'editor'
type Scope = 'org-1'

const editorRole: AccessControl.IRole<Action, ResourceType, RoleId, Scope> = {
  id: 'editor',
  name: 'Editor',
  permissions: [{ action: 'create', resource: 'post' }],
}

function makeEngine() {
  const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({ assignments: {}, roles: [editorRole] })
  return {
    adapter,
    engine: new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 0 }),
  }
}

/** What every adapter run is reduced to, so the four can be compared at all. */
interface Attempt {
  /** The HTTP status the caller would receive. */
  status: number
  /** Every role id written to the store, scoped or not. */
  written: readonly string[]
}

async function written(adapter: IamMemoryAdapter<Action, ResourceType, RoleId, Scope>): Promise<readonly string[]> {
  const unscoped = await adapter.getSubjectRoles('u1')
  const scoped = await adapter.getSubjectScopedRoles('u1')
  return [...unscoped, ...scoped.map((s) => s.role)]
}

type Handler = (...args: never[]) => Promise<unknown> | unknown

/** What a script on the admin's own page sends, and what the routers read a body under. */
const JSON_HEADERS: Readonly<Record<string, string>> = { 'content-type': 'application/json', host: 'example.com' }

function recordingRouter(): { handlers: Record<string, Handler>; router: Record<string, unknown> } {
  const handlers: Record<string, Handler> = {}
  const record = (method: string) => (path: string, h: Handler) => {
    handlers[`${method} ${path}`] = h
  }
  return {
    handlers,
    router: {
      delete: vi.fn(record('DELETE')),
      get: vi.fn(record('GET')),
      post: vi.fn(record('POST')),
      put: vi.fn(record('PUT')),
    },
  }
}

async function expressAssign(body: unknown, id = 'u1', headers = JSON_HEADERS): Promise<Attempt> {
  const { adapter, engine } = makeEngine()
  const { handlers, router } = recordingRouter()
  // INFO: the Express host parses the body and answers 400 for malformed JSON before any handler runs.
  iamAdminRouter(engine, { authorize: () => true, onError: (_e, _q, res) => res.status(500).json({}) })(
    () => router as never,
  )
  const res = {
    statusCode: 200,
    json() {
      return this
    },
    status(code: number) {
      this.statusCode = code
      return this
    },
  }
  await handlers['POST /subjects/:id/roles']!({ body, headers, method: 'POST', params: { id } } as never, res as never)
  return { status: res.statusCode, written: await written(adapter) }
}

/** @param json - Stands in for hono's parser, so a case can make it throw like a truncated upload. */
async function honoAssign(json: () => Promise<unknown>, id = 'u1', headers = JSON_HEADERS): Promise<Attempt> {
  const { adapter, engine } = makeEngine()
  const { handlers, router } = recordingRouter()
  iamBindAdminRouter(router as never, engine, {
    authorize: () => true,
    onError: () => new Response(null, { status: 500 }),
  })
  const ctx = {
    json: (data: unknown, status = 200) => new Response(JSON.stringify(data), { status }),
    req: {
      header: (name: string) => headers[name],
      json,
      method: 'POST',
      param: (name: string) => (name === 'id' ? id : undefined),
      path: '/subjects/u1/roles',
      url: 'https://example.com/subjects/u1/roles',
    },
  }
  const res = (await handlers['POST /subjects/:id/roles']!(ctx as never)) as Response
  return { status: res.status, written: await written(adapter) }
}

async function nextAssign(rawBody: string, id = 'u1', headers = JSON_HEADERS): Promise<Attempt> {
  const { adapter, engine } = makeEngine()
  const handlers = createIamAdminHandlers<Action, ResourceType, RoleId, Scope>(engine, {
    authorize: () => true,
    onError: () => Response.json({}, { status: 500 }),
  })
  const req = new Request('https://example.com/api/admin/subjects/u1/roles', { body: rawBody, headers, method: 'POST' })
  const res = await handlers.assignRole(req, { params: { id } })
  return { status: res.status, written: await written(adapter) }
}

async function nestAssign(body: unknown, id = 'u1', headers = JSON_HEADERS): Promise<Attempt> {
  const { adapter, engine } = makeEngine()
  const ops = createIamAdminOperations<Action, ResourceType, RoleId, Scope>(engine, { authorize: () => true })
  // Nest throws rather than writing a response, and its filter reads the status off the error's `statusCode`.
  const req = {
    headers,
    method: 'POST',
    path: '/admin/subjects/u1/roles',
    route: { path: '/admin/subjects/:id/roles' },
  }
  let status = 200
  try {
    await ops.assignRole(req as never, id, body as never)
  } catch (err) {
    const code: unknown = (err as { statusCode?: unknown }).statusCode
    status = typeof code === 'number' ? code : 500
  }
  return { status, written: await written(adapter) }
}

/** Runs one body through all four adapters. */
async function allFour(body: unknown, id = 'u1', headers = JSON_HEADERS): Promise<Record<string, Attempt>> {
  return {
    express: await expressAssign(body, id, headers),
    hono: await honoAssign(async () => body, id, headers),
    nest: await nestAssign(body, id, headers),
    next: await nextAssign(JSON.stringify(body), id, headers),
  }
}

// SECURITY: a browser attaches the admin's cookies to a write that another page sends. Each router must refuse one
// from another origin, a sibling subdomain included, and one that is not JSON, which a form or a beacon can send.
describe('the four admin routers refuse a write that a page on another site could send', () => {
  const SAME_ORIGIN = { ...JSON_HEADERS, 'sec-fetch-site': 'same-origin' }

  // Control: a router that refused every browser write would satisfy every refusal below.
  it('a JSON write from the same origin is written by all four', async () => {
    for (const [name, attempt] of Object.entries(await allFour({ roleId: 'editor' }, 'u1', SAME_ORIGIN))) {
      expect(attempt.status, name).toBe(200)
      expect(attempt.written, name).toEqual(['editor'])
    }
  })

  it.each([
    ['a sibling subdomain', { ...JSON_HEADERS, 'sec-fetch-site': 'same-site' }],
    ['another site', { ...JSON_HEADERS, 'sec-fetch-site': 'cross-site' }],
    ['a browser that sends only Origin', { ...JSON_HEADERS, origin: 'https://shop.example.com' }],
    ['a text/plain body', { ...SAME_ORIGIN, 'content-type': 'text/plain;charset=UTF-8' }],
    ['a form', { 'content-type': 'application/x-www-form-urlencoded', host: 'example.com' }],
    ['a body with no type', { host: 'example.com' }],
  ])('a write from %s is a 403 on all four, and writes nothing', async (_label, headers) => {
    for (const [name, attempt] of Object.entries(await allFour({ roleId: 'editor' }, 'u1', headers))) {
      expect(attempt.status, name).toBe(403)
      expect(attempt.written, name).toEqual([])
    }
  })
})

describe('the four admin routers answer one bad request the same way', () => {
  // Control: an adapter that refused everything would satisfy every assertion below.
  it('a well-formed assignment is written by all four', async () => {
    for (const [name, attempt] of Object.entries(await allFour({ roleId: 'editor', scope: 'org-1' }))) {
      expect(attempt.written, name).toEqual(['editor'])
      expect(attempt.status, name).toBe(200)
    }
  })

  it.each([
    ['a blank roleId', { roleId: '   ' }],
    ['a tab-only roleId', { roleId: '\t' }],
    ['an empty roleId', { roleId: '' }],
    ['a missing roleId', {}],
    ['a numeric roleId', { roleId: 7 }],
    ['a blank scope', { roleId: 'editor', scope: ' ' }],
    ['an explicit null scope', { roleId: 'editor', scope: null }],
    ['a non-object body', 'editor'],
  ])('%s is a 400 on all four, and writes nothing', async (_label, body) => {
    for (const [name, attempt] of Object.entries(await allFour(body))) {
      expect(attempt.status, name).toBe(400)
      expect(attempt.written, name).toEqual([])
    }
  })

  it('a blank :id is a 400 on all four, and writes nothing', async () => {
    for (const [name, attempt] of Object.entries(await allFour({ roleId: 'editor' }, '  '))) {
      expect(attempt.status, name).toBe(400)
      expect(attempt.written, name).toEqual([])
    }
  })
})

describe('the length cap on an admin id is the same on all four', () => {
  // 1024 is the engine's own cap (`assertNonEmptyStringParam`), so the edge refuses exactly what the engine would.
  it('a 200-char roleId is not refused for its length by any adapter', async () => {
    // Under the cap but not a real role: the engine refuses it, and all four must fail the same way.
    const statuses = Object.values(await allFour({ roleId: 'x'.repeat(200) })).map((a) => a.status)
    expect(new Set(statuses).size).toBe(1)
    expect(statuses[0]).not.toBe(400)
  })

  it('a 1025-char :id is a 400 on all four', async () => {
    for (const [name, attempt] of Object.entries(await allFour({ roleId: 'editor' }, 'x'.repeat(1025)))) {
      expect(attempt.status, name).toBe(400)
      expect(attempt.written, name).toEqual([])
    }
  })

  it('a 1025-char roleId is a 400 on all four', async () => {
    for (const [name, attempt] of Object.entries(await allFour({ roleId: 'x'.repeat(1025) }))) {
      expect(attempt.status, name).toBe(400)
      expect(attempt.written, name).toEqual([])
    }
  })
})

// Hono and next parse inside the handler, so a `SyntaxError` must be a 400, not a retryable 500.
// Express and nest hosts parse the body and answer 400 themselves.
describe("a body that is not JSON is the caller's mistake on the adapters that parse it", () => {
  it('hono answers 400 rather than routing a SyntaxError to onError', async () => {
    const attempt = await honoAssign(() => Promise.reject(new SyntaxError('Unexpected end of JSON input')))
    expect(attempt.status).toBe(400)
    expect(attempt.written).toEqual([])
  })

  it('next answers 400 for a truncated body', async () => {
    const attempt = await nextAssign('{"roleId": "edi')
    expect(attempt.status).toBe(400)
    expect(attempt.written).toEqual([])
  })

  it('the refusal does not echo the unparsable bytes back to the caller', async () => {
    // SECURITY: the parser's message quotes the caller-controlled input.
    const { engine } = makeEngine()
    const handlers = createIamAdminHandlers<Action, ResourceType, RoleId, Scope>(engine, { authorize: () => true })
    const req = new Request('https://example.com/api/admin/subjects/u1/roles', {
      body: '{"roleId": "s3cr3t-tenant-name',
      headers: { 'content-type': 'application/json' },
      method: 'POST',
    })
    const res = await handlers.assignRole(req, { params: { id: 'u1' } })
    expect(await res.text()).not.toContain('s3cr3t-tenant-name')
  })
})

// SECURITY: the routers read only `roleId` and `scope`, so a body with `expiresAt`, `startsAt` or `attributes` was
// answered 200 and stored a permanent grant with no attributes, where the engine call refuses what it cannot store.
describe('the four admin routers refuse an assignment body key they do not read', () => {
  it.each([
    ['expiresAt', { expiresAt: '2027-01-01T00:00:00Z', roleId: 'editor' }],
    ['startsAt', { roleId: 'editor', startsAt: '2027-01-01T00:00:00Z' }],
    ['attributes', { attributes: { reason: 'oncall' }, roleId: 'editor' }],
    ['a misspelt scope', { roleId: 'editor', scopes: 'org-1' }],
  ])('a body with %s is a 400 on all four, and writes nothing', async (_label, body) => {
    for (const [name, attempt] of Object.entries(await allFour(body))) {
      expect(attempt.status, name).toBe(400)
      expect(attempt.written, name).toEqual([])
    }
  })
})

// A `+json` write was taken on Hono and Next, which parse any type, and refused 400 on Express and Nest, whose default
// body parser reads `application/json` alone, with a message that blamed the body.
describe('a write the routers cannot all read gets one answer', () => {
  it('an application/merge-patch+json write is a 403 on all four, and writes nothing', async () => {
    const headers = { ...JSON_HEADERS, 'content-type': 'application/merge-patch+json', 'sec-fetch-site': 'same-origin' }
    for (const [name, attempt] of Object.entries(await allFour({ roleId: 'editor' }, 'u1', headers))) {
      expect(attempt.status, name).toBe(403)
      expect(attempt.written, name).toEqual([])
    }
  })
})

// SECURITY: any truthy `includeErrorMessage` turned it on, so `'false'` from an env var put driver messages into the
// audit event. A value that is not a boolean is refused when the router is built, as `csrfCheck` is.
describe('the four admin routers refuse an includeErrorMessage that is not a boolean', () => {
  const { engine } = makeEngine()
  const authorize = () => true
  it.each([
    ['express', () => iamAdminRouter(engine, { authorize, includeErrorMessage: 'false' as never })],
    [
      'hono',
      () =>
        iamBindAdminRouter(recordingRouter().router as never, engine, {
          authorize,
          includeErrorMessage: 'false' as never,
        }),
    ],
    ['next', () => createIamAdminHandlers(engine, { authorize, includeErrorMessage: 'false' as never })],
    ['nest', () => createIamAdminOperations(engine, { authorize, includeErrorMessage: 'false' as never })],
  ])('%s', (_name, build) => {
    expect(build).toThrow(
      expect.objectContaining({
        code: 'IAM_SERVER_OPTION_INVALID',
        meta: expect.objectContaining({ option: 'includeErrorMessage', reason: 'not-a-boolean' }),
      }),
    )
  })
})

// SECURITY: the reads answered with no Cache-Control, so a cache in front of the app with a TTL rule that ignores
// cookies kept the policy catalog and handed it to anyone. Each router now says `no-store`.
describe('the four admin routers answer their reads with Cache-Control: no-store', () => {
  it.each(['GET /policies', 'GET /roles'])('express %s', async (route) => {
    const { engine } = makeEngine()
    const { handlers, router } = recordingRouter()
    iamAdminRouter(engine, { authorize: () => true })(() => router as never)
    const headers: Record<string, string> = {}
    const res = {
      json() {
        return this
      },
      setHeader(name: string, value: string) {
        headers[name.toLowerCase()] = value
      },
      status() {
        return this
      },
    }
    await handlers[route]!({ headers: JSON_HEADERS, method: 'GET' } as never, res as never)
    expect(headers['cache-control']).toBe('no-store')
  })

  it.each(['GET /policies', 'GET /roles'])('hono %s', async (route) => {
    const { engine } = makeEngine()
    const { handlers, router } = recordingRouter()
    iamBindAdminRouter(router as never, engine, { authorize: () => true })
    const ctx = {
      json: (data: unknown, status = 200) => new Response(JSON.stringify(data), { status }),
      req: { header: () => undefined, method: 'GET', path: '/roles', url: 'https://example.com/roles' },
    }
    const res = (await handlers[route]!(ctx as never)) as Response
    expect(res.status).toBe(200)
    expect(res.headers.get('cache-control')).toBe('no-store')
  })

  it.each(['listPolicies', 'listRoles'] as const)('next %s', async (operation) => {
    const { engine } = makeEngine()
    const h = createIamAdminHandlers<Action, ResourceType, RoleId, Scope>(engine, { authorize: () => true })
    const res = await h[operation](new Request('https://example.com/api/admin/roles'))
    expect(res.status).toBe(200)
    expect(res.headers.get('cache-control')).toBe('no-store')
  })

  it.each(['listPolicies', 'listRoles'] as const)('nest %s, on Express, sets it on the response', async (operation) => {
    const { engine } = makeEngine()
    const ops = createIamAdminOperations<Action, ResourceType, RoleId, Scope>(engine, { authorize: () => true })
    const headers: Record<string, string> = {}
    const req = {
      headers: {},
      method: 'GET',
      res: {
        setHeader(name: string, value: string) {
          headers[name.toLowerCase()] = value
        },
      },
    }
    expect(Array.isArray(await ops[operation](req as never))).toBe(true)
    expect(headers['cache-control']).toBe('no-store')
  })
})

// SECURITY: the routers had no scoped revoke, and the server pages told readers to add their own beside the router,
// where the router's CSRF check, authorize and audit never ran, so a signed-out caller lifted a scoped ban. Each router
// now ships `DELETE /subjects/:id/roles/:roleId/scopes/:scope`, gated as every other write.
describe('the four admin routers revoke a scoped role through their own gate', () => {
  const SCOPED_ROUTE = 'DELETE /subjects/:id/roles/:roleId/scopes/:scope'
  interface IScopedRun {
    authorize?: () => boolean
    headers?: Readonly<Record<string, string>>
    onAdminMutation?: (event: unknown) => void
  }

  async function seeded() {
    const made = makeEngine()
    await made.adapter.assignRole('u1', 'editor')
    await made.adapter.assignRole('u1', 'editor', 'org-1')
    return made
  }

  const runs: Record<string, (opts: IScopedRun) => Promise<{ status: number; scoped: number; unscoped: number }>> = {
    async express(opts) {
      const { adapter, engine } = await seeded()
      const { handlers, router } = recordingRouter()
      iamAdminRouter(engine, { authorize: opts.authorize ?? (() => true), onAdminMutation: opts.onAdminMutation })(
        () => router as never,
      )
      const res = {
        statusCode: 200,
        json() {
          return this
        },
        status(code: number) {
          this.statusCode = code
          return this
        },
      }
      await handlers[SCOPED_ROUTE]!(
        {
          headers: opts.headers ?? JSON_HEADERS,
          method: 'DELETE',
          params: { id: 'u1', roleId: 'editor', scope: 'org-1' },
        } as never,
        res as never,
      )
      return { ...(await counts(adapter)), status: res.statusCode }
    },
    async hono(opts) {
      const { adapter, engine } = await seeded()
      const { handlers, router } = recordingRouter()
      iamBindAdminRouter(router as never, engine, {
        authorize: opts.authorize ?? (() => true),
        onAdminMutation: opts.onAdminMutation,
      })
      const headers = opts.headers ?? JSON_HEADERS
      const params: Record<string, string> = { id: 'u1', roleId: 'editor', scope: 'org-1' }
      const ctx = {
        json: (data: unknown, status = 200) => new Response(JSON.stringify(data), { status }),
        req: {
          header: (name: string) => headers[name],
          method: 'DELETE',
          param: (name: string) => params[name],
          path: '/subjects/u1/roles/editor/scopes/org-1',
          url: 'https://example.com/subjects/u1/roles/editor/scopes/org-1',
        },
      }
      const res = (await handlers[SCOPED_ROUTE]!(ctx as never)) as Response
      return { ...(await counts(adapter)), status: res.status }
    },
    async next(opts) {
      const { adapter, engine } = await seeded()
      const h = createIamAdminHandlers<Action, ResourceType, RoleId, Scope>(engine, {
        authorize: opts.authorize ?? (() => true),
        onAdminMutation: opts.onAdminMutation,
      })
      const req = new Request('https://example.com/api/admin/subjects/u1/roles/editor/scopes/org-1', {
        headers: opts.headers ?? JSON_HEADERS,
        method: 'DELETE',
      })
      const res = await h.revokeScopedRole(req, { params: { id: 'u1', roleId: 'editor', scope: 'org-1' } })
      return { ...(await counts(adapter)), status: res.status }
    },
    async nest(opts) {
      const { adapter, engine } = await seeded()
      const ops = createIamAdminOperations<Action, ResourceType, RoleId, Scope>(engine, {
        authorize: opts.authorize ?? (() => true),
        onAdminMutation: opts.onAdminMutation,
      })
      const req = {
        headers: opts.headers ?? JSON_HEADERS,
        method: 'DELETE',
        path: '/admin/subjects/u1/roles/editor/scopes/org-1',
        route: { path: '/admin/subjects/:id/roles/:roleId/scopes/:scope' },
      }
      let status = 200
      try {
        await ops.revokeScopedRole(req as never, 'u1', 'editor', 'org-1')
      } catch (err) {
        const code: unknown = (err as { statusCode?: unknown }).statusCode
        status = typeof code === 'number' ? code : 500
      }
      return { ...(await counts(adapter)), status }
    },
  }

  async function counts(adapter: IamMemoryAdapter<Action, ResourceType, RoleId, Scope>) {
    return {
      scoped: (await adapter.getSubjectScopedRoles('u1')).length,
      unscoped: (await adapter.getSubjectRoles('u1')).length,
    }
  }

  it.each(Object.keys(runs))('%s revokes the scoped grant alone, and audits it', async (name) => {
    const events: unknown[] = []
    const outcome = await runs[name]!({ onAdminMutation: (e) => events.push(e) })
    expect(outcome).toEqual({ scoped: 0, status: 200, unscoped: 1 })
    await new Promise((r) => setTimeout(r, 0))
    expect(events).toEqual([
      expect.objectContaining({ action: 'delete', success: true, target: 'role-assignment', targetId: 'u1' }),
    ])
  })

  it.each(Object.keys(runs))('%s refuses one another site sends, and revokes nothing', async (name) => {
    const outcome = await runs[name]!({ headers: { ...JSON_HEADERS, 'sec-fetch-site': 'cross-site' } })
    expect(outcome).toEqual({ scoped: 1, status: 403, unscoped: 1 })
  })

  it.each(Object.keys(runs))('%s refuses a caller authorize refuses, and revokes nothing', async (name) => {
    const outcome = await runs[name]!({ authorize: () => false })
    expect(outcome).toEqual({ scoped: 1, status: 401, unscoped: 1 })
  })
})
