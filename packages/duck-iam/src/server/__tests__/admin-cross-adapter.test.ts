import { describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../adapters/memory'
import { IamEngine } from '../../core/engine'
import { fail } from '../../core/errors'
import { iamAdminRouter } from '../express'
import { type IamAdminAudit, iamDefaultCsrfCheck } from '../generic'
import { iamBindAdminRouter } from '../hono'
import { createIamAdminOperations } from '../nest'
import { createIamAdminHandlers } from '../next'

// Cross-adapter clauses for the four admin routers (validation, audit, gate), the highest-privilege surface.
// Each runner reduces its adapter to one `IOutcome`, since express, hono, next and nest answer in different shapes.
interface IOutcome {
  /** HTTP status, where the adapter produces one. `undefined` when it threw instead. */
  readonly status: number | undefined
  /** What the adapter threw, if anything. */
  readonly thrown: unknown
  /** Every `engine.admin.assignRole` call that actually reached the engine. */
  readonly assigned: readonly unknown[][]
  /** Audit events the adapter fired. */
  readonly events: readonly IamAdminAudit.IEvent[]
  /** The answered body, where the runner reads one. */
  readonly body?: unknown
}

interface IAdminRunner {
  readonly name: string
  /** `POST /subjects/:id/roles`. `params` may deliberately be missing `id`. */
  assignRole(opts: IRunOpts, params: Record<string, string>, body: unknown): Promise<IOutcome>
  /** `PUT /policies`. */
  savePolicy(opts: IRunOpts, body: unknown): Promise<IOutcome>
}

interface IRunOpts {
  authorize?: (req: never) => unknown
  csrfCheck?: ((req: never) => boolean) | false
  getMutationActor?: (actor: object) => string | undefined
  allowStringActor?: boolean
  /** What `engine.admin.assignRole` does once called: nothing (the default), the memory store's own work, or throw. */
  store?: 'real' | Error
}

const POLICY = { algorithm: 'deny-overrides', id: 'p-audit', name: 'P', rules: [] }

function makeEngine() {
  const adapter = new IamMemoryAdapter({
    assignments: { 'user-1': ['editor'] },
    roles: [{ id: 'editor', name: 'Editor', permissions: [{ action: 'read', resource: 'post' }] }],
  })
  return new IamEngine({ adapter, cacheTTL: 0 })
}

/** Engine plus the recorders every runner shares. */
function makeHarness(opts: IRunOpts) {
  const engine = makeEngine()
  const assigned: unknown[][] = []
  const original = engine.admin.assignRole.bind(engine.admin)
  vi.spyOn(engine.admin, 'assignRole').mockImplementation(async (...args: unknown[]) => {
    assigned.push(args)
    if (opts.store instanceof Error) throw opts.store
    if (opts.store === 'real') await (original as (...a: unknown[]) => Promise<void>)(...args)
  })
  const events: IamAdminAudit.IEvent[] = []
  const adminOpts = {
    authorize: opts.authorize ?? (() => true),
    csrfCheck: opts.csrfCheck ?? false,
    ...(opts.getMutationActor ? { getMutationActor: opts.getMutationActor } : {}),
    ...(opts.allowStringActor !== undefined ? { allowStringActor: opts.allowStringActor } : {}),
    onAdminMutation: (e: IamAdminAudit.IEvent) => {
      events.push(e)
    },
  }
  return { adminOpts, assigned, engine, events }
}

/** Runs `fn`, turning a throw into part of the outcome rather than a failure. */
async function capture(
  fn: () => Promise<number | undefined | { status: number | undefined; body: unknown }>,
  assigned: unknown[][],
  events: IamAdminAudit.IEvent[],
): Promise<IOutcome> {
  try {
    const answer = await fn()
    await new Promise((r) => setTimeout(r, 0))
    if (typeof answer === 'object')
      return { assigned, body: answer.body, events, status: answer.status, thrown: undefined }
    return { assigned, events, status: answer, thrown: undefined }
  } catch (err) {
    await new Promise((r) => setTimeout(r, 0))
    return { assigned, events, status: undefined, thrown: err }
  }
}

const expressRunner: IAdminRunner = {
  name: 'express',
  async assignRole(opts, params, body) {
    const { adminOpts, assigned, engine, events } = makeHarness(opts)
    const { call, res } = mountExpress(engine, adminOpts)
    return capture(
      async () => {
        await call('POST /subjects/:id/roles', { body, method: 'POST', params })
        return { body: res.body, status: res.statusCode }
      },
      assigned,
      events,
    )
  },
  async savePolicy(opts, body) {
    const { adminOpts, assigned, engine, events } = makeHarness(opts)
    const { call, res } = mountExpress(engine, adminOpts)
    return capture(
      async () => {
        await call('PUT /policies', { body, method: 'PUT' })
        return res.statusCode
      },
      assigned,
      events,
    )
  },
}

function mountExpress(engine: ReturnType<typeof makeEngine>, adminOpts: object) {
  type Handler = (req: never, res: never) => Promise<void> | void
  const handlers: Record<string, Handler> = {}
  const record = (verb: string) => (path: string, h: Handler) => {
    handlers[`${verb} ${path}`] = h
  }
  const router = {
    delete: vi.fn(record('DELETE')),
    get: vi.fn(record('GET')),
    post: vi.fn(record('POST')),
    put: vi.fn(record('PUT')),
  }
  const res = {
    body: undefined as unknown,
    json(b: unknown) {
      this.body = b
    },
    status(code: number) {
      this.statusCode = code
      return this
    },
    statusCode: 200,
  }
  // No `onError` override, so the status is the adapter's own answer.
  iamAdminRouter(engine, adminOpts as never)(() => router as never)
  const call = (key: string, req: unknown) => handlers[key]?.(req as never, res as never)
  return { call, res }
}

const honoRunner: IAdminRunner = {
  name: 'hono',
  async assignRole(opts, params, body) {
    const { adminOpts, assigned, engine, events } = makeHarness(opts)
    const { answered } = mountHono(engine, adminOpts)
    return capture(
      async () => {
        const status = await answered('POST /subjects/:id/roles', {
          body,
          method: 'POST',
          params,
          path: '/subjects/x/roles',
        })
        return status
      },
      assigned,
      events,
    )
  },
  async savePolicy(opts, body) {
    const { adminOpts, assigned, engine, events } = makeHarness(opts)
    const { call } = mountHono(engine, adminOpts)
    return capture(() => call('PUT /policies', { body, method: 'PUT', path: '/policies' }), assigned, events)
  },
}

function mountHono(engine: ReturnType<typeof makeEngine>, adminOpts: object) {
  type Handler = (c: unknown) => Promise<Response> | Response
  const handlers: Record<string, Handler> = {}
  const record = (verb: string) => (path: string, h: Handler) => {
    handlers[`${verb} ${path}`] = h
  }
  const router = {
    delete: vi.fn(record('DELETE')),
    get: vi.fn(record('GET')),
    post: vi.fn(record('POST')),
    put: vi.fn(record('PUT')),
  }
  iamBindAdminRouter(router, engine, adminOpts as never)
  const call = async (
    key: string,
    o: { params?: Record<string, string>; body?: unknown; method: string; path: string },
  ): Promise<number> => {
    const ctx = {
      json: (data: unknown, status?: number) => ({ data, status: status ?? 200 }),
      req: {
        header: () => undefined,
        json: async () => o.body,
        method: o.method,
        param: (n: string) => o.params?.[n],
        path: o.path,
      },
    }
    const out = await handlers[key]?.(ctx as never)
    return (out as unknown as { status: number }).status
  }
  /** As `call`, with the body the handler answered. */
  const answered = async (
    key: string,
    o: { params?: Record<string, string>; body?: unknown; method: string; path: string },
  ): Promise<{ status: number; body: unknown }> => {
    const ctx = {
      json: (data: unknown, status?: number) => ({ data, status: status ?? 200 }),
      req: {
        header: () => undefined,
        json: async () => o.body,
        method: o.method,
        param: (n: string) => o.params?.[n],
        path: o.path,
      },
    }
    const out = (await handlers[key]?.(ctx as never)) as unknown as { status: number; data: unknown }
    return { body: out.data, status: out.status }
  }
  return { answered, call }
}

const nextRunner: IAdminRunner = {
  name: 'next',
  async assignRole(opts, params, body) {
    const { adminOpts, assigned, engine, events } = makeHarness(opts)
    const h = createIamAdminHandlers(engine, adminOpts as never)
    const req = new Request('https://x.test/api/admin/subjects/x/roles', {
      body: JSON.stringify(body),
      headers: { 'content-type': 'application/json' },
      method: 'POST',
    })
    return capture(
      async () => {
        const res = await h.assignRole(req, { params } as never)
        return { body: await res.json().catch(() => undefined), status: res.status }
      },
      assigned,
      events,
    )
  },
  async savePolicy(opts, body) {
    const { adminOpts, assigned, engine, events } = makeHarness(opts)
    const h = createIamAdminHandlers(engine, adminOpts as never)
    const req = new Request('https://x.test/api/admin/policies', {
      body: JSON.stringify(body),
      headers: { 'content-type': 'application/json' },
      method: 'PUT',
    })
    return capture(async () => (await h.savePolicy(req, { params: {} } as never)).status, assigned, events)
  },
}

const nestRunner: IAdminRunner = {
  name: 'nest',
  async assignRole(opts, params, body) {
    const { adminOpts, assigned, engine, events } = makeHarness(opts)
    const ops = createIamAdminOperations(engine, adminOpts as never)
    const req = { headers: {}, method: 'POST', path: '/subjects/x/roles' }
    return capture(
      async () => {
        await ops.assignRole(req as never, params.id as never, body as never)
        return 200
      },
      assigned,
      events,
    )
  },
  async savePolicy(opts, body) {
    const { adminOpts, assigned, engine, events } = makeHarness(opts)
    const ops = createIamAdminOperations(engine, adminOpts as never)
    const req = { headers: {}, method: 'PUT', path: '/policies' }
    return capture(
      async () => {
        await ops.savePolicy(req as never, body as never)
        return 200
      },
      assigned,
      events,
    )
  },
}

const RUNNERS = [expressRunner, honoRunner, nextRunner, nestRunner]

/** Refused = the engine was never asked to make the grant. */
function wasRefused(out: IOutcome): boolean {
  return out.assigned.length === 0
}

/** The status the caller receives. Nest throws instead, and its filter reads the status off the error. */
function statusOf(out: IOutcome): number | undefined {
  return out.status ?? (out.thrown as { statusCode?: number } | undefined)?.statusCode
}

describe.each(RUNNERS.map((r) => [r.name, r] as const))('admin parity: %s', (_name, runner) => {
  describe('a role grant is refused unless the body and path say exactly what to grant', () => {
    const BAD_BODIES: [string, unknown][] = [
      ['an explicit null scope', { roleId: 'editor', scope: null }],
      ['a numeric roleId', { roleId: 7 }],
      ['an empty roleId', { roleId: '' }],
      ['a missing roleId', {}],
      ['a numeric scope', { roleId: 'editor', scope: 7 }],
      ['an empty scope', { roleId: 'editor', scope: '' }],
      ['an array body', ['editor']],
      ['a string body', 'editor'],
      ['a null body', null],
    ]

    it.each(BAD_BODIES)('%s never reaches engine.admin.assignRole', async (_label, body) => {
      expect(wasRefused(await runner.assignRole({}, { id: 'user-1' }, body))).toBe(true)
    })

    it('a missing :id never reaches the engine', async () => {
      expect(wasRefused(await runner.assignRole({}, {}, { roleId: 'editor' }))).toBe(true)
    })

    it('an empty :id never reaches the engine', async () => {
      expect(wasRefused(await runner.assignRole({}, { id: '' }, { roleId: 'editor' }))).toBe(true)
    })

    // Control: an adapter that refused everything would satisfy every clause above.
    it('a well-formed grant does reach the engine', async () => {
      const out = await runner.assignRole({}, { id: 'user-1' }, { roleId: 'editor', scope: 'org-1' })
      // The 4th argument is the actor options; `authorize` here answers `true`, which names no one.
      expect(out.assigned).toEqual([['user-1', 'editor', 'org-1', {}]])
    })

    it('a well-formed grant with no scope reaches the engine unscoped', async () => {
      const out = await runner.assignRole({}, { id: 'user-1' }, { roleId: 'editor' })
      expect(out.assigned).toEqual([['user-1', 'editor', undefined, {}]])
    })
  })

  // SECURITY: a grant the store refuses as the caller's mistake answers the registry's 4xx for its code. Up to 6.0.0
  // only IAM_VALIDATION_FAILED did, and a role the store does not hold answered 500, which invites a retry.
  describe("a write the store refuses as the caller's mistake answers its 4xx", () => {
    /** The code the caller is told: the JSON body's `code`, or on Nest the thrown error's. */
    const codeOf = (out: IOutcome): unknown =>
      (out.body as { code?: unknown } | undefined)?.code ?? (out.thrown as { code?: unknown } | undefined)?.code

    it('a role the store does not hold answers 404 IAM_ROLE_NOT_FOUND', async () => {
      const out = await runner.assignRole({ store: 'real' }, { id: 'user-1' }, { roleId: 'no-such-role' })
      expect(statusOf(out)).toBe(404)
      expect(codeOf(out)).toBe('IAM_ROLE_NOT_FOUND')
      expect(out.events.map((e) => e.success)).toEqual([false])
    })

    it('a wildcard scope on a grant answers 400 IAM_SCOPE_INVALID', async () => {
      const out = await runner.assignRole({ store: 'real' }, { id: 'user-1' }, { roleId: 'editor', scope: '*' })
      expect(statusOf(out)).toBe(400)
      expect(codeOf(out)).toBe('IAM_SCOPE_INVALID')
    })

    it.each([
      ['a plain Error', new Error('db down')],
      ['an IamError of a 5xx code', fail('IAM_UNREADABLE_ROLE', { adapter: 'x', detail: 'd', roleId: 'r' })],
      [
        'an error that only claims a 404',
        Object.assign(new Error('nope'), { code: 'IAM_ROLE_NOT_FOUND', expose: true, status: 404, statusCode: 404 }),
      ],
      [
        'an IamError-named error with a code the registry does not hold',
        Object.assign(new Error('nope'), { code: 'IAM_MADE_UP', name: 'IamError', status: 404 }),
      ],
    ])('control: %s still answers 500', async (_label, err) => {
      const out = await runner.assignRole({ store: err }, { id: 'user-1' }, { roleId: 'editor' })
      expect(statusOf(out)).toBe(500)
    })

    it('control: a grant the store takes still answers 2xx', async () => {
      const out = await runner.assignRole({ store: 'real' }, { id: 'user-1' }, { roleId: 'editor', scope: 'org-1' })
      expect(statusOf(out)).toBeLessThan(300)
    })
  })

  describe('the audit trail says what actually happened', () => {
    it('a refused grant is never recorded as a successful mutation', async () => {
      const out = await runner.assignRole({}, { id: 'user-1' }, { roleId: 7 })
      expect(out.events.every((e) => e.success === false)).toBe(true)
    })

    it('a boolean authorize answer is never recorded as the actor', async () => {
      // The documented `authorize: (req) => req.user?.role === 'admin'` returns a boolean, which names no one.
      const out = await runner.assignRole({ authorize: () => true }, { id: 'user-1' }, { roleId: 'editor' })
      expect(out.events.length).toBeGreaterThan(0)
      for (const e of out.events) expect(e.actor).toBeUndefined()
    })

    it('an actor that does name someone is kept', async () => {
      const out = await runner.assignRole(
        { authorize: () => ({ id: 'admin-7' }) },
        { id: 'user-1' },
        { roleId: 'editor' },
      )
      for (const e of out.events) expect(e.actor).toEqual({ id: 'admin-7' })
    })

    it('savePolicy records which policy was replaced', async () => {
      const out = await runner.savePolicy({}, POLICY)
      expect(out.events.length).toBeGreaterThan(0)
      for (const e of out.events) expect(e.targetId).toBe('p-audit')
    })

    it('a grant records the subject it was for', async () => {
      const out = await runner.assignRole({}, { id: 'user-1' }, { roleId: 'editor' })
      for (const e of out.events) expect(e.targetId).toBe('user-1')
    })
  })

  // SECURITY: an answer must say who acts to let the caller in. A claim as text, a role id (`editor` is one this store
  // holds), a plain object with no id and a class instance that holds no one each used to grant the role.
  describe('authorize admits only an answer that says who acts', () => {
    class PgResult {
      readonly command = 'SELECT'
      readonly rowCount = 0
      readonly rows: unknown[] = []
    }
    const REFUSED: [string, unknown][] = [
      ["the text 'false'", 'false'],
      ["the text 'denied'", 'denied'],
      ["the text '0'", '0'],
      ['a role id the store holds', 'editor'],
      ['a role id in another case', 'Editor'],
      ['a subject id as a bare string', 'admin-1'],
      ['an object whose allowed is false', { allowed: false }],
      ['an empty object', {}],
      ['an object that carries an error', { error: 'forbidden' }],
      ['a pg result with no rows', new PgResult()],
      ['a Map', new Map()],
      ['a Set', new Set()],
    ]

    it.each(REFUSED)('%s grants nothing and is answered 401', async (_label, answer) => {
      const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
      try {
        const out = await runner.assignRole({ authorize: () => answer }, { id: 'user-1' }, { roleId: 'editor' })
        expect(wasRefused(out)).toBe(true)
        expect(statusOf(out)).toBe(401)
        expect(out.events).toEqual([])
      } finally {
        warn.mockRestore()
      }
    })

    it('a pg result that getMutationActor names no one in grants nothing', async () => {
      const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
      try {
        const getMutationActor = (r: object) => ((r as PgResult).rows.length > 0 ? 'admin-1' : undefined)
        const out = await runner.assignRole(
          { authorize: () => new PgResult(), getMutationActor },
          { id: 'user-1' },
          { roleId: 'editor' },
        )
        expect(wasRefused(out)).toBe(true)
      } finally {
        warn.mockRestore()
      }
    })

    it('control: { id } grants, and the write names that actor', async () => {
      const out = await runner.assignRole({ authorize: () => ({ id: 'u1' }) }, { id: 'user-1' }, { roleId: 'editor' })
      expect(out.assigned).toHaveLength(1)
      expect(out.assigned[0]).toContainEqual({ actor: 'u1' })
    })

    it('control: a role saved under an actor id does not lock that actor out', async () => {
      // `editor` is a role this store holds. No row the admin API writes may admit or refuse a caller.
      const named = await runner.assignRole(
        { authorize: () => ({ id: 'editor' }) },
        { id: 'user-1' },
        { roleId: 'editor' },
      )
      expect(named.assigned).toHaveLength(1)
      const bare = await runner.assignRole(
        { allowStringActor: true, authorize: () => 'editor' },
        { id: 'user-1' },
        { roleId: 'editor' },
      )
      expect(bare.assigned).toHaveLength(1)
    })

    it('control: a class instance that getMutationActor names does grant, as that actor', async () => {
      class Admin {
        constructor(readonly id: string) {}
      }
      const out = await runner.assignRole(
        { authorize: () => new Admin('admin-1'), getMutationActor: (a) => (a as Admin).id },
        { id: 'user-1' },
        { roleId: 'editor' },
      )
      expect(out.assigned).toHaveLength(1)
      expect(out.events[0]?.success).toBe(true)
    })

    it("control: a subject id such as '1' grants when the app opts in with allowStringActor", async () => {
      const out = await runner.assignRole(
        { allowStringActor: true, authorize: () => '1' },
        { id: 'user-1' },
        { roleId: 'editor' },
      )
      expect(out.assigned).toHaveLength(1)
      expect(out.assigned[0]).toContainEqual({ actor: '1' })
    })
  })

  describe('the gate', () => {
    it('a csrfCheck that returns false refuses the grant', async () => {
      const out = await runner.assignRole({ csrfCheck: () => false }, { id: 'user-1' }, { roleId: 'editor' })
      expect(wasRefused(out)).toBe(true)
    })

    it('a csrfCheck that throws refuses the grant rather than escaping', async () => {
      // SECURITY: a predicate that cannot answer has not said yes.
      const out = await runner.assignRole(
        {
          csrfCheck: () => {
            throw new Error('boom')
          },
        },
        { id: 'user-1' },
        { roleId: 'editor' },
      )
      expect(wasRefused(out)).toBe(true)
      expect(String(out.thrown ?? '')).not.toContain('boom')
    })

    it('authorize returning false refuses the grant and fires no audit event', async () => {
      const out = await runner.assignRole({ authorize: () => false }, { id: 'user-1' }, { roleId: 'editor' })
      expect(wasRefused(out)).toBe(true)
      expect(out.events).toEqual([])
    })

    it('an authorize that throws refuses the grant as a server fault and fires no audit event', async () => {
      const authorize = () => {
        throw new Error('boom')
      }
      const out = await runner.assignRole({ authorize }, { id: 'user-1' }, { roleId: 'editor' })
      expect(wasRefused(out)).toBe(true)
      expect(statusOf(out)).toBe(500)
      expect(String(out.thrown ?? '')).not.toContain('boom')
      expect(out.events).toEqual([])
    })
  })
})

/** The admin routes the runners above leave out. */
const ROUTES = {
  listPolicies: { key: 'GET /policies', method: 'GET' },
  listRoles: { key: 'GET /roles', method: 'GET' },
  revokeRole: { key: 'DELETE /subjects/:id/roles/:roleId', method: 'DELETE' },
  saveRole: { key: 'PUT /roles', method: 'PUT' },
} as const

interface ICall {
  readonly route: keyof typeof ROUTES
  readonly body?: unknown
  readonly params?: Record<string, string>
}

/** One call to each adapter, reduced to the status the caller receives. */
const CALLERS: [
  string,
  (engine: ReturnType<typeof makeEngine>, opts: object, call: ICall) => Promise<number | undefined>,
][] = [
  [
    'express',
    async (engine, opts, { route, body, params = {} }) => {
      const { call, res } = mountExpress(engine, opts)
      await call(ROUTES[route].key, { body, method: ROUTES[route].method, params })
      return res.statusCode
    },
  ],
  [
    'hono',
    async (engine, opts, { route, body, params }) =>
      mountHono(engine, opts).call(ROUTES[route].key, { body, method: ROUTES[route].method, params, path: '/admin' }),
  ],
  [
    'next',
    async (engine, opts, { route, body, params = {} }) => {
      const init = { body: body === undefined ? undefined : JSON.stringify(body), method: ROUTES[route].method }
      const handlers = createIamAdminHandlers(engine, opts as never)
      return (await handlers[route](new Request('https://x.test/admin', init), { params } as never)).status
    },
  ],
  [
    'nest',
    async (engine, opts, { route, body, params = {} }) => {
      const ops = createIamAdminOperations(engine, opts as never)
      const req = { method: ROUTES[route].method }
      const run = async () => {
        if (route === 'saveRole') await ops.saveRole(req, body as never)
        else if (route === 'revokeRole') await ops.revokeRole(req, params.id as never, params.roleId as never)
        else await ops[route](req)
        return 200
      }
      return statusOf(await capture(run, [], []))
    },
  ],
]

/**
 * An `authorize` that asks a development engine's `check()`, which answers a decision object whether it allows or
 * denies. `user-1` may read a post; `user-2` may not.
 */
function developmentCheck(subject: string): () => Promise<unknown> {
  const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
  try {
    const adapter = new IamMemoryAdapter({
      assignments: { 'user-1': ['editor'] },
      roles: [{ id: 'editor', name: 'Editor', permissions: [{ action: 'read', resource: 'post' }] }],
    })
    const engine = new IamEngine({ adapter, cacheTTL: 0, mode: 'development' })
    return () => engine.check(subject, 'read', { attributes: {}, type: 'post' })
  } finally {
    warn.mockRestore()
  }
}

/** A development engine's `explain()` as an `authorize`: an object whether it allows or denies. */
function developmentExplain(subject: string): () => Promise<unknown> {
  const adapter = new IamMemoryAdapter({
    assignments: { 'user-1': ['editor'] },
    roles: [{ id: 'editor', name: 'Editor', permissions: [{ action: 'read', resource: 'post' }] }],
  })
  const engine = new IamEngine({ adapter, cacheTTL: 0, mode: 'development' })
  return () => engine.explain(subject, 'read', { attributes: {}, type: 'post' })
}

/** A Nest `HttpException` extends `Error`, as this stand-in does. */
class UnauthorizedException extends Error {}

describe.each(CALLERS)('admin parity on the other routes: %s', (_name, request) => {
  const root = { authorize: () => ({ id: 'root' }), csrfCheck: false }
  const boom = () => {
    throw new Error('boom')
  }
  const refusals = [
    ['a failed CSRF check', { authorize: () => ({ id: 'root' }), csrfCheck: () => false }, 403],
    ['a refused caller', { authorize: () => false, csrfCheck: false }, 401],
    ['an authorize that throws', { authorize: boom, csrfCheck: false }, 500],
    // SECURITY: a decision is an object, so it used to authorize even when it denied.
    ["a development engine's decision that denies", { authorize: developmentCheck('user-2'), csrfCheck: false }, 401],
    ["a development engine's decision that allows", { authorize: developmentCheck('user-1'), csrfCheck: false }, 401],
    // SECURITY: each of these is an object that says no, or fails, and names no one; each used to authorize.
    [
      "a development engine's explain() that denies",
      { authorize: developmentExplain('user-2'), csrfCheck: false },
      401,
    ],
    [
      'a 403 Response, as a Hono or Next authorize may answer',
      { authorize: () => Response.json({ error: 'admins only' }, { status: 403 }), csrfCheck: false },
      401,
    ],
    [
      'a Nest UnauthorizedException',
      { authorize: () => new UnauthorizedException('Unauthorized'), csrfCheck: false },
      401,
    ],
    ['a boxed false', { authorize: () => new Boolean(false), csrfCheck: false }, 401],
  ] as const

  // A read hands out every policy and role, so it stands behind the same gate as a write.
  describe.each(['listPolicies', 'listRoles'] as const)('%s', (route) => {
    it.each(refusals)('%s never reaches the store', async (_label, opts, status) => {
      const engine = makeEngine()
      const listed = vi.spyOn(engine.admin, route)
      expect(await request(engine, opts, { route })).toBe(status)
      expect(listed).not.toHaveBeenCalled()
    })

    it('a store that fails is a 500', async () => {
      const engine = makeEngine()
      vi.spyOn(engine.admin, route).mockRejectedValue(new Error('boom'))
      expect(await request(engine, root, { route })).toBe(500)
    })

    // Control: a caller that always failed would satisfy every clause above.
    it('an authorized caller gets the list', async () => {
      expect(await request(makeEngine(), root, { route })).toBe(200)
    })
  })

  describe('writes', () => {
    const role = { id: 'author', name: 'Author', permissions: [{ action: 'create', resource: 'post' }] }
    const revoke = { params: { id: 'user-1', roleId: 'editor' }, route: 'revokeRole' } as const

    it('saveRole stores the role', async () => {
      const engine = makeEngine()
      expect(await request(engine, root, { body: role, route: 'saveRole' })).toBe(200)
      expect((await engine.admin.listRoles()).map((r) => r.id)).toEqual(['editor', 'author'])
    })

    it('revokeRole takes the permission away', async () => {
      const engine = makeEngine()
      const post = { attributes: {}, type: 'post' } as const
      expect(await engine.can('user-1', 'read', post)).toBe(true)
      expect(await request(engine, root, revoke)).toBe(200)
      expect(await engine.can('user-1', 'read', post)).toBe(false)
    })

    it.each(refusals)('%s changes nothing', async (_label, opts, status) => {
      const engine = makeEngine()
      expect(await request(engine, opts, { body: role, route: 'saveRole' })).toBe(status)
      expect(await request(engine, opts, revoke)).toBe(status)
      expect((await engine.admin.listRoles()).map((r) => r.id)).toEqual(['editor'])
      expect(await engine.getEffectiveRoles('user-1')).toEqual(['editor'])
    })
  })
})

// SECURITY: `csrfCheck: ''`, `0` or `NaN` turned the check off with no notice, since the routers ran it only when the
// option was truthy. Only `false` turns it off now; any other value that is neither a boolean nor a function is refused
// when the router is built.
describe('a csrfCheck that is neither a function nor a boolean is refused at setup', () => {
  const BUILDERS: [string, string, string, (csrfCheck: unknown) => unknown][] = [
    [
      'express',
      'express',
      'iamAdminRouter',
      (csrfCheck) => iamAdminRouter(makeEngine(), { authorize: () => true, csrfCheck } as never),
    ],
    [
      'hono',
      'hono',
      'iamBindAdminRouter',
      (csrfCheck) =>
        iamBindAdminRouter({ delete: () => {}, get: () => {}, post: () => {}, put: () => {} } as never, makeEngine(), {
          authorize: () => true,
          csrfCheck,
        } as never),
    ],
    [
      'next',
      'next',
      'createIamAdminHandlers',
      (csrfCheck) => createIamAdminHandlers(makeEngine(), { authorize: () => true, csrfCheck } as never),
    ],
    [
      'nest',
      'nest',
      'createIamAdminOperations',
      (csrfCheck) => createIamAdminOperations(makeEngine(), { authorize: () => true, csrfCheck } as never),
    ],
  ]
  const REFUSED: [string, unknown][] = [
    ['an empty string', ''],
    ['zero', 0],
    ['NaN', Number.NaN],
    ['null', null],
    ['the string false', 'false'],
    ['an object', {}],
    ['a promise', Promise.resolve(true)],
  ]

  describe.each(BUILDERS)('%s', (_name, framework, fn, build) => {
    it.each(REFUSED)('refuses %s, naming the option', (_label, csrfCheck) => {
      let thrown: unknown
      try {
        build(csrfCheck)
      } catch (err) {
        thrown = err
      }
      expect(thrown).toMatchObject({
        code: 'IAM_SERVER_OPTION_INVALID',
        meta: { fn, framework, option: 'csrfCheck', reason: 'not-a-function' },
      })
    })

    it.each([
      ['false', false],
      ['true', true],
      ['a function', () => true],
      ['nothing', undefined],
    ])('control: takes %s', (_label, csrfCheck) => {
      expect(() => build(csrfCheck)).not.toThrow()
    })
  })

  // `true` is the default check: up to 6.0.0 it was called as a function, which threw, and every request was refused.
  it.each(RUNNERS.map((r) => [r.name, r] as const))(
    '%s: csrfCheck true answers as the default check does',
    async (_n, runner) => {
      const asDefault = statusOf(await runner.savePolicy({ csrfCheck: iamDefaultCsrfCheck as never }, POLICY))
      expect(statusOf(await runner.savePolicy({ csrfCheck: true as never }, POLICY))).toBe(asDefault)
    },
  )
})
