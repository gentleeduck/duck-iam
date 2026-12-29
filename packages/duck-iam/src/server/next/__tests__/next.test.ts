import { beforeEach, describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { IamEngine } from '../../../core/engine'
import { hasIamErrorCode } from '../../../core/errors'
import type { AccessControl, IamRequest } from '../../../core/types'
import type { IamAdminAudit } from '../../generic'
import { iamExtractEnvironment } from '../../generic'
import {
  checkIamAccess,
  checkIamAccessWith,
  createIamAdminHandlers,
  createIamNextMiddleware,
  getIamPermissions,
  withIamAccess,
} from '../index'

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
    { action: 'update', resource: 'post' },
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

function makeRequest(opts: { url?: string; method?: string; headers?: Record<string, string> } = {}): Request {
  const url = opts.url ?? 'https://example.com/api/post'
  const init: RequestInit = { method: opts.method ?? 'GET' }
  if (opts.headers) init.headers = opts.headers
  return new Request(url, init)
}

describe('withIamAccess', () => {
  let engine: IamEngine<Action, ResourceType, RoleId, Scope>

  beforeEach(() => {
    engine = makeEngine()
  })

  it('returns 401 when getUserId returns null', async () => {
    const handler = vi.fn(async () => Response.json({ ok: true }))
    const wrapped = withIamAccess(engine, 'delete', 'post', handler, { getUserId: () => null })
    const res = await wrapped(makeRequest({ method: 'DELETE' }), { params: {} })
    expect(res.status).toBe(401)
    expect(handler).not.toHaveBeenCalled()
  })

  it('throws at construction when getUserId is omitted', () => {
    const handler = vi.fn(async () => Response.json({ ok: true }))
    try {
      withIamAccess(engine, 'delete', 'post', handler)
      throw new Error('expected IAM_SERVER_GET_USER_ID_REQUIRED')
    } catch (err) {
      if (!hasIamErrorCode(err, 'IAM_SERVER_GET_USER_ID_REQUIRED')) throw err
      expect(err.meta.framework).toBe('next')
    }
  })

  it('returns 403 when not allowed', async () => {
    const handler = vi.fn(async () => Response.json({ ok: true }))
    const wrapped = withIamAccess(engine, 'delete', 'post', handler, { getUserId: () => 'user-viewer' })
    const res = await wrapped(makeRequest({ method: 'DELETE' }), { params: {} })
    expect(res.status).toBe(403)
    expect(handler).not.toHaveBeenCalled()
  })

  it('calls handler when allowed', async () => {
    const handler = vi.fn(async () => Response.json({ ok: true }))
    const wrapped = withIamAccess(engine, 'delete', 'post', handler, { getUserId: () => 'user-editor' })
    const res = await wrapped(makeRequest({ method: 'DELETE' }), { params: {} })
    expect(handler).toHaveBeenCalledOnce()
    expect(res.status).toBe(200)
  })

  it('awaits Promise params', async () => {
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const handler = vi.fn(async () => Response.json({ ok: true }))
    const wrapped = withIamAccess(engine, 'delete', 'post', handler, { getUserId: () => 'u' })
    await wrapped(makeRequest({ method: 'DELETE' }), { params: Promise.resolve({ id: '99' }) })
    expect(can.mock.calls[0]?.[2]?.id).toBe('99')
    can.mockRestore()
  })

  // SECURITY: params from another realm or a polyfill is a thenable, not this realm's Promise. It was taken as the
  // params themselves, so the check ran with no id and a deny keyed on the id missed it.
  it('awaits params that are a thenable but not a native Promise', async () => {
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const handler = vi.fn(async (_req: Request, _ctx: unknown) => Response.json({ ok: true }))
    const wrapped = withIamAccess(engine, 'delete', 'post', handler, { getUserId: () => 'u' })
    const thenable = { then: (resolve: (p: { id: string }) => void) => resolve({ id: '99' }) }
    await wrapped(makeRequest({ method: 'DELETE' }), { params: thenable as never })
    expect(can.mock.calls[0]?.[2]?.id).toBe('99')
    can.mockRestore()
  })

  it('a thenable params that rejects reaches onError, and the handler does not run', async () => {
    const handler = vi.fn(async () => Response.json({ ok: true }))
    const onError = vi.fn(() => Response.json({ error: 'x' }, { status: 500 }))
    const wrapped = withIamAccess(engine, 'delete', 'post', handler, { getUserId: () => 'user-editor', onError })
    const thenable = { then: (_resolve: unknown, reject: (e: Error) => void) => reject(new Error('params failed')) }
    const res = await wrapped(makeRequest({ method: 'DELETE' }), { params: thenable as never })
    expect(res.status).toBe(500)
    expect(onError).toHaveBeenCalledTimes(1)
    expect(handler).not.toHaveBeenCalled()
  })

  it('passes scope option', async () => {
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const handler = vi.fn(async () => Response.json({ ok: true }))
    const wrapped = withIamAccess<Action, ResourceType, RoleId, Scope>(engine, 'delete', 'post', handler, {
      getUserId: () => 'u',
      scope: 'org-1',
    })
    await wrapped(makeRequest({ method: 'DELETE' }), { params: {} })
    expect(can.mock.calls[0]?.[4]).toBe('org-1')
    can.mockRestore()
  })

  it('default getEnvironment reads the ua but never guesses the ip', async () => {
    // SECURITY: the wrapper cannot tell a proxy-written x-forwarded-for from a client's, so the app supplies the ip
    // via `getEnvironment`.
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const handler = vi.fn(async () => Response.json({ ok: true }))
    const wrapped = withIamAccess(engine, 'read', 'post', handler, { getUserId: () => 'u' })
    await wrapped(makeRequest({ headers: { 'x-forwarded-for': '1.1.1.1', 'user-agent': 'curl' } }), { params: {} })
    expect(can.mock.calls[0]?.[3]?.ip).toBeUndefined()
    expect(can.mock.calls[0]?.[3]?.userAgent).toBe('curl')
    can.mockRestore()
  })

  it('an app that trusts its proxy supplies the ip through getEnvironment', async () => {
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const handler = vi.fn(async () => Response.json({ ok: true }))
    const wrapped = withIamAccess(engine, 'read', 'post', handler, {
      getEnvironment: (req) => iamExtractEnvironment({ headers: req.headers }, { trustProxy: true }),
      getUserId: () => 'u',
    })
    await wrapped(makeRequest({ headers: { 'x-forwarded-for': ' 1.1.1.1 , 10.0.0.1' } }), { params: {} })
    expect(can.mock.calls[0]?.[3]?.ip).toBe('1.1.1.1')
    can.mockRestore()
  })

  it('onError on engine throw', async () => {
    vi.spyOn(engine, 'can').mockRejectedValue(new Error('boom'))
    const onError = vi.fn(() => Response.json({ err: true }, { status: 599 }))
    const handler = vi.fn(async () => Response.json({ ok: true }))
    const wrapped = withIamAccess(engine, 'read', 'post', handler, { getUserId: () => 'u', onError })
    const res = await wrapped(makeRequest(), { params: {} })
    expect(res.status).toBe(599)
    expect(onError).toHaveBeenCalledOnce()
  })

  it('async getUserId supported', async () => {
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const handler = vi.fn(async () => Response.json({ ok: true }))
    const wrapped = withIamAccess(engine, 'read', 'post', handler, {
      getUserId: async () => 'async-user',
    })
    await wrapped(makeRequest(), { params: {} })
    expect(can.mock.calls[0]?.[0]).toBe('async-user')
    can.mockRestore()
  })
})

describe('checkIamAccess', () => {
  it('delegates to engine.can with attributes:{}', async () => {
    const engine = makeEngine()
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const result = await checkIamAccess(engine, 'user-1', 'read', 'post', 'res-id', 'org-1' as Scope)
    expect(result).toBe(true)
    expect(can).toHaveBeenCalledWith(
      'user-1',
      'read',
      { type: 'post', id: 'res-id', attributes: {} },
      undefined,
      'org-1',
    )
    can.mockRestore()
  })

  // SECURITY: the tail was eight positional arguments, so attributes dropped one place into the environment, and a
  // scope into the id, compiled and lost the deny they carried. `checkIamAccessWith` takes the tail by name.
  it('checkIamAccessWith takes its tail by name, and hands each part to the engine where it belongs', async () => {
    const engine = makeEngine()
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const result = await checkIamAccessWith(engine, 'user-1', 'update', 'post', {
      attributes: { ownerId: 'user-2' },
      environment: { ip: '10.0.0.1' },
      resourceId: 'res-id',
      scope: 'org-1' as Scope,
    })
    expect(result).toBe(true)
    expect(can).toHaveBeenCalledWith(
      'user-1',
      'update',
      { type: 'post', id: 'res-id', attributes: { ownerId: 'user-2' } },
      { ip: '10.0.0.1' },
      'org-1',
    )
    can.mockRestore()
  })

  it('checkIamAccessWith refuses a tail key it does not read', async () => {
    const engine = makeEngine()
    const can = vi.spyOn(engine, 'can')
    await expect(
      checkIamAccessWith(engine, 'user-1', 'read', 'post', { attrs: { ownerId: 'user-2' } } as never),
    ).rejects.toMatchObject({ code: 'IAM_SERVER_OPTION_INVALID', meta: { option: 'attrs', reason: 'unknown-option' } })
    expect(can).not.toHaveBeenCalled()
  })

  // SECURITY: an app that passes a value from the request as the id, as `checkIamAccess(engine, user, 'read', 'post',
  // body.id)`, must not let the caller pick the scope and the attributes the check runs with.
  it('checkIamAccess takes an object in the id place as no tail, and the engine refuses it', async () => {
    const engine = makeEngine()
    const can = vi.spyOn(engine, 'can')
    const fromClient = { attributes: { ownerId: 'user-1' }, resourceId: 'x', scope: 'org-1' }
    expect(await checkIamAccess(engine, 'user-1', 'read', 'post', fromClient as never)).toBe(false)
    for (const call of can.mock.calls) {
      expect(call[2]?.attributes).toEqual({})
      expect(call[4]).toBeUndefined()
    }
    can.mockRestore()
  })

  it.each([
    [
      'positional',
      (engine: IamEngine<Action, ResourceType, RoleId, Scope>) =>
        checkIamAccess(engine, 'user-1', 'read', 'post', undefined, undefined, { scope: 'org-1' } as never),
    ],
    [
      'named',
      (engine: IamEngine<Action, ResourceType, RoleId, Scope>) =>
        checkIamAccessWith(engine, 'user-1', 'read', 'post', { environment: { scope: 'org-1' } as never }),
    ],
  ])('refuses a scope inside the environment, %s', async (_label, check) => {
    const engine = makeEngine()
    const can = vi.spyOn(engine, 'can')
    await expect(check(engine)).rejects.toMatchObject({ code: 'IAM_VALIDATION_FAILED' })
    expect(can).not.toHaveBeenCalled()
  })

  it('refuses a scope inside the environment when the handler and the middleware read it', async () => {
    const engine = makeEngine()
    const can = vi.spyOn(engine, 'can')
    const getEnvironment = () => ({ scope: 'org-1' }) as never
    const wrapped = withIamAccess(engine, 'read', 'post', async () => Response.json({}), {
      getEnvironment,
      getUserId: () => 'user-1',
    })
    expect((await wrapped(makeRequest(), { params: {} })).status).toBe(500)
    const mw = createIamNextMiddleware(engine, {
      getEnvironment,
      getUserId: () => 'user-1',
      rules: [{ action: 'read', pattern: '/', resource: 'post' }],
    })
    expect((await mw(makeRequest()))?.status).toBe(500)
    await expect(
      getIamPermissions(engine, 'user-1', [{ action: 'read', resource: 'post' }], getEnvironment()),
    ).rejects.toMatchObject({ code: 'IAM_VALIDATION_FAILED' })
    expect(can).not.toHaveBeenCalled()
  })

  it('types a scope inside the environment as an error', () => {
    // @ts-expect-error: the scope is its own argument, not an environment key.
    const environment: IamRequest.IEnvironment = { scope: 'org-1' }
    expect(environment).toBeDefined()
  })
})

describe('getIamPermissions', () => {
  it('delegates to engine.permissions', async () => {
    const engine = makeEngine()
    const map = await getIamPermissions(engine, 'user-viewer', [
      { action: 'read', resource: 'post' },
      { action: 'delete', resource: 'post' },
    ])
    expect(map['read:post']).toBe(true)
    expect(map['delete:post']).toBe(false)
  })
})

describe('createIamNextMiddleware', () => {
  let engine: IamEngine<Action, ResourceType, RoleId, Scope>

  beforeEach(() => {
    engine = makeEngine()
  })

  it('returns null when no rule matches', async () => {
    const mw = createIamNextMiddleware(engine, {
      rules: [{ pattern: '/admin', resource: 'post' }],
      getUserId: () => 'u',
    })
    const res = await mw(makeRequest({ url: 'https://x.com/public' }))
    expect(res).toBeNull()
  })

  it('returns 401 when user missing', async () => {
    const mw = createIamNextMiddleware(engine, {
      rules: [{ pattern: '/post', resource: 'post' }],
      getUserId: () => null,
    })
    const res = await mw(makeRequest({ url: 'https://x.com/post' }))
    expect(res?.status).toBe(401)
  })

  it('returns null (allow) when user is allowed', async () => {
    const mw = createIamNextMiddleware(engine, {
      rules: [{ pattern: '/post', resource: 'post', action: 'read' }],
      getUserId: () => 'user-viewer',
    })
    const res = await mw(makeRequest({ url: 'https://x.com/post' }))
    expect(res).toBeNull()
  })

  it('returns 403 when not allowed', async () => {
    const mw = createIamNextMiddleware(engine, {
      rules: [{ pattern: '/post', resource: 'post', action: 'delete' }],
      getUserId: () => 'user-viewer',
    })
    const res = await mw(makeRequest({ url: 'https://x.com/post', method: 'DELETE' }))
    expect(res?.status).toBe(403)
  })

  it('regex pattern works', async () => {
    const mw = createIamNextMiddleware(engine, {
      rules: [{ pattern: /^\/admin\/.*/, resource: 'post', action: 'delete' }],
      getUserId: () => 'user-editor',
    })
    expect(await mw(makeRequest({ url: 'https://x.com/admin/dashboard' }))).toBeNull()
    expect(await mw(makeRequest({ url: 'https://x.com/public' }))).toBeNull()
  })

  it('infers action from method when not set', async () => {
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const mw = createIamNextMiddleware(engine, {
      rules: [{ pattern: '/post', resource: 'post' }],
      getUserId: () => 'u',
    })
    await mw(makeRequest({ url: 'https://x.com/post', method: 'DELETE' }))
    expect(can.mock.calls[0]?.[1]).toBe('delete')
    can.mockRestore()
  })

  it('passes scope from rule', async () => {
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const mw = createIamNextMiddleware<Action, ResourceType, RoleId, Scope>(engine, {
      rules: [{ pattern: '/post', resource: 'post', action: 'read', scope: 'org-1' }],
      getUserId: () => 'u',
    })
    await mw(makeRequest({ url: 'https://x.com/post' }))
    expect(can.mock.calls[0]?.[4]).toBe('org-1')
    can.mockRestore()
  })

  it('onError invoked on engine throw', async () => {
    vi.spyOn(engine, 'can').mockRejectedValue(new Error('boom'))
    const onError = vi.fn(() => Response.json({ err: true }, { status: 599 }))
    const mw = createIamNextMiddleware(engine, {
      rules: [{ pattern: '/post', resource: 'post', action: 'read' }],
      getUserId: () => 'u',
      onError,
    })
    const res = await mw(makeRequest({ url: 'https://x.com/post' }))
    expect(res?.status).toBe(599)
  })
})

describe('createIamAdminHandlers onAdminMutation', () => {
  const flushMicrotasks = () => new Promise((r) => setTimeout(r, 0))

  function makeAdminReq(opts: { method: string; url?: string; body?: unknown }): Request {
    const url = opts.url ?? 'https://example.com/api/admin/policies'
    const init: RequestInit = { method: opts.method }
    // A client that is no browser says its DELETE is JSON too, which no page can send without a preflight.
    if (opts.body !== undefined || opts.method === 'DELETE') init.headers = { 'content-type': 'application/json' }
    if (opts.body !== undefined) init.body = JSON.stringify(opts.body)
    return new Request(url, init)
  }

  it('refuses to be built without an authorize callback', () => {
    for (const opts of [undefined, {}, { authorize: true }]) {
      try {
        createIamAdminHandlers(makeEngine(), opts as never)
        throw new Error('expected IAM_SERVER_ADMIN_AUTHORIZE_REQUIRED')
      } catch (err) {
        if (!hasIamErrorCode(err, 'IAM_SERVER_ADMIN_AUTHORIZE_REQUIRED')) throw err
        expect(err.meta).toEqual({ framework: 'next', fn: 'createIamAdminHandlers' })
      }
    }
  })

  it('awaits params that are a thenable but not a native Promise, for the write and its audit event', async () => {
    const engine = makeEngine()
    const revoke = vi.spyOn(engine.admin, 'revokeRole').mockResolvedValue(undefined)
    const events: IamAdminAudit.IEvent[] = []
    const h = createIamAdminHandlers(engine, {
      authorize: () => true,
      csrfCheck: false,
      onAdminMutation: (e) => {
        events.push(e)
      },
    })
    const thenable = { then: (resolve: (p: object) => void) => resolve({ id: 'user-viewer', roleId: 'viewer' }) }
    const res = await h.revokeRole(
      makeAdminReq({ method: 'DELETE', url: 'https://example.com/api/admin/subjects/user-viewer/roles/viewer' }),
      {
        params: thenable as never,
      },
    )
    await flushMicrotasks()
    expect(res.status).toBe(200)
    expect(revoke).toHaveBeenCalledWith('user-viewer', 'viewer', undefined, {})
    expect(events.map((e) => e.targetId)).toEqual(['user-viewer'])
  })

  it('csrfCheck rejecting blocks mutation with 403, authorize never called', async () => {
    const engine = makeEngine()
    let authorizeCalled = false
    let savedPolicy = false
    const origSave = engine.admin.savePolicy.bind(engine.admin)
    engine.admin.savePolicy = async (p) => {
      savedPolicy = true
      return origSave(p)
    }
    const h = createIamAdminHandlers(engine, {
      authorize: (() => {
        authorizeCalled = true
        return { id: 'admin-1' }
      }) as never,
      csrfCheck: (req) => (req as Request).headers.get('sec-fetch-site') !== 'cross-site',
    })
    const req = new Request('https://example.com/api/admin/policies', {
      method: 'PUT',
      headers: { 'content-type': 'application/json', 'sec-fetch-site': 'cross-site' },
      body: JSON.stringify({ id: 'p1', name: 'P', algorithm: 'deny-overrides', rules: [] }),
    })
    const res = await h.savePolicy(req, { params: {} })
    expect(res.status).toBe(403)
    expect(authorizeCalled).toBe(false)
    expect(savedPolicy).toBe(false)
  })

  // SECURITY: pins the default gate itself; the case above only shows a supplied `csrfCheck` is honoured.
  it('the default csrfCheck blocks a cross-site mutation with no csrfCheck supplied', async () => {
    const engine = makeEngine()
    let authorizeCalled = false
    let savedPolicy = false
    const origSave = engine.admin.savePolicy.bind(engine.admin)
    engine.admin.savePolicy = async (p) => {
      savedPolicy = true
      return origSave(p)
    }
    const h = createIamAdminHandlers(engine, {
      authorize: (() => {
        authorizeCalled = true
        return { id: 'admin-1' }
      }) as never,
    })
    const req = new Request('https://example.com/api/admin/policies', {
      method: 'PUT',
      headers: { 'content-type': 'application/json', 'sec-fetch-site': 'cross-site' },
      body: JSON.stringify({ id: 'p1', name: 'P', algorithm: 'deny-overrides', rules: [] }),
    })
    const res = await h.savePolicy(req, { params: {} })
    expect(res.status).toBe(403)
    expect(authorizeCalled).toBe(false)
    expect(savedPolicy).toBe(false)
  })

  it('a same-origin mutation still gets through the default check', async () => {
    // Positive control: a default that refused everything would pass the test above.
    const engine = makeEngine()
    const h = createIamAdminHandlers(engine, { authorize: (() => ({ id: 'admin-1' })) as never })
    const req = new Request('https://example.com/api/admin/policies', {
      method: 'PUT',
      headers: { 'content-type': 'application/json', 'sec-fetch-site': 'same-origin' },
      body: JSON.stringify({ id: 'p1', name: 'P', algorithm: 'deny-overrides', rules: [] }),
    })
    expect((await h.savePolicy(req, { params: {} })).status).toBe(200)
  })

  it('savePolicy fires with action:replace, target:policy, success:true', async () => {
    const engine = makeEngine()
    const events: unknown[] = []
    const h = createIamAdminHandlers(engine, {
      authorize: (() => ({ id: 'admin-1' })) as never,
      onAdminMutation: (e) => {
        events.push(e)
      },
    })
    const res = await h.savePolicy(
      makeAdminReq({
        method: 'PUT',
        url: 'https://example.com/api/admin/policies',
        body: { id: 'p1', name: 'P', algorithm: 'deny-overrides', rules: [] },
      }),
      { params: {} },
    )
    await flushMicrotasks()
    expect(res.status).toBe(200)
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
    expect(ev.path).toBe('/api/admin/policies')
    expect(ev.actor).toEqual({ id: 'admin-1' })
  })

  it('fires with success:false and error message when handler throws', async () => {
    const engine = makeEngine()
    const events: unknown[] = []
    const original = engine.admin.savePolicy
    engine.admin.savePolicy = async () => {
      throw new Error('save-failed')
    }
    const h = createIamAdminHandlers(engine, {
      authorize: () => true,
      onAdminMutation: (e) => {
        events.push(e)
      },
    })
    const res = await h.savePolicy(makeAdminReq({ method: 'PUT', body: {} }), { params: {} })
    await flushMicrotasks()
    engine.admin.savePolicy = original
    expect(res.status).toBe(500)
    expect(events).toHaveLength(1)
    const ev = events[0] as { success: boolean; error?: string }
    expect(ev.success).toBe(false)
    // Default `event.error` is the class name, not `err.message`.
    expect(ev.error).toBe('Error')
  })

  it('does NOT fire on GET (read) handlers', async () => {
    const engine = makeEngine()
    const events: unknown[] = []
    const h = createIamAdminHandlers(engine, {
      authorize: () => true,
      onAdminMutation: (e) => {
        events.push(e)
      },
    })
    await h.listPolicies(makeAdminReq({ method: 'GET' }), { params: {} })
    await h.listRoles(makeAdminReq({ method: 'GET' }), { params: {} })
    await flushMicrotasks()
    expect(events).toHaveLength(0)
  })

  it('hook is fire-and-forget - a throwing hook does not affect the response', async () => {
    const engine = makeEngine()
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => undefined)
    const h = createIamAdminHandlers(engine, {
      authorize: () => true,
      onAdminMutation: () => {
        throw new Error('hook-explode')
      },
    })
    const res = await h.savePolicy(
      makeAdminReq({
        method: 'PUT',
        body: { id: 'p2', name: 'P', algorithm: 'deny-overrides', rules: [] },
      }),
      { params: {} },
    )
    const body = (await res.json()) as { ok?: boolean }
    expect(res.status).toBe(200)
    expect(body.ok).toBe(true)
    expect(errSpy).toHaveBeenCalled()
    errSpy.mockRestore()
  })

  // Next 15 and later hand every route its params as a promise.
  it('assignRole and revokeRole wait for the params, and the event names the subject', async () => {
    const engine = makeEngine()
    const events: Array<{ action: string; targetId?: string }> = []
    const h = createIamAdminHandlers(engine, {
      authorize: () => true,
      onAdminMutation: (e) => {
        events.push(e)
      },
    })
    const canDelete = () => engine.can('user-viewer', 'delete', { attributes: {}, type: 'post' })

    const assigned = await h.assignRole(makeAdminReq({ body: { roleId: 'editor' }, method: 'POST' }), {
      params: Promise.resolve({ id: 'user-viewer' }),
    })
    expect(assigned.status).toBe(200)
    expect(await canDelete()).toBe(true)

    const revoked = await h.revokeRole(makeAdminReq({ method: 'DELETE' }), {
      params: Promise.resolve({ id: 'user-viewer', roleId: 'editor' }),
    })
    expect(revoked.status).toBe(200)
    expect(await canDelete()).toBe(false)

    await flushMicrotasks()
    expect(events.map((e) => [e.action, e.targetId])).toEqual([
      ['create', 'user-viewer'],
      ['delete', 'user-viewer'],
    ])
  })

  it('params that fail to load are answered with a 500, and nothing is written', async () => {
    const engine = makeEngine()
    const assignRole = vi.spyOn(engine.admin, 'assignRole')
    const h = createIamAdminHandlers(engine, { authorize: () => true })
    const res = await h.assignRole(makeAdminReq({ body: { roleId: 'editor' }, method: 'POST' }), {
      params: Promise.reject(new Error('no params')),
    })
    expect(res.status).toBe(500)
    expect(await res.json()).toEqual({ error: 'Internal server error' })
    expect(assignRole).not.toHaveBeenCalled()
  })

  it('redactPath rewrites event.path before the hook is called', async () => {
    const engine = makeEngine()
    const events: Array<{ path: string }> = []
    const h = createIamAdminHandlers(engine, {
      authorize: () => true,
      onAdminMutation: (e) => {
        events.push(e)
      },
      redactPath: (p) => p.replace(/\/[^/]+$/, '/:id'),
    })
    await h.revokeRole(
      makeAdminReq({ method: 'DELETE', url: 'https://example.com/subjects/user-secret-42/roles/role-tenant-acme' }),
      { params: { id: 'user-secret-42', roleId: 'role-tenant-acme' } },
    )
    await flushMicrotasks()
    expect(events).toHaveLength(1)
    expect(events[0]!.path).toBe('/subjects/user-secret-42/roles/:id')
    expect(events[0]!.path).not.toMatch(/role-tenant-acme/)
  })

  it('onAuditHookError receives thrown error and event', async () => {
    const engine = makeEngine()
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => undefined)
    const captured: Array<{ err: unknown; event: { action: string; target: string } }> = []
    const boom = new Error('hook-boom')
    const h = createIamAdminHandlers(engine, {
      authorize: () => true,
      onAdminMutation: () => {
        throw boom
      },
      onAuditHookError: (err, event) => {
        captured.push({ err, event })
      },
    })
    await h.savePolicy(
      makeAdminReq({
        method: 'PUT',
        body: { id: 'p3', name: 'P', algorithm: 'deny-overrides', rules: [] },
      }),
      { params: {} },
    )
    await flushMicrotasks()
    expect(captured).toHaveLength(1)
    expect(captured[0]!.err).toBe(boom)
    expect(captured[0]!.event.action).toBe('replace')
    expect(captured[0]!.event.target).toBe('policy')
    expect(errSpy).not.toHaveBeenCalled()
    errSpy.mockRestore()
  })

  it('event.error defaults to the error class name', async () => {
    const engine = makeEngine()
    const events: Array<{ success: boolean; error?: string }> = []
    class PolicyValidationError extends Error {
      constructor() {
        super('SELECT * FROM pg_users WHERE password = ...')
      }
    }
    const original = engine.admin.savePolicy
    engine.admin.savePolicy = async () => {
      throw new PolicyValidationError()
    }
    const h = createIamAdminHandlers(engine, {
      authorize: () => true,
      onAdminMutation: (e) => {
        events.push(e)
      },
    })
    await h.savePolicy(makeAdminReq({ method: 'PUT', body: {} }), { params: {} })
    await flushMicrotasks()
    engine.admin.savePolicy = original
    expect(events).toHaveLength(1)
    expect(events[0]!.error).toBe('PolicyValidationError')
    expect(events[0]!.error).not.toMatch(/password/)
  })

  it('includeErrorMessage:true restores err.message', async () => {
    const engine = makeEngine()
    const events: Array<{ error?: string }> = []
    const original = engine.admin.savePolicy
    engine.admin.savePolicy = async () => {
      throw new Error('full-detailed-message')
    }
    const h = createIamAdminHandlers(engine, {
      authorize: () => true,
      includeErrorMessage: true,
      onAdminMutation: (e) => {
        events.push(e)
      },
    })
    await h.savePolicy(makeAdminReq({ method: 'PUT', body: {} }), { params: {} })
    await flushMicrotasks()
    engine.admin.savePolicy = original
    expect(events[0]!.error).toBe('full-detailed-message')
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

type Gate = (engine: ReturnType<typeof makeEngine>, opts: Record<string, unknown>) => Promise<Response | null>

/** A route handler `user-viewer` may reach, and a middleware rule they pass: viewers read posts. */
const viaRoute: Gate = (engine, opts) =>
  withIamAccess(engine, 'read', 'post', async () => Response.json({ ok: true }), {
    getUserId: () => 'user-viewer',
    ...opts,
  })(makeRequest({ url: 'https://example.com/api/post/1' }), { params: { id: '1' } })
const viaMiddleware: Gate = (engine, opts) =>
  createIamNextMiddleware(engine, {
    getUserId: () => 'user-viewer',
    rules: [{ action: 'read', pattern: '/post', resource: 'post' }],
    ...opts,
  })(makeRequest({ url: 'https://x.com/post' }))

/**
 * The extractors each gate takes, the value an async one answers, and where that value lands among `engine.can`'s
 * arguments: `(subject, action, resource, environment, scope)`.
 */
const ASYNC_EXTRACTORS: [string, Gate, string, unknown, (args: unknown[]) => unknown][] = [
  ['withIamAccess getScope', viaRoute, 'getScope', 'org-1', (a) => a[4]],
  ['withIamAccess getResourceId', viaRoute, 'getResourceId', '7', (a) => (a[2] as { id?: string }).id],
  ['withIamAccess getEnvironment', viaRoute, 'getEnvironment', { ip: '10.0.0.1' }, (a) => a[3]],
  ['createIamNextMiddleware getScope', viaMiddleware, 'getScope', 'org-1', (a) => a[4]],
  ['createIamNextMiddleware getResourceId', viaMiddleware, 'getResourceId', '7', (a) => (a[2] as { id?: string }).id],
  ['createIamNextMiddleware getEnvironment', viaMiddleware, 'getEnvironment', { ip: '10.0.0.1' }, (a) => a[3]],
]

// SECURITY: these extractors were read without being awaited. An async one, from plain JavaScript or a cast, handed the
// engine a promise for a scope, an id or an environment, and a promise that rejected went unhandled, which stops the
// process. Only `getUserId` and `getResourceAttributes` were awaited.
describe('a Next extractor that is async in plain JavaScript is awaited', () => {
  it.each(ASYNC_EXTRACTORS)('%s that resolves hands the engine its value', async (_name, gate, key, value, arg) => {
    const engine = makeEngine()
    const can = vi.spyOn(engine, 'can')
    await gate(engine, { [key]: resolving(value) })
    expect(can).toHaveBeenCalledOnce()
    expect(arg(can.mock.calls[0] ?? [])).toEqual(value)
  })

  it.each(ASYNC_EXTRACTORS)('%s that rejects reaches onError', async (_name, gate, key) => {
    const onError = vi.fn(() => Response.json({ error: 'down' }, { status: 503 }))
    let res: Response | null = null
    expect(
      await unhandledDuring(async () => {
        res = await gate(makeEngine(), { [key]: rejecting, onError })
      }),
    ).toEqual([])
    expect(onError).toHaveBeenCalledOnce()
    expect((onError.mock.calls[0] as unknown[] | undefined)?.[0]).toMatchObject({ message: 'lookup failed' })
    expect((res as Response | null)?.status).toBe(503)
  })

  it.each([
    ['withIamAccess', viaRoute, 200],
    ['createIamNextMiddleware', viaMiddleware, null],
  ] as const)(
    'control: %s still lets an allowed request through with a synchronous extractor',
    async (_name, gate, expected) => {
      const res = await gate(makeEngine(), { getScope: () => 'org-1' })
      expect(res === null ? null : res.status).toBe(expected)
    },
  )
})

// SECURITY: Next decodes the params a handler acts on, `%72oot` to `root`, and leaves `req.url` encoded. `authorize` saw
// only the Request, so a gate that read the target from the URL let `/subjects/%72oot/...` act on `root`. A gate that
// read `req.json()` used the body up, and the write then answered 400 MALFORMED_JSON.
describe('the Next admin authorize sees what the handler acts on', () => {
  const URL_BASE = 'https://example.com/api/admin'
  function jsonReq(method: string, path: string, body?: unknown): Request {
    const init: RequestInit = { method }
    if (body !== undefined) {
      init.headers = { 'content-type': 'application/json' }
      init.body = JSON.stringify(body)
    }
    return new Request(`${URL_BASE}${path}`, init)
  }

  it('passes the decoded params and the operation, so a gate on the target holds', async () => {
    const engine = makeEngine()
    const revoke = vi.spyOn(engine.admin, 'revokeRole').mockResolvedValue(undefined)
    const authorize = vi.fn((_req: Request, ctx: { operation: string; params: Record<string, unknown> }) =>
      ctx.params.id === 'root' ? false : { id: 'alice' },
    )
    const h = createIamAdminHandlers(engine, { authorize, csrfCheck: false })
    const res = await h.revokeRole(jsonReq('DELETE', '/subjects/%72oot/roles/platform-admin'), {
      params: Promise.resolve({ id: 'root', roleId: 'platform-admin' }),
    })
    expect(res.status).toBe(401)
    expect(revoke).not.toHaveBeenCalled()
    expect(authorize.mock.calls[0]?.[1]).toEqual({
      operation: 'revokeRole',
      params: { id: 'root', roleId: 'platform-admin' },
    })
  })

  it('names each operation', async () => {
    const engine = makeEngine()
    vi.spyOn(engine.admin, 'revokeRole').mockResolvedValue(undefined)
    vi.spyOn(engine.admin, 'assignRole').mockResolvedValue(undefined)
    const seen: string[] = []
    const h = createIamAdminHandlers(engine, {
      authorize: (_req, ctx) => {
        seen.push(ctx.operation)
        return { id: 'alice' }
      },
      csrfCheck: false,
    })
    await h.listPolicies(jsonReq('GET', '/policies'), { params: {} })
    await h.listRoles(jsonReq('GET', '/roles'), { params: {} })
    await h.savePolicy(jsonReq('PUT', '/policies', { algorithm: 'deny-overrides', id: 'p', name: 'P', rules: [] }), {
      params: {},
    })
    await h.saveRole(jsonReq('PUT', '/roles', { id: 'r', name: 'R', permissions: [] }), { params: {} })
    await h.assignRole(jsonReq('POST', '/subjects/u/roles', { roleId: 'viewer' }), { params: { id: 'u' } })
    await h.revokeRole(jsonReq('DELETE', '/subjects/u/roles/viewer'), { params: { id: 'u', roleId: 'viewer' } })
    expect(seen).toEqual(['listPolicies', 'listRoles', 'savePolicy', 'saveRole', 'assignRole', 'revokeRole'])
  })

  it('a gate that reads req.json() leaves the body for the write', async () => {
    const engine = makeEngine()
    const assign = vi.spyOn(engine.admin, 'assignRole').mockResolvedValue(undefined)
    const h = createIamAdminHandlers(engine, {
      authorize: async (req) => ((await req.json()) as { roleId?: string }).roleId === 'viewer' && { id: 'alice' },
      csrfCheck: false,
    })
    const res = await h.assignRole(jsonReq('POST', '/subjects/u/roles', { roleId: 'viewer' }), { params: { id: 'u' } })
    expect(res.status).toBe(200)
    expect(assign).toHaveBeenCalledWith('u', 'viewer', undefined, { actor: 'alice' })
  })

  it('the write acts on the params the gate saw, not on ones the gate changed', async () => {
    const engine = makeEngine()
    const revoke = vi.spyOn(engine.admin, 'revokeRole').mockResolvedValue(undefined)
    const h = createIamAdminHandlers(engine, {
      authorize: (_req, ctx) => {
        Reflect.set(ctx.params, 'id', 'someone-else')
        return { id: 'alice' }
      },
      csrfCheck: false,
    })
    await h.revokeRole(jsonReq('DELETE', '/subjects/u/roles/viewer'), { params: { id: 'u', roleId: 'viewer' } })
    expect(revoke.mock.calls.every((c) => c[0] === 'u')).toBe(true)
  })

  it('params that reject reach onError before authorize runs, and nothing is written', async () => {
    const engine = makeEngine()
    const revoke = vi.spyOn(engine.admin, 'revokeRole').mockResolvedValue(undefined)
    const authorize = vi.fn(() => ({ id: 'alice' }))
    const h = createIamAdminHandlers(engine, { authorize, csrfCheck: false })
    const res = await h.revokeRole(jsonReq('DELETE', '/subjects/u/roles/viewer'), {
      params: Promise.reject(new Error('params failed')),
    })
    expect(res.status).toBe(500)
    expect(authorize).not.toHaveBeenCalled()
    expect(revoke).not.toHaveBeenCalled()
  })
})
