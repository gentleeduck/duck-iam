import { IncomingMessage, ServerResponse } from 'node:http'
import { PassThrough } from 'node:stream'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { IamEngine } from '../../../core/engine'
import { hasIamErrorCode } from '../../../core/errors'
import type { AccessControl } from '../../../core/types'
import { type IamExpress, iamAccessMiddleware, iamAdminRouter, iamGuard } from '../index'

/** The content type Express's `express.json()` reads a body under. */
const JSON_TYPE = { 'content-type': 'application/json' }

type Action = 'read' | 'create' | 'update' | 'delete'
type ResourceType = 'post' | 'comment'
type RoleId = 'viewer' | 'editor'
type Scope = 'org-1'

const viewerRole: AccessControl.IRole<Action, ResourceType, RoleId, Scope> = {
  id: 'viewer',
  name: 'Viewer',
  permissions: [
    { action: 'read', resource: 'post' },
    { action: 'read', resource: 'comment' },
  ],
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

/**
 * `req` as Express hands it to a guard on `app.get('/post/:id', gate)`: on the route that holds the gate in its stack.
 * A guard reads the id from the route only when it runs on one of its own.
 */
function onRoute<T extends object>(gate: unknown, req: T, path = '/post/:id'): T & { route: unknown } {
  return { ...req, route: { path, stack: [{ handle: gate }] } }
}

/** Runs `gate` on `req` as a route of its own holds it. See {@link onRoute}. */
function callOnRoute<R>(gate: (req: never, res: never, next: never) => R, req: object, res: unknown, next: unknown): R {
  return gate(onRoute(gate, req) as never, res as never, next as never)
}

function makeEngine() {
  const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
    roles: [viewerRole, editorRole],
    assignments: { 'user-viewer': ['viewer'], 'user-editor': ['editor'] },
  })
  return new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 0 })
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

describe('iamAccessMiddleware (express)', () => {
  let engine: IamEngine<Action, ResourceType, RoleId, Scope>

  beforeEach(() => {
    engine = makeEngine()
  })

  it('returns 401 when no userId resolved', async () => {
    const mw = iamAccessMiddleware(engine)
    const res = makeRes()
    const next = vi.fn()
    await mw(
      { method: 'GET', path: '/post' } as unknown as Parameters<typeof mw>[0],
      res as unknown as Parameters<typeof mw>[1],
      next,
    )
    expect(res.statusCode).toBe(401)
    expect(next).not.toHaveBeenCalled()
  })

  it('calls next() when allowed', async () => {
    const mw = iamAccessMiddleware(engine, { getUserId: () => 'user-viewer' })
    const res = makeRes()
    const next = vi.fn()
    await mw({ method: 'GET', path: '/post' } as Parameters<typeof mw>[0], res as Parameters<typeof mw>[1], next)
    expect(next).toHaveBeenCalledOnce()
    expect(res.statusCode).toBe(0)
  })

  it('returns 403 default onDenied when not allowed', async () => {
    const mw = iamAccessMiddleware(engine, { getUserId: () => 'user-viewer' })
    const res = makeRes()
    const next = vi.fn()
    await mw({ method: 'DELETE', path: '/post' } as Parameters<typeof mw>[0], res as Parameters<typeof mw>[1], next)
    expect(next).not.toHaveBeenCalled()
    expect(res.statusCode).toBe(403)
  })

  it('infers action from IAM_METHOD_ACTION_MAP', async () => {
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const mw = iamAccessMiddleware(engine, { getUserId: () => 'user-x' })
    await mw(
      { method: 'POST', path: '/post' } as Parameters<typeof mw>[0],
      makeRes() as Parameters<typeof mw>[1],
      vi.fn(),
    )
    expect(can.mock.calls[0]?.[1]).toBe('create')
    can.mockRestore()
  })

  it('infers resource from path first segment', async () => {
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const mw = iamAccessMiddleware(engine, { getUserId: () => 'user-x' })
    await mw(
      { method: 'GET', path: '/comment/42' } as Parameters<typeof mw>[0],
      makeRes() as Parameters<typeof mw>[1],
      vi.fn(),
    )
    const res = can.mock.calls[0]?.[2]
    expect(res?.type).toBe('comment')
    expect(res?.id).toBe('42')
    can.mockRestore()
  })

  it('uses custom getResource and getAction', async () => {
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const mw = iamAccessMiddleware(engine, {
      getUserId: () => 'user-x',
      getResource: () => ({ type: 'post', id: 'x', attributes: { foo: 'bar' } }),
      getAction: () => 'update',
    })
    await mw(
      { method: 'GET', path: '/anything' } as Parameters<typeof mw>[0],
      makeRes() as Parameters<typeof mw>[1],
      vi.fn(),
    )
    expect(can.mock.calls[0]?.[1]).toBe('update')
    expect(can.mock.calls[0]?.[2]).toEqual({ type: 'post', id: 'x', attributes: { foo: 'bar' } })
    can.mockRestore()
  })

  it('passes scope when getScope provided', async () => {
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const mw = iamAccessMiddleware<Action, ResourceType, RoleId, Scope>(engine, {
      getUserId: () => 'user-x',
      getScope: () => 'org-1',
    })
    await mw(
      { method: 'GET', path: '/post' } as Parameters<typeof mw>[0],
      makeRes() as Parameters<typeof mw>[1],
      vi.fn(),
    )
    expect(can.mock.calls[0]?.[4]).toBe('org-1')
    can.mockRestore()
  })

  it('custom onDenied invoked', async () => {
    const onDenied = vi.fn((_req, res: MockRes) => {
      res.status(418).json({ msg: 'teapot' })
    })
    const mw = iamAccessMiddleware(engine, { getUserId: () => 'user-viewer', onDenied: onDenied as never })
    const res = makeRes()
    await mw({ method: 'DELETE', path: '/post' } as Parameters<typeof mw>[0], res as Parameters<typeof mw>[1], vi.fn())
    expect(res.statusCode).toBe(418)
    expect(onDenied).toHaveBeenCalledOnce()
  })

  it('onError invoked on engine throw', async () => {
    vi.spyOn(engine, 'can').mockRejectedValue(new Error('boom'))
    const onError = vi.fn((_err, _req, res: MockRes) => {
      res.status(599).json({})
    })
    const mw = iamAccessMiddleware(engine, { getUserId: () => 'user-x', onError: onError as never })
    const res = makeRes()
    await mw({ method: 'GET', path: '/post' } as Parameters<typeof mw>[0], res as Parameters<typeof mw>[1], vi.fn())
    expect(onError).toHaveBeenCalledOnce()
    expect(res.statusCode).toBe(599)
  })

  it('default getUserId reads req.user.id', async () => {
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const mw = iamAccessMiddleware(engine)
    await mw(
      { method: 'GET', path: '/post', user: { id: 'user-from-jwt' } } as Parameters<typeof mw>[0],
      makeRes() as Parameters<typeof mw>[1],
      vi.fn(),
    )
    expect(can.mock.calls[0]?.[0]).toBe('user-from-jwt')
    can.mockRestore()
  })
})

describe('iamGuard (express)', () => {
  let engine: IamEngine<Action, ResourceType, RoleId, Scope>

  beforeEach(() => {
    engine = makeEngine()
  })

  it('returns 401 when no userId', async () => {
    const mw = iamGuard(engine, 'delete', 'post')
    const res = makeRes()
    const next = vi.fn()
    await mw({ method: 'DELETE', path: '/post/1' } as Parameters<typeof mw>[0], res as Parameters<typeof mw>[1], next)
    expect(res.statusCode).toBe(401)
  })

  it('next() when allowed', async () => {
    const mw = iamGuard(engine, 'delete', 'post', { getUserId: () => 'user-editor' })
    const next = vi.fn()
    await mw(
      onRoute(mw, { method: 'DELETE', path: '/post/1', params: { id: '1' } }) as Parameters<typeof mw>[0],
      makeRes() as Parameters<typeof mw>[1],
      next,
    )
    expect(next).toHaveBeenCalledOnce()
  })

  it('onDenied 403 when not allowed', async () => {
    const mw = iamGuard(engine, 'delete', 'post', { getUserId: () => 'user-viewer' })
    const res = makeRes()
    const next = vi.fn()
    await mw(
      onRoute(mw, { method: 'DELETE', path: '/post/1', params: { id: '1' } }) as Parameters<typeof mw>[0],
      res as Parameters<typeof mw>[1],
      next,
    )
    expect(next).not.toHaveBeenCalled()
    expect(res.statusCode).toBe(403)
  })

  it('passes resourceId from params and scope', async () => {
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const mw = iamGuard<Action, ResourceType, RoleId, Scope>(engine, 'update', 'post', {
      getUserId: () => 'u',
      scope: 'org-1',
    })
    await mw(
      onRoute(mw, { method: 'PUT', path: '/post/42', params: { id: '42' } }) as Parameters<typeof mw>[0],
      makeRes() as Parameters<typeof mw>[1],
      vi.fn(),
    )
    expect(can.mock.calls[0]?.[2]?.id).toBe('42')
    expect(can.mock.calls[0]?.[4]).toBe('org-1')
    can.mockRestore()
  })

  // SECURITY: not `next(err)`: without an app error handler, Express's finalhandler writes `err.stack` into the body
  // outside production.
  it('answers 500 rather than handing the engine error to the framework', async () => {
    vi.spyOn(engine, 'can').mockRejectedValue(new Error('engine err secret=hunter2'))
    const mw = iamGuard(engine, 'delete', 'post', { getUserId: () => 'u' })
    const next = vi.fn()
    const res = makeRes()
    await mw({ method: 'DELETE', path: '/post/1' } as Parameters<typeof mw>[0], res as Parameters<typeof mw>[1], next)
    expect(next).not.toHaveBeenCalled()
    expect(res.statusCode).toBe(500)
    expect(JSON.stringify(res.body)).not.toContain('hunter2')
  })

  it('routes the engine error to onError when one is given', async () => {
    vi.spyOn(engine, 'can').mockRejectedValue(new Error('engine err'))
    const onError = vi.fn()
    const mw = iamGuard(engine, 'delete', 'post', { getUserId: () => 'u', onError })
    await mw(
      onRoute(mw, { method: 'DELETE', path: '/post/1' }, '/post/1') as Parameters<typeof mw>[0],
      makeRes() as Parameters<typeof mw>[1],
      vi.fn(),
    )
    expect(onError).toHaveBeenCalledOnce()
    expect(onError.mock.calls[0]?.[0]?.message).toBe('engine err')
  })
})

describe('iamAdminRouter (express)', () => {
  type RouteHandler = (req: never, res: never) => Promise<void> | void

  const makeRouter = () => {
    const handlers: Record<string, RouteHandler> = {}
    const record = (key: string) => (path: string, h: RouteHandler) => {
      handlers[`${key} ${path}`] = h
    }
    const router = {
      get: vi.fn(record('GET')),
      put: vi.fn(record('PUT')),
      post: vi.fn(record('POST')),
      delete: vi.fn(record('DELETE')),
    }
    return { router, handlers }
  }

  it('wires CRUD endpoints to engine.admin when authorize returns true', async () => {
    const engine = makeEngine()
    const { router, handlers } = makeRouter()

    const mounted = iamAdminRouter(engine, { authorize: () => true })(() => router as never)
    expect(mounted).toBe(router as unknown)

    const res = makeRes()
    const call = (key: string, req: Record<string, unknown>) =>
      handlers[key]!({ headers: JSON_TYPE, method: key.split(' ')[0], ...req } as never, res as never)

    await call('GET /policies', {})
    expect(Array.isArray(res.body)).toBe(true)

    await call('GET /roles', {})
    expect(Array.isArray(res.body)).toBe(true)

    await call('PUT /policies', { body: { id: 'p1', name: 'P', algorithm: 'deny-overrides', rules: [] } })
    expect((res.body as { ok: boolean }).ok).toBe(true)

    await call('PUT /roles', { body: { id: 'r1', name: 'R', permissions: [] } })
    expect((res.body as { ok: boolean }).ok).toBe(true)

    await call('POST /subjects/:id/roles', {
      params: { id: 'user-1' },
      body: { roleId: 'editor', scope: 'org-1' },
    })
    expect((res.body as { ok: boolean }).ok).toBe(true)

    await call('DELETE /subjects/:id/roles/:roleId', { params: { id: 'user-1', roleId: 'editor' } })
    expect((res.body as { ok: boolean }).ok).toBe(true)
  })

  it('rejects construction without an authorize callback', () => {
    const engine = makeEngine()
    for (const opts of [undefined, {}]) {
      try {
        iamAdminRouter(engine, opts as never)
        throw new Error('expected IAM_SERVER_ADMIN_AUTHORIZE_REQUIRED')
      } catch (err) {
        if (!hasIamErrorCode(err, 'IAM_SERVER_ADMIN_AUTHORIZE_REQUIRED')) throw err
        expect(err.meta.framework).toBe('express')
      }
    }
  })

  it('default csrfCheck rejects Sec-Fetch-Site: cross-site automatically (CAVEAT-2)', async () => {
    const engine = makeEngine()
    const { router, handlers } = makeRouter()
    let authorizeCalled = false
    // No csrfCheck supplied - iamDefaultCsrfCheck is applied.
    iamAdminRouter(engine, {
      authorize: () => {
        authorizeCalled = true
        return true
      },
    })(() => router as never)
    const res = makeRes()
    await handlers['PUT /policies']!(
      { method: 'PUT', body: {}, headers: { 'sec-fetch-site': 'cross-site' } } as never,
      res as never,
    )
    expect(res.statusCode).toBe(403)
    expect(authorizeCalled).toBe(false)
  })

  it('csrfCheck:false disables default check (CAVEAT-2)', async () => {
    const engine = makeEngine()
    const { router, handlers } = makeRouter()
    let authorizeCalled = false
    iamAdminRouter(engine, {
      authorize: () => {
        authorizeCalled = true
        return true
      },
      csrfCheck: false,
    })(() => router as never)
    const res = makeRes()
    await handlers['PUT /policies']!(
      {
        method: 'PUT',
        body: { id: 'p', name: 'p', algorithm: 'deny-overrides', rules: [] },
        headers: { 'sec-fetch-site': 'cross-site' },
      } as never,
      res as never,
    )
    expect(authorizeCalled).toBe(true)
    expect(res.statusCode).not.toBe(403)
  })

  it('rejects mutation with 403 when csrfCheck returns false', async () => {
    const engine = makeEngine()
    const { router, handlers } = makeRouter()
    // csrfCheck blocks cross-site requests before authorize() runs, even if it would allow.
    let authorizeCalled = false
    iamAdminRouter(engine, {
      authorize: () => {
        authorizeCalled = true
        return true
      },
      csrfCheck: (req) => (req as { headers: Record<string, string> }).headers['sec-fetch-site'] !== 'cross-site',
    })(() => router as never)
    const res = makeRes()
    await handlers['PUT /policies']!(
      { method: 'PUT', body: {}, headers: { 'sec-fetch-site': 'cross-site' } } as never,
      res as never,
    )
    expect(res.statusCode).toBe(403)
    expect(authorizeCalled).toBe(false)
  })

  it('returns 401 when authorize returns false', async () => {
    const engine = makeEngine()
    const { router, handlers } = makeRouter()
    iamAdminRouter(engine, { authorize: () => false })(() => router as never)
    const res = makeRes()

    await handlers['PUT /policies']!({ method: 'PUT', headers: JSON_TYPE, body: {} } as never, res as never)
    expect(res.statusCode).toBe(401)
    expect((res.body as { error: string }).error).toBe('Unauthorized')
  })

  it('passes the request to authorize so it can inspect headers/user', async () => {
    const engine = makeEngine()
    const { router, handlers } = makeRouter()
    const seen: Array<{ user?: { id: string; role?: string } }> = []
    iamAdminRouter(engine, {
      authorize: (req) => {
        seen.push(req as { user?: { id: string; role?: string } })
        return (req as { user?: { role?: string } }).user?.role === 'admin'
      },
    })(() => router as never)
    const res = makeRes()

    await handlers['PUT /roles']!(
      {
        method: 'PUT',
        headers: JSON_TYPE,
        body: { id: 'r', name: 'r', permissions: [] },
        user: { id: 'u', role: 'admin' },
      } as never,
      res as never,
    )
    expect((res.body as { ok: boolean }).ok).toBe(true)
    expect(seen[0]?.user?.id).toBe('u')
  })

  it('surfaces handler errors via onError without leaking authorize result', async () => {
    const engine = makeEngine()
    const { router, handlers } = makeRouter()
    const boom = new Error('boom')
    iamAdminRouter(engine, {
      authorize: () => true,
      onError: (err, _req, res) => res.status(500).json({ error: err.message }),
    })(() => router as never)
    const original = engine.admin.savePolicy
    engine.admin.savePolicy = async () => {
      throw boom
    }
    const res = makeRes()
    await handlers['PUT /policies']!({ method: 'PUT', headers: JSON_TYPE, body: {} } as never, res as never)
    expect(res.statusCode).toBe(500)
    expect((res.body as { error: string }).error).toBe('boom')
    engine.admin.savePolicy = original
  })

  describe('onAdminMutation', () => {
    const flushMicrotasks = () => new Promise((r) => setTimeout(r, 0))

    it('fires on PUT /policies with action:replace, target:policy, success:true', async () => {
      const engine = makeEngine()
      const { router, handlers } = makeRouter()
      const events: unknown[] = []
      iamAdminRouter(engine, {
        authorize: (() => ({ id: 'admin-1' })) as never,
        onAdminMutation: (e) => {
          events.push(e)
        },
      })(() => router as never)
      const res = makeRes()
      await handlers['PUT /policies']!(
        {
          headers: JSON_TYPE,
          method: 'PUT',
          path: '/policies',
          body: { id: 'p1', name: 'P', algorithm: 'deny-overrides', rules: [] },
        } as never,
        res as never,
      )
      await flushMicrotasks()
      expect(events).toHaveLength(1)
      const ev = events[0] as {
        action: string
        target: string
        targetId?: string
        success: boolean
        method: string
        path: string
        ts: number
        actor: unknown
      }
      expect(ev.action).toBe('replace')
      expect(ev.target).toBe('policy')
      expect(ev.targetId).toBe('p1')
      expect(ev.success).toBe(true)
      expect(ev.method).toBe('PUT')
      expect(ev.path).toBe('/policies')
      expect(typeof ev.ts).toBe('number')
      expect(ev.actor).toEqual({ id: 'admin-1' })
    })

    it('fires with success:false and error message when handler throws', async () => {
      const engine = makeEngine()
      const { router, handlers } = makeRouter()
      const events: unknown[] = []
      iamAdminRouter(engine, {
        authorize: () => true,
        onAdminMutation: (e) => {
          events.push(e)
        },
      })(() => router as never)
      const original = engine.admin.savePolicy
      engine.admin.savePolicy = async () => {
        throw new Error('save-failed')
      }
      const res = makeRes()
      await handlers['PUT /policies']!(
        { headers: JSON_TYPE, method: 'PUT', path: '/policies', body: {} } as never,
        res as never,
      )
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
      const { router, handlers } = makeRouter()
      const events: unknown[] = []
      iamAdminRouter(engine, {
        authorize: () => true,
        onAdminMutation: (e) => {
          events.push(e)
        },
      })(() => router as never)
      const res = makeRes()
      await handlers['GET /policies']!({ method: 'GET', path: '/policies' } as never, res as never)
      await handlers['GET /roles']!({ method: 'GET', path: '/roles' } as never, res as never)
      await flushMicrotasks()
      expect(events).toHaveLength(0)
    })

    it('hook is fire-and-forget - a throwing hook does not affect the response', async () => {
      const engine = makeEngine()
      const { router, handlers } = makeRouter()
      const errSpy = vi.spyOn(console, 'error').mockImplementation(() => undefined)
      iamAdminRouter(engine, {
        authorize: () => true,
        onAdminMutation: () => {
          throw new Error('hook-explode')
        },
      })(() => router as never)
      const res = makeRes()
      await handlers['PUT /policies']!(
        {
          headers: JSON_TYPE,
          method: 'PUT',
          path: '/policies',
          body: { id: 'p2', name: 'P', algorithm: 'deny-overrides', rules: [] },
        } as never,
        res as never,
      )
      // Response is still the successful payload.
      expect((res.body as { ok: boolean }).ok).toBe(true)
      // Error was caught and routed to console.error.
      expect(errSpy).toHaveBeenCalled()
      errSpy.mockRestore()
    })

    it('redactPath rewrites event.path before the hook is called', async () => {
      const engine = makeEngine()
      const { router, handlers } = makeRouter()
      const events: Array<{ path: string }> = []
      iamAdminRouter(engine, {
        authorize: () => true,
        onAdminMutation: (e) => {
          events.push(e)
        },
        redactPath: (p) => p.replace(/\/[^/]+$/, '/:id'),
      })(() => router as never)
      const res = makeRes()
      await handlers['DELETE /subjects/:id/roles/:roleId']!(
        {
          // A client that is no browser says its DELETE is JSON, which no page can send without a preflight.
          headers: { 'content-type': 'application/json' },
          method: 'DELETE',
          path: '/subjects/user-secret-42/roles/role-tenant-acme',
          params: { id: 'user-secret-42', roleId: 'role-tenant-acme' },
        } as never,
        res as never,
      )
      await flushMicrotasks()
      expect(events).toHaveLength(1)
      expect(events[0]!.path).toBe('/subjects/user-secret-42/roles/:id')
      expect(events[0]!.path).not.toMatch(/role-tenant-acme/)
    })

    it('onAuditHookError receives thrown error and event', async () => {
      const engine = makeEngine()
      const { router, handlers } = makeRouter()
      const errSpy = vi.spyOn(console, 'error').mockImplementation(() => undefined)
      const captured: Array<{ err: unknown; event: { action: string; target: string } }> = []
      const boom = new Error('hook-boom')
      iamAdminRouter(engine, {
        authorize: () => true,
        onAdminMutation: () => {
          throw boom
        },
        onAuditHookError: (err, event) => {
          captured.push({ err, event })
        },
      })(() => router as never)
      const res = makeRes()
      await handlers['PUT /policies']!(
        {
          headers: JSON_TYPE,
          method: 'PUT',
          path: '/policies',
          body: { id: 'p3', name: 'P', algorithm: 'deny-overrides', rules: [] },
        } as never,
        res as never,
      )
      await flushMicrotasks()
      expect(captured).toHaveLength(1)
      expect(captured[0]!.err).toBe(boom)
      expect(captured[0]!.event.action).toBe('replace')
      expect(captured[0]!.event.target).toBe('policy')
      // Caller sink replaces console.error - no fallback log.
      expect(errSpy).not.toHaveBeenCalled()
      errSpy.mockRestore()
    })

    it('onAuditHookError throwing falls back to console.error and does not crash', async () => {
      const engine = makeEngine()
      const { router, handlers } = makeRouter()
      const errSpy = vi.spyOn(console, 'error').mockImplementation(() => undefined)
      iamAdminRouter(engine, {
        authorize: () => true,
        onAdminMutation: () => {
          throw new Error('hook-boom')
        },
        onAuditHookError: () => {
          throw new Error('sink-boom')
        },
      })(() => router as never)
      const res = makeRes()
      await handlers['PUT /policies']!(
        {
          headers: JSON_TYPE,
          method: 'PUT',
          path: '/policies',
          body: { id: 'p4', name: 'P', algorithm: 'deny-overrides', rules: [] },
        } as never,
        res as never,
      )
      await flushMicrotasks()
      expect((res.body as { ok: boolean }).ok).toBe(true)
      expect(errSpy).toHaveBeenCalled()
      errSpy.mockRestore()
    })

    it('event.error defaults to the error class name, not err.message', async () => {
      const engine = makeEngine()
      const { router, handlers } = makeRouter()
      const events: Array<{ success: boolean; error?: string }> = []
      iamAdminRouter(engine, {
        authorize: () => true,
        onAdminMutation: (e) => {
          events.push(e)
        },
      })(() => router as never)
      class PolicyValidationError extends Error {
        constructor() {
          super('SELECT * FROM pg_users WHERE password = ...')
        }
      }
      const original = engine.admin.savePolicy
      engine.admin.savePolicy = async () => {
        throw new PolicyValidationError()
      }
      const res = makeRes()
      await handlers['PUT /policies']!(
        { headers: JSON_TYPE, method: 'PUT', path: '/policies', body: {} } as never,
        res as never,
      )
      await flushMicrotasks()
      engine.admin.savePolicy = original
      expect(events).toHaveLength(1)
      expect(events[0]!.success).toBe(false)
      expect(events[0]!.error).toBe('PolicyValidationError')
      expect(events[0]!.error).not.toMatch(/password/)
    })

    it('includeErrorMessage:true restores err.message', async () => {
      const engine = makeEngine()
      const { router, handlers } = makeRouter()
      const events: Array<{ error?: string }> = []
      iamAdminRouter(engine, {
        authorize: () => true,
        includeErrorMessage: true,
        onAdminMutation: (e) => {
          events.push(e)
        },
      })(() => router as never)
      const original = engine.admin.savePolicy
      engine.admin.savePolicy = async () => {
        throw new Error('full-detailed-message')
      }
      const res = makeRes()
      await handlers['PUT /policies']!(
        { headers: JSON_TYPE, method: 'PUT', path: '/policies', body: {} } as never,
        res as never,
      )
      await flushMicrotasks()
      engine.admin.savePolicy = original
      expect(events[0]!.error).toBe('full-detailed-message')
    })
  })
})

// SECURITY: a bad `scope` must be an error, never a dropped field, because a dropped scope makes a scoped grant global.
describe('iamAdminRouter validates the fields it used to cast', () => {
  type RouteHandler = (req: never, res: never) => Promise<void> | void

  function mount() {
    const adapter = new IamMemoryAdapter<Action, ResourceType, RoleId, Scope>({
      assignments: {},
      roles: [viewerRole, editorRole],
    })
    const handlers: Record<string, RouteHandler> = {}
    const record = (key: string) => (path: string, h: RouteHandler) => {
      handlers[`${key} ${path}`] = h
    }
    const router = {
      delete: vi.fn(record('DELETE')),
      get: vi.fn(record('GET')),
      post: vi.fn(record('POST')),
      put: vi.fn(record('PUT')),
    }
    const engine = new IamEngine<Action, ResourceType, RoleId, Scope>({ adapter, cacheTTL: 0 })
    const onError = vi.fn()
    iamAdminRouter(engine, { authorize: () => true, onError })(() => router as never)
    return { adapter, handlers, onError, res: makeRes() }
  }

  async function assign(body: unknown, params: unknown = { id: 'user-1' }) {
    const { adapter, handlers, onError, res } = mount()
    await handlers['POST /subjects/:id/roles']!(
      { method: 'POST', headers: JSON_TYPE, body, params } as never,
      res as never,
    )
    return {
      onError,
      res,
      roles: await adapter.getSubjectRoles('user-1'),
      scoped: await adapter.getSubjectScopedRoles('user-1'),
    }
  }

  /** A client mistake is a 400 and never reaches `onError`, which would page an operator and invite endless retries. */
  function expectRefusedAsBadRequest(res: MockRes, onError: ReturnType<typeof vi.fn>): void {
    expect(res.statusCode).toBe(400)
    expect(onError).not.toHaveBeenCalled()
  }

  // Control: a well-formed call still works, so the refusals below are not a blanket reject.
  it('accepts a well-formed assignment', async () => {
    const { onError, scoped } = await assign({ roleId: 'editor', scope: 'org-1' })
    expect(onError).not.toHaveBeenCalled()
    // A scoped grant comes back from `getSubjectScopedRoles`, not the unscoped list.
    expect(scoped).toEqual([{ role: 'editor', scope: 'org-1' }])
  })

  it.each([
    ['a numeric roleId', { roleId: 123 }],
    ['a missing roleId', {}],
    ['an empty roleId', { roleId: '' }],
    ['an object roleId', { roleId: { id: 'editor' } }],
    ['a non-object body', 'editor'],
    ['an array body', ['editor']],
  ])('refuses %s without assigning anything', async (_label, body) => {
    const { onError, res, roles } = await assign(body)
    expectRefusedAsBadRequest(res, onError)
    expect(roles).toEqual([])
  })

  it('refuses a blank roleId rather than granting a role nobody can name', async () => {
    // `'   '` passes a `length === 0` check but names no role.
    const { onError, res, roles, scoped } = await assign({ roleId: '   ' })
    expectRefusedAsBadRequest(res, onError)
    expect(roles).toEqual([])
    expect(scoped).toEqual([])
  })

  it('refuses a blank scope rather than making the grant global', async () => {
    // A blank scope reaching the adapter would be unselectable or dropped into a tenant-wide grant.
    const { onError, res, roles, scoped } = await assign({ roleId: 'editor', scope: ' ' })
    expectRefusedAsBadRequest(res, onError)
    expect(roles).toEqual([])
    expect(scoped).toEqual([])
  })

  it("refuses a roleId past the engine's own 1024-char cap", async () => {
    const { onError, res, roles } = await assign({ roleId: 'e'.repeat(1025) })
    expectRefusedAsBadRequest(res, onError)
    expect(roles).toEqual([])
  })

  it('accepts a roleId of exactly the cap - the boundary is not off by one', async () => {
    const atCap = 'e'.repeat(1024)
    const { onError, res } = await assign({ roleId: atCap })
    // Not a known role, so the engine refuses it; only the length check must not fire.
    expect(res.body).not.toEqual(expect.objectContaining({ error: 'Invalid request' }))
    expect(String(onError.mock.calls[0]?.[0] ?? '')).not.toContain('1024-char cap')
  })

  // A bad scope must not be silently dropped: that widens the grant.
  it('refuses a non-string scope rather than granting globally', async () => {
    const { onError, res, roles, scoped } = await assign({ roleId: 'editor', scope: 7 })
    expectRefusedAsBadRequest(res, onError)
    expect(roles).toEqual([])
    expect(scoped).toEqual([])
  })

  it('treats an absent scope as unscoped', async () => {
    const absent = await assign({ roleId: 'editor' })
    expect(absent.onError).not.toHaveBeenCalled()
    expect(absent.roles).toEqual(['editor'])
  })

  // SECURITY: reading `null` as absent would make a tenant-wide grant from a body the other integrations refuse.
  it('refuses an explicit null scope rather than granting globally', async () => {
    const { onError, res, roles, scoped } = await assign({ roleId: 'editor', scope: null })
    expectRefusedAsBadRequest(res, onError)
    expect(roles).toEqual([])
    expect(scoped).toEqual([])
  })

  it('says how to spell "unset" in the refusal', async () => {
    // Read off the response, not `onError`: the client needs the fix, and the operator hook does not fire here.
    const { res } = await assign({ roleId: 'editor', scope: null })
    expect(JSON.stringify(res.body)).toContain('omit the field')
  })

  it('refuses a missing path parameter', async () => {
    const { onError, res } = await assign({ roleId: 'editor' }, {})
    expectRefusedAsBadRequest(res, onError)
  })

  it('refuses a blank path parameter', async () => {
    const { onError, res, roles } = await assign({ roleId: 'editor' }, { id: '  ' })
    expectRefusedAsBadRequest(res, onError)
    expect(roles).toEqual([])
  })

  it('refuses a missing roleId path parameter on revoke', async () => {
    const { handlers, onError, res } = mount()
    await handlers['DELETE /subjects/:id/roles/:roleId']!(
      { headers: { 'content-type': 'application/json' }, method: 'DELETE', params: { id: 'user-1' } } as never,
      res as never,
    )
    expectRefusedAsBadRequest(res, onError)
  })
})

/**
 * A response like Node's: it starts at 200, reports `headersSent` once it is sent, and refuses a second answer as
 * Express does.
 */
function makeNodeRes() {
  return {
    body: undefined as unknown,
    headersSent: false,
    statusCode: 200,
    json(body: unknown) {
      if (this.headersSent) {
        throw Object.assign(new Error('Cannot set headers after they are sent to the client'), {
          code: 'ERR_HTTP_HEADERS_SENT',
        })
      }
      this.body = body
      this.headersSent = true
    },
    status(code: number) {
      this.statusCode = code
      return this
    },
  }
}

/**
 * Runs `run` and reports whether its promise rejected, and which rejections nobody handled meanwhile. Express 4 hands
 * neither to its error handler, and Node stops the process on a rejection nobody handles.
 */
async function settle(run: () => unknown): Promise<{ rejected: unknown; unhandled: unknown[] }> {
  const unhandled: unknown[] = []
  const record = (reason: unknown) => {
    unhandled.push(reason)
  }
  process.on('unhandledRejection', record)
  let rejected: unknown
  try {
    await run()
  } catch (err) {
    rejected = err
  }
  // Node reports an unhandled rejection once the microtasks have run; a timer comes after that.
  await new Promise((resolve) => setTimeout(resolve, 5))
  process.off('unhandledRejection', record)
  return { rejected, unhandled }
}

const CLEAN = { rejected: undefined, unhandled: [] }

/** Errors that are also thenables, in each way that adopting one goes wrong. */
const THENABLE_ERRORS: [string, () => Error][] = [
  [
    'whose then getter throws',
    () =>
      Object.defineProperty(new Error('hook bug'), 'then', {
        get() {
          throw new Error('then getter')
        },
      }),
  ],
  [
    'that is a Proxy whose get trap throws',
    () =>
      new Proxy(new Error('hook bug'), {
        get() {
          throw new Error('get trap')
        },
      }),
  ],
  ['whose then never calls back', () => Object.assign(new Error('hook bug'), { then() {} })],
  [
    'whose then resolves to undefined',
    () =>
      Object.assign(new Error('hook bug'), {
        then(resolve: (value: unknown) => void) {
          resolve(undefined)
        },
      }),
  ],
]

/**
 * Values whose text cannot be read: `String()` throws for an object with no prototype, and `instanceof` for a Proxy
 * whose `getPrototypeOf` throws.
 */
const NO_TEXT_VALUES: [string, () => unknown][] = [
  ['an object with no prototype', () => Object.create(null)],
  [
    'a Proxy whose getPrototypeOf throws',
    () =>
      new Proxy(
        {},
        {
          getPrototypeOf() {
            throw new Error('no prototype to read')
          },
        },
      ),
  ],
]

/** Hooks that fail as an awaited audit write to a sink that is down does, and as a plain bug does. */
const FAILING_HOOKS: [string, () => unknown][] = [
  [
    'an async',
    async () => {
      await Promise.resolve()
      throw new Error('audit sink unavailable')
    },
  ],
  [
    'a sync',
    () => {
      throw new Error('hook bug')
    },
  ],
]

// SECURITY: the gates and the admin router called their hooks without awaiting or catching them. Express 4 ignores the
// promise a middleware returns, and Node stops the process on a rejection nobody handles, so a hook that threw stopped
// it there. Express 5 catches the middleware's own promise, but an `async` hook's rejection was not part of it.
describe('a failing Express hook neither stops the process nor leaves the request open', () => {
  type GateOpts = Pick<IamExpress.IOptions<Scope>, 'getScope' | 'getUserId' | 'onDenied' | 'onError'>
  type Gate = ReturnType<typeof iamAccessMiddleware>
  const DENIED_REQUEST = { method: 'DELETE', params: { id: '1' }, path: '/post/1' }

  /** Both gates, for a viewer, who may not delete a post. */
  const GATES: [string, (opts: GateOpts) => Gate][] = [
    ['iamAccessMiddleware', (opts) => iamAccessMiddleware(makeEngine(), { getUserId: () => 'user-viewer', ...opts })],
    ['iamGuard', (opts) => iamGuard(makeEngine(), 'delete', 'post', { getUserId: () => 'user-viewer', ...opts })],
  ]

  const run = (gate: Gate, res: ReturnType<typeof makeNodeRes>, next = vi.fn()) =>
    settle(() => callOnRoute(gate, DENIED_REQUEST, res as never, next))

  describe.each(GATES)('%s', (_name, make) => {
    it.each(FAILING_HOOKS)('%s onDenied that fails gets the default 500', async (_kind, onDenied) => {
      const res = makeNodeRes()
      const next = vi.fn()
      expect(await run(make({ onDenied }), res, next)).toEqual(CLEAN)
      expect([res.statusCode, res.body]).toEqual([500, { error: 'Internal server error' }])
      expect(next).not.toHaveBeenCalled()
    })

    it.each(FAILING_HOOKS)('%s onDenied that fails hands its error to onError', async (_kind, onDenied) => {
      const onError = vi.fn((_err: Error, _req: unknown, res: { status(c: number): { json(b: unknown): void } }) =>
        res.status(503).json({ error: 'Try again' }),
      )
      const res = makeNodeRes()
      expect(await run(make({ onDenied, onError: onError as never }), res)).toEqual(CLEAN)
      expect(onError).toHaveBeenCalledOnce()
      expect(onError.mock.calls[0]?.[0]).toBeInstanceOf(Error)
      expect(res.statusCode).toBe(503)
    })

    it.each(FAILING_HOOKS)('%s onDenied that fails is logged when onError is the default', async (_kind, onDenied) => {
      const logged = vi.spyOn(console, 'error').mockImplementation(() => undefined)
      try {
        const res = makeNodeRes()
        expect(await run(make({ onDenied }), res)).toEqual(CLEAN)
        expect(res.statusCode).toBe(500)
        expect(logged).toHaveBeenCalledOnce()
        expect(String(logged.mock.calls[0]?.[0])).toContain('onDenied')
        expect(logged.mock.calls[0]?.[1]).toBeInstanceOf(Error)
      } finally {
        logged.mockRestore()
      }
    })

    it('control: a failing onDenied is left to an onError that is given', async () => {
      const logged = vi.spyOn(console, 'error').mockImplementation(() => undefined)
      try {
        const onError = vi.fn((_err: Error, _req: unknown, res: { status(c: number): { json(b: unknown): void } }) =>
          res.status(500).json({ error: 'mine' }),
        )
        const onDenied = () => {
          throw new Error('hook bug')
        }
        expect(await run(make({ onDenied, onError: onError as never }), makeNodeRes())).toEqual(CLEAN)
        expect(onError).toHaveBeenCalledOnce()
        expect(logged).not.toHaveBeenCalled()
      } finally {
        logged.mockRestore()
      }
    })

    it.each(FAILING_HOOKS)('%s onError that fails gets the default 500, and is logged', async (_kind, onError) => {
      const logged = vi.spyOn(console, 'error').mockImplementation(() => undefined)
      try {
        const res = makeNodeRes()
        const gate = make({
          getUserId: () => {
            throw new Error('session store down')
          },
          onError,
        })
        expect(await run(gate, res)).toEqual(CLEAN)
        expect([res.statusCode, res.body]).toEqual([500, { error: 'Internal server error' }])
        expect(logged).toHaveBeenCalledOnce()
        expect(String(logged.mock.calls[0]?.[0])).toContain('onError')
      } finally {
        logged.mockRestore()
      }
    })

    it('an onDenied that fails after it answered keeps its answer, and is logged', async () => {
      const logged = vi.spyOn(console, 'error').mockImplementation(() => undefined)
      try {
        const onError = vi.fn()
        const res = makeNodeRes()
        const onDenied = async (_req: unknown, r: ReturnType<typeof makeNodeRes>) => {
          r.status(403).json({ error: 'Forbidden' })
          await Promise.reject(new Error('audit sink unavailable'))
        }
        expect(await run(make({ onDenied: onDenied as never, onError }), res)).toEqual(CLEAN)
        expect([res.statusCode, res.body]).toEqual([403, { error: 'Forbidden' }])
        expect(onError).not.toHaveBeenCalled()
        expect(logged).toHaveBeenCalledOnce()
      } finally {
        logged.mockRestore()
      }
    })
  })

  // A hook's error was returned from an async function, which adopts a thenable: a `then` that throws rejected the
  // gate, which stops the process on Express 4, one that never calls back left the request open, and one that resolves
  // to `undefined` read as a hook that had answered nothing.
  describe.each(GATES)('%s, given a hook that throws an Error that is also a thenable', (_name, make) => {
    const DEFAULT_500 = [500, { error: 'Internal server error' }]
    /** `run`, or `'still waiting'` when the gate has not finished within 300 ms. */
    const within = (outcome: Promise<unknown>) =>
      Promise.race([outcome, new Promise((resolve) => setTimeout(() => resolve('still waiting'), 300))])

    it.each(THENABLE_ERRORS)(
      'an onDenied that throws an Error %s gets the default 500 at once',
      async (_kind, error) => {
        const logged = vi.spyOn(console, 'error').mockImplementation(() => undefined)
        try {
          const res = makeNodeRes()
          const onDenied = () => {
            throw error()
          }
          expect(await within(run(make({ onDenied }), res))).toEqual(CLEAN)
          expect([res.statusCode, res.body]).toEqual(DEFAULT_500)
          expect(logged).toHaveBeenCalledOnce()
        } finally {
          logged.mockRestore()
        }
      },
    )

    it.each(THENABLE_ERRORS)(
      'an async onDenied that rejects with an Error %s gets the default 500 at once',
      async (_kind, error) => {
        const logged = vi.spyOn(console, 'error').mockImplementation(() => undefined)
        try {
          const res = makeNodeRes()
          const onDenied = async () => {
            await Promise.resolve()
            throw error()
          }
          expect(await within(run(make({ onDenied }), res))).toEqual(CLEAN)
          expect([res.statusCode, res.body]).toEqual(DEFAULT_500)
        } finally {
          logged.mockRestore()
        }
      },
    )

    it.each(THENABLE_ERRORS)(
      'an onError that throws an Error %s gets the default 500 at once',
      async (_kind, error) => {
        const logged = vi.spyOn(console, 'error').mockImplementation(() => undefined)
        try {
          const res = makeNodeRes()
          const getUserId = () => {
            throw new Error('session store down')
          }
          const onError = () => {
            throw error()
          }
          expect(await within(run(make({ getUserId, onError }), res))).toEqual(CLEAN)
          expect([res.statusCode, res.body]).toEqual(DEFAULT_500)
          expect(logged).toHaveBeenCalledOnce()
        } finally {
          logged.mockRestore()
        }
      },
    )
  })

  // The gate turned what a hook or an extractor threw into an error inside its catch, and for a value with no text that
  // threw again, from the catch. Express 4 ignores the promise a middleware returns, so the process stopped.
  describe.each(GATES)('%s, given a thrown value that has no text', (_name, make) => {
    const throwing = (value: () => unknown) => () => {
      throw value()
    }
    const DEFAULT_500 = [500, { error: 'Internal server error' }]

    it.each(NO_TEXT_VALUES)('a getUserId that throws %s gets the default 500', async (_kind, value) => {
      const res = makeNodeRes()
      expect(await run(make({ getUserId: throwing(value) }), res)).toEqual(CLEAN)
      expect([res.statusCode, res.body]).toEqual(DEFAULT_500)
    })

    it.each(NO_TEXT_VALUES)('a getUserId whose then getter throws %s gets the default 500', async (_kind, value) => {
      const res = makeNodeRes()
      const getUserId = () => ({
        get then() {
          throw value()
        },
      })
      expect(await run(make({ getUserId: getUserId as never }), res)).toEqual(CLEAN)
      expect([res.statusCode, res.body]).toEqual(DEFAULT_500)
    })

    it.each(NO_TEXT_VALUES)('a getScope that throws %s gets the default 500', async (_kind, value) => {
      const res = makeNodeRes()
      expect(await run(make({ getScope: throwing(value) }), res)).toEqual(CLEAN)
      expect([res.statusCode, res.body]).toEqual(DEFAULT_500)
    })

    it.each(NO_TEXT_VALUES)('an onDenied that throws %s gets the default 500, and is logged', async (_kind, value) => {
      const logged = vi.spyOn(console, 'error').mockImplementation(() => undefined)
      try {
        const res = makeNodeRes()
        expect(await run(make({ onDenied: throwing(value) }), res)).toEqual(CLEAN)
        expect([res.statusCode, res.body]).toEqual(DEFAULT_500)
        expect(logged).toHaveBeenCalledOnce()
        expect(String(logged.mock.calls[0]?.[0])).toContain('onDenied')
      } finally {
        logged.mockRestore()
      }
    })

    it.each(NO_TEXT_VALUES)('an onError that throws %s gets the default 500, and is logged', async (_kind, value) => {
      const logged = vi.spyOn(console, 'error').mockImplementation(() => undefined)
      try {
        const res = makeNodeRes()
        const getUserId = () => {
          throw new Error('session store down')
        }
        expect(await run(make({ getUserId, onError: throwing(value) }), res)).toEqual(CLEAN)
        expect([res.statusCode, res.body]).toEqual(DEFAULT_500)
        expect(logged).toHaveBeenCalledOnce()
        expect(String(logged.mock.calls[0]?.[0])).toContain('onError')
      } finally {
        logged.mockRestore()
      }
    })

    it.each(NO_TEXT_VALUES)('an onError is handed %s as an Error with a fixed text', async (_kind, value) => {
      const handed: unknown[] = []
      const onError = (err: Error, _req: unknown, res: { status(c: number): { json(b: unknown): void } }) => {
        handed.push(err instanceof Error ? err.message : err)
        res.status(503).json({ error: 'Try again' })
      }
      const res = makeNodeRes()
      expect(await run(make({ getUserId: throwing(value), onError: onError as never }), res)).toEqual(CLEAN)
      expect(handed).toEqual(['a value that cannot be turned into text'])
      expect(res.statusCode).toBe(503)
    })
  })

  describe('iamAdminRouter', () => {
    type RouteHandler = (req: never, res: never) => Promise<void> | void

    function mount(opts: Partial<Parameters<typeof iamAdminRouter>[1]>) {
      const engine = makeEngine()
      const handlers: Record<string, RouteHandler> = {}
      const record = (key: string) => (path: string, h: RouteHandler) => {
        handlers[`${key} ${path}`] = h
      }
      const router = {
        delete: vi.fn(record('DELETE')),
        get: vi.fn(record('GET')),
        post: vi.fn(record('POST')),
        put: vi.fn(record('PUT')),
      }
      iamAdminRouter(engine, { authorize: () => false, csrfCheck: false, ...opts })(() => router as never)
      const res = makeNodeRes()
      const call = (key: string, req: object = {}) =>
        settle(() => handlers[key]?.({ headers: JSON_TYPE, method: key.split(' ')[0], ...req } as never, res as never))
      return { call, engine, res }
    }

    it.each(FAILING_HOOKS)('%s onUnauthorized that fails gets the default 500', async (_kind, onUnauthorized) => {
      const onError = vi.fn((_err: Error, _req: unknown, res: { status(c: number): { json(b: unknown): void } }) =>
        res.status(500).json({ error: 'Internal server error' }),
      )
      const { call, res } = mount({ onError: onError as never, onUnauthorized })
      expect(await call('GET /policies')).toEqual(CLEAN)
      expect([res.statusCode, res.body]).toEqual([500, { error: 'Internal server error' }])
      expect(onError).toHaveBeenCalledOnce()
    })

    it.each(FAILING_HOOKS)(
      '%s onUnauthorized that fails is logged when onError is the default',
      async (_kind, onUnauthorized) => {
        const logged = vi.spyOn(console, 'error').mockImplementation(() => undefined)
        try {
          const { call, res } = mount({ onUnauthorized })
          expect(await call('GET /policies')).toEqual(CLEAN)
          expect([res.statusCode, res.body]).toEqual([500, { error: 'Internal server error' }])
          expect(logged).toHaveBeenCalledOnce()
          expect(String(logged.mock.calls[0]?.[0])).toContain('onUnauthorized')
        } finally {
          logged.mockRestore()
        }
      },
    )

    it.each(FAILING_HOOKS)(
      '%s onError that fails when authorize throws gets the default 500',
      async (_kind, onError) => {
        const logged = vi.spyOn(console, 'error').mockImplementation(() => undefined)
        try {
          const authorize = () => {
            throw new Error('idp down')
          }
          const { call, res } = mount({ authorize, onError })
          expect(await call('PUT /policies', { body: {} })).toEqual(CLEAN)
          expect([res.statusCode, res.body]).toEqual([500, { error: 'Internal server error' }])
          expect(logged).toHaveBeenCalledOnce()
        } finally {
          logged.mockRestore()
        }
      },
    )

    it.each(FAILING_HOOKS)(
      '%s onError that fails when the store throws gets the default 500',
      async (_kind, onError) => {
        const logged = vi.spyOn(console, 'error').mockImplementation(() => undefined)
        try {
          const { call, engine, res } = mount({ authorize: () => ({ id: 'root' }), onError })
          vi.spyOn(engine.admin, 'listPolicies').mockRejectedValue(new Error('db down'))
          expect(await call('GET /policies')).toEqual(CLEAN)
          expect([res.statusCode, res.body]).toEqual([500, { error: 'Internal server error' }])

          const write = mount({ authorize: () => ({ id: 'root' }), onError })
          vi.spyOn(write.engine.admin, 'assignRole').mockRejectedValue(new Error('db down'))
          const grant = { body: { roleId: 'editor' }, params: { id: 'user-1' } }
          expect(await write.call('POST /subjects/:id/roles', grant)).toEqual(CLEAN)
          expect(write.res.statusCode).toBe(500)
        } finally {
          logged.mockRestore()
        }
      },
    )
  })
})

/** How long a gate gives a hook that returned with nothing sent to answer late: `LATE_ANSWER_MS` in the source. */
const GRACE_MS = 1000

/**
 * Lets a gate run its check before a test moves the fake clock: returns once the gate, or the hook it called, has set
 * a timer, or once the gate is done.
 * NOTE: the first check in a test file loads the engine's compiler, which takes real time. A clock moved before then
 * moved on without the gate's timer, so the first late-answer test to run waited forever, whichever one it was.
 */
async function untilChecked(gate: unknown): Promise<void> {
  const timers = vi.getTimerCount()
  let done = false
  Promise.resolve(gate).then(
    () => {
      done = true
    },
    () => {
      done = true
    },
  )
  while (!done && vi.getTimerCount() === timers) await new Promise((resolve) => setImmediate(resolve))
  await vi.advanceTimersByTimeAsync(0)
}

// A hook that only logs, as one written in plain JavaScript or through a cast can, used to leave the request open until
// the client gave up. Hono and Next answer such a hook with the default response; so does Express now, once the hook
// has had its time to answer late.
describe('an Express hook that answers nothing still answers the request', () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  })
  afterEach(() => {
    vi.useRealTimers()
  })

  type GateOpts = Pick<IamExpress.IOptions, 'getUserId' | 'onDenied' | 'onError'>
  type Gate = ReturnType<typeof iamAccessMiddleware>
  const DENIED_REQUEST = { method: 'DELETE', params: { id: '1' }, path: '/post/1' }
  const SILENT: [string, () => unknown][] = [
    ['a sync', () => undefined],
    ['an async', async () => undefined],
  ]
  const boom = () => {
    throw new Error('session store down')
  }

  const GATES: [string, (opts: GateOpts) => Gate][] = [
    ['iamAccessMiddleware', (opts) => iamAccessMiddleware(makeEngine(), { getUserId: () => 'user-viewer', ...opts })],
    ['iamGuard', (opts) => iamGuard(makeEngine(), 'delete', 'post', { getUserId: () => 'user-viewer', ...opts })],
  ]

  async function answer(gate: Gate, res: { statusCode: number } = makeNodeRes()) {
    const next = vi.fn()
    const done = callOnRoute(gate, DENIED_REQUEST, res as never, next)
    await untilChecked(done)
    await vi.advanceTimersByTimeAsync(GRACE_MS)
    await done
    expect(next).not.toHaveBeenCalled()
    return res as ReturnType<typeof makeNodeRes>
  }

  describe.each(GATES)('%s', (_name, make) => {
    it.each(SILENT)('%s onDenied that answers nothing gets the default 403', async (_kind, onDenied) => {
      const res = await answer(make({ onDenied }))
      expect([res.statusCode, res.body]).toEqual([403, { error: 'Forbidden' }])
    })

    it.each(SILENT)('%s onError that answers nothing gets the default 500', async (_kind, onError) => {
      const res = await answer(make({ getUserId: boom, onError }))
      expect([res.statusCode, res.body]).toEqual([500, { error: 'Internal server error' }])
    })

    it('control: a hook that answers keeps its own answer', async () => {
      const res = await answer(make({ onDenied: (_req, r) => r.status(418).json({ error: 'teapot' }) }))
      expect([res.statusCode, res.body]).toEqual([418, { error: 'teapot' }])
    })

    it('control: a hook that answers later, as res.render does, keeps its answer', async () => {
      const late: unknown[] = []
      const onDenied = (_req: unknown, r: ReturnType<typeof makeNodeRes>) => {
        setTimeout(() => {
          try {
            r.status(403).json({ error: 'rendered' })
          } catch (err) {
            late.push(err)
          }
        }, 5)
      }
      const res = await answer(make({ onDenied: onDenied as never }))
      expect(late).toEqual([])
      expect([res.statusCode, res.body]).toEqual([403, { error: 'rendered' }])
    })

    it('control: a response that does not report headersSent is not answered for', async () => {
      // Answering one that may have been sent risks a second answer, which Node refuses with a throw.
      const res = makeRes()
      await answer(make({ onDenied: () => undefined }), res)
      expect([res.statusCode, res.body]).toEqual([0, undefined])
    })
  })

  describe('iamAdminRouter', () => {
    type RouteHandler = (req: never, res: never) => Promise<void> | void

    async function call(opts: Partial<Parameters<typeof iamAdminRouter>[1]>, key: string, req: object = {}) {
      const engine = makeEngine()
      vi.spyOn(engine.admin, 'listPolicies').mockRejectedValue(new Error('db down'))
      const handlers: Record<string, RouteHandler> = {}
      const record = (method: string) => (path: string, h: RouteHandler) => {
        handlers[`${method} ${path}`] = h
      }
      const router = {
        delete: vi.fn(record('DELETE')),
        get: vi.fn(record('GET')),
        post: vi.fn(record('POST')),
        put: vi.fn(record('PUT')),
      }
      iamAdminRouter(engine, { authorize: () => false, csrfCheck: false, ...opts })(() => router as never)
      const res = makeNodeRes()
      const done = handlers[key]?.({ headers: JSON_TYPE, method: key.split(' ')[0], ...req } as never, res as never)
      await untilChecked(done)
      await vi.advanceTimersByTimeAsync(GRACE_MS)
      await done
      return res
    }

    it.each(SILENT)('%s onUnauthorized that answers nothing gets the default 401', async (_kind, onUnauthorized) => {
      const res = await call({ onUnauthorized }, 'GET /policies')
      expect([res.statusCode, res.body]).toEqual([401, { error: 'Unauthorized' }])
    })

    it.each(SILENT)(
      '%s onError that answers nothing when authorize throws gets the default 500',
      async (_k, onError) => {
        const res = await call({ authorize: boom, onError }, 'PUT /policies', { body: {} })
        expect([res.statusCode, res.body]).toEqual([500, { error: 'Internal server error' }])
      },
    )

    it.each(SILENT)(
      '%s onError that answers nothing when the store throws gets the default 500',
      async (_k, onError) => {
        const res = await call({ authorize: () => ({ id: 'root' }), onError }, 'GET /policies')
        expect([res.statusCode, res.body]).toEqual([500, { error: 'Internal server error' }])
      },
    )
  })
})

/**
 * A response as Node makes it, with Express's `status` and `json`, and a `render` that answers after it returns, as
 * Express's does. It reports `headersSent` and emits `'finish'`. Once an answer went out it refuses another
 * with a throw, and a write after the end with an `'error'` event; either stops the process in production, and here
 * `late` and the `'error'` listener record them in `refused`. Over an in-memory stream, so no socket is opened.
 */
class ExpressLikeResponse extends ServerResponse {
  readonly refused: unknown[] = []
  readonly stream: PassThrough
  private wire = ''

  constructor() {
    const stream = new PassThrough()
    super(new IncomingMessage(stream as never))
    this.stream = stream
    stream.on('data', (chunk: Buffer) => {
      this.wire += chunk.toString()
    })
    this.assignSocket(stream as never)
    this.on('error', (err) => this.refused.push(err))
  }

  status(code: number): this {
    this.statusCode = code
    return this
  }

  json(body: unknown): void {
    this.setHeader('content-type', 'application/json')
    this.end(JSON.stringify(body))
  }

  /**
   * Renders a view as Express's `render` does: {@link FILE_LOOKUP_MS} later, once the view is found, it hands the HTML
   * to the callback, or without one sends it. A view with `missing` in its name is not found: the error goes to the
   * callback, or without one to Express's error handler, which answers 500, or destroys the connection once the headers
   * went out, so the next request on it fails.
   */
  render(view: string, options?: object | RenderCallback, callback?: RenderCallback): void {
    const done = typeof options === 'function' ? options : callback
    setTimeout(
      () =>
        this.late(() => {
          if (view.includes('missing')) {
            const err = new Error(`Failed to lookup view "${view}"`)
            if (done) return done(err)
            if (!this.headersSent) {
              this.statusCode = 500
              this.end('Internal Server Error')
              return
            }
            this.refused.push(err)
            this.destroy()
            return
          }
          if (done) return done(null, `<h1>${view}</h1>`)
          this.setHeader('content-type', 'text/html')
          this.end(`<h1>${view}</h1>`)
        }),
      lookupTime(view),
    )
  }

  /**
   * Sends a file as Express's `sendFile` does: {@link FILE_LOOKUP_MS} later, once the file is found, it reads
   * `headersSent` itself rather than call `setHeader`. Once the headers went out, it hands its error to the callback,
   * or without one to Express, whose error handler destroys the connection, so the next request on it fails. A path
   * with `missing` in it names no file: Express's error handler answers that with a 404.
   */
  sendFile(path: string, options?: FileOptions | FileCallback, callback?: FileCallback): void {
    this.transfer(path, typeof options === 'function' ? options : callback)
  }

  /** Sends a file as an attachment, as Express's `download` does: through `sendFile`, with the same callback. */
  download(path: string, ...rest: unknown[]): void {
    this.sendFile(
      path,
      {},
      rest.find((arg): arg is FileCallback => typeof arg === 'function'),
    )
  }

  /** Express 4's deprecated `sendfile`, which sends the file itself rather than through `sendFile`. */
  sendfile(path: string, options?: FileOptions | FileCallback, callback?: FileCallback): void {
    this.transfer(path, typeof options === 'function' ? options : callback)
  }

  private transfer(path: string, done: FileCallback | undefined): void {
    setTimeout(() => {
      const sent = this.headersSent
      if (!sent && !path.includes('missing')) {
        this.setHeader('content-type', 'text/html')
        this.end(`<h1>${path}</h1>`)
        done?.()
        return
      }
      const err = new Error(sent ? "Can't set headers after they are sent." : 'Not Found')
      if (done) return done(err)
      if (!sent) {
        this.statusCode = 404
        this.end('Not Found')
        return
      }
      this.refused.push(err)
      this.destroy()
    }, lookupTime(path))
  }

  /** Runs an answer as a timer or a callback does: a throw from it reaches no one. */
  late(answer: () => void): void {
    try {
      answer()
    } catch (err) {
      this.refused.push(err)
    }
  }

  /** The status and body that reached the client. */
  async sent(): Promise<{ body: string; status: number }> {
    await new Promise((resolve) => setImmediate(resolve))
    const [head = '', body = ''] = this.wire.split('\r\n\r\n')
    return { body, status: Number(/^HTTP\/1\.1 (\d{3})/.exec(head)?.[1] ?? 0) }
  }
}

type LateHook = (req: unknown, res: ExpressLikeResponse) => unknown

/** The callback Express's file methods call once the file is sent, or with the error that stopped them. */
type FileCallback = (err?: Error) => void

/** Express's `render` callback: the error, or the HTML it rendered. */
type RenderCallback = (err: Error | null, html?: string) => void

/** A callback a file method or `render` takes. */
type LateCallback = (err?: Error | null, html?: string) => void

/** The options of Express's file methods that these tests pass. */
type FileOptions = { root?: string }

/** How long {@link ExpressLikeResponse} takes to find a file, as a real lookup takes a moment after the call returns. */
const FILE_LOOKUP_MS = 2

/** How long the mock takes to find a file or a view: {@link FILE_LOOKUP_MS}, or `<ms>` for a name with `slow<ms>` in it. */
const lookupTime = (name: string): number => Number(/slow(\d+)/.exec(name)?.[1] ?? FILE_LOOKUP_MS)

/**
 * Each way a hook can answer through Express after the call returns, by sending a file or rendering a view, the method
 * it calls, and whether it passes a callback. The callback may come second, third or, for `download`, fourth, and
 * Express takes the first function after the path or the view.
 */
const DEFERRED_ANSWERS: [string, string, boolean, (r: ExpressLikeResponse, done: LateCallback) => void][] = [
  ['sendFile(path)', 'sendFile', false, (r) => r.sendFile('/views/403.html')],
  ['sendFile(path, fn)', 'sendFile', true, (r, done) => r.sendFile('/views/403.html', done)],
  ['sendFile(path, options, fn)', 'sendFile', true, (r, done) => r.sendFile('403.html', { root: '/views' }, done)],
  ['download(path)', 'download', false, (r) => r.download('/files/report.pdf')],
  ['download(path, fn)', 'download', true, (r, done) => r.download('/files/report.pdf', done)],
  [
    'download(path, filename, options, fn)',
    'download',
    true,
    (r, done) => r.download('/files/report.pdf', 'report.pdf', {}, done),
  ],
  ['sendfile(path), Express 4', 'sendfile', false, (r) => r.sendfile('/views/403.html')],
  ['sendfile(path, fn), Express 4', 'sendfile', true, (r, done) => r.sendfile('/views/403.html', done)],
  ['render(view)', 'render', false, (r) => r.render('forbidden')],
  ['render(view) of a view that is missing', 'render', false, (r) => r.render('missing')],
  ['render(view, fn)', 'render', true, (r, done) => r.render('forbidden', done)],
  ['render(view, locals, fn)', 'render', true, (r, done) => r.render('forbidden', { user: 'u' }, done)],
  ['render(view, fn) of a view that is missing', 'render', true, (r, done) => r.render('missing', done)],
]

/** Runs one refused request through a gate whose hook is `hook`, and checks the route never ran. */
type Refuse = (hook: LateHook) => (res: ExpressLikeResponse) => Promise<void>

const DENIED_POST = { method: 'DELETE', params: { id: '1' }, path: '/post/1' }

/** Each gate with a hook that answers a refused request, and the default answer that hook stands in for. */
const LATE_GATES: [string, Refuse, { body: string; status: number }][] = [
  [
    'iamAccessMiddleware onDenied',
    (hook) => async (res) => {
      const next = vi.fn()
      const gate = iamAccessMiddleware(makeEngine(), { getUserId: () => 'user-viewer', onDenied: hook as never })
      await callOnRoute(gate, DENIED_POST, res as never, next)
      expect(next).not.toHaveBeenCalled()
    },
    { body: '{"error":"Forbidden"}', status: 403 },
  ],
  [
    'iamGuard onDenied',
    (hook) => async (res) => {
      const next = vi.fn()
      const gate = iamGuard(makeEngine(), 'delete', 'post', { getUserId: () => 'user-viewer', onDenied: hook as never })
      await callOnRoute(gate, DENIED_POST, res as never, next)
      expect(next).not.toHaveBeenCalled()
    },
    { body: '{"error":"Forbidden"}', status: 403 },
  ],
  [
    'iamAdminRouter onUnauthorized',
    (hook) => async (res) => {
      const handlers = new Map<string, (req: never, res: never) => Promise<void> | void>()
      const record = (method: string) => (path: string, h: (req: never, res: never) => Promise<void> | void) => {
        handlers.set(`${method} ${path}`, h)
      }
      const router = { delete: record('DELETE'), get: record('GET'), post: record('POST'), put: record('PUT') }
      iamAdminRouter(makeEngine(), { authorize: () => false, csrfCheck: false, onUnauthorized: hook as never })(
        () => router as never,
      )
      await handlers.get('GET /policies')?.({ headers: {}, method: 'GET' } as never, res as never)
    },
    { body: '{"error":"Unauthorized"}', status: 401 },
  ],
]

// SECURITY: a hook can answer after it returns. Express 5's `res.render` always calls back on a later tick, and code
// that answers from a callback or a timer does so later still. The gates sent the default as soon as such a hook
// returned with nothing sent and its status unchanged, so the hook's own answer then threw, outside anything the gate
// awaited, and that stops the process: one request took the server down.
describe('an Express hook that answers late keeps its answer, and never stops the process', () => {
  afterEach(() => {
    vi.useRealTimers()
  })

  // `onError` runs through `answerError`, which noted no call the hook made before it returned either.
  it('a view onError starts to render before it returns, found after its first second, keeps its answer', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    const res = new ExpressLikeResponse()
    const gate = iamGuard(makeEngine(), 'delete', 'post', {
      getUserId: () => {
        throw new Error('session store down')
      },
      onError: ((_err: Error, _req: unknown, r: ExpressLikeResponse) => {
        r.render('slow1500')
      }) as never,
    })
    const done = callOnRoute(gate, DENIED_POST, res as never, vi.fn())
    await untilChecked(done)
    await vi.advanceTimersByTimeAsync(1500)
    await done
    expect(res.refused).toEqual([])
    expect(await res.sent()).toEqual({ body: '<h1>slow1500</h1>', status: 200 })
  })

  describe.each(LATE_GATES)('%s', (_name, refuse, fallback) => {
    it('a hook that answers on the next tick with no status, as res.render does on Express 5, keeps its answer', async () => {
      const res = new ExpressLikeResponse()
      await refuse((_req, r) => r.render('forbidden'))(res)
      const sent = await res.sent()
      expect(res.refused).toEqual([])
      expect(sent).toEqual({ body: '<h1>forbidden</h1>', status: 200 })
    })

    it('a hook that answers from a callback keeps its answer', async () => {
      const res = new ExpressLikeResponse()
      await refuse((_req, r) => {
        setTimeout(() => r.late(() => r.status(403).json({ error: 'logged' })), 5)
      })(res)
      await new Promise((resolve) => setTimeout(resolve, 10))
      const sent = await res.sent()
      expect(res.refused).toEqual([])
      expect(sent).toEqual({ body: '{"error":"logged"}', status: 403 })
    })

    it('a hook that sets a status and sends nothing gets the default once its time is up', async () => {
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
      const res = new ExpressLikeResponse()
      const done = refuse((_req, r) => {
        r.status(403)
      })(res)
      await untilChecked(done)
      await vi.advanceTimersByTimeAsync(GRACE_MS)
      await done
      expect(await res.sent()).toEqual(fallback)
    })

    it('a hook that answers after its time is up is dropped and logged, and nothing throws', async () => {
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
      const warned = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
      try {
        const res = new ExpressLikeResponse()
        const done = refuse((_req, r) => {
          setTimeout(
            () =>
              r.late(() => {
                r.status(418).json({ error: 'too late' })
                r.write('more')
              }),
            GRACE_MS + 500,
          )
        })(res)
        await untilChecked(done)
        await vi.advanceTimersByTimeAsync(GRACE_MS)
        await done
        await vi.advanceTimersByTimeAsync(500)
        const sent = await res.sent()
        expect(res.refused).toEqual([])
        expect(sent).toEqual(fallback)
        expect(warned).toHaveBeenCalledOnce()
        expect(String(warned.mock.calls[0]?.[0])).toContain('late')
      } finally {
        warned.mockRestore()
      }
    })

    // A late `sendFile`, `download` or `render` went around the dropped methods. A file method reads `headersSent`
    // itself, and a view that was missing went to Express as well: the error reached the callback, or Express's error
    // handler, which destroyed the connection, so the next request on a kept-alive socket failed.
    it.each(DEFERRED_ANSWERS)(
      'a %s after its time is up is dropped and logged, and its callback gets no error',
      async (_call, method, withCallback, send) => {
        vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
        const warned = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
        try {
          const res = new ExpressLikeResponse()
          const calledWith: unknown[][] = []
          const done = refuse((_req, r) => {
            setTimeout(() => r.late(() => send(r, (...args) => calledWith.push(args))), GRACE_MS + 500)
          })(res)
          await untilChecked(done)
          await vi.advanceTimersByTimeAsync(GRACE_MS)
          await done
          await vi.advanceTimersByTimeAsync(500 + FILE_LOOKUP_MS)
          const sent = await res.sent()
          expect(res.refused).toEqual([])
          expect(res.destroyed).toBe(false)
          expect(sent).toEqual(fallback)
          expect(calledWith).toEqual(withCallback ? [[]] : [])
          expect(warned).toHaveBeenCalledOnce()
          expect(String(warned.mock.calls[0]?.[0])).toContain(`dropped a late ${method}()`)
        } finally {
          warned.mockRestore()
        }
      },
    )

    it('the callback of a late sendFile that throws has its error logged, and nothing throws', async () => {
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
      const warned = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
      const logged = vi.spyOn(console, 'error').mockImplementation(() => undefined)
      try {
        const res = new ExpressLikeResponse()
        const cleanUp = () => {
          throw new Error('temporary file already gone')
        }
        const done = refuse((_req, r) => {
          setTimeout(() => r.late(() => r.sendFile('/tmp/report.pdf', cleanUp)), GRACE_MS + 500)
        })(res)
        await untilChecked(done)
        await vi.advanceTimersByTimeAsync(GRACE_MS)
        await done
        await vi.advanceTimersByTimeAsync(500 + FILE_LOOKUP_MS)
        expect(await res.sent()).toEqual(fallback)
        expect(logged).toHaveBeenCalledOnce()
        expect(String(logged.mock.calls[0]?.[0])).toContain('the callback of a late sendFile()')
      } finally {
        warned.mockRestore()
        logged.mockRestore()
      }
    })

    // SECURITY: nothing awaits the callback of a dropped file method. One that is async and rejects left its rejection
    // unhandled, which stops the process under Node's default rule.
    it.each([
      ['sendFile', (r: ExpressLikeResponse, done: FileCallback) => r.sendFile('/tmp/report.pdf', done)],
      ['download', (r: ExpressLikeResponse, done: FileCallback) => r.download('/tmp/report.pdf', 'report.pdf', done)],
    ])(
      'the async callback of a late %s that rejects has its error logged, and nothing is left unhandled',
      async (method, send) => {
        vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
        const warned = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
        const logged = vi.spyOn(console, 'error').mockImplementation(() => undefined)
        try {
          const res = new ExpressLikeResponse()
          const cleanUp = async () => {
            await Promise.resolve()
            throw new Error('temporary file already gone')
          }
          const done = refuse((_req, r) => {
            setTimeout(() => r.late(() => send(r, cleanUp)), GRACE_MS + 500)
          })(res)
          await untilChecked(done)
          await vi.advanceTimersByTimeAsync(GRACE_MS)
          await done
          await vi.advanceTimersByTimeAsync(500 + FILE_LOOKUP_MS)
          expect(await res.sent()).toEqual(fallback)
          expect(logged).toHaveBeenCalledOnce()
          expect(String(logged.mock.calls[0]?.[0])).toContain(`the callback of a late ${method}()`)
          expect(String(logged.mock.calls[0]?.[1])).toContain('temporary file already gone')
        } finally {
          warned.mockRestore()
          logged.mockRestore()
        }
      },
    )

    it('the callback of a late sendFile that throws a value with no text is still logged, and nothing throws', async () => {
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
      const warned = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
      const logged = vi.spyOn(console, 'error').mockImplementation(() => undefined)
      try {
        const res = new ExpressLikeResponse()
        // `String()` of an object with no prototype throws, so it cannot become an error message as it is.
        const cleanUp = () => {
          throw Object.create(null)
        }
        const done = refuse((_req, r) => {
          setTimeout(() => r.late(() => r.sendFile('/tmp/report.pdf', cleanUp)), GRACE_MS + 500)
        })(res)
        await untilChecked(done)
        await vi.advanceTimersByTimeAsync(GRACE_MS)
        await done
        await vi.advanceTimersByTimeAsync(500 + FILE_LOOKUP_MS)
        expect(await res.sent()).toEqual(fallback)
        expect(logged).toHaveBeenCalledOnce()
        expect(String(logged.mock.calls[0]?.[0])).toContain('the callback of a late sendFile()')
      } finally {
        warned.mockRestore()
        logged.mockRestore()
      }
    })

    it('control: a hook that sends a file within its time keeps that answer', async () => {
      const res = new ExpressLikeResponse()
      const calledWith: unknown[][] = []
      await refuse((_req, r) => {
        setTimeout(() => r.late(() => r.sendFile('/views/403.html', (...args) => calledWith.push(args))), 5)
      })(res)
      expect(await res.sent()).toEqual({ body: '<h1>/views/403.html</h1>', status: 200 })
      expect(res.refused).toEqual([])
      expect(calledWith).toEqual([[]])
    })

    // A file is found, and a view rendered, only after the call returns. Only a call made after the hook returned was
    // noted, so one the hook made before it returned got no extra second: the default went out first, and Express then
    // refused the file, or handed a view it could not find to its error handler, which destroyed the connection.
    it.each([
      [
        'a file the hook starts to send before it returns, found after its first second, keeps its answer',
        (r: ExpressLikeResponse) => r.sendFile('/views/slow1500.html'),
        200,
        '<h1>/views/slow1500.html</h1>',
      ],
      [
        'a view the hook starts to render before it returns, found after its first second, keeps its answer',
        (r: ExpressLikeResponse) => r.render('slow1500'),
        200,
        '<h1>slow1500</h1>',
      ],
      [
        "a missing view the hook starts to render before it returns gets Express's 500 after its first second, as in 6.0.0",
        (r: ExpressLikeResponse) => r.render('slow1500-missing'),
        500,
        'Internal Server Error',
      ],
    ])('%s', async (_title, answer, status, body) => {
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
      const res = new ExpressLikeResponse()
      const done = refuse((_req, r) => {
        answer(r)
      })(res)
      await untilChecked(done)
      await vi.advanceTimersByTimeAsync(1500)
      await done
      expect(res.refused).toEqual([])
      expect(res.destroyed).toBe(false)
      expect(await res.sent()).toEqual({ body, status })
    })

    // A file is found only after the call that sends it returns. One the hook started just before its time was up was
    // found once the default had gone out, and Express then destroyed the connection.
    it('a file the hook starts to send just before its time is up keeps its answer', async () => {
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
      const res = new ExpressLikeResponse()
      const done = refuse((_req, r) => {
        setTimeout(() => r.late(() => r.sendFile('/views/403.html')), GRACE_MS - 1)
      })(res)
      await untilChecked(done)
      await vi.advanceTimersByTimeAsync(GRACE_MS + FILE_LOOKUP_MS)
      await done
      expect(res.refused).toEqual([])
      expect(res.destroyed).toBe(false)
      expect(await res.sent()).toEqual({ body: '<h1>/views/403.html</h1>', status: 200 })
    })

    // A view is found and rendered only after the call returns, as a file is. One the hook started just before its time
    // was up came once the default had gone out, and a view that was missing then reached Express's error handler,
    // which destroyed the connection.
    it.each([
      [
        'a view the hook starts to render just before its time is up keeps its answer',
        'forbidden',
        200,
        '<h1>forbidden</h1>',
      ],
      [
        "a missing view the hook starts to render just before its time is up gets Express's 500, as in 6.0.0",
        'missing',
        500,
        'Internal Server Error',
      ],
    ])('%s', async (_title, view, status, body) => {
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
      const res = new ExpressLikeResponse()
      const done = refuse((_req, r) => {
        setTimeout(() => r.late(() => r.render(view)), GRACE_MS - 1)
      })(res)
      await untilChecked(done)
      await vi.advanceTimersByTimeAsync(GRACE_MS + FILE_LOOKUP_MS)
      await done
      expect(res.refused).toEqual([])
      expect(res.destroyed).toBe(false)
      expect(await res.sent()).toEqual({ body, status })
    })

    it('a file under way whose callback answers nothing gets the default once its time is up again', async () => {
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
      const res = new ExpressLikeResponse()
      const done = refuse((_req, r) => {
        setTimeout(() => r.late(() => r.sendFile('/views/missing.html', () => undefined)), GRACE_MS - 1)
      })(res)
      await untilChecked(done)
      await vi.advanceTimersByTimeAsync(GRACE_MS)
      expect(res.headersSent).toBe(false)
      await vi.advanceTimersByTimeAsync(GRACE_MS)
      await done
      expect(await res.sent()).toEqual(fallback)
    })

    it('a client that leaves while the hook may still answer ends the wait, and nothing is sent', async () => {
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
      const res = new ExpressLikeResponse()
      const done = refuse(() => undefined)(res)
      await untilChecked(done)
      res.stream.destroy()
      await done
      expect(res.headersSent).toBe(false)
      expect(res.refused).toEqual([])
    })
  })
})

// A hook that started its answer and then failed, as one whose awaited audit write rejects does, left the response
// unfinished: the client waited on an answer nobody would finish.
describe('an Express hook that fails halfway through its answer has the response cut off', () => {
  /** Starts a JSON answer, then fails as an awaited audit write to a sink that is down does. */
  const failHalfway = async (r: ExpressLikeResponse) => {
    r.writeHead(403, { 'content-type': 'application/json' })
    r.write('{"error":')
    await Promise.reject(new Error('audit sink unavailable'))
  }

  it.each(LATE_GATES)('%s', async (_name, refuse) => {
    const logged = vi.spyOn(console, 'error').mockImplementation(() => undefined)
    try {
      const res = new ExpressLikeResponse()
      await refuse((_req, r) => failHalfway(r))(res)
      expect(res.destroyed).toBe(true)
      expect(res.refused).toEqual([])
      expect(logged).toHaveBeenCalledOnce()
      expect(String(logged.mock.calls[0]?.[0])).toContain('cut off')
    } finally {
      logged.mockRestore()
    }
  })

  it('iamGuard onError', async () => {
    const logged = vi.spyOn(console, 'error').mockImplementation(() => undefined)
    try {
      const res = new ExpressLikeResponse()
      const gate = iamGuard(makeEngine(), 'delete', 'post', {
        getUserId: () => {
          throw new Error('session store down')
        },
        onError: ((_err: Error, _req: unknown, r: ExpressLikeResponse) => failHalfway(r)) as never,
      })
      await callOnRoute(gate, DENIED_POST, res as never, vi.fn())
      expect(res.destroyed).toBe(true)
      expect(String(logged.mock.calls[0]?.[0])).toContain('cut off')
    } finally {
      logged.mockRestore()
    }
  })

  it.each(LATE_GATES)('control: %s keeps an answer the hook finished before it failed', async (_name, refuse) => {
    const logged = vi.spyOn(console, 'error').mockImplementation(() => undefined)
    try {
      const res = new ExpressLikeResponse()
      await refuse(async (_req, r) => {
        r.status(403).json({ error: 'mine' })
        await Promise.reject(new Error('audit sink unavailable'))
      })(res)
      expect(await res.sent()).toEqual({ body: '{"error":"mine"}', status: 403 })
      expect(res.destroyed).toBe(false)
    } finally {
      logged.mockRestore()
    }
  })
})

/** A request `user-viewer` may make: viewers read posts. */
const VIEWER_READ = { method: 'GET', params: { id: '1' }, path: '/post/1', user: { id: 'user-viewer' } }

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

type Extractors = Record<string, unknown>
type ExpressGate = ReturnType<typeof iamAccessMiddleware>

/**
 * The extractors each gate takes, the value an async one answers, and where that value lands among `engine.can`'s
 * arguments: `(subject, action, resource, environment, scope)`.
 */
const ASYNC_EXTRACTORS: [string, (opts: Extractors) => ExpressGate, string, unknown, (args: unknown[]) => unknown][] = [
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

// SECURITY: the gates read these extractors without awaiting them. An async one, from plain JavaScript or a cast, handed
// the engine a promise for an action, resource, environment or scope, and a promise that rejected went unhandled, which
// stops the process. Only `getUserId` was awaited.
describe('an Express extractor that is async in plain JavaScript is awaited', () => {
  it.each(ASYNC_EXTRACTORS)('%s that resolves hands the engine its value', async (_name, gate, key, value, arg) => {
    const engine = makeEngine()
    const can = vi.spyOn(engine, 'can')
    const next = vi.fn()
    const res = makeRes()
    await callOnRoute(gate({ engine, [key]: resolving(value) }), VIEWER_READ, res as never, next)
    expect(can).toHaveBeenCalledOnce()
    expect(arg(can.mock.calls[0] ?? [])).toEqual(value)
  })

  it.each(ASYNC_EXTRACTORS.slice(0, 2))(
    '%s that resolves lets an allowed request through',
    async (_name, gate, key, value) => {
      const next = vi.fn()
      await callOnRoute(gate({ engine: makeEngine(), [key]: resolving(value) }), VIEWER_READ, makeRes() as never, next)
      expect(next).toHaveBeenCalledOnce()
    },
  )

  it.each(ASYNC_EXTRACTORS)('%s that rejects reaches onError', async (_name, gate, key) => {
    const onError = vi.fn((_err: Error, _req: unknown, res: MockRes) => res.status(503).json({ error: 'down' }))
    const next = vi.fn()
    const res = makeRes()
    expect(
      await settle(() =>
        callOnRoute(gate({ engine: makeEngine(), [key]: rejecting, onError }), VIEWER_READ, res as never, next),
      ),
    ).toEqual(CLEAN)
    expect(onError).toHaveBeenCalledOnce()
    expect(onError.mock.calls[0]?.[0]?.message).toBe('lookup failed')
    expect(next).not.toHaveBeenCalled()
    expect(res.statusCode).toBe(503)
  })

  it('an extractor that throws after an async one answered leaves no rejection unhandled', async () => {
    const onError = vi.fn((_err: Error, _req: unknown, res: MockRes) => res.status(503).json({ error: 'down' }))
    const gate = iamAccessMiddleware(makeEngine(), {
      getAction: rejecting as never,
      getResource: () => {
        throw new Error('no resource')
      },
      onError: onError as never,
    })
    expect(await settle(() => callOnRoute(gate, VIEWER_READ, makeRes() as never, vi.fn()))).toEqual(CLEAN)
    expect(onError.mock.calls[0]?.[0]?.message).toBe('no resource')
  })

  // SECURITY: the scope was left out of the answers marked as handled when a check of an earlier one threw, so a
  // getScope that rejected went unhandled, which stops the process.
  it('a getScope that rejects while an earlier answer cannot be read leaves no rejection unhandled', async () => {
    const onError = vi.fn((_err: Error, _req: unknown, res: MockRes) => res.status(503).json({ error: 'down' }))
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
    expect(await settle(() => callOnRoute(gate, VIEWER_READ, makeRes() as never, vi.fn()))).toEqual(CLEAN)
    expect(onError.mock.calls[0]?.[0]?.message).toBe('no then')
  })

  // A gate reads an answer's `then` to tell a promise from a value. It reads it once: a getter there runs once a check.
  it.each(ASYNC_EXTRACTORS.filter(([, , , value]) => typeof value === 'object'))(
    '%s that answers an object reads its then once, and hands the engine that object',
    async (_name, gate, key, value, arg) => {
      let reads = 0
      const answer = Object.defineProperty({ ...(value as object) }, 'then', {
        get() {
          reads++
          return undefined
        },
      })
      const engine = makeEngine()
      const can = vi.spyOn(engine, 'can')
      await callOnRoute(gate({ engine, [key]: () => answer }), VIEWER_READ, makeRes() as never, vi.fn())
      expect(reads).toBe(1)
      expect(arg(can.mock.calls[0] ?? [])).toEqual(value)
    },
  )

  it('control: a synchronous extractor still answers without waiting a turn', async () => {
    const engine = makeEngine()
    const can = vi.spyOn(engine, 'can')
    const next = vi.fn()
    await iamAccessMiddleware(engine, { getScope: () => 'org-1' })(VIEWER_READ as never, makeRes() as never, next)
    expect(can.mock.calls[0]?.[4]).toBe('org-1')
    expect(next).toHaveBeenCalledOnce()
  })
})

// SECURITY: an extractor, a CSRF check, `authorize` or `getMutationActor` of the app's own may answer the request
// itself, as a request timeout in front of the gate or a `requireAdmin` reused from `authorize` does. Nothing may run
// after that, and nothing may write a second answer: Node throws on one, and on Express 4 nothing catches the throw, so
// the process stops.
describe('an Express request the app already answered gets no second answer, and runs nothing more', () => {
  const answerFirst = (res: ReturnType<typeof makeNodeRes>, status = 302) => res.status(status).json({ moved: true })

  const GATES: [string, (getUserId: (req: { res: ReturnType<typeof makeNodeRes> }) => string | null) => Middleware][] =
    [
      ['iamAccessMiddleware', (getUserId) => iamAccessMiddleware(makeEngine(), { getUserId: getUserId as never })],
      ['iamGuard', (getUserId) => iamGuard(makeEngine(), 'read', 'post', { getUserId: getUserId as never })],
    ]
  type Middleware = ReturnType<typeof iamAccessMiddleware>

  describe.each(GATES)('%s', (_name, make) => {
    const request = (res: ReturnType<typeof makeNodeRes>) => ({
      method: 'GET',
      params: { id: '1' },
      path: '/post/1',
      res,
    })

    it('writes no 401 after an extractor answered and named no one', async () => {
      const res = makeNodeRes()
      const gate = make((req) => {
        answerFirst(req.res)
        return null
      })
      expect(await settle(() => callOnRoute(gate, request(res), res as never, vi.fn()))).toEqual(CLEAN)
      expect([res.statusCode, res.body]).toEqual([302, { moved: true }])
    })

    it('calls no next() after an extractor answered and the check allowed', async () => {
      const res = makeNodeRes()
      const next = vi.fn()
      const gate = make((req) => {
        answerFirst(req.res)
        return 'user-viewer'
      })
      expect(await settle(() => callOnRoute(gate, request(res), res as never, next))).toEqual(CLEAN)
      expect(next).not.toHaveBeenCalled()
      expect([res.statusCode, res.body]).toEqual([302, { moved: true }])
    })

    it('control: a client that left before an allowed check still reaches next()', async () => {
      const res = Object.assign(makeNodeRes(), { destroyed: true })
      const next = vi.fn()
      await callOnRoute(
        make(() => 'user-viewer'),
        request(res),
        res,
        next,
      )
      expect(next).toHaveBeenCalledOnce()
    })
  })

  describe('iamAdminRouter', () => {
    type RouteHandler = (req: never, res: never) => Promise<void> | void
    const POLICY = { algorithm: 'deny-overrides', id: 'p-mallory', name: 'P', rules: [] }

    function mount(opts: Partial<Parameters<typeof iamAdminRouter>[1]>) {
      const engine = makeEngine()
      const handlers: Record<string, RouteHandler> = {}
      const record = (method: string) => (path: string, h: RouteHandler) => {
        handlers[`${method} ${path}`] = h
      }
      const router = {
        delete: vi.fn(record('DELETE')),
        get: vi.fn(record('GET')),
        post: vi.fn(record('POST')),
        put: vi.fn(record('PUT')),
      }
      iamAdminRouter(engine, { authorize: () => ({ id: 'admin-1' }), csrfCheck: false, ...opts })(() => router as never)
      const call = (key: string, req: object, res: ReturnType<typeof makeNodeRes>) =>
        settle(() =>
          handlers[key]?.({ headers: JSON_TYPE, method: key.split(' ')[0], res, ...req } as never, res as never),
        )
      return { call, engine }
    }

    /** `authorize` reusing an Express `requireAdmin`: it answers 403 itself, then hands back who asked. */
    const answeringAuthorize = (req: { res: ReturnType<typeof makeNodeRes> }) => {
      answerFirst(req.res, 403)
      return { id: 'mallory' }
    }

    it('runs no write after authorize answered the request itself', async () => {
      const { call, engine } = mount({ authorize: answeringAuthorize as never })
      const res = makeNodeRes()
      expect(await call('PUT /policies', { body: POLICY }, res)).toEqual(CLEAN)
      expect([res.statusCode, res.body]).toEqual([403, { moved: true }])
      expect(await engine.admin.getPolicy('p-mallory')).toBeNull()

      const grant = makeNodeRes()
      expect(
        await call('POST /subjects/:id/roles', { body: { roleId: 'editor' }, params: { id: 'mallory' } }, grant),
      ).toEqual(CLEAN)
      expect(await engine.can('mallory', 'delete', { attributes: {}, type: 'post' })).toBe(false)
    })

    it('answers nothing more after a CSRF check of its own answered and refused', async () => {
      const csrfCheck = (req: unknown) => {
        answerFirst((req as { res: ReturnType<typeof makeNodeRes> }).res, 403)
        return false
      }
      const { call } = mount({ csrfCheck })
      const res = makeNodeRes()
      expect(await call('GET /policies', {}, res)).toEqual(CLEAN)
      expect([res.statusCode, res.body]).toEqual([403, { moved: true }])
    })

    it('runs no write after getMutationActor answered the request itself', async () => {
      const res = makeNodeRes()
      // The gate asks `getMutationActor` first; it answers on its second call, the one before the write.
      let calls = 0
      const getMutationActor = () => {
        calls += 1
        if (calls === 2) answerFirst(res, 403)
        return 'admin-1'
      }
      const { call, engine } = mount({ getMutationActor })
      expect(await call('PUT /policies', { body: POLICY }, res)).toEqual(CLEAN)
      expect(calls).toBe(2)
      expect([res.statusCode, res.body]).toEqual([403, { moved: true }])
      expect(await engine.admin.getPolicy('p-mallory')).toBeNull()
    })

    it('control: an authorize that only names the caller still writes', async () => {
      const { call, engine } = mount({})
      const res = makeNodeRes()
      expect(await call('PUT /policies', { body: POLICY }, res)).toEqual(CLEAN)
      expect(res.body).toEqual({ ok: true })
      expect(await engine.admin.getPolicy('p-mallory')).not.toBeNull()
    })
  })
})

// A request timeout in front of the router answers while the write is in flight. The write lands, so its audit event
// said success: false and the log said the operation "did not run", and a failed write skipped onError.
describe('an admin write the request was answered during', () => {
  type Handler = (req: never, res: never) => Promise<void>

  function mounted(opts: { onError?: (err: Error) => void; assign?: () => Promise<void> } = {}) {
    const engine = makeEngine()
    const handlers: Record<string, Handler> = {}
    const record = (verb: string) => (path: string, h: Handler) => {
      handlers[`${verb} ${path}`] = h
    }
    const events: { success: boolean }[] = []
    iamAdminRouter(engine, {
      authorize: () => true,
      onAdminMutation: (e) => {
        events.push(e)
      },
      ...(opts.onError && { onError: opts.onError }),
    })(() => ({ delete: record('DELETE'), get: record('GET'), post: record('POST'), put: record('PUT') }) as never)
    const res = makeNodeRes()
    vi.spyOn(engine.admin, 'assignRole').mockImplementation(async () => {
      // The timeout middleware answers while the store works.
      res.json({ error: 'timeout' })
      await opts.assign?.()
    })
    const call = () =>
      handlers['POST /subjects/:id/roles']!(
        {
          body: { roleId: 'editor' },
          headers: JSON_TYPE,
          method: 'POST',
          params: { id: 'user-1' },
          path: '/subjects/user-1/roles',
        } as never,
        res as never,
      )
    return { call, events, res }
  }

  it('is audited as done, and logs that it ran', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
    const error = vi.spyOn(console, 'error').mockImplementation(() => undefined)
    try {
      const { call, events, res } = mounted()
      expect(await settle(call)).toEqual({ rejected: undefined, unhandled: [] })
      await new Promise((r) => setTimeout(r, 0))
      expect(events.map((e) => e.success)).toEqual([true])
      expect(res.body).toEqual({ error: 'timeout' })
      const logged = [...warn.mock.calls, ...error.mock.calls].map((c) => String(c[0])).join('\n')
      expect(logged).not.toContain('did not run')
      expect(logged).toContain('the write was done')
    } finally {
      warn.mockRestore()
      error.mockRestore()
    }
  })

  it('that fails reaches onError, and the log says the write may have landed', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
    const error = vi.spyOn(console, 'error').mockImplementation(() => undefined)
    try {
      const onError = vi.fn()
      const { call, events } = mounted({
        assign: async () => {
          throw new Error('connection reset')
        },
        onError,
      })
      expect(await settle(call)).toEqual({ rejected: undefined, unhandled: [] })
      await new Promise((r) => setTimeout(r, 0))
      expect(onError).toHaveBeenCalledTimes(1)
      expect(events.map((e) => e.success)).toEqual([false])
      const logged = [...warn.mock.calls, ...error.mock.calls].map((c) => String(c[0])).join('\n')
      expect(logged).not.toContain('did not run')
      expect(logged).toContain('may have landed')
    } finally {
      warn.mockRestore()
      error.mockRestore()
    }
  })

  it('with the default onError, sends nothing more and logs no onError failure', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
    const error = vi.spyOn(console, 'error').mockImplementation(() => undefined)
    try {
      const { call } = mounted({
        assign: async () => {
          throw new Error('connection reset')
        },
      })
      expect(await settle(call)).toEqual({ rejected: undefined, unhandled: [] })
      const logged = [...warn.mock.calls, ...error.mock.calls].map((c) => String(c[0])).join('\n')
      expect(logged).not.toContain('onError hook threw')
    } finally {
      warn.mockRestore()
      error.mockRestore()
    }
  })
})

// SECURITY: a write that failed after a timeout answered went to onError on a response already sent, with no guard on
// a late answer. An onError that answers from a timer then wrote to the sent response, and Node's throw reached no
// one, which can stop the process. The late answer is dropped and logged, as a hook's is.
describe('an onError on an admin write that failed', () => {
  /**
   * Runs an assign whose write answers through `res` with `answer`, then throws, and hands the error to `onError`.
   * Resolves once the router has answered.
   */
  async function failedWrite(
    res: ExpressLikeResponse,
    answer: (r: ExpressLikeResponse) => void,
    onError?: (err: Error, req: unknown, r: ExpressLikeResponse) => unknown,
  ): Promise<void> {
    const engine = makeEngine()
    const handlers: Record<string, (req: never, res: never) => Promise<void>> = {}
    const record = (verb: string) => (path: string, h: (req: never, res: never) => Promise<void>) => {
      handlers[`${verb} ${path}`] = h
    }
    iamAdminRouter(engine, { authorize: () => true, ...(onError ? { onError: onError as never } : {}) })(
      () => ({ delete: record('DELETE'), get: record('GET'), post: record('POST'), put: record('PUT') }) as never,
    )
    vi.spyOn(engine.admin, 'assignRole').mockImplementation(async () => {
      answer(res)
      throw new Error('connection reset')
    })
    await handlers['POST /subjects/:id/roles']!(
      {
        body: { roleId: 'editor' },
        headers: JSON_TYPE,
        method: 'POST',
        params: { id: 'user-1' },
        path: '/subjects/user-1/roles',
      } as never,
      res as never,
    )
  }

  const timedOut = (r: ExpressLikeResponse): void => {
    r.status(503).json({ error: 'timeout' })
  }

  /** A handler that streams a body and fails halfway through it. */
  const halfStreamed = (r: ExpressLikeResponse): void => {
    r.writeHead(200, { 'content-type': 'text/plain' })
    r.write('the first half')
  }

  it('one that answers late, after the request was answered, is dropped and logged, and nothing throws', async () => {
    const warned = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
    try {
      const res = new ExpressLikeResponse()
      let answeredLate!: () => void
      const late = new Promise<void>((resolve) => {
        answeredLate = resolve
      })
      await failedWrite(res, timedOut, (_err, _req, r) => {
        setTimeout(() => {
          r.late(() => r.status(500).json({ error: 'late' }))
          answeredLate()
        }, 5)
      })
      await late
      expect(res.refused).toEqual([])
      expect(res.destroyed).toBe(false)
      expect(await res.sent()).toEqual({ body: '{"error":"timeout"}', status: 503 })
      expect(warned.mock.calls.map((c) => String(c[0])).join('\n')).toContain('dropped a late')
    } finally {
      warned.mockRestore()
    }
  })

  it('one that stays silent and answers after the default 500 is dropped and logged', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    const warned = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
    try {
      const res = new ExpressLikeResponse()
      const done = failedWrite(
        res,
        () => undefined,
        (_err, _req, r) => {
          setTimeout(() => r.late(() => r.status(418).json({ error: 'late' })), GRACE_MS + 500)
        },
      )
      await vi.advanceTimersByTimeAsync(GRACE_MS)
      await done
      await vi.advanceTimersByTimeAsync(500)
      expect(res.refused).toEqual([])
      expect((await res.sent()).status).toBe(500)
      expect(warned.mock.calls.map((c) => String(c[0])).join('\n')).toContain('dropped a late')
    } finally {
      warned.mockRestore()
      vi.useRealTimers()
    }
  })

  it('one that answers within its time and again later has the second answer dropped and logged', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    const warned = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
    try {
      const res = new ExpressLikeResponse()
      const done = failedWrite(
        res,
        () => undefined,
        (_err, _req, r) => {
          setTimeout(() => r.late(() => r.status(502).json({ error: 'first' })), 10)
          setTimeout(() => r.late(() => r.status(418).json({ error: 'second' })), GRACE_MS + 500)
        },
      )
      await vi.advanceTimersByTimeAsync(10)
      await done
      await vi.advanceTimersByTimeAsync(GRACE_MS + 500)
      expect(res.refused).toEqual([])
      expect(await res.sent()).toEqual({ body: '{"error":"first"}', status: 502 })
      expect(warned.mock.calls.map((c) => String(c[0])).join('\n')).toContain('dropped a late')
    } finally {
      warned.mockRestore()
      vi.useRealTimers()
    }
  })

  // A response that started and did not end is no answer yet. Its body is cut off, so the client sees it fail, and is
  // never ended as if it were complete.
  it('the default on a body streamed halfway cuts the response off', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    const logged = vi.spyOn(console, 'error').mockImplementation(() => undefined)
    try {
      const res = new ExpressLikeResponse()
      const done = failedWrite(res, halfStreamed)
      await vi.advanceTimersByTimeAsync(GRACE_MS)
      await done
      expect(res.destroyed).toBe(true)
      expect(res.writableEnded).toBe(false)
    } finally {
      logged.mockRestore()
      vi.useRealTimers()
    }
  })

  it('one that sets a header on a body streamed halfway, then ends it, has the response cut off', async () => {
    const logged = vi.spyOn(console, 'error').mockImplementation(() => undefined)
    try {
      const res = new ExpressLikeResponse()
      await failedWrite(res, halfStreamed, (_err, _req, r) => {
        r.setHeader('x-error', 'write failed')
        r.end()
      })
      expect(res.destroyed).toBe(true)
      expect(res.writableEnded).toBe(false)
    } finally {
      logged.mockRestore()
    }
  })

  it('one that answers a body streamed halfway from a timer has the response cut off, and nothing throws', async () => {
    const warned = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
    try {
      const res = new ExpressLikeResponse()
      let answeredLate!: () => void
      const late = new Promise<void>((resolve) => {
        answeredLate = resolve
      })
      await failedWrite(res, halfStreamed, (_err, _req, r) => {
        setTimeout(() => {
          r.late(() => r.status(500).json({ error: 'write failed' }))
          answeredLate()
        }, 5)
      })
      await late
      expect(res.refused).toEqual([])
      expect(res.destroyed).toBe(true)
      expect(res.writableEnded).toBe(false)
    } finally {
      warned.mockRestore()
    }
  })

  it('control: one that ends a body streamed halfway itself is left to do so', async () => {
    const res = new ExpressLikeResponse()
    await failedWrite(res, halfStreamed, (_err, _req, r) => {
      r.end(' and an error note')
    })
    expect(res.destroyed).toBe(false)
    expect(await res.sent()).toMatchObject({ status: 200 })
    expect(res.writableEnded).toBe(true)
  })
})

// SECURITY: a request with no `req.path` was read as `/`, the type `root`, so a user who may read the home page passed
// the middleware for whatever the request named. It is refused.
describe('iamAccessMiddleware (express) on a request with no path', () => {
  it('refuses it, rather than checking the type root', async () => {
    const engine = makeEngine()
    const can = vi.spyOn(engine, 'can')
    const res = makeRes()
    const next = vi.fn()
    await iamAccessMiddleware(engine, { getUserId: () => 'user-editor' })(
      { method: 'GET' } as never,
      res as never,
      next,
    )
    expect(next).not.toHaveBeenCalled()
    expect(can.mock.calls.map((c) => c[2]?.type)).not.toContain('root')
  })
})

// The default answers called `res.status(...).json(...)`, which a plain `node:http` response lacks, so a denied request
// threw inside the gate and was never answered.
describe('the Express gates on a plain node:http response', () => {
  it.each([
    ['a 401 with no user', null, 401, 'Unauthorized'],
    ['a 403 on a deny', 'user-viewer', 403, 'Forbidden'],
  ])('answer %s with a JSON body', async (_label, user, status, error) => {
    const res = new ExpressLikeResponse()
    Reflect.set(res, 'status', undefined)
    Reflect.set(res, 'json', undefined)
    const next = vi.fn()
    const guard = iamGuard(makeEngine(), 'delete', 'post', { getUserId: () => user })
    await callOnRoute(guard, { method: 'DELETE', params: { id: '1' }, path: '/post/1' }, res, next)
    expect(next).not.toHaveBeenCalled()
    expect(res.refused).toEqual([])
    expect(await res.sent()).toEqual({ body: JSON.stringify({ error }), status })
  })
})

// SECURITY: under `app.use('/admin', mw)` a request for `/admin` itself has the path `/` below the mount, read as the
// type `root`, the home page's, so a grant on one area's index page opened every other area's.
describe('iamAccessMiddleware (express) on the index page of a mount', () => {
  it('refuses it, rather than checking the type root', async () => {
    const engine = makeEngine()
    const can = vi.spyOn(engine, 'can')
    const next = vi.fn()
    await iamAccessMiddleware(engine, { getUserId: () => 'user-editor' })(
      { baseUrl: '/admin', method: 'GET', path: '/' } as never,
      makeRes() as never,
      next,
    )
    expect(next).not.toHaveBeenCalled()
    expect(can.mock.calls.map((c) => c[2]?.type)).not.toContain('root')
  })

  it('control: the app root is still the type root', async () => {
    const engine = makeEngine()
    const can = vi.spyOn(engine, 'can')
    await iamAccessMiddleware(engine, { getUserId: () => 'user-editor' })(
      { baseUrl: '', method: 'GET', path: '/' } as never,
      makeRes() as never,
      vi.fn(),
    )
    expect(can.mock.calls.map((c) => c[2]?.type)).toEqual(['root'])
  })
})

// SECURITY: a file system folds `ſecret.txt` into `secret.txt`, which no check on the id as sent or in lower case covers.
describe('iamAccessMiddleware (express) on an id a file system folds further than lower case', () => {
  it('refuses it, and never checks it', async () => {
    const engine = makeEngine()
    const can = vi.spyOn(engine, 'can')
    const next = vi.fn()
    const res = makeRes()
    await iamAccessMiddleware(engine, { getUserId: () => 'user-editor' })(
      { method: 'GET', path: '/post/ſecret' } as never,
      res as never,
      next,
    )
    expect(next).not.toHaveBeenCalled()
    expect(can).not.toHaveBeenCalled()
  })
})
