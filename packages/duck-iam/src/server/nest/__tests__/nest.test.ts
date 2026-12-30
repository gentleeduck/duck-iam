import { IncomingMessage, ServerResponse } from 'node:http'
import { PassThrough } from 'node:stream'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { IamMemoryAdapter } from '../../../adapters/memory'
import { IamEngine } from '../../../core/engine'
import { hasIamErrorCode } from '../../../core/errors'
import type { AccessControl } from '../../../core/types'
import {
  createIamAdminOperations,
  createIamEngineProvider,
  IAM_ACCESS_ENGINE_TOKEN,
  IAM_ACCESS_METADATA_KEY,
  IamAuthorize,
  iamNestAccessGuard,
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

function makeCtx(opts: {
  user?: Record<string, unknown>
  /** A list where Express 5 gives one: a wildcard's segments. */
  params?: Record<string, string | string[]>
  method?: string
  path?: string
  routePath?: string
  headers?: Record<string, string>
  handler: object
}) {
  return {
    switchToHttp() {
      return {
        getRequest() {
          return {
            user: opts.user,
            // `NestRequest` declares text only, but Express 5 hands a wildcard over as a list.
            params: (opts.params ?? {}) as Record<string, string>,
            method: opts.method ?? 'GET',
            path: opts.path ?? '/',
            route: opts.routePath ? { path: opts.routePath } : undefined,
            headers: opts.headers,
          }
        },
      }
    },
    getHandler() {
      return opts.handler
    },
  }
}

describe('@IamAuthorize decorator', () => {
  it('attaches __accessMeta to descriptor.value', () => {
    const fn = function handler() {
      return null
    }
    const desc = { value: fn, configurable: true, writable: true } as PropertyDescriptor
    const dec = IamAuthorize({ action: 'delete', resource: 'post' })
    dec({} as never, 'method', desc)
    expect((fn as unknown as { __accessMeta: { action: string } }).__accessMeta).toEqual({
      action: 'delete',
      resource: 'post',
    })
  })

  it('default meta has infer:true', () => {
    const fn = function handler() {
      return null
    }
    const desc = { value: fn, configurable: true, writable: true } as PropertyDescriptor
    IamAuthorize()({} as never, 'method', desc)
    expect((fn as unknown as { __accessMeta: { infer: boolean } }).__accessMeta.infer).toBe(true)
  })

  it('exports stable metadata key', () => {
    expect(IAM_ACCESS_METADATA_KEY).toBe('duck-iam:authorize')
  })
})

describe('iamNestAccessGuard', () => {
  let engine: IamEngine<Action, ResourceType, RoleId, Scope>

  beforeEach(() => {
    engine = makeEngine()
  })

  it('returns true when handler has no @IamAuthorize meta', async () => {
    const guard = iamNestAccessGuard(engine)
    const handler = function noauth() {}
    const ctx = makeCtx({ user: { id: 'user-viewer' }, handler })
    expect(await guard(ctx)).toBe(true)
  })

  it('rejects with a 401-shaped error when no userId resolved', async () => {
    const guard = iamNestAccessGuard(engine)
    const handler = function h() {}
    Object.defineProperty(handler, '__accessMeta', {
      value: { action: 'delete', resource: 'post' },
    })
    const ctx = makeCtx({ handler })
    const err = await guard(ctx).catch((e: unknown) => e)
    expect(err).toMatchObject({ message: 'Unauthorized', status: 401, statusCode: 401 })
  })

  it('returns true when allowed', async () => {
    const guard = iamNestAccessGuard(engine)
    const handler = function h() {}
    Object.defineProperty(handler, '__accessMeta', {
      value: { action: 'delete', resource: 'post' },
    })
    const ctx = makeCtx({ user: { id: 'user-editor' }, handler })
    expect(await guard(ctx)).toBe(true)
  })

  it('returns false when denied', async () => {
    const guard = iamNestAccessGuard(engine)
    const handler = function h() {}
    Object.defineProperty(handler, '__accessMeta', {
      value: { action: 'delete', resource: 'post' },
    })
    const ctx = makeCtx({ user: { id: 'user-viewer' }, handler })
    expect(await guard(ctx)).toBe(false)
  })

  it('uses user.sub fallback when user.id missing', async () => {
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const guard = iamNestAccessGuard(engine)
    const handler = function h() {}
    Object.defineProperty(handler, '__accessMeta', {
      value: { action: 'read', resource: 'post' },
    })
    const ctx = makeCtx({ user: { sub: 'user-from-sub' }, handler })
    await guard(ctx)
    expect(can.mock.calls[0]?.[0]).toBe('user-from-sub')
    can.mockRestore()
  })

  it('uses params.id as resource id', async () => {
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const guard = iamNestAccessGuard(engine)
    const handler = function h() {}
    Object.defineProperty(handler, '__accessMeta', {
      value: { action: 'delete', resource: 'post' },
    })
    const ctx = makeCtx({ user: { id: 'u' }, params: { id: '42' }, handler })
    await guard(ctx)
    expect(can.mock.calls[0]?.[2]?.id).toBe('42')
    can.mockRestore()
  })

  function fileHandler() {
    const handler = function files() {}
    Object.defineProperty(handler, '__accessMeta', { value: { action: 'read', resource: 'post' } })
    return handler
  }

  /** The id the guard checks for a request with `params`, matched as `routePath`, or `'not checked'`. */
  async function idFor(params: Record<string, string | string[]>, routePath?: string): Promise<unknown> {
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    await iamNestAccessGuard(engine)(makeCtx({ handler: fileHandler(), params, routePath, user: { id: 'u' } }))
    const call = can.mock.calls[0]
    can.mockRestore()
    return call === undefined ? 'not checked' : call[2]?.id
  }

  /** A guard over an engine that lets `u` read every file but `secret.txt`. */
  function secretDenyingGuard() {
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
              resources: ['post'],
            },
            {
              actions: ['read'],
              conditions: { all: [{ field: 'action', operator: 'eq', value: 'read' }] },
              effect: 'allow',
              id: 'read',
              priority: 1,
              resources: ['post'],
            },
          ],
        },
      ],
      roles: [{ id: 'reader', name: 'Reader', permissions: [{ action: 'read', resource: 'post' }] }],
    })
    return iamNestAccessGuard(new IamEngine({ adapter, cacheTTL: 0 }))
  }

  // SECURITY: on Fastify, `@Get('files/*')` gives the path it matched as `params['*']`. Read only as `params.id`, the
  // check ran with no id, and a deny on `secret.txt` never fired.
  describe("Fastify's wildcard", () => {
    it('is the id when the route names no :id', async () => {
      expect(await idFor({ '*': 'secret.txt' })).toBe('secret.txt')
      expect(await idFor({ '*': '2026/plan.txt' })).toBe('2026/plan.txt')
    })

    // SECURITY: read beside a wildcard that matched something, the id named one resource while the handler may open
    // the rest of the path.
    it("is refused beside the route's :id, and the route's :id is read alone", async () => {
      expect(await idFor({ '*': 'secret.txt', id: '42' })).toBe('not checked')
      expect(await idFor({ '*': '', id: '42' })).toBe('42')
    })

    it('names no id for the bare directory, as Express gives no parameter there', async () => {
      expect(await idFor({ '*': '' })).toBeUndefined()
    })

    // As Express 5's `/files/*id` list is: a path with an empty, `.` or `..` segment names the file in another way.
    it('is refused when it names the file in more than one way', async () => {
      for (const path of ['x/../secret.txt', '/secret.txt', 'secret.txt/', 'a//b', 'a\\..\\b']) {
        expect(await idFor({ '*': path })).toBe('not checked')
      }
    })

    it('meets a deny on the file it names', async () => {
      const guard = secretDenyingGuard()
      const ctx = (path: string) => makeCtx({ handler: fileHandler(), params: { '*': path }, user: { id: 'u' } })
      expect(await guard(ctx('secret.txt'))).toBe(false)
      expect(await guard(ctx('public.txt'))).toBe(true)
    })

    // SECURITY: a file system that folds case serves `secret.txt` for `SECRET.TXT`.
    it('meets a deny on the file in lower case, for a wildcard or an :id in capitals', async () => {
      const guard = secretDenyingGuard()
      const ctx = (params: Record<string, string>) => makeCtx({ handler: fileHandler(), params, user: { id: 'u' } })
      expect(await guard(ctx({ '*': 'SECRET.TXT' }))).toBe(false)
      expect(await guard(ctx({ id: 'Secret.txt' }))).toBe(false)
      expect(await guard(ctx({ id: 'Public.txt' }))).toBe(true)
    })
  })

  // SECURITY: on Express 5, Nest renames `@Get('files/*')` to `/files/{*path}`, the name its own warning recommends, and
  // Express hands the path over as the list `params.path`. Read only as `params.id` or `params['*']`, the check ran with
  // no id, so a deny on `secret.txt` never fired, where the same controller on Fastify denied it.
  describe("Express's wildcard, as Nest names it", () => {
    it('is the id when the route names no :id', async () => {
      expect(await idFor({ path: ['secret.txt'] }, '/files/{*path}')).toBe('secret.txt')
      expect(await idFor({ path: ['2026', 'plan.txt'] }, '/api/v1/files/{*path}')).toBe('2026/plan.txt')
      // Nest renames a trailing `+` to `*path`.
      expect(await idFor({ path: ['secret.txt'] }, '/files/*path')).toBe('secret.txt')
    })

    // SECURITY: read beside a wildcard that matched something, the id named one resource while the handler may open
    // the rest of the path.
    it("is refused beside the route's :id, and the route's :id is read alone", async () => {
      expect(await idFor({ id: '42', path: ['secret.txt'] }, '/files/:id/{*path}')).toBe('not checked')
      expect(await idFor({ id: '42', rest: ['secret.txt'] }, '/files/:id/*rest')).toBe('not checked')
      expect(await idFor({ id: '42' }, '/files/:id/{*path}')).toBe('42')
      expect(await idFor({ id: '42', name: 'x' }, '/files/:id/:name')).toBe('42')
    })

    it('names no id for the bare directory, as the wildcard is optional', async () => {
      expect(await idFor({}, '/files/{*path}')).toBeUndefined()
    })

    // Control: a parameter that is merely called path is no wildcard.
    it('is not read from a parameter that is merely called path', async () => {
      expect(await idFor({ path: 'secret.txt' }, '/files/:path')).toBeUndefined()
    })

    it('refuses a parameter it cannot place when the request names no route template', async () => {
      expect(await idFor({ path: 'secret.txt' })).toBe('not checked')
    })

    // SECURITY: a list is what only a wildcard hands over, and a parameter whose pattern spans segments covers a path
    // as one does, so both were checked with no id.
    it('is read from a list with no route template, and from a parameter whose pattern spans segments', async () => {
      expect(await idFor({ path: ['secret.txt'] })).toBe('secret.txt')
      expect(await idFor({ path: 'secret.txt' }, '/files/:path(.+)')).toBe('secret.txt')
    })

    it('refuses a wildcard with text attached, rather than checking it with no id', async () => {
      expect(await idFor({ 0: 'secret.txt' }, '/files/report-*')).toBe('not checked')
      expect(await idFor({ rest: ['secret.txt'] }, '/files/report-*rest')).toBe('not checked')
    })

    // SECURITY: only a trailing wildcard was read, so `@Get('files/*/raw')`, which Nest renames `/files/*path9/raw` or
    // `/files/{*path}/raw`, was checked with no id and a deny on `secret.txt` never fired.
    it('is read wherever the one wildcard of the route sits, whatever Nest or the app named it', async () => {
      expect(await idFor({ path: ['secret.txt'] }, '/files/{*path}/raw')).toBe('secret.txt')
      expect(await idFor({ path9: ['secret.txt'] }, '/files/a3/*path9/meta')).toBe('secret.txt')
      expect(await idFor({ rest: ['secret.txt'] }, '/files/*rest')).toBe('secret.txt')
      // Nest on Express 4 keeps `*` unnamed, as `params[0]`.
      expect(await idFor({ 0: 'secret.txt' }, '/files/*')).toBe('secret.txt')
    })

    it('refuses a route with two wildcards, rather than checking it with no id', async () => {
      expect(await idFor({ a: ['x'], b: ['secret.txt'] }, '/files/*a/v/*b')).toBe('not checked')
    })

    it('is refused when it names the file in more than one way', async () => {
      // `['secret.txt', '']` is what Express 5 hands over for a trailing slash, `/files/secret.txt/`.
      for (const path of [
        ['x', '..', 'secret.txt'],
        ['', 'secret.txt'],
        ['a', '', 'b'],
        ['secret.txt', ''],
        ['a\\..\\b'],
      ]) {
        expect(await idFor({ path }, '/files/{*path}')).toBe('not checked')
      }
    })

    it('meets a deny on the file it names', async () => {
      const guard = secretDenyingGuard()
      const ctx = (path: string[]) =>
        makeCtx({ handler: fileHandler(), params: { path }, routePath: '/files/{*path}', user: { id: 'u' } })
      expect(await guard(ctx(['secret.txt']))).toBe(false)
      expect(await guard(ctx(['public.txt']))).toBe(true)
    })
  })

  it('infer:true derives action from method and resource from path', async () => {
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const guard = iamNestAccessGuard(engine)
    const handler = function h() {}
    Object.defineProperty(handler, '__accessMeta', { value: { infer: true } })
    const ctx = makeCtx({
      user: { id: 'u' },
      method: 'DELETE',
      routePath: '/api/posts/:id',
      handler,
    })
    await guard(ctx)
    expect(can.mock.calls[0]?.[1]).toBe('delete')
    can.mockRestore()
  })

  it('decorator scope takes precedence over getScope', async () => {
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const guard = iamNestAccessGuard<Action, ResourceType, RoleId, Scope>(engine, {
      getScope: () => 'org-1',
    })
    const handler = function h() {}
    Object.defineProperty(handler, '__accessMeta', {
      value: { action: 'delete', resource: 'post', scope: 'org-decorator' },
    })
    const ctx = makeCtx({ user: { id: 'u' }, handler })
    await guard(ctx)
    expect(can.mock.calls[0]?.[4]).toBe('org-decorator')
    can.mockRestore()
  })

  it('falls back to getScope when decorator scope absent', async () => {
    const can = vi.spyOn(engine, 'can').mockResolvedValue(true)
    const guard = iamNestAccessGuard<Action, ResourceType, RoleId, Scope>(engine, {
      getScope: () => 'org-1',
    })
    const handler = function h() {}
    Object.defineProperty(handler, '__accessMeta', {
      value: { action: 'delete', resource: 'post' },
    })
    const ctx = makeCtx({ user: { id: 'u' }, handler })
    await guard(ctx)
    expect(can.mock.calls[0]?.[4]).toBe('org-1')
    can.mockRestore()
  })

  it('onError handles engine throw - default returns false', async () => {
    vi.spyOn(engine, 'can').mockRejectedValue(new Error('boom'))
    const guard = iamNestAccessGuard(engine)
    const handler = function h() {}
    Object.defineProperty(handler, '__accessMeta', {
      value: { action: 'delete', resource: 'post' },
    })
    const ctx = makeCtx({ user: { id: 'u' }, handler })
    expect(await guard(ctx)).toBe(false)
  })

  it('custom onError can override result', async () => {
    vi.spyOn(engine, 'can').mockRejectedValue(new Error('boom'))
    const onError = vi.fn(() => true)
    const guard = iamNestAccessGuard(engine, { onError })
    const handler = function h() {}
    Object.defineProperty(handler, '__accessMeta', {
      value: { action: 'delete', resource: 'post' },
    })
    const ctx = makeCtx({ user: { id: 'u' }, handler })
    expect(await guard(ctx)).toBe(true)
    expect(onError).toHaveBeenCalledOnce()
  })

  // SECURITY: Nest lets a request through on any truthy answer, and a hook that only logs often returns something: a
  // winston logger returns itself, and an async hook a promise.
  it.each([
    ['a logger', () => ({ error: () => undefined })],
    ['a promise of false', async () => false],
    ['the text "false"', () => 'false'],
  ])('an onError that answers %s denies', async (_name, answer) => {
    vi.spyOn(engine, 'can').mockRejectedValue(new Error('boom'))
    const guard = iamNestAccessGuard(engine, { onError: answer as unknown as () => boolean })
    const handler = function h() {}
    Object.defineProperty(handler, '__accessMeta', { value: { action: 'delete', resource: 'post' } })
    expect(await guard(makeCtx({ user: { id: 'u' }, handler }))).toBe(false)
  })

  it('an onError that answers a promise of true allows', async () => {
    vi.spyOn(engine, 'can').mockRejectedValue(new Error('boom'))
    const guard = iamNestAccessGuard(engine, { onError: async () => true })
    const handler = function h() {}
    Object.defineProperty(handler, '__accessMeta', { value: { action: 'delete', resource: 'post' } })
    expect(await guard(makeCtx({ user: { id: 'u' }, handler }))).toBe(true)
  })

  it.each([
    ['unreadable metadata', { value: 'not an object' }, { id: 'u' }, (): string => 'u'],
    [
      'a getUserId that throws',
      { value: { action: 'read', resource: 'post' } },
      { id: 'u' },
      (): never => {
        throw new Error('no session')
      },
    ],
  ])('a truthy onError answer for %s denies too', async (_name, meta, user, getUserId) => {
    const handler = function h() {}
    Object.defineProperty(handler, '__accessMeta', meta)
    const guard = iamNestAccessGuard(engine, {
      getUserId: getUserId as () => string,
      onError: (() => ({ error: () => undefined })) as unknown as () => boolean,
    })
    expect(await guard(makeCtx({ user, handler }))).toBe(false)
  })

  // An async `getUserId`, from plain JavaScript or a cast, was read as the promise it returned: no subject, so a 401 for
  // every request, and a rejection nobody handled, which stops the process under Node's default rule.
  describe('an async getUserId', () => {
    const decorated = () => {
      const handler = function h() {}
      Object.defineProperty(handler, '__accessMeta', { value: { action: 'delete', resource: 'post' } })
      return handler
    }

    it('is awaited, so the subject it resolves to is checked', async () => {
      const guard = iamNestAccessGuard(engine, { getUserId: (async () => 'user-editor') as never })
      expect(await guard(makeCtx({ handler: decorated() }))).toBe(true)
    })

    it('that rejects reaches onError, and leaves nothing unhandled', async () => {
      const unhandled: unknown[] = []
      const record = (reason: unknown) => {
        unhandled.push(reason)
      }
      process.on('unhandledRejection', record)
      try {
        const onError = vi.fn(() => false)
        const getUserId = async () => {
          await Promise.resolve()
          throw new Error('session store down')
        }
        const guard = iamNestAccessGuard(engine, { getUserId: getUserId as never, onError })
        expect(await guard(makeCtx({ handler: decorated() }))).toBe(false)
        await new Promise((resolve) => setTimeout(resolve, 5))
        expect(onError).toHaveBeenCalledOnce()
        expect(unhandled).toEqual([])
      } finally {
        process.off('unhandledRejection', record)
      }
    })
  })

  // `toError` threw for a value with no text, inside the guard's catch, so the guard rejected and `onError` never ran.
  describe('a thrown value that has no text', () => {
    const decorated = () => {
      const handler = function h() {}
      Object.defineProperty(handler, '__accessMeta', { value: { action: 'delete', resource: 'post' } })
      return handler
    }
    const VALUES: [string, () => unknown][] = [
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
    const seenBy = (seen: unknown[]) => (err: Error) => {
      seen.push(err instanceof Error ? err.message : err)
      return false
    }

    it.each(VALUES)('from getUserId, %s, reaches onError as an Error, and denies', async (_name, value) => {
      const seen: unknown[] = []
      const getUserId = () => {
        throw value()
      }
      const guard = iamNestAccessGuard(engine, { getUserId, onError: seenBy(seen) })
      expect(await guard(makeCtx({ handler: decorated() }))).toBe(false)
      expect(seen).toEqual(['a value that cannot be turned into text'])
    })

    it.each(VALUES)('from the check, %s, reaches onError as an Error, and denies', async (_name, value) => {
      const seen: unknown[] = []
      vi.spyOn(engine, 'can').mockRejectedValue(value())
      const guard = iamNestAccessGuard(engine, { onError: seenBy(seen) })
      expect(await guard(makeCtx({ user: { id: 'u' }, handler: decorated() }))).toBe(false)
      expect(seen).toEqual(['a value that cannot be turned into text'])
    })
  })
})

describe('createIamEngineProvider', () => {
  it('creates a NestJS provider with the engine token', () => {
    const factory = () => makeEngine()
    const provider = createIamEngineProvider(factory)
    expect(provider.provide).toBe(IAM_ACCESS_ENGINE_TOKEN)
    expect(provider.useFactory).toBe(factory)
  })

  it('exports stable engine token', () => {
    expect(IAM_ACCESS_ENGINE_TOKEN).toBe('ACCESS_ENGINE')
  })
})

describe('createIamAdminOperations onAdminMutation', () => {
  const flushMicrotasks = () => new Promise((r) => setTimeout(r, 0))

  function makeAdminReq(method: string, path = '/admin/policies') {
    return { headers: { 'content-type': 'application/json' }, method, path, route: { path } } as unknown as Parameters<
      ReturnType<typeof createIamAdminOperations<Action, ResourceType, RoleId, Scope>>['savePolicy']
    >[0]
  }

  it('refuses to be built without an authorize callback', () => {
    for (const opts of [undefined, {}, { authorize: true }]) {
      try {
        createIamAdminOperations(makeEngine(), opts as never)
        throw new Error('expected IAM_SERVER_ADMIN_AUTHORIZE_REQUIRED')
      } catch (err) {
        if (!hasIamErrorCode(err, 'IAM_SERVER_ADMIN_AUTHORIZE_REQUIRED')) throw err
        expect(err.meta).toEqual({ framework: 'nest', fn: 'createIamAdminOperations' })
      }
    }
  })

  it('csrfCheck rejecting throws 403 before authorize runs', async () => {
    const engine = makeEngine()
    let authorizeCalled = false
    let savedPolicy = false
    const origSave = engine.admin.savePolicy.bind(engine.admin)
    engine.admin.savePolicy = async (p) => {
      savedPolicy = true
      return origSave(p)
    }
    const h = createIamAdminOperations<Action, ResourceType, RoleId, Scope>(engine, {
      authorize: (() => {
        authorizeCalled = true
        return { id: 'admin-1' }
      }) as never,
      csrfCheck: (req) => (req as { headers: Record<string, string> }).headers['sec-fetch-site'] !== 'cross-site',
    })
    const req = {
      method: 'PUT',
      path: '/admin/policies',
      headers: { 'sec-fetch-site': 'cross-site' },
    } as never
    await expect(
      h.savePolicy(req, { id: 'p1', name: 'P', algorithm: 'deny-overrides', rules: [] } as never),
    ).rejects.toMatchObject({ status: 403 })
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
    const h = createIamAdminOperations<Action, ResourceType, RoleId, Scope>(engine, {
      authorize: (() => {
        authorizeCalled = true
        return { id: 'admin-1' }
      }) as never,
    })
    const req = { method: 'PUT', path: '/admin/policies', headers: { 'sec-fetch-site': 'cross-site' } } as never
    await expect(
      h.savePolicy(req, { id: 'p1', name: 'P', algorithm: 'deny-overrides', rules: [] } as never),
    ).rejects.toMatchObject({ status: 403 })
    expect(authorizeCalled).toBe(false)
    expect(savedPolicy).toBe(false)
  })

  it('a same-origin mutation still gets through the default check', async () => {
    // Positive control: a default that refused everything would pass the test above.
    const engine = makeEngine()
    const h = createIamAdminOperations<Action, ResourceType, RoleId, Scope>(engine, {
      authorize: (() => ({ id: 'admin-1' })) as never,
    })
    const req = {
      headers: { 'content-type': 'application/json', 'sec-fetch-site': 'same-origin' },
      method: 'PUT',
      path: '/admin/policies',
    } as never
    await expect(
      h.savePolicy(req, { id: 'p1', name: 'P', algorithm: 'deny-overrides', rules: [] } as never),
    ).resolves.not.toThrow()
  })

  it('savePolicy fires with action:replace, target:policy, success:true', async () => {
    const engine = makeEngine()
    const events: unknown[] = []
    const h = createIamAdminOperations<Action, ResourceType, RoleId, Scope>(engine, {
      authorize: (() => ({ id: 'admin-1' })) as never,
      onAdminMutation: (e) => {
        events.push(e)
      },
    })
    await h.savePolicy(makeAdminReq('PUT'), {
      id: 'p1',
      name: 'P',
      algorithm: 'deny-overrides',
      rules: [],
    } as unknown as AccessControl.IPolicy<Action, ResourceType, RoleId>)
    await flushMicrotasks()
    expect(events).toHaveLength(1)
    const ev = events[0] as {
      action: string
      target: string
      targetId?: string
      success: boolean
      method: string
      actor: unknown
    }
    expect(ev.action).toBe('replace')
    expect(ev.target).toBe('policy')
    expect(ev.targetId).toBe('p1')
    expect(ev.success).toBe(true)
    expect(ev.method).toBe('PUT')
    expect(ev.actor).toEqual({ id: 'admin-1' })
  })

  it('fires with success:false and error message when handler throws', async () => {
    const engine = makeEngine()
    const events: unknown[] = []
    const original = engine.admin.savePolicy
    engine.admin.savePolicy = async () => {
      throw new Error('save-failed')
    }
    const h = createIamAdminOperations<Action, ResourceType, RoleId, Scope>(engine, {
      authorize: () => true,
      onAdminMutation: (e) => {
        events.push(e)
      },
    })
    // The adapter's own 500 escapes, like the other adapters' fixed `Internal server error`; the original is `cause`.
    const thrown = await h
      .savePolicy(makeAdminReq('PUT'), {} as unknown as AccessControl.IPolicy<Action, ResourceType, RoleId>)
      .then(
        () => null,
        (err: unknown) => err,
      )
    expect(String(thrown)).not.toContain('save-failed')
    expect((thrown as { statusCode?: number }).statusCode).toBe(500)
    expect((thrown as { cause?: Error }).cause?.message).toBe('save-failed')
    await flushMicrotasks()
    engine.admin.savePolicy = original
    expect(events).toHaveLength(1)
    const ev = events[0] as { success: boolean; error?: string }
    expect(ev.success).toBe(false)
    // Default `event.error` is the class name, not `err.message`.
    expect(ev.error).toBe('Error')
  })

  it('does NOT fire on listPolicies / listRoles (reads)', async () => {
    const engine = makeEngine()
    const events: unknown[] = []
    const h = createIamAdminOperations<Action, ResourceType, RoleId, Scope>(engine, {
      authorize: () => true,
      onAdminMutation: (e) => {
        events.push(e)
      },
    })
    await h.listPolicies(makeAdminReq('GET'))
    await h.listRoles(makeAdminReq('GET'))
    await flushMicrotasks()
    expect(events).toHaveLength(0)
  })

  it('hook is fire-and-forget - a throwing hook does not affect the response', async () => {
    const engine = makeEngine()
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => undefined)
    const h = createIamAdminOperations<Action, ResourceType, RoleId, Scope>(engine, {
      authorize: () => true,
      onAdminMutation: () => {
        throw new Error('hook-explode')
      },
    })
    const out = await h.savePolicy(makeAdminReq('PUT'), {
      id: 'p2',
      name: 'P',
      algorithm: 'deny-overrides',
      rules: [],
    } as unknown as AccessControl.IPolicy<Action, ResourceType, RoleId>)
    expect(out.ok).toBe(true)
    expect(errSpy).toHaveBeenCalled()
    errSpy.mockRestore()
  })

  it('redactPath rewrites event.path before the hook is called', async () => {
    const engine = makeEngine()
    const events: Array<{ path: string }> = []
    const h = createIamAdminOperations<Action, ResourceType, RoleId, Scope>(engine, {
      authorize: () => true,
      onAdminMutation: (e) => {
        events.push(e)
      },
      redactPath: (p) => p.replace(/\/[^/]+$/, '/:id'),
    })
    await h.revokeRole(
      makeAdminReq('DELETE', '/subjects/user-secret-42/roles/role-tenant-acme'),
      'user-secret-42',
      'role-tenant-acme' as RoleId,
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
    const h = createIamAdminOperations<Action, ResourceType, RoleId, Scope>(engine, {
      authorize: () => true,
      onAdminMutation: () => {
        throw boom
      },
      onAuditHookError: (err, event) => {
        captured.push({ err, event })
      },
    })
    await h.savePolicy(makeAdminReq('PUT'), {
      id: 'p3',
      name: 'P',
      algorithm: 'deny-overrides',
      rules: [],
    } as unknown as AccessControl.IPolicy<Action, ResourceType, RoleId>)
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
    const h = createIamAdminOperations<Action, ResourceType, RoleId, Scope>(engine, {
      authorize: () => true,
      onAdminMutation: (e) => {
        events.push(e)
      },
    })
    // SECURITY: the message is a SQL fragment naming a password column; neither the event nor the framework gets it.
    const thrown = await h
      .savePolicy(makeAdminReq('PUT'), {} as unknown as AccessControl.IPolicy<Action, ResourceType, RoleId>)
      .then(
        () => null,
        (err: unknown) => err,
      )
    expect(thrown).not.toBeInstanceOf(PolicyValidationError)
    expect(String(thrown)).not.toContain('password')
    expect((thrown as { cause?: Error }).cause).toBeInstanceOf(PolicyValidationError)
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
    const h = createIamAdminOperations<Action, ResourceType, RoleId, Scope>(engine, {
      authorize: () => true,
      includeErrorMessage: true,
      onAdminMutation: (e) => {
        events.push(e)
      },
    })
    const thrown = await h
      .savePolicy(makeAdminReq('PUT'), {} as unknown as AccessControl.IPolicy<Action, ResourceType, RoleId>)
      .then(
        () => null,
        (err: unknown) => err,
      )
    // `includeErrorMessage` governs the audit string, not the response, on every adapter.
    expect(String(thrown)).not.toContain('full-detailed-message')
    await flushMicrotasks()
    engine.admin.savePolicy = original
    expect(events[0]!.error).toBe('full-detailed-message')
  })

  it('merges getResourceAttributes into the resource passed to engine.can', async () => {
    const canSpy = vi.fn().mockResolvedValue(true)
    const engine = { can: canSpy } as unknown as IamEngine<string, string, string, string>

    const guard = iamNestAccessGuard(engine, {
      getUserId: () => 'user-1',
      // `undefined` is not an AttributeValue; an absent owner is expressed as null.
      getResourceAttributes: (req) => ({ ownerId: (req as { ownerId?: string }).ownerId ?? null }),
    })

    const handler = (): void => {}
    Object.defineProperty(handler, '__accessMeta', { value: { action: 'read', resource: 'widgets' } })

    const ctx = {
      switchToHttp: () => ({ getRequest: () => ({ ownerId: 'user-1', method: 'GET' }) }),
      getHandler: () => handler,
    }

    await guard(ctx as never)

    expect(canSpy).toHaveBeenCalledWith(
      'user-1',
      'read',
      { type: 'widgets', id: undefined, attributes: { ownerId: 'user-1' } },
      expect.anything(),
      undefined,
    )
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

/** A callback that is async in plain JavaScript, or through a cast, and answers `value`. */
const resolving = (value: unknown) => async () => {
  await Promise.resolve()
  return value
}

/** A callback that is async and fails, as a lookup against a store that is down does. */
const rejecting = async () => {
  await Promise.resolve()
  throw new Error('lookup failed')
}

/** A handler that reads a post, which viewers may do. */
function readsPost() {
  const handler = function h() {}
  Object.defineProperty(handler, '__accessMeta', { value: { action: 'read', resource: 'post' } })
  return handler
}

/** Each guard extractor, the value an async one answers, and where it lands among `engine.can`'s arguments. */
const ASYNC_EXTRACTORS: [string, unknown, (args: unknown[]) => unknown][] = [
  ['getScope', 'org-1', (a) => a[4]],
  ['getResourceId', '7', (a) => (a[2] as { id?: string }).id],
  ['getEnvironment', { ip: '10.0.0.1' }, (a) => a[3]],
]

// SECURITY: the guard read these extractors without awaiting them. An async one, from plain JavaScript or a cast, handed
// the engine a promise for a scope, an id or an environment, and a promise that rejected went unhandled, which stops the
// process.
describe('a Nest guard extractor that is async in plain JavaScript is awaited', () => {
  const viewer = () => makeCtx({ handler: readsPost(), params: { id: '1' }, user: { id: 'user-viewer' } })

  it.each(ASYNC_EXTRACTORS)('%s that resolves hands the engine its value', async (key, value, arg) => {
    const engine = makeEngine()
    const can = vi.spyOn(engine, 'can')
    await iamNestAccessGuard(engine, { [key]: resolving(value) })(viewer())
    expect(can).toHaveBeenCalledOnce()
    expect(arg(can.mock.calls[0] ?? [])).toEqual(value)
  })

  it.each(ASYNC_EXTRACTORS)('%s that rejects reaches onError', async (key) => {
    const onError = vi.fn(() => false)
    let answer: boolean | undefined
    const guard = iamNestAccessGuard(makeEngine(), { [key]: rejecting, onError })
    expect(
      await unhandledDuring(async () => {
        answer = await guard(viewer())
      }),
    ).toEqual([])
    expect(answer).toBe(false)
    expect(onError).toHaveBeenCalledOnce()
    expect((onError.mock.calls[0] as unknown[] | undefined)?.[0]).toMatchObject({ message: 'lookup failed' })
  })

  it('control: a synchronous extractor still lets an allowed request through', async () => {
    const engine = makeEngine()
    const can = vi.spyOn(engine, 'can')
    expect(await iamNestAccessGuard(engine, { getResourceId: () => '7' })(viewer())).toBe(true)
    expect((can.mock.calls[0]?.[2] as { id?: string }).id).toBe('7')
  })
})

/** A builder that is async in plain JavaScript, or through a cast, and answers the error to throw a turn later. */
const buildsLater = (status: number) => async () => {
  await Promise.resolve()
  return Object.assign(new Error('built'), { status, statusCode: status })
}

/** What `run` threw, and the rejections nobody handled meanwhile. */
async function thrownBy(run: () => Promise<unknown>): Promise<{ thrown: unknown; unhandled: unknown[] }> {
  let thrown: unknown
  const unhandled = await unhandledDuring(async () => {
    try {
      await run()
    } catch (err) {
      thrown = err
    }
  })
  return { thrown, unhandled }
}

/** The admin operations' error builders, and options under which a read reaches each. */
const ADMIN_BUILDERS: [string, 'onError' | 'onForbidden' | 'onUnauthorized', object, number][] = [
  ['onUnauthorized, for a refused caller', 'onUnauthorized', { authorize: () => false, csrfCheck: false }, 401],
  [
    'onForbidden, for a failed CSRF check',
    'onForbidden',
    { authorize: () => ({ id: 'root' }), csrfCheck: () => false },
    403,
  ],
  [
    'onError, for an authorize that throws',
    'onError',
    {
      authorize: () => {
        throw new Error('idp down')
      },
      csrfCheck: false,
    },
    500,
  ],
]

// SECURITY: the guard and the admin operations threw what an error builder returned without awaiting it. An async one,
// from plain JavaScript or a cast, threw a promise, which Nest answers with a 500 whatever it resolves to, and a promise
// that rejected went unhandled, which stops the process.
describe('a Nest error builder that is async in plain JavaScript is awaited before it is thrown', () => {
  it('the guard throws the error an async onUnauthorized resolves to', async () => {
    const guard = iamNestAccessGuard(makeEngine(), { onUnauthorized: buildsLater(401) as never })
    const { thrown, unhandled } = await thrownBy(() => guard(makeCtx({ handler: readsPost() })))
    expect(unhandled).toEqual([])
    expect(thrown).toMatchObject({ message: 'built', statusCode: 401 })
  })

  it("the guard throws an async onUnauthorized's own failure, and leaves nothing unhandled", async () => {
    const guard = iamNestAccessGuard(makeEngine(), { onUnauthorized: rejecting as never })
    const { thrown, unhandled } = await thrownBy(() => guard(makeCtx({ handler: readsPost() })))
    expect(unhandled).toEqual([])
    expect(thrown).toMatchObject({ message: 'lookup failed' })
  })

  it.each(ADMIN_BUILDERS)(
    'the admin operations throw what an async %s resolves to',
    async (_name, key, opts, status) => {
      const ops = createIamAdminOperations(makeEngine(), { ...opts, [key]: buildsLater(status) } as never)
      const { thrown, unhandled } = await thrownBy(() => ops.listPolicies({ headers: {}, method: 'GET' }))
      expect(unhandled).toEqual([])
      expect(thrown).toMatchObject({ message: 'built', statusCode: status })
    },
  )

  it.each(ADMIN_BUILDERS)('the admin operations throw the failure of an async %s', async (_name, key, opts) => {
    const ops = createIamAdminOperations(makeEngine(), { ...opts, [key]: rejecting } as never)
    const { thrown, unhandled } = await thrownBy(() => ops.listPolicies({ headers: {}, method: 'GET' }))
    expect(unhandled).toEqual([])
    expect(thrown).toMatchObject({ message: 'lookup failed' })
  })

  it('the admin operations throw what an async onError resolves to for a store that fails', async () => {
    const engine = makeEngine()
    vi.spyOn(engine.admin, 'listPolicies').mockRejectedValue(new Error('store down'))
    const ops = createIamAdminOperations(engine, {
      authorize: () => ({ id: 'root' }),
      csrfCheck: false,
      onError: buildsLater(503) as never,
    })
    const { thrown, unhandled } = await thrownBy(() => ops.listPolicies({ headers: {}, method: 'GET' }))
    expect(unhandled).toEqual([])
    expect(thrown).toMatchObject({ message: 'built', statusCode: 503 })
  })

  it('control: a synchronous builder is thrown as it is', async () => {
    const built = Object.assign(new Error('mine'), { statusCode: 401 })
    const ops = createIamAdminOperations(makeEngine(), {
      authorize: () => false,
      csrfCheck: false,
      onUnauthorized: () => built,
    })
    const { thrown } = await thrownBy(() => ops.listPolicies({ headers: {}, method: 'GET' }))
    expect(thrown).toBe(built)
  })
})

// SECURITY: on Express, Nest hands the operations Express's request, whose `res` an `authorize` of the app's own can
// answer through, as a reused `requireAdmin` does. The caller has had their answer then, so no write may follow it.
describe('the Nest admin operations on Express, once the app answered the request', () => {
  const POLICY = { algorithm: 'deny-overrides', id: 'p-mallory', name: 'P', rules: [] } as never

  function answeredReq() {
    const res = { headersSent: false, statusCode: 200 }
    return { headers: { 'content-type': 'application/json' }, method: 'PUT', path: '/admin/policies', res }
  }
  const answering = (req: unknown) => {
    const res = (req as { res: { headersSent: boolean; statusCode: number } }).res
    res.statusCode = 403
    res.headersSent = true
    return { id: 'mallory' }
  }

  it('run no write after authorize answered and named the caller', async () => {
    const engine = makeEngine()
    const h = createIamAdminOperations<Action, ResourceType, RoleId, Scope>(engine, {
      authorize: answering,
      csrfCheck: false,
    })
    await expect(h.savePolicy(answeredReq() as never, POLICY)).rejects.toBeInstanceOf(Error)
    expect(await engine.admin.getPolicy('p-mallory')).toBeNull()
    await expect(h.assignRole(answeredReq() as never, 'mallory', { roleId: 'editor' })).rejects.toBeInstanceOf(Error)
    expect(await engine.can('mallory', 'delete', { attributes: {}, type: 'post' })).toBe(false)
  })

  it('run no write after getMutationActor answered', async () => {
    const engine = makeEngine()
    // The gate asks `getMutationActor` first; it answers on its second call, the one before the write.
    let calls = 0
    const h = createIamAdminOperations<Action, ResourceType, RoleId, Scope>(engine, {
      authorize: () => ({ id: 'admin-1' }),
      csrfCheck: false,
      getMutationActor: () => {
        calls += 1
        if (calls === 2) req.res.headersSent = true
        return 'admin-1'
      },
    })
    const req = answeredReq()
    await expect(h.savePolicy(req as never, POLICY)).rejects.toBeInstanceOf(Error)
    expect(calls).toBe(2)
    expect(await engine.admin.getPolicy('p-mallory')).toBeNull()
  })

  it('control: an authorize that only names the caller still writes', async () => {
    const engine = makeEngine()
    const h = createIamAdminOperations<Action, ResourceType, RoleId, Scope>(engine, {
      authorize: () => ({ id: 'admin-1' }),
      csrfCheck: false,
    })
    await expect(h.savePolicy(answeredReq() as never, POLICY)).resolves.toEqual({ ok: true })
  })
})

describe('the Nest guard on Express, once the app answered the request', () => {
  const decorated = () => {
    const handler = () => null
    IamAuthorize({ action: 'read', resource: 'post' })({} as never, 'h', { value: handler } as PropertyDescriptor)
    return handler
  }
  const contextWith = (request: Record<string, unknown>) => ({
    getHandler: () => handler,
    switchToHttp: () => ({ getRequest: () => request as never }),
  })
  const handler = decorated()

  it('lets no handler run after an extractor answered and the check allowed', async () => {
    const request = { method: 'GET', params: {}, path: '/post', res: { headersSent: false } }
    const guard = iamNestAccessGuard(makeEngine(), {
      getUserId: (req) => {
        ;(req as unknown as typeof request).res.headersSent = true
        return 'user-viewer'
      },
    })
    expect(await guard(contextWith(request))).toBe(false)
  })

  it('control: an allowed check on a response not yet sent lets the handler run', async () => {
    const request = { method: 'GET', params: {}, path: '/post', res: { headersSent: false } }
    expect(await iamNestAccessGuard(makeEngine(), { getUserId: () => 'user-viewer' })(contextWith(request))).toBe(true)
  })
})

// SECURITY: Nest takes a function handed to `@UseGuards` or to `useClass` as a class, and builds it with `new` when the
// app starts. The guard was an async arrow function, so such an app did not start ("is not a constructor"), though the
// docs register it as it is; and an instance with no `canActivate` of its own is a guard Nest may skip or fail on.
// Each registration is checked in a Nest app built in process, with no port.
describe('the guard registered with Nest as it is', () => {
  /** Sends a request through the app's Express instance, as Node hands one over, with no port. */
  function send(app: unknown, method: string, url: string, user?: string): Promise<number> {
    const socket = new PassThrough()
    socket.resume()
    const req = new IncomingMessage(socket as never)
    req.method = method
    req.url = url
    req.headers = user === undefined ? { host: 'localhost' } : { host: 'localhost', 'x-user': user }
    req.push(null)
    const res = new ServerResponse(req)
    res.assignSocket(socket as never)
    return new Promise((resolve, reject) => {
      res.on('finish', () => resolve(res.statusCode))
      res.on('error', reject)
      ;(app as (req: IncomingMessage, res: ServerResponse) => void)(req, res)
    })
  }

  type Registration = 'UseGuards' | 'APP_GUARD useClass' | 'APP_GUARD useValue' | 'useGlobalGuards'

  async function statusesUnder(registration: Registration): Promise<number[]> {
    const { Controller, Delete, Get, Module, UseGuards } = await import('@nestjs/common')
    const { APP_GUARD, NestFactory } = await import('@nestjs/core')
    const adapter = new IamMemoryAdapter<string, string, string, string>({
      assignments: { alice: ['reader'] },
      roles: [{ id: 'reader', name: 'Reader', permissions: [{ action: 'read', resource: 'posts' }] }],
    })
    const engine = new IamEngine<string, string, string, string>({ adapter, cacheTTL: 0 })
    const guard = iamNestAccessGuard(engine, {
      getUserId: (req) => {
        const user = req.headers?.['x-user']
        return typeof user === 'string' ? user : null
      },
    })
    class Posts {
      show() {
        return { read: true }
      }
      remove() {
        return { removed: true }
      }
    }
    for (const [key, route] of [
      ['show', Get(':id')],
      ['remove', Delete(':id')],
    ] as const) {
      const descriptor = Object.getOwnPropertyDescriptor(Posts.prototype, key) as PropertyDescriptor
      IamAuthorize()(Posts.prototype, key, descriptor)
      route(Posts.prototype, key, descriptor)
      Object.defineProperty(Posts.prototype, key, descriptor)
    }
    if (registration === 'UseGuards') UseGuards(guard)(Posts)
    Controller('posts')(Posts)
    class AppModule {}
    const providers =
      registration === 'APP_GUARD useClass'
        ? [{ provide: APP_GUARD, useClass: guard }]
        : registration === 'APP_GUARD useValue'
          ? [{ provide: APP_GUARD, useValue: guard }]
          : []
    Module({ controllers: [Posts], providers })(AppModule)
    // Throws what stops the start, rather than ending the process.
    const app = await NestFactory.create(AppModule, { abortOnError: false, logger: false })
    try {
      if (registration === 'useGlobalGuards') app.useGlobalGuards(guard)
      await app.init()
      const express = app.getHttpAdapter().getInstance()
      return [
        await send(express, 'GET', '/posts/1', 'alice'),
        await send(express, 'DELETE', '/posts/1', 'alice'),
        await send(express, 'GET', '/posts/1'),
      ]
    } finally {
      await app.close()
    }
  }

  it.each<Registration>(['UseGuards', 'APP_GUARD useClass', 'APP_GUARD useValue', 'useGlobalGuards'])(
    'under %s the app starts, a reader reads, a delete is refused and a signed-out request gets 401',
    async (registration) => {
      expect(await statusesUnder(registration)).toEqual([200, 403, 401])
    },
  )

  it('an instance Nest builds of it is a guard itself', async () => {
    const guard = iamNestAccessGuard(makeEngine())
    const instance = new (guard as unknown as new () => { canActivate?: unknown })()
    expect(typeof instance.canActivate).toBe('function')
    const handler = function h() {}
    Object.defineProperty(handler, '__accessMeta', { value: { action: 'delete', resource: 'post' } })
    const canActivate = instance.canActivate as (ctx: unknown) => Promise<boolean>
    await expect(canActivate.call(instance, makeCtx({ handler }))).rejects.toMatchObject({ status: 401 })
  })
})
