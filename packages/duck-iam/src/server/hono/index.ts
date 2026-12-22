import type { IamEngine } from '../../core'
import { hasIamErrorCode, throwIamError } from '../../core/errors'
import { toError } from '../../core/errors/normalize'
import type { AccessControl, IamPrimitives, IamRequest } from '../../core/types'
import { iamHookOr } from '../../shared/hook-answer'
import { resourceIdOf } from '../../shared/resource-id'
import {
  iamAsActionLiteral,
  iamAsRoleLiteral,
  iamAsScopeLiteral,
  iamResourceAtCallerType,
} from '../../shared/tenant-literals'
import {
  IAM_UNKNOWN_RESOURCE,
  type IamAccessCheckResult,
  type IamAdminActor,
  type IamAdminAudit,
  type IamAdminAuthzAnswer,
  type IamResourceAttributesContext,
  iamActionForMethod,
  iamAdminActorOptions,
  iamAuditIdOf,
  iamDefaultResource,
  iamExtractEnvironment,
  iamOptionalStringField,
  iamPathIsAmbiguous,
  iamReadJsonBody,
  iamRequirePathParam,
  iamRequireStringField,
  iamResolveCsrfCheck,
  iamRunAccessCheck,
  iamRunAdminAuthz,
  iamWithAdminAudit,
} from '../generic'

/** Minimal Hono context shape. */
export interface HonoContext {
  req: {
    method: string
    path: string
    url: string
    header(name: string): string | undefined
    param(name: string): string | undefined
  }
  get(key: string): unknown
  set(key: string, value: unknown): void
  json(data: unknown, status?: number): Response
  text(data: string, status?: number): Response
}
/**
 * A context the admin router can read a body from.
 * NOTE: kept apart from {@link HonoContext} so a hand-built context for the access middleware needs no `json()`.
 */
interface HonoAdminContext extends HonoContext {
  req: HonoContext['req'] & { json(): Promise<unknown> }
}

/** Hono next function. */
export type HonoNext = () => Promise<void>
/** Hono middleware function. */
export type HonoMiddleware = (c: HonoContext, next: HonoNext) => Promise<Response | undefined>

/** Hono server integration types. Type-only namespace - zero bundle cost. */
export namespace IamHono {
  /** A hook that answers a blocked request with the `Response` to send. */
  export type OnRequestHandler = (c: HonoContext) => Response
  /** A hook that answers a request derailed by a thrown error, with the `Response` to send. */
  export type OnErrorHandler = (err: Error, c: HonoContext) => Response

  /**
   * Options for the Hono {@link iamAccessMiddleware} and {@link iamGuard}; every extractor has a default.
   *
   * @template TScope - Constrains valid scope strings.
   * @template TAction - Constrains valid action strings.
   * @template TResource - Constrains valid resource strings.
   */
  export interface IOptions<
    TScope extends string = string,
    TAction extends string = string,
    TResource extends string = string,
  > {
    /** Extracts the current user ID from the context. */
    getUserId?: (c: HonoContext) => string | null
    /** Derives the target resource from the context. */
    getResource?: (c: HonoContext) => IamRequest.IResource<TResource>
    /** Derives the action being performed from the context. */
    getAction?: (c: HonoContext) => TAction
    /** Extracts environment context (IP, user-agent, etc.) from the context. */
    getEnvironment?: (c: HonoContext) => IamRequest.IEnvironment
    /** Determines the scope used for the access check. */
    getScope?: (c: HonoContext) => TScope | undefined
    /** Handles a denied request (defaults to 403 JSON). */
    onDenied?: OnRequestHandler
    /** Handles thrown errors during evaluation (defaults to 500 JSON). */
    onError?: OnErrorHandler
    /**
     * Reads `cf-connecting-ip` as the client IP. Off by default.
     * SECURITY: trust it only when Cloudflare is the sole ingress; on a directly exposed app any client can set it.
     */
    trustCloudflareHeaders?: boolean
  }

  /**
   * Required admin gate: a falsy answer or a throw blocks the request, a truthy one lets it proceed.
   * Prefer returning the actor over `true`, so the audit event and the write itself record who acted; a string
   * answer also reaches `engine.admin`. See {@link IamAdminAuthzAnswer} and `getMutationActor`.
   */
  export type IAdminAuthorize = (c: HonoContext) => IamAdminAuthzAnswer | Promise<IamAdminAuthzAnswer>

  /** Describes options for {@link iamBindAdminRouter}. `authorize` is required. */
  export interface IAdminOptions extends IamAdminAudit.IOptions {
    /** Required. Runs before every admin handler (read or write). */
    authorize: IAdminAuthorize
    /** Overrides the 401 unauthorized response. */
    onUnauthorized?: OnRequestHandler
    /** Overrides the 500 internal error response. */
    onError?: OnErrorHandler
    /** Audit hook fired after every mutation, on success or failure; see {@link IamAdminAudit}. */
    onAdminMutation?: IamAdminAudit.Hook
    /**
     * Names the caller for `engine.admin`, which reaches the adapter's `created_by` / `updated_by`.
     * A string `authorize` answer is forwarded without this; an object one names no one until this picks the field.
     */
    getMutationActor?: (actor: IamAdminActor) => string | undefined
  }

  /** The minimal Hono router surface {@link iamBindAdminRouter} uses; handlers get a context with a body parser. */
  export interface IRouterLike {
    get(path: string, handler: (c: HonoAdminContext) => Promise<Response> | Response): unknown
    put(path: string, handler: (c: HonoAdminContext) => Promise<Response> | Response): unknown
    post(path: string, handler: (c: HonoAdminContext) => Promise<Response> | Response): unknown
    delete(path: string, handler: (c: HonoAdminContext) => Promise<Response> | Response): unknown
  }
}

const forbidden = (c: HonoContext): Response => c.json({ error: 'Forbidden' }, 403)
const unauthorized = (c: HonoContext): Response => c.json({ error: 'Unauthorized' }, 401)
const internalError = (_err: Error, c: HonoContext): Response => c.json({ error: 'Internal server error' }, 500)

/**
 * Maps the three failure phases from {@link iamRunAccessCheck} to the `Response` to send, or `undefined` when the
 * check allowed and the caller should go on to `next()`. Shared by {@link iamAccessMiddleware} and {@link iamGuard}.
 * SECURITY: only an allowing check gives `undefined`; a hook that answers nothing gets the default response.
 */
async function respondToAccessResult(
  result: IamAccessCheckResult,
  c: HonoContext,
  onDenied: IamHono.OnRequestHandler,
  onError: IamHono.OnErrorHandler,
): Promise<Response | undefined> {
  if (result.phase === 'unauthorized') return unauthorized(c)
  if (result.phase === 'denied') return iamHookOr(onDenied, forbidden)(c)
  if (result.phase === 'error') return iamHookOr(onError, internalError)(result.error, c)
  return undefined
}

/**
 * Extracts the environment from a Hono context; apps behind their own proxy supply `ip` via `getEnvironment`.
 * SECURITY: `ip` is `undefined` unless `trustCloudflareHeaders` is set, since forwarding headers are client-set.
 */
function defaultEnv(c: HonoContext, trustCloudflareHeaders = false): IamRequest.IEnvironment {
  return iamExtractEnvironment(
    {
      ip: trustCloudflareHeaders ? c.req.header('cf-connecting-ip') : undefined,
      headers: {
        'x-forwarded-for': c.req.header('x-forwarded-for'),
        'x-real-ip': c.req.header('x-real-ip'),
        'user-agent': c.req.header('user-agent'),
      },
      method: c.req.method,
      url: c.req.url,
    },
    { trustProxy: trustCloudflareHeaders },
  )
}

/** A route as Hono registers it: its method, its pattern, and the base path of the app it was added to. */
interface IHonoRoute {
  readonly method?: unknown
  readonly path: string
  readonly basePath?: unknown
}

/** The method Hono registers `app.use()` and `app.all()` under: every method. */
const HONO_ALL_METHODS = 'ALL'

/**
 * The symbol-keyed getters of a request's prototype chain, by prototype.
 * INFO: Hono keeps the routes that matched behind one of them (`GET_MATCH_RESULT`, which `hono/route` reads), and from
 * Hono 5 nothing else gives them. This module imports nothing from hono, so it takes the getter from the request's own
 * prototypes, which works for whichever copy of hono the app loads.
 */
const symbolGetters = new WeakMap<object, readonly symbol[]>()

function symbolGettersOf(proto: object): readonly symbol[] {
  let keys = symbolGetters.get(proto)
  if (keys === undefined) {
    const found: symbol[] = []
    for (let at: object | null = proto; at !== null && at !== Object.prototype; at = Object.getPrototypeOf(at)) {
      for (const key of Object.getOwnPropertySymbols(at)) {
        if (typeof Object.getOwnPropertyDescriptor(at, key)?.get === 'function') found.push(key)
      }
    }
    keys = found
    symbolGetters.set(proto, keys)
  }
  return keys
}

function isHonoRoute(value: unknown): value is IHonoRoute {
  return typeof value === 'object' && value !== null && typeof Reflect.get(value, 'path') === 'string'
}

/** Reads `key` of `target`, or `undefined` where the read throws, as a getter reached through a proxy does. */
function readOrUndefined(target: object, key: PropertyKey): unknown {
  try {
    return Reflect.get(target, key)
  } catch {
    return undefined
  }
}

/**
 * The route whose handler is running: entry `routeIndex` of what matched, each `[[handler, route], params]`, as
 * `matchedRoutes` in `hono/route` reads it. Hono 4 also has `c.req.matchedRoutes`, which copies the list on every read.
 */
function runningRoute(req: object, routeIndex: number): IHonoRoute | undefined {
  const proto: unknown = Object.getPrototypeOf(req)
  const keys = typeof proto === 'object' && proto !== null ? symbolGettersOf(proto) : []
  for (let i = 0; i < keys.length; i++) {
    const match = readOrUndefined(req, keys[i] as symbol)
    const entry: unknown = Array.isArray(match) && Array.isArray(match[0]) ? match[0][routeIndex] : undefined
    const route: unknown = Array.isArray(entry) && Array.isArray(entry[0]) ? entry[0][1] : undefined
    if (isHonoRoute(route)) return route
  }
  const routes = readOrUndefined(req, 'matchedRoutes')
  const route: unknown = Array.isArray(routes) ? routes[routeIndex] : undefined
  return isHonoRoute(route) ? route : undefined
}

/** The segments of each route's mount point, or `null` where they cannot be laid over a path. */
const mountPoints = new WeakMap<IHonoRoute, readonly string[] | null>()

/**
 * Where a route is mounted. A route for every method whose pattern ends in `/*` mounts at the part before it:
 * `app.use('/api/*')`, and the `*` of `app.route('/api', sub)` or `basePath('/api')`, which Hono registers as `/api/*`.
 * `app.all('/api/*')` registers the very same route, so it mounts there too. Any other route is a route of its own,
 * such as `app.get('/api/admin/:id')` or `app.get('/files/*')`: it sits on the base path of its app, as an Express
 * route sits on the mount point of its router.
 * SECURITY: a route of one method is route-level use, and Express's `app.get('/files/*splat', mw, h)` checks
 * `files/<name>`. Read as a mount point, `app.get('/files/*', mw, h)` took the next segment the caller sent as the
 * type, and a deny on `files` never fired.
 * SECURITY: a regular expression, an optional parameter or a wildcard can cover another number of segments than one,
 * so where such a mount point ends is unknown, and it gives `null`. So does a segment that is itself ambiguous, and a
 * route of its own whose base path Hono did not record.
 */
function mountPointOf(route: IHonoRoute): readonly string[] | null {
  let segments = mountPoints.get(route)
  if (segments === undefined) {
    const mounted = route.method === HONO_ALL_METHODS && route.path.endsWith('/*')
    const mount = mounted ? route.path.slice(0, -2) : route.basePath
    const parts = typeof mount === 'string' ? mount.split('/').filter((part) => part !== '') : undefined
    const unreadable =
      parts === undefined || parts.some((part) => /[*?{}]/.test(part) || (part[0] !== ':' && iamPathIsAmbiguous(part)))
    segments = unreadable ? null : parts
    mountPoints.set(route, segments)
  }
  return segments
}

/**
 * Whether `path.slice(from, to)`, one segment, could be read another way, as {@link iamPathIsAmbiguous} judges it.
 * Only a `.`, a `\` or a `%` can make it so, and a segment with none of them is passed without being copied.
 */
function segmentIsAmbiguous(path: string, from: number, to: number): boolean {
  for (let i = from; i < to; i++) {
    const code = path.charCodeAt(i)
    if (code === 46 || code === 92 || code === 37) return iamPathIsAmbiguous(path.slice(from, to))
  }
  return false
}

/**
 * `path` below `mount`, or `undefined` if `mount` does not lie over it. A `:param` segment of `mount` covers any one
 * segment.
 * SECURITY: the segments a parameter covered are checked as {@link iamDefaultResource} checks the rest, since a mount
 * point does not make an ambiguous path safe.
 */
function pathBelow(path: string, mount: readonly string[]): string | undefined {
  // `at` is the index of the `/` that starts the next segment of `path`.
  let at = 0
  for (let i = 0; i < mount.length; i++) {
    const segment = mount[i] as string
    if (path.charCodeAt(at) !== 47) return undefined
    const end = path.indexOf('/', at + 1)
    const stop = end === -1 ? path.length : end
    if (stop === at + 1) return undefined
    if (segment[0] === ':') {
      if (segmentIsAmbiguous(path, at + 1, stop)) return undefined
    } else if (stop - at - 1 !== segment.length || !path.startsWith(segment, at + 1)) {
      return undefined
    }
    at = stop
  }
  return at === path.length ? '/' : path.slice(at)
}

/**
 * {@link iamDefaultResource} of the path below the mount point of the running route, as Express reads `req.path`.
 * SECURITY: `c.req.path` is the whole path. Read whole, `app.use('/api/*', ...)` checked every request as the type
 * `api`, with the real type as its id, so a deny on a type never fired. A context with no `routeIndex` did not come
 * from Hono's router, so nothing mounted it: its whole path is read. A routed one whose mount point cannot be read is
 * refused.
 */
function routedResource(c: HonoContext): ReturnType<typeof iamDefaultResource> {
  const path = c.req.path
  const routeIndex: unknown = Reflect.get(c.req, 'routeIndex')
  if (typeof routeIndex !== 'number' || typeof path !== 'string') return iamDefaultResource(path)
  const route = runningRoute(c.req, routeIndex)
  const mount = route === undefined ? null : mountPointOf(route)
  const below = mount === null ? undefined : pathBelow(path, mount)
  return below === undefined ? { attributes: {}, id: undefined, type: IAM_UNKNOWN_RESOURCE } : iamDefaultResource(below)
}

/**
 * Builds Hono middleware that runs `engine.can(...)` on every request: 401 without a user, 403 on deny.
 * The default `getResource` reads the path below the middleware's mount point: under `app.use('/api/*', ...)`,
 * `app.route('/api', ...)` or `basePath('/api')`, `/api/posts/42` is the type `posts` with the id `42`. On a route of
 * its own, which is every route registered for one method, such as `app.get('/api/posts/:id', mw, handler)` or
 * `app.get('/files/*', mw, handler)`, it reads the path below the base path of the app, as an Express route does.
 *
 * SECURITY: a rule reading `resource.attributes.*` sees only what `getResource` puts there, and it is synchronous:
 * attributes an earlier middleware already attached work, loading the row here does not.
 *
 * @template TAction - Constrains valid action strings.
 * @template TResource - Constrains valid resource strings.
 * @template TRole - Constrains valid role strings.
 * @template TScope - Constrains valid scope strings.
 * @param engine - Provides the access engine to consult.
 * @param opts - Configures optional extractors and error hooks.
 * @returns A Hono middleware function.
 * @example
 * ```ts
 * app.use('*', iamAccessMiddleware(engine, {
 *   getUserId: (c) => c.get('userId') as string | null,
 * }))
 * ```
 */
export function iamAccessMiddleware<
  TAction extends string = string,
  TResource extends string = string,
  TRole extends string = string,
  TScope extends string = string,
>(
  engine: IamEngine<TAction, TResource, TRole, TScope, AccessControl.Mode>,
  opts: IamHono.IOptions<NoInfer<TScope>, NoInfer<TAction>, NoInfer<TResource>> = {},
): HonoMiddleware {
  const {
    // Read only from upstream-set `c.get('userId')`; never trust client headers.
    getUserId = (c) => (c.get('userId') as string | undefined) ?? null,
    getResource = (c) => iamResourceAtCallerType<TResource>(routedResource(c)),
    getAction = (c) => iamAsActionLiteral<TAction>(iamActionForMethod(c.req.method)),
    trustCloudflareHeaders = false,
    getEnvironment = (c: HonoContext) => defaultEnv(c, trustCloudflareHeaders),
    getScope,
    onDenied = forbidden,
    onError = internalError,
  } = opts

  return async (c, next) => {
    // INFO: `getUserId` runs inside the shared check, like every other extractor, so a throwing `getUserId`
    // reaches `onError`.
    const result = await iamRunAccessCheck(c, getUserId, (userId) =>
      engine.can(userId, getAction(c), getResource(c), getEnvironment(c), getScope?.(c)),
    )
    const response = await respondToAccessResult(result, c, onDenied, onError)
    if (response !== undefined) return response
    // NOTE: outside the check, so a route's own error reaches the app's `app.onError`, not this `onError`.
    await next()
  }
}

/**
 * Wires admin CRUD endpoints onto a Hono router; the required `authorize` runs before every handler.
 *
 * @template TAction - Constrains valid action strings.
 * @template TResource - Constrains valid resource strings.
 * @template TRole - Constrains valid role strings.
 * @template TScope - Constrains valid scope strings.
 * @param router - Provides the existing Hono router instance.
 * @param engine - Provides the access engine whose `admin` operations are exposed.
 * @param opts - Must include `authorize`.
 * @returns The same router (chainable).
 * @throws Error when `opts.authorize` is not a function.
 * @example
 * ```ts
 * import { Hono } from 'hono'
 * const admin = new Hono()
 * iamBindAdminRouter(admin, engine, {
 *   authorize: (c) => isAdmin(c),
 *   onAdminMutation: (e) => auditLog.write(e),
 * })
 * app.route('/admin', admin)
 * ```
 * @example
 * Rate limiting is out of scope; mount a Hono middleware before the admin sub-app (pseudocode):
 * ```ts
 * import { rateLimit } from 'some-hono-rate-limit'
 * app.use('/admin/*', rateLimit({ windowMs: 60_000, max: 30 }))
 * app.route('/admin', admin)
 * ```
 */
export function iamBindAdminRouter<
  TAction extends string = string,
  TResource extends string = string,
  TRole extends string = string,
  TScope extends string = string,
>(
  router: IamHono.IRouterLike,
  engine: IamEngine<TAction, TResource, TRole, TScope, AccessControl.Mode>,
  opts: IamHono.IAdminOptions,
): IamHono.IRouterLike {
  if (!opts || typeof opts.authorize !== 'function') {
    throwIamError('IAM_SERVER_ADMIN_AUTHORIZE_REQUIRED', { framework: 'hono', fn: 'iamBindAdminRouter' })
  }
  const { authorize, onAdminMutation, getMutationActor, redactPath, onAuditHookError, includeErrorMessage, csrfCheck } =
    opts
  const effectiveCsrfCheck = iamResolveCsrfCheck(csrfCheck)
  // SECURITY: see iamHookOr. A hook that answers nothing gets the default response.
  const onUnauthorized = iamHookOr(opts.onUnauthorized ?? unauthorized, unauthorized)
  const onError = iamHookOr(opts.onError ?? internalError, internalError)

  /**
   * CSRF + authorize phase shared by {@link gate} and {@link mutate}.
   * NOTE: tagged with `ok`, not distinguished by `instanceof Response`: a caller's context (like this file's own
   * test suite) may hand back a duck-typed stand-in for `Response` that fails that check.
   */
  const authorizeOrRespond = async (
    c: HonoAdminContext,
  ): Promise<{ ok: true; actor: IamAdminActor | undefined } | { ok: false; response: Response }> => {
    const authz = await iamRunAdminAuthz(c, effectiveCsrfCheck, authorize)
    if (authz.phase === 'forbidden') {
      return { ok: false, response: c.json({ error: 'Forbidden (CSRF check failed)' }, 403) }
    }
    if (authz.phase === 'unauthorized') return { ok: false, response: await onUnauthorized(c) }
    if (authz.phase === 'error') return { ok: false, response: await onError(authz.error, c) }
    return { ok: true, actor: authz.actor }
  }

  /** Read gate: the same CSRF and `authorize` phase as {@link mutate}, with no audit event. */
  const gate =
    (handler: (c: HonoAdminContext) => Promise<Response> | Response) =>
    async (c: HonoAdminContext): Promise<Response> => {
      const authz = await authorizeOrRespond(c)
      if (!authz.ok) return authz.response
      try {
        return await handler(c)
      } catch (err) {
        return onError(toError(err), c)
      }
    }

  /** Mutation gate: the CSRF and `authorize` phase, then an `onAdminMutation` event on success or failure. */
  const mutate =
    (
      action: IamAdminAudit.Action,
      target: IamAdminAudit.Target,
      getTargetId: ((c: HonoAdminContext) => string | undefined) | undefined,
      handler: (
        c: HonoAdminContext,
        setTargetId: (id: string | undefined) => void,
        who: { actor?: string },
      ) => Promise<Response> | Response,
    ) =>
    async (c: HonoAdminContext): Promise<Response> => {
      const authz = await authorizeOrRespond(c)
      if (!authz.ok) return authz.response
      // NOTE: mutable and read in `finally`, so a handler can set `targetId` once it has parsed the body
      // (`PUT /policies` and `/roles` carry the id there, not in the path).
      const auditCtx = {
        actor: authz.actor,
        action,
        target,
        targetId: getTargetId?.(c),
        method: c.req.method,
        path: c.req.path,
        onAdminMutation,
        redactPath,
        onAuditHookError,
        includeErrorMessage,
      }
      try {
        return await iamWithAdminAudit(auditCtx, () =>
          Promise.resolve(
            handler(
              c,
              (id) => {
                auditCtx.targetId = id
              },
              iamAdminActorOptions(authz.actor, getMutationActor),
            ),
          ),
        )
      } catch (err) {
        // A body the validator rejected is the caller's mistake, not ours.
        if (hasIamErrorCode(err, 'IAM_VALIDATION_FAILED')) {
          return c.json({ error: `Invalid ${err.meta.kind}`, issues: err.meta.issues }, 400)
        }
        return onError(toError(err), c)
      }
    }

  router.get(
    '/policies',
    gate(async (c) => c.json(await engine.admin.listPolicies())),
  )
  router.get(
    '/roles',
    gate(async (c) => c.json(await engine.admin.listRoles())),
  )
  router.put(
    '/policies',
    mutate('replace', 'policy', undefined, async (c, setTargetId, who) => {
      // Shape-checked by `savePolicy`, whose validator throws `IamError` with code `IAM_VALIDATION_FAILED`, answered here as 400.
      const body = (await iamReadJsonBody(() => c.req.json())) as AccessControl.IPolicy<TAction, TResource, TRole>
      setTargetId(iamAuditIdOf(body))
      await engine.admin.savePolicy(body, who)
      return c.json({ ok: true })
    }),
  )
  router.put(
    '/roles',
    mutate('replace', 'role', undefined, async (c, setTargetId, who) => {
      // Shape-checked by `saveRole`; see the note on `PUT /policies` above.
      const body = (await iamReadJsonBody(() => c.req.json())) as AccessControl.IRole<TAction, TResource, TRole, TScope>
      setTargetId(iamAuditIdOf(body))
      await engine.admin.saveRole(body, who)
      return c.json({ ok: true })
    }),
  )
  router.post(
    '/subjects/:id/roles',
    mutate(
      'create',
      'role-assignment',
      (c) => c.req.param('id'),
      async (c, _setTargetId, who) => {
        const raw: unknown = await iamReadJsonBody(() => c.req.json())
        const scope = iamOptionalStringField(raw, 'scope')
        await engine.admin.assignRole(
          iamRequirePathParam(c.req.param('id'), 'id'),
          iamAsRoleLiteral<TRole>(iamRequireStringField(raw, 'roleId')),
          scope === undefined ? undefined : iamAsScopeLiteral<TScope>(scope),
          who,
        )
        return c.json({ ok: true })
      },
    ),
  )
  router.delete(
    '/subjects/:id/roles/:roleId',
    mutate(
      'delete',
      'role-assignment',
      (c) => c.req.param('id'),
      async (c, _setTargetId, who) => {
        await engine.admin.revokeRole(
          iamRequirePathParam(c.req.param('id'), 'id'),
          iamAsRoleLiteral<TRole>(iamRequirePathParam(c.req.param('roleId'), 'roleId')),
          undefined,
          who,
        )
        return c.json({ ok: true })
      },
    ),
  )

  return router
}

/**
 * Builds Hono middleware that checks `(action, resourceType)` for the current user, with the id from `:id`.
 *
 * SECURITY: a rule reading `resource.attributes.*` sees only what `getResourceAttributes` returns; without it the
 * resource is the route's type and id alone, and such a rule cannot fire.
 *
 * @template TAction - Constrains valid action strings.
 * @template TResource - Constrains valid resource strings.
 * @template TRole - Constrains valid role strings.
 * @template TScope - Constrains valid scope strings.
 * @param engine - Provides the access engine to consult.
 * @param action - Specifies the action being performed.
 * @param resourceType - Specifies the resource type required for the check.
 * @param opts - Configures optional extractors and `scope` override.
 * @returns A Hono middleware function.
 * @example
 * ```ts
 * app.delete('/posts/:id', iamGuard(engine, 'delete', 'post'), handler)
 * app.post('/admin/users', iamGuard(engine, 'manage', 'user', { scope: 'admin' }), handler)
 * ```
 */
export function iamGuard<
  TAction extends string = string,
  TResource extends string = string,
  TRole extends string = string,
  TScope extends string = string,
>(
  engine: IamEngine<TAction, TResource, TRole, TScope, AccessControl.Mode>,
  action: TAction,
  resourceType: TResource,
  opts: Pick<
    IamHono.IOptions<TScope>,
    'getUserId' | 'getEnvironment' | 'onDenied' | 'onError' | 'trustCloudflareHeaders'
  > & {
    scope?: TScope
    /**
     * The scope this check runs under, when the route names it (`/orgs/:orgId/...`). Consulted only when the static
     * `scope` is absent; without either, a scoped grant does not apply and a rule reading `scope` cannot fire.
     */
    getScope?: (c: HonoContext) => TScope | undefined
    /**
     * The instance this check is about. The default reads the `:id` path param, which names the wrong row on a route
     * whose own id sits under another name (`/orgs/:id/posts/:postId`).
     */
    getResourceId?: (c: HonoContext) => string | undefined
    /**
     * The resource's own attributes for this check; receives the context and the resolved tuple.
     * Declared here, not on {@link IamHono.IOptions}, because `iamAccessMiddleware` takes them from `getResource`.
     */
    getResourceAttributes?: (
      c: HonoContext,
      ctx: IamResourceAttributesContext<TAction, TResource, TScope>,
    ) => Readonly<IamPrimitives.Attributes> | Promise<Readonly<IamPrimitives.Attributes>>
  } = {},
): HonoMiddleware {
  const {
    // Read only from upstream-set `c.get('userId')`; never trust client headers.
    getUserId = (c) => (c.get('userId') as string | undefined) ?? null,
    trustCloudflareHeaders = false,
    getEnvironment = (c: HonoContext) => defaultEnv(c, trustCloudflareHeaders),
    onDenied = forbidden,
    onError = internalError,
    getResourceAttributes,
    getResourceId = (c: HonoContext) => resourceIdOf(c.req.param('id')),
    getScope,
    scope: staticScope,
  } = opts

  return async (c, next) => {
    const result = await iamRunAccessCheck(c, getUserId, async (userId) => {
      const scope = staticScope ?? getScope?.(c)
      const resourceId = getResourceId(c)
      const attributes = getResourceAttributes
        ? await getResourceAttributes(c, { action, resource: resourceType, resourceId, scope })
        : {}
      return engine.can(userId, action, { type: resourceType, id: resourceId, attributes }, getEnvironment(c), scope)
    })
    const response = await respondToAccessResult(result, c, onDenied, onError)
    if (response !== undefined) return response
    // NOTE: outside the check, so a route's own error reaches the app's `app.onError`, not this `onError`.
    await next()
  }
}
