import type { IamEngine } from '../../core'
import { hasIamErrorCode, throwIamError } from '../../core/errors'
import { toError } from '../../core/errors/normalize'
import type { AccessControl, IamPrimitives, IamRequest } from '../../core/types'
import { canOnceSettled, iamHookOr, ignoreRejection, isThenable } from '../../shared/hook-answer'
import { resourceIdOf } from '../../shared/resource-id'
import {
  iamAsActionLiteral,
  iamAsRoleLiteral,
  iamAsScopeLiteral,
  iamResourceAtCallerType,
} from '../../shared/tenant-literals'
import {
  type IamAccessCheckResult,
  type IamAdminActor,
  type IamAdminAudit,
  type IamAdminAuthzAnswer,
  type IamResourceAttributesContext,
  iamActionForMethod,
  iamAuditIdOf,
  iamDefaultResource,
  iamExtractEnvironment,
  iamOptionalStringField,
  iamReadJsonBody,
  iamRequirePathParam,
  iamRequireStringField,
  iamResolveCsrfCheck,
  iamRunAccessCheck,
  iamRunAdminAuthz,
  iamWithAdminAudit,
} from '../generic'
import { iamSettledAdminActorOptions } from '../generic/admin-actor'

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
   * Required admin gate. `true` or an actor (a subject id, or an object that names the caller) lets the request
   * proceed; anything else refuses it with 401, a decision, a `Response` or an `Error` included, and a throw is a 500.
   * Prefer returning the actor over `true`, so the audit event and the write itself record who acted; a string
   * answer also reaches `engine.admin`. See {@link IamAdminAuthzAnswer}, `iamIsNameableActor` and `getMutationActor`.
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

/**
 * Builds Hono middleware that runs `engine.can(...)` on every request: 401 without a user, 403 on deny.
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
    getResource = (c) => iamResourceAtCallerType<TResource>(iamDefaultResource(c.req.path)),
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
    const result = await iamRunAccessCheck(c, getUserId, (userId) => {
      // SECURITY: an extractor typed as synchronous may still be async, in plain JavaScript or through a cast. The
      // engine took its promise for the action, resource, environment or scope, and a rejection went unhandled, which
      // stops the process. Such an answer is awaited inside the check's try; a synchronous one is not, so the usual
      // path does not wait a turn.
      let action: TAction | undefined
      let resource: IamRequest.IResource<TResource> | undefined
      let environment: IamRequest.IEnvironment | undefined
      let scope: TScope | undefined
      try {
        action = getAction(c)
        resource = getResource(c)
        environment = getEnvironment(c)
        scope = getScope?.(c)
        if (isThenable(action) || isThenable(resource) || isThenable(environment) || isThenable(scope)) {
          return canOnceSettled(engine, userId, action, resource, environment, scope)
        }
        return engine.can(userId, action, resource, environment, scope)
      } catch (err) {
        ignoreRejection(action)
        ignoreRejection(resource)
        ignoreRejection(environment)
        ignoreRejection(scope)
        throw err
      }
    })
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
        return await iamWithAdminAudit(auditCtx, async () =>
          handler(
            c,
            (id) => {
              auditCtx.targetId = id
            },
            await iamSettledAdminActorOptions(authz.actor, getMutationActor),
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
      // SECURITY: each extractor's answer is awaited when it is a promise, as in `iamAccessMiddleware`, and at once, so a
      // rejection reaches `onError` and none is left unhandled.
      // NOTE: one local per answer, awaited in place: each local is a slot of the frame this async callback keeps.
      let scope = staticScope ?? getScope?.(c)
      if (isThenable(scope)) scope = await scope
      let resourceId = getResourceId(c)
      if (isThenable(resourceId)) resourceId = await resourceId
      const attributes = getResourceAttributes
        ? await getResourceAttributes(c, { action, resource: resourceType, resourceId, scope })
        : {}
      let environment = getEnvironment(c)
      if (isThenable(environment)) environment = await environment
      return engine.can(userId, action, { type: resourceType, id: resourceId, attributes }, environment, scope)
    })
    const response = await respondToAccessResult(result, c, onDenied, onError)
    if (response !== undefined) return response
    // NOTE: outside the check, so a route's own error reaches the app's `app.onError`, not this `onError`.
    await next()
  }
}
