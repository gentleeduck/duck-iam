/**
 * Next.js App Router integration: Route Handler wrappers, Server Component helpers, Middleware, and permission maps.
 */

import type { IamEngine } from '../../core'
import { hasIamErrorCode, throwIamError } from '../../core/errors'
import { toError } from '../../core/errors/normalize'
import type { AccessControl, IamClient, IamPrimitives, IamRequest } from '../../core/types'
import { refuseScopeInEnvironment } from '../../shared/environment-scope'
import { iamCanRouteId, iamNoticeNestedAttributes, iamRouteIdFold } from '../../shared/guard-check'
import { iamErrorHookOr, iamRefusalHookOr, isThenable } from '../../shared/hook-answer'
import { catchAllIdOf, iamNextParamIdOf } from '../../shared/resource-id'
import { iamAsActionLiteral, iamAsRoleLiteral, iamAsScopeLiteral } from '../../shared/tenant-literals'
import {
  generateIamPermissionMap,
  type IamAdminActor,
  type IamAdminAudit,
  type IamAdminAuthzAnswer,
  type IamResourceAttributesContext,
  iamActionForMethod,
  iamAssertOnlyFields,
  iamAuditIdOf,
  iamExtractEnvironment,
  iamNormalizePathname,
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
import { iamSettledAdminActorOptions } from '../generic/admin-actor'
import { iamAdminClientErrorOf } from '../generic/admin-client-error'
import {
  type IamKnownOptions,
  iamAssertBooleanOption,
  iamAssertKnownOptions,
  iamReadKnownOptions,
} from '../generic/known-options'

/** Next.js route handler context with params. */
export type RouteContext = { params: Promise<Record<string, string>> | Record<string, string> }
/** Next.js App Router route handler signature. */
export type RouteHandler = (req: Request, ctx: RouteContext) => Promise<Response>

/** Next.js server integration types. Type-only namespace - zero bundle cost. */
export namespace IamNext {
  /** A hook that answers a blocked request with the `Response` to send. */
  export type OnRequestHandler = (req: Request) => Response
  /** A hook that answers a request derailed by a thrown error, with the `Response` to send. */
  export type OnErrorHandler = (err: Error, req: Request) => Response

  /**
   * Options for {@link withIamAccess}. `getUserId` is required at runtime; the rest have defaults.
   *
   * @template TScope - Constrains valid scope strings.
   * @template TAction - Narrows `getResourceAttributes`'s `ctx.action` to {@link withIamAccess}'s own `action` type.
   * @template TResource - Narrows `getResourceAttributes`'s `ctx.resource` to {@link withIamAccess}'s own `resourceType`.
   */
  export interface IWithAccessOptions<
    TScope extends string = string,
    TAction extends string = string,
    TResource extends string = string,
  > {
    /** Extracts the current user ID from the request. */
    getUserId?: (req: Request) => string | null | Promise<string | null>
    /** Extracts environment context (IP, user-agent, etc.) from the request. */
    getEnvironment?: (req: Request) => IamRequest.IEnvironment
    /** Applies a scope to the access check. */
    scope?: TScope
    /**
     * The scope this check runs under, when the route names it (`/orgs/[orgId]/...`). Consulted only when the static
     * `scope` is absent; without either, a scoped grant does not apply and a rule reading `scope` sees none.
     * SECURITY: a scope the request names is only a claim, and the wrapper never loads the record. Look the record up
     * inside this scope and compare its own scope with it exactly, or deny in a policy when its own scope differs from
     * `$scope` (`SECURITY.md`, Scope sourcing).
     */
    getScope?: (req: Request, params: Record<string, string> | undefined) => TScope | undefined
    /**
     * The instance this check is about. The default reads the `id` route param, which names the wrong row on a route
     * whose own id sits under another name (`/orgs/[id]/posts/[postId]`), or else a catch-all segment (`[...path]`).
     * `[id]` beside a catch-all segment that matched something (`[id]/[...rest]`) is refused.
     */
    getResourceId?: (req: Request, params: Record<string, string> | undefined) => string | undefined
    /** The resource's own attributes for the check; receives the request and the resolved tuple. */
    getResourceAttributes?: (
      req: Request,
      ctx: IamResourceAttributesContext<TAction, TResource, TScope>,
    ) => Readonly<IamPrimitives.Attributes> | Promise<Readonly<IamPrimitives.Attributes>>
    /** Handles thrown errors during evaluation (defaults to 500 JSON). */
    onError?: OnErrorHandler
  }

  /**
   * Options for {@link createIamNextMiddleware}. `rules` and `getUserId` are required.
   *
   * @template TAction - Constrains valid action strings.
   * @template TResource - Constrains valid resource strings.
   * @template TScope - Constrains valid scope strings.
   */
  export interface IMiddlewareOptions<
    TAction extends string = string,
    TResource extends string = string,
    TScope extends string = string,
  > {
    /**
     * Maps URL patterns to required permissions. Each rule is read once, at setup, by name, so one built from a class
     * with getters or from `Object.create(defaults)` keeps every field, and a change to a rule later reaches nothing.
     */
    rules: Array<{
      /**
       * A RegExp, or a plain path prefix: `'/admin'` matches `/admin`, `/admin/users` and `/administrator` too. A
       * prefix that ends in `/`, such as `'/admin/'`, also matches the path without it, beside the rule that matches
       * that path as a prefix, and both must allow. A string in Next's matcher syntax (`'/admin/:path*'`), with a dynamic segment (`'/orgs/[orgId]'`), a glob
       * (`'/admin/*'`) or without a leading `/` is refused at setup with `IAM_SERVER_OPTION_INVALID`, since it would
       * match no request. A RegExp with the `g` or `y` flag is matched through a copy without `g`, so each request is
       * matched alike; a `y` one matches only where the path starts.
       */
      pattern: string | RegExp
      /** Specifies the required action; inferred from HTTP method when omitted. */
      action?: TAction
      /** Specifies the resource type for this route. */
      resource: TResource
      /** Optional scope applied to the check. */
      scope?: TScope
    }>
    /** Extracts the current user ID from the request. */
    getUserId: (req: Request) => string | null | Promise<string | null>
    /**
     * The `basePath` from `next.config`. Needed only with the Pages Router's `i18n` as well.
     * SECURITY: Next 16 hands middleware `/fr/app/fr/admin` for `/app/fr/admin` in every locale but the default one, so
     * `nextUrl.pathname` still holds the basePath and the locale there. This takes them off; without it a `/admin` rule
     * does not match such a request.
     */
    basePath?: string
    /** Extracts environment context (IP, user-agent, etc.) from the request. */
    getEnvironment?: (req: Request) => IamRequest.IEnvironment
    /**
     * The instance a matched rule is about. Middleware sees only the URL, so there is no default: without this the
     * check names a type and no row, and a rule reading `resource.id` sees none.
     */
    getResourceId?: (
      req: Request,
      ctx: { action: TAction; resource: TResource; scope: TScope | undefined },
    ) => string | undefined
    /**
     * The scope a matched rule runs under, when the URL names it (`/orgs/[orgId]/...`). Consulted only when the rule
     * declares no `scope`; without either, a scoped grant does not apply and a rule reading `scope` sees none.
     * SECURITY: a scope the request names is only a claim, and the middleware loads no record. Look the record up
     * inside this scope and compare its own scope with it exactly, or deny in a policy when its own scope differs from
     * `$scope` (`SECURITY.md`, Scope sourcing).
     */
    getScope?: (req: Request, ctx: { action: TAction; resource: TResource }) => TScope | undefined
    /** The resource's own attributes for the check; receives the request and the resolved tuple. */
    getResourceAttributes?: (
      req: Request,
      ctx: IamResourceAttributesContext<TAction, TResource, TScope>,
    ) => Readonly<IamPrimitives.Attributes> | Promise<Readonly<IamPrimitives.Attributes>>
    /** Handles a denied or ambiguous-path request (defaults to 403 JSON). */
    onDenied?: OnRequestHandler
    /** Handles a request with no user (defaults to 401 JSON). */
    onUnauthorized?: OnRequestHandler
    /** Handles thrown errors during evaluation (defaults to 500 JSON). */
    onError?: OnErrorHandler
  }

  /**
   * Required admin gate. `true` or an actor (an object that names the caller, such as `{ id }`) lets the request
   * proceed; anything else refuses it with 401, a decision, a `Response` or an `Error` included, and a throw is a 500.
   * Prefer returning the actor over `true`, so the audit event and the write itself record who acted. A bare
   * string is refused unless `allowStringActor` is `true`. See `iamIsNameableActor` and `getMutationActor`.
   * SECURITY: read the target from `ctx.params`, which Next decoded, not from `req.url`, which it did not: a gate
   * that reads `/subjects/%72oot/...` from the URL sees `%72oot`, while the write acts on `root`. The handler reads the
   * body from a copy taken before this runs, so `authorize` may read `req.json()`.
   */
  export type IAdminAuthorize = (
    req: Request,
    ctx: IAdminAuthorizeContext,
  ) => IamAdminAuthzAnswer | Promise<IamAdminAuthzAnswer>

  /** What an admin handler is about to do, for {@link IAdminAuthorize}. */
  export interface IAdminAuthorizeContext {
    /** The handler `authorize` runs for. */
    readonly operation:
      | 'listPolicies'
      | 'listRoles'
      | 'savePolicy'
      | 'saveRole'
      | 'assignRole'
      | 'revokeRole'
      | 'revokeScopedRole'
    /**
     * The route params the handler acts on, as Next decoded them, such as `{ id, roleId }`. A frozen copy: changing it
     * changes nothing the handler does.
     */
    readonly params: Readonly<Record<string, string | string[] | undefined>>
  }

  /** Describes options for {@link createIamAdminHandlers}. `authorize` is required. */
  /**
   * The optional tail of {@link checkIamAccessWith}, by name: `checkIamAccessWith(engine, subjectId, action,
   * resourceType, { resourceId, scope, environment, attributes })`.
   */
  export interface ICheckOptions<TScope extends string = string> {
    /** The instance the check is about. */
    readonly resourceId?: string
    /** The scope the check runs under. */
    readonly scope?: TScope
    /** Request-level context, for rules on `environment.*`. */
    readonly environment?: IamRequest.IEnvironment
    /** The resource's own attributes, for rules on `resource.attributes.*`. */
    readonly attributes?: Readonly<IamPrimitives.Attributes>
  }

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
     * SECURITY: when set, it decides for every object `authorize` answers: one it names no one in, such as a `pg`
     * result with no rows, is refused with 401. So it is called once more for that, before the write.
     */
    getMutationActor?: (actor: IamAdminActor) => string | undefined
    /**
     * Lets `authorize` answer a bare string, taken as the caller's subject id. Only `true` turns it on.
     * SECURITY: off by default, since a string cannot show it names someone: `'denied'`, a role id and a claim sent as
     * text look like a subject id. Turn it on only when `authorize` returns the subject id and never anything else.
     * Text that reads as a claim, such as `'false'` or `'0'`, is refused even then.
     */
    allowStringActor?: boolean
  }
}

const forbidden = (): Response => Response.json({ error: 'Forbidden' }, { status: 403 })
const unauthorized = (): Response => Response.json({ error: 'Unauthorized' }, { status: 401 })
const internalError = (): Response => Response.json({ error: 'Internal server error' }, { status: 500 })

/**
 * Wraps an App Router route handler with an access check: 401 without a user, 403 on deny, else the handler.
 * SECURITY: throws without `opts.getUserId`; identity never comes from request headers, which the caller controls.
 *
 * @template TAction - Constrains valid action strings.
 * @template TResource - Constrains valid resource strings.
 * @template TRole - Constrains valid role strings.
 * @template TScope - Constrains valid scope strings.
 * @param engine - Provides the access engine to consult.
 * @param action - Specifies the action being performed.
 * @param resourceType - Specifies the resource type required for the check.
 * @param handler - The route handler invoked on allow; the resource id comes from `ctx.params.id` unless
 *   `opts.getResourceId` names another source.
 * @param opts - `getUserId` (required), plus optional environment extractor, `scope`, and `onError`.
 * @returns A wrapped route handler.
 * @example
 * ```ts
 * export const DELETE = withIamAccess(
 *   engine,
 *   'delete',
 *   'post',
 *   async (req, ctx) => {
 *     const { id } = await ctx.params
 *     return Response.json({ deleted: id })
 *   },
 *   { getUserId: async () => (await auth()).userId },
 * )
 * ```
 */
export function withIamAccess<
  TAction extends string = string,
  TResource extends string = string,
  TRole extends string = string,
  TScope extends string = string,
>(
  engine: IamEngine<TAction, TResource, TRole, TScope, AccessControl.Mode>,
  action: TAction,
  resourceType: TResource,
  handler: RouteHandler,
  opts: IamNext.IWithAccessOptions<TScope, TAction, TResource> = {},
): RouteHandler {
  iamAssertKnownOptions(opts, ACCESS_OPTIONS, { fn: 'withIamAccess', framework: 'next' })
  // getUserId required; header-derived identity is spoofable.
  if (!opts.getUserId) {
    throwIamError('IAM_SERVER_GET_USER_ID_REQUIRED', { framework: 'next' })
  }
  const {
    getUserId,
    getEnvironment = (req) => iamExtractEnvironment({ headers: req.headers, method: req.method, url: req.url }),
    getScope,
    scope: staticScope,
    onError = internalError,
    getResourceAttributes,
    // SECURITY: Next hands `[...path]` over as `params.path`, so a catch-all of any name names the file. See
    // `catchAllIdOf`.
    getResourceId,
  } = opts
  // SECURITY: see iamHookOr. A hook that answers nothing gets the default response, and one that throws the fixed 500.
  const answerError = iamErrorHookOr('next', onError, internalError)

  return async (req, ctx) => {
    // INFO: `getUserId` runs inside the shared check, like every other extractor, so a throwing `getUserId`
    // reaches `onError`.
    const result = await iamRunAccessCheck(req, getUserId, async (userId) => {
      // SECURITY: any thenable, not only this realm's Promise: params from another realm or a polyfill was taken as the
      // params themselves, so the check ran with no id and a deny keyed on the id missed it.
      const params = isThenable(ctx.params) ? await ctx.params : ctx.params
      // SECURITY: an extractor typed as synchronous may still be async, in plain JavaScript or through a cast. The
      // engine took its promise for the scope, id or environment, and a rejection went unhandled, which stops the
      // process. Each answer is awaited when it is a promise, and at once, so a rejection reaches `onError`.
      // NOTE: one local per answer, awaited in place: each local is a slot of the frame this async callback keeps.
      // SECURITY: Next hands `[...path]` over as `params.path`, so a catch-all of any name names the file. See
      // `catchAllIdOf`. The default id is read, and refused where it must be, before any extractor of the app's own
      // runs. See `iamRouteIdFold`.
      const routeId =
        getResourceId !== undefined
          ? undefined
          : params?.id !== undefined
            ? iamNextParamIdOf(params)
            : catchAllIdOf(params)
      const fold = getResourceId !== undefined ? 'none' : iamRouteIdFold(routeId)
      let scope = staticScope ?? getScope?.(req, params)
      if (isThenable(scope)) scope = await scope
      let resourceId = getResourceId !== undefined ? getResourceId(req, params) : routeId
      if (isThenable(resourceId)) resourceId = await resourceId
      const attributes = getResourceAttributes
        ? await getResourceAttributes(req, { action, resource: resourceType, resourceId, scope })
        : {}
      iamNoticeNestedAttributes(attributes, 'next', 'withIamAccess')
      let environment = getEnvironment(req)
      if (isThenable(environment)) environment = await environment
      refuseScopeInEnvironment(environment)
      const resource = { type: resourceType, id: resourceId, attributes }
      // SECURITY: an id the default read from the route is checked in lower case too. See `iamCanRouteId`.
      if (fold === 'none') return engine.can(userId, action, resource, environment, scope)
      const attributesOf = getResourceAttributes
        ? (id: string) => getResourceAttributes(req, { action, resource: resourceType, resourceId: id, scope })
        : undefined
      return iamCanRouteId(engine, userId, action, resource, environment, scope, attributesOf, fold)
    })
    if (result.phase === 'unauthorized') {
      return unauthorized()
    }
    if (result.phase === 'denied') {
      return forbidden()
    }
    if (result.phase === 'error') {
      return answerError(result.error, req)
    }
    // NOTE: outside the check, as in the hono guard, so a route's own error reaches Next and not this `onError`.
    return handler(req, ctx)
  }
}

/**
 * Whether `subjectId` can perform `(action, resourceType)`, for Server Components and server actions. Past the id,
 * use {@link checkIamAccessWith}, which takes the scope, the environment and the attributes by name.
 *
 * SECURITY: `environment` and `attributes` default to absent. Unless this call passes them, a condition on
 * `environment.*` or `resource.attributes.*` that needs a value is false, and a negated one (`neq`, `nin`,
 * `not_contains`, `not_exists`) is true. An environment that holds a scope is refused,
 * since no grant and no rule on `scope` read it there.
 *
 * @template TAction - Constrains valid action strings.
 * @template TResource - Constrains valid resource strings.
 * @template TRole - Constrains valid role strings.
 * @template TScope - Constrains valid scope strings.
 * @throws `IAM_VALIDATION_FAILED` for a scope inside the environment. The promise rejects.
 */
export async function checkIamAccess<
  TAction extends string = string,
  TResource extends string = string,
  TRole extends string = string,
  TScope extends string = string,
>(
  engine: IamEngine<TAction, TResource, TRole, TScope, AccessControl.Mode>,
  subjectId: string,
  action: TAction,
  resourceType: TResource,
  resourceId?: string,
): Promise<boolean>
/**
 * The positional tail, kept for 6.0.0 callers.
 * @deprecated Past the id, call `checkIamAccessWith(engine, subjectId, action, resourceType, { resourceId, scope,
 * environment, attributes })`. Positionally, attributes moved one place left land in the environment, and a scope
 * written in the id's place is taken as the id. Both compile, and the deny they carried is lost.
 */
export async function checkIamAccess<
  TAction extends string = string,
  TResource extends string = string,
  TRole extends string = string,
  TScope extends string = string,
>(
  engine: IamEngine<TAction, TResource, TRole, TScope, AccessControl.Mode>,
  subjectId: string,
  action: TAction,
  resourceType: TResource,
  resourceId: string | undefined,
  scope?: TScope,
  environment?: IamRequest.IEnvironment,
  attributes?: Readonly<IamPrimitives.Attributes>,
): Promise<boolean>
export async function checkIamAccess<
  TAction extends string = string,
  TResource extends string = string,
  TRole extends string = string,
  TScope extends string = string,
>(
  engine: IamEngine<TAction, TResource, TRole, TScope, AccessControl.Mode>,
  subjectId: string,
  action: TAction,
  resourceType: TResource,
  resourceId?: string,
  scope?: TScope,
  environment?: IamRequest.IEnvironment,
  attributes?: Readonly<IamPrimitives.Attributes>,
): Promise<boolean> {
  // SECURITY: the id is passed on as it is, so the engine refuses one that is not text. An object there is never read
  // as a named tail: an app that passes `body.id` must not let the caller pick the scope or the attributes.
  refuseScopeInEnvironment(environment)
  return engine.can(
    subjectId,
    action,
    {
      type: resourceType,
      id: resourceId,
      attributes: attributes ?? {},
    },
    environment,
    scope,
  )
}

/**
 * {@link checkIamAccess} with its tail by name: `checkIamAccessWith(engine, subjectId, 'update', 'post', { resourceId,
 * environment, attributes })`.
 *
 * SECURITY: a tail key it does not read, such as `attrs`, and an environment that holds a scope are refused, since each
 * lost the deny it carried. The tail is a function of its own, never an object in the id's place, so an app that
 * passes a value from the request as the id cannot have the caller name the scope or the attributes.
 *
 * @throws `IAM_SERVER_OPTION_INVALID` (`reason: 'unknown-option'`) for a tail key it does not read, and
 *   `IAM_VALIDATION_FAILED` for a scope inside the environment. The promise rejects.
 */
export async function checkIamAccessWith<
  TAction extends string = string,
  TResource extends string = string,
  TRole extends string = string,
  TScope extends string = string,
>(
  engine: IamEngine<TAction, TResource, TRole, TScope, AccessControl.Mode>,
  subjectId: string,
  action: TAction,
  resourceType: TResource,
  options: IamNext.ICheckOptions<NoInfer<TScope>> = {},
): Promise<boolean> {
  iamAssertKnownOptions(options, CHECK_OPTIONS, {
    fn: 'checkIamAccessWith',
    framework: 'next',
    methodsAreOptions: false,
    path: 'options',
  })
  refuseScopeInEnvironment(options.environment)
  return engine.can(
    subjectId,
    action,
    { type: resourceType, id: options.resourceId, attributes: options.attributes ?? {} },
    options.environment,
    options.scope,
  )
}

/**
 * Builds a permission map in a Server Component or layout, to pass to the React `AccessProvider`.
 *
 * @template TAction - Constrains valid action strings.
 * @template TResource - Constrains valid resource strings.
 * @template TRole - Constrains valid role strings.
 * @template TScope - Constrains valid scope strings.
 * @template TMode - Inferred from `engine`: a typed {@link IamClient.PermissionMap} in development, plain otherwise.
 * @returns A permission map keyed by `(action, resource, scope)` tuple.
 */
export async function getIamPermissions<
  TAction extends string = string,
  TResource extends string = string,
  TRole extends string = string,
  TScope extends string = string,
  TMode extends AccessControl.Mode = AccessControl.Mode,
>(
  engine: IamEngine<TAction, TResource, TRole, TScope, TMode>,
  subjectId: string,
  checks: readonly IamClient.IPermissionCheck<TAction, TResource, TScope>[],
  environment?: IamRequest.IEnvironment,
): Promise<AccessControl.ModePermissionMap<TMode, TAction, TResource, TScope>> {
  refuseScopeInEnvironment(environment)
  return generateIamPermissionMap(engine, subjectId, checks, environment)
}

/**
 * The path Next routes a request on, `req.nextUrl.pathname`, which leaves out the basePath and the locale. A plain
 * `Request` has none.
 * SECURITY: where Next left the app's `basePath` in that path (see {@link IamNext.IMiddlewareOptions.basePath}), it
 * reports no basePath, and the basePath and the locale after it are taken off here.
 */
function routedPathname(req: Request, basePath: string | undefined): string | undefined {
  const nextUrl: unknown = Reflect.get(req, 'nextUrl')
  if (typeof nextUrl !== 'object' || nextUrl === null) return undefined
  const pathname: unknown = Reflect.get(nextUrl, 'pathname')
  if (typeof pathname !== 'string') return undefined
  if (!basePath || Reflect.get(nextUrl, 'basePath') === basePath || !pathname.startsWith(`${basePath}/`))
    return pathname
  const rest = pathname.slice(basePath.length)
  const locale: unknown = Reflect.get(nextUrl, 'locale')
  if (typeof locale !== 'string' || locale === '') return rest
  // SECURITY: Next reads the locale in any letter case, so `/app/FR/admin` is the French `/admin` page as well.
  const first = rest.split('/')[1] ?? ''
  if (first.toLowerCase() !== locale.toLowerCase()) return rest
  return rest.slice(first.length + 1) || '/'
}

/** What a string rule pattern is refused for, and what to write instead. */
const PATTERN_FAULTS = {
  'not-a-pattern': 'expected a string path prefix such as "/admin", or a RegExp',
  'no-leading-slash': 'a string pattern is a path prefix and starts with "/", such as "/admin"',
  'matcher-syntax':
    'a string pattern is a plain path prefix, not Next matcher syntax or a dynamic segment: write "/admin" for "/admin/:path*", and pass a RegExp for a segment such as [orgId] or :id',
  glob: 'a string pattern is a plain path prefix and holds no glob: write "/admin" for "/admin/*", or pass a RegExp',
  'not-in-a-pathname':
    'the path a pattern is matched against never holds "?", "#", "%" or "\\": write the path decoded, with no query or fragment',
  'not-canonical': 'the path a pattern is matched against has no empty or dot segments',
} as const

/**
 * Why a rule's string pattern could match no request, or `undefined` when it is a RegExp or a plain path prefix.
 * SECURITY: a request that matches no rule goes on to the page unchecked, so a pattern in another syntax, such as Next's
 * own `'/admin/:path*'` from the `config.matcher` next to it, left every route under it open, with no notice.
 */
function patternFault(pattern: unknown): keyof typeof PATTERN_FAULTS | undefined {
  if (pattern instanceof RegExp) return undefined
  if (typeof pattern !== 'string') return 'not-a-pattern'
  if (!pattern.startsWith('/')) return 'no-leading-slash'
  // `:id`, `user-:id`, `[orgId]`, `[...path]` and `[[...slug]]` all name a dynamic segment, which a prefix cannot.
  if (/[(){}[\]]|:[A-Za-z_]/.test(pattern)) return 'matcher-syntax'
  if (pattern.includes('*')) return 'glob'
  if (/[?#%\\]/.test(pattern)) return 'not-in-a-pathname'
  // The path is matched in the form `iamNormalizePathname` gives it: no `//`, `.` or `..` segment.
  if (iamNormalizePathname(pattern) !== pattern) return 'not-canonical'
  return undefined
}

/**
 * The rules, each read once by name into a rule of the middleware's own, after refusing at setup a rule whose pattern
 * could match no request (see {@link patternFault}).
 * SECURITY: the rules were spread, which sees only a rule's own enumerable keys, so a rule built from a class with
 * getters, or from `Object.create(defaults)`, lost its action and scope: the action fell back to the one the method
 * implies, which a reader holds for a `manage` rule, and a user banned at the rule's scope passed. Read once, a pattern
 * a getter changes cannot pass the check here with one value and be matched with another, and a change the app makes
 * to a rule later reaches nothing.
 */
function readRules<TRule extends IamNext.IMiddlewareOptions['rules'][number]>(rules: readonly TRule[]): TRule[] {
  const out: TRule[] = []
  for (const [index, given] of rules.entries()) {
    // SECURITY: a rule with `actions` for `action` fell back to the action the method implies, which a role may hold.
    const rule = iamReadKnownOptions<TRule>(given, RULE_OPTIONS as IamKnownOptions<TRule>, {
      fn: 'createIamNextMiddleware',
      framework: 'next',
      methodsAreOptions: false,
      option: 'rules',
      path: `rules[${index}]`,
    })
    const pattern: unknown = rule.pattern
    const reason = patternFault(pattern)
    if (reason !== undefined) {
      const shown = typeof pattern === 'string' ? JSON.stringify(pattern) : `a ${typeof pattern}`
      throwIamError('IAM_SERVER_OPTION_INVALID', {
        detail: `rules[${index}].pattern ${shown}: ${PATTERN_FAULTS[reason]}`,
        fn: 'createIamNextMiddleware',
        framework: 'next',
        option: 'rules',
        reason,
      })
    }
    // SECURITY: a caller's /g or /y RegExp keeps `lastIndex` between calls, so every second request would match no
    // rule and pass unchecked. The pattern is matched through a copy of its own, without the `g` flag; a sticky one
    // keeps `y`, which anchors it where the path starts, and is matched from there each time. See `addRulesFor`.
    // Dropping `y` too dropped that anchor, so a lax rule listed first matched a path a stricter rule after it was
    // meant to check. `^` would not stand for it: under `m` it matches after a line break too, which a path decoded
    // from `%0A` holds.
    if (pattern instanceof RegExp && (pattern.global || pattern.sticky)) {
      out.push({ ...rule, pattern: new RegExp(pattern.source, pattern.flags.replace('g', '')) })
    } else out.push(rule)
  }
  return out
}

/**
 * Builds a Next.js Middleware check from pattern-keyed rules: `null` when the request passes or no rule matches,
 * else a 401/403/500 `Response`.
 *
 * SECURITY: a rule reading `resource.attributes.*` or `resource.id` sees only what `getResourceAttributes` and
 * `getResourceId` return. Without them the resource is the matched rule's type alone, so a condition that needs a
 * value is false, and a negated one (`neq`, `nin`, `not_contains`, `not_exists`) is true.
 *
 * @template TAction - Constrains valid action strings.
 * @template TResource - Constrains valid resource strings.
 * @template TRole - Constrains valid role strings.
 * @template TScope - Constrains valid scope strings.
 * @param engine - Provides the access engine to consult.
 * @param opts - Provides the rule list, user extractor, and optional error handler.
 * @returns An `async (req) => Response | null` suitable for use inside `middleware.ts`.
 * @example
 * ```ts
 * // NEVER trust user-supplied headers for identity. Derive from a verified
 * // source: cookie session, JWT, or your auth library.
 * const mw = createIamNextMiddleware(engine, {
 *   rules: [{ pattern: '/admin', resource: 'admin' }],
 *   getUserId: async (req) => {
 *     const session = await getServerSession(req)
 *     return session?.user?.id ?? null
 *   },
 * })
 * export const middleware = async (req: Request) => (await mw(req)) ?? NextResponse.next()
 * ```
 */
export function createIamNextMiddleware<
  TAction extends string = string,
  TResource extends string = string,
  TRole extends string = string,
  TScope extends string = string,
>(
  engine: IamEngine<TAction, TResource, TRole, TScope, AccessControl.Mode>,
  opts: IamNext.IMiddlewareOptions<TAction, TResource, TScope>,
) {
  iamAssertKnownOptions(opts, MIDDLEWARE_OPTIONS, { fn: 'createIamNextMiddleware', framework: 'next' })
  // Same environment default as `withIamAccess`, so environment-conditioned rules behave alike.
  const {
    getEnvironment = (req: Request) =>
      iamExtractEnvironment({ headers: req.headers, method: req.method, url: req.url }),
    onDenied = forbidden,
    onUnauthorized = unauthorized,
    onError = internalError,
    getResourceAttributes,
    getResourceId,
    getScope,
  } = opts
  // SECURITY: the caller goes on to the page when this answers `null`, as the docs' `?? NextResponse.next()` does, so a
  // hook that answered nothing let a refused request through. See iamHookOr. A throwing `onDenied` or
  // `onUnauthorized` goes to `onError`, and a throwing `onError` gets the fixed 500; see iamRefusalHookOr.
  const answerError = iamErrorHookOr('next', onError, internalError)
  const errorIsDefault = onError === internalError
  const answerDenied = iamRefusalHookOr(
    { framework: 'next', name: 'onDenied' },
    onDenied,
    forbidden,
    answerError,
    errorIsDefault,
  )
  const answerUnauthorized = iamRefusalHookOr(
    { framework: 'next', name: 'onUnauthorized' },
    onUnauthorized,
    unauthorized,
    answerError,
    errorIsDefault,
  )

  const rules = readRules(opts.rules)

  // `app`, `/app` and `/app/` all name the basePath `/app`.
  const basePath = opts.basePath?.split('/').filter(Boolean).join('/')
  const ownBasePath = basePath ? `/${basePath}` : undefined
  // SECURITY: Next answers `/admin/` with a redirect to `/admin`, so a `'/admin/'` rule never saw the admin index page.
  // Such a rule also matches the path without its last `/`. It runs beside the first rule that matches the path by
  // prefix or RegExp, and both must allow: taking either alone let a lax rule decide for a strict one, as a `'/x/'`
  // listed before `'/x'`, or a broad `'/'` listed after `'/admin/'`, would. A path one rule matches is checked as before.
  const bare = rules.map((r) =>
    typeof r.pattern === 'string' && r.pattern.length > 1 && r.pattern.endsWith('/')
      ? r.pattern.slice(0, -1)
      : undefined,
  )
  const sticky = rules.map((r) => typeof r.pattern !== 'string' && r.pattern.sticky)
  const addRulesFor = (path: string, into: Set<(typeof rules)[number]>): void => {
    let ordinary = false
    let byBare = false
    for (let i = 0; i < rules.length && !(ordinary && byBare); i++) {
      const rule = rules[i]
      if (rule === undefined) continue
      const { pattern } = rule
      // A sticky pattern is the middleware's own copy, so its `lastIndex` is set here alone.
      if (sticky[i] === true && typeof pattern !== 'string') pattern.lastIndex = 0
      if (!ordinary && (typeof pattern === 'string' ? path.startsWith(pattern) : pattern.test(path))) {
        into.add(rule)
        ordinary = true
      }
      if (!byBare && path === bare[i]) {
        into.add(rule)
        byBare = true
      }
    }
  }

  return async (req: Request): Promise<Response | null> => {
    // SECURITY: Next routes on `req.nextUrl.pathname`, which leaves out the basePath and the locale, so `/fr/admin` is
    // the `/admin` page. The URL's own path is matched as well, for a rule written with the basePath or the locale.
    const urlPath = new URL(req.url).pathname
    const routedPath = routedPathname(req, ownBasePath) ?? urlPath
    const paths: string[] = []
    for (const pathname of routedPath === urlPath ? [urlPath] : [routedPath, urlPath]) {
      // SECURITY: refused before canonicalising: `/admin/..%2fpublic` would match a `/public` rule while next
      // serves `/admin`.
      if (iamPathIsAmbiguous(pathname)) {
        return answerDenied(req)
      }
      // `//admin` and `/%61dmin` both survive `new URL()` and skip a `/admin`
      // rule while still routing to `/admin`. Match on the canonical form.
      const path = iamNormalizePathname(pathname)

      // SECURITY: a `%` left after one decode may be decoded again downstream, picking the wrong rule or none (which
      // passes unchecked), so refuse it as `iamDefaultResource` does.
      if (path.includes('%')) {
        return answerDenied(req)
      }
      paths.push(path)
    }

    // SECURITY: where the two paths match different rules, both run and both must allow. 5.x ran the URL path's rule
    // alone, and a rule that never matched there, such as `/settings` under `basePath: '/app'`, must not loosen it.
    const matchedRules = new Set<(typeof rules)[number]>()
    for (const path of paths) addRulesFor(path, matchedRules)
    if (matchedRules.size === 0) return null

    // INFO: `getUserId` runs inside the shared check, like every other extractor, so a throwing `getUserId`
    // reaches `onError`.
    const result = await iamRunAccessCheck(req, opts.getUserId, async (userId) => {
      for (const matchedRule of matchedRules) {
        // The method-inferred fallback is a runtime string that cannot be narrowed to the erased `TAction`, so it
        // widens through the named helper the other adapters use.
        const action: TAction = matchedRule.action ?? iamAsActionLiteral<TAction>(iamActionForMethod(req.method))

        // SECURITY: each extractor's answer is awaited when it is a promise, as in `withIamAccess`, with one local each.
        let scope = matchedRule.scope ?? getScope?.(req, { action, resource: matchedRule.resource })
        if (isThenable(scope)) scope = await scope
        const ruleCtx = { action, resource: matchedRule.resource, scope }
        let resourceId = getResourceId?.(req, ruleCtx)
        if (isThenable(resourceId)) resourceId = await resourceId
        const attributes = getResourceAttributes ? await getResourceAttributes(req, { ...ruleCtx, resourceId }) : {}
        iamNoticeNestedAttributes(attributes, 'next', 'createIamNextMiddleware')
        let environment = getEnvironment(req)
        if (isThenable(environment)) environment = await environment
        refuseScopeInEnvironment(environment)
        const allowed = await engine.can(
          userId,
          action,
          {
            attributes,
            id: resourceId,
            type: matchedRule.resource,
          },
          environment,
          scope,
        )
        if (!allowed) return false
      }
      return true
    })
    if (result.phase === 'unauthorized') return answerUnauthorized(req)
    if (result.phase === 'denied') return answerDenied(req)
    if (result.phase === 'error') return answerError(result.error, req)
    return null
  }
}

/**
 * Builds pre-bound admin Route Handlers for the App Router; each runs the CSRF check and `authorize` first.
 *
 * @template TAction - Constrains valid action strings.
 * @template TResource - Constrains valid resource strings.
 * @template TRole - Constrains valid role strings.
 * @template TScope - Constrains valid scope strings.
 * @param engine - Provides the access engine whose `admin` operations are exposed.
 * @param opts - Must include `authorize`.
 * @returns Object with `listPolicies`, `listRoles`, `savePolicy`, `saveRole`, `assignRole`, `revokeRole` and
 * `revokeScopedRole`, for `DELETE /subjects/[id]/roles/[roleId]/scopes/[scope]`.
 * @throws Error when `opts.authorize` is not a function.
 * @example
 * ```ts
 * // app/api/admin/policies/route.ts
 * const h = createIamAdminHandlers(engine, {
 *   authorize: (req) => isAdminToken(req),
 *   onAdminMutation: (e) => auditLog.write(e),
 * })
 * export const GET = h.listPolicies
 * export const PUT = h.savePolicy
 * ```
 * @example
 * Rate limiting is out of scope; compose it in middleware (pseudocode):
 * ```ts
 * // middleware.ts
 * export const middleware = async (req: Request) => {
 *   if (req.nextUrl.pathname.startsWith('/api/admin/')) {
 *     const blocked = await adminRateLimit(req)
 *     if (blocked) return blocked
 *   }
 * }
 * ```
 */
export function createIamAdminHandlers<
  TAction extends string = string,
  TResource extends string = string,
  TRole extends string = string,
  TScope extends string = string,
>(engine: IamEngine<TAction, TResource, TRole, TScope, AccessControl.Mode>, opts: IamNext.IAdminOptions) {
  if (!opts || typeof opts.authorize !== 'function') {
    throwIamError('IAM_SERVER_ADMIN_AUTHORIZE_REQUIRED', { framework: 'next', fn: 'createIamAdminHandlers' })
  }
  iamAssertKnownOptions(opts, ADMIN_OPTIONS, { fn: 'createIamAdminHandlers', framework: 'next' })
  const {
    allowStringActor,
    authorize,
    onAdminMutation,
    getMutationActor,
    redactPath,
    onAuditHookError,
    includeErrorMessage,
    csrfCheck,
  } = opts
  const effectiveCsrfCheck = iamResolveCsrfCheck(csrfCheck, { fn: 'createIamAdminHandlers', framework: 'next' })
  iamAssertBooleanOption(includeErrorMessage, 'includeErrorMessage', {
    fn: 'createIamAdminHandlers',
    framework: 'next',
  })
  const authzOptions = { allowStringActor: allowStringActor === true, getMutationActor }
  // SECURITY: see iamHookOr. A hook that answers nothing gets the default response, a throwing `onUnauthorized` goes to
  // `onError`, and a throwing `onError` gets the fixed 500.
  const onError = iamErrorHookOr('next', opts.onError ?? internalError, internalError)
  const onUnauthorized = iamRefusalHookOr(
    { framework: 'next', name: 'onUnauthorized' },
    opts.onUnauthorized ?? unauthorized,
    unauthorized,
    onError,
    opts.onError === undefined,
  )

  /**
   * CSRF + authorize phase shared by {@link gate} and {@link mutate}.
   * NOTE: tagged with `ok`, not distinguished by `instanceof Response`: see the identical note in the hono adapter.
   */
  const authorizeOrRespond = async (
    req: Request,
    ctx: IamNext.IAdminAuthorizeContext,
  ): Promise<{ ok: true; actor: IamAdminActor | undefined } | { ok: false; response: Response }> => {
    const authz = await iamRunAdminAuthz(req, effectiveCsrfCheck, (r: Request) => authorize(r, ctx), authzOptions)
    if (authz.phase === 'forbidden') {
      return { ok: false, response: Response.json({ error: 'Forbidden (CSRF check failed)' }, { status: 403 }) }
    }
    if (authz.phase === 'unauthorized') return { ok: false, response: await onUnauthorized(req) }
    if (authz.phase === 'error') return { ok: false, response: await onError(authz.error, req) }
    return { ok: true, actor: authz.actor }
  }

  /**
   * The route params, settled, and the frozen copy `authorize` gets. A `ctx` with no params, as a direct call of a read
   * handler gives, is `{}`. One that rejects throws, for the caller's `onError`.
   * SECURITY: settled before `authorize`, so the gate sees the target the write acts on, as Express and Hono do.
   */
  const settledParams = async <P>(
    ctx: { params?: Promise<P> | P } | undefined,
  ): Promise<{ params: P; seen: IamNext.IAdminAuthorizeContext['params'] }> => {
    const raw = ctx?.params
    const params = ((isThenable(raw) ? await raw : raw) ?? {}) as P
    const seen = Object.freeze({ ...(params as object) }) as IamNext.IAdminAuthorizeContext['params']
    return { params, seen }
  }

  /** Read gate: the same CSRF and `authorize` phase as {@link mutate}, with no audit event. */
  const gate =
    (operation: IamNext.IAdminAuthorizeContext['operation'], fn: () => Promise<Response>) =>
    async (req: Request, ctx?: { params: Promise<unknown> | unknown }): Promise<Response> => {
      let seen: IamNext.IAdminAuthorizeContext['params']
      try {
        ;({ seen } = await settledParams(ctx as { params?: unknown }))
      } catch (err) {
        return onError(toError(err), req)
      }
      const authz = await authorizeOrRespond(req, { operation, params: seen })
      if (!authz.ok) return authz.response
      try {
        return await fn()
      } catch (err) {
        return onError(toError(err), req)
      }
    }

  /** Mutation gate: the CSRF and `authorize` phase, then an `onAdminMutation` event on success or failure. */
  const mutate =
    <P>(
      operation: IamNext.IAdminAuthorizeContext['operation'],
      action: IamAdminAudit.Action,
      target: IamAdminAudit.Target,
      getTargetId: ((req: Request, params: P) => string | undefined) | undefined,
      fn: (
        req: Request,
        params: P,
        setTargetId: (id: string | undefined) => void,
        who: { actor?: string },
      ) => Promise<Response>,
      readsBody = false,
    ) =>
    async (req: Request, ctx: { params: Promise<P> | P }): Promise<Response> => {
      let resolvedParams: P
      let seen: IamNext.IAdminAuthorizeContext['params']
      try {
        ;({ params: resolvedParams, seen } = await settledParams(ctx))
      } catch (err) {
        return onError(toError(err), req)
      }
      // SECURITY: the body is read from a copy taken before `authorize`, which may read `req.json()` itself. That used
      // the body up, and the write answered 400 MALFORMED_JSON. A body something read before this cannot be copied,
      // and the write reads it as before, refused as unreadable.
      let bodySource = req
      if (readsBody && typeof req.clone === 'function' && req.body != null && req.bodyUsed === false) {
        bodySource = req.clone()
      }
      const authz = await authorizeOrRespond(req, { operation, params: seen })
      if (!authz.ok) return authz.response
      let path = ''
      try {
        path = new URL(req.url).pathname
      } catch {
        path = req.url
      }
      // NOTE: mutable and read in `finally`, so a handler can set `targetId` once it has parsed the body
      // (`savePolicy` and `saveRole` carry the id there, not in the path).
      const auditCtx = {
        actor: authz.actor,
        action,
        target,
        targetId: getTargetId?.(req, resolvedParams),
        method: req.method,
        path,
        onAdminMutation,
        redactPath,
        onAuditHookError,
        includeErrorMessage,
      }
      try {
        return await iamWithAdminAudit(auditCtx, async () =>
          fn(
            bodySource,
            resolvedParams,
            (id) => {
              auditCtx.targetId = id
            },
            await iamSettledAdminActorOptions(authz.actor, getMutationActor),
          ),
        )
      } catch (err) {
        // A body the validator rejected is the caller's mistake, not ours.
        if (hasIamErrorCode(err, 'IAM_VALIDATION_FAILED')) {
          return Response.json({ error: `Invalid ${err.meta.kind}`, issues: err.meta.issues }, { status: 400 })
        }
        // Any other code the registry files under a 4xx, such as a role the store does not hold, is the caller's too.
        const refused = iamAdminClientErrorOf(err)
        if (refused) return Response.json({ code: refused.code, error: refused.error }, { status: refused.status })
        return onError(toError(err), req)
      }
    }

  return {
    // SECURITY: `no-store`, so a cache in front of the app with a TTL rule that ignores cookies keeps no catalog.
    listPolicies: gate('listPolicies', async () => Response.json(await engine.admin.listPolicies(), NO_STORE)),
    listRoles: gate('listRoles', async () => Response.json(await engine.admin.listRoles(), NO_STORE)),
    savePolicy: mutate<Record<string, string>>(
      'savePolicy',
      'replace',
      'policy',
      undefined,
      async (req, _params, setTargetId, who) => {
        const body = (await iamReadJsonBody(() => req.json())) as AccessControl.IPolicy<TAction, TResource, TRole>
        setTargetId(iamAuditIdOf(body))
        await engine.admin.savePolicy(body, who)
        return Response.json({ ok: true })
      },
      true,
    ),
    saveRole: mutate<Record<string, string>>(
      'saveRole',
      'replace',
      'role',
      undefined,
      async (req, _params, setTargetId, who) => {
        const body = (await iamReadJsonBody(() => req.json())) as AccessControl.IRole<TAction, TResource, TRole, TScope>
        setTargetId(iamAuditIdOf(body))
        await engine.admin.saveRole(body, who)
        return Response.json({ ok: true })
      },
      true,
    ),
    assignRole: mutate<{ id: string }>(
      'assignRole',
      'create',
      'role-assignment',
      (_req, params) => params.id,
      async (req, params, _setTargetId, who) => {
        // Validated at the edge, like the other adapters, so the refusal does not depend on the storage adapter.
        const body: unknown = await iamReadJsonBody(() => req.json())
        iamAssertOnlyFields(body, ASSIGN_BODY_FIELDS)
        const scope = iamOptionalStringField(body, 'scope')
        await engine.admin.assignRole(
          iamRequirePathParam(params?.id, 'id'),
          iamAsRoleLiteral<TRole>(iamRequireStringField(body, 'roleId')),
          scope === undefined ? undefined : iamAsScopeLiteral<TScope>(scope),
          who,
        )
        return Response.json({ ok: true })
      },
      true,
    ),
    revokeRole: mutate<{ id: string; roleId: string }>(
      'revokeRole',
      'delete',
      'role-assignment',
      (_req, params) => params.id,
      async (_req, params, _setTargetId, who) => {
        await engine.admin.revokeRole(
          iamRequirePathParam(params?.id, 'id'),
          iamAsRoleLiteral<TRole>(iamRequirePathParam(params?.roleId, 'roleId')),
          undefined,
          who,
        )
        return Response.json({ ok: true })
      },
    ),
    // SECURITY: shipped here, so a scoped revoke runs the CSRF check, `authorize` and audit. One an app wrote beside
    // these handlers, as the pages said to, ran none of them, and a signed-out caller lifted a scoped ban.
    revokeScopedRole: mutate<{ id: string; roleId: string; scope: string }>(
      'revokeScopedRole',
      'delete',
      'role-assignment',
      (_req, params) => params.id,
      async (_req, params, _setTargetId, who) => {
        await engine.admin.revokeRole(
          iamRequirePathParam(params?.id, 'id'),
          iamAsRoleLiteral<TRole>(iamRequirePathParam(params?.roleId, 'roleId')),
          iamAsScopeLiteral<TScope>(iamRequirePathParam(params?.scope, 'scope')),
          who,
        )
        return Response.json({ ok: true })
      },
    ),
  }
}

// SECURITY: the option keys each setup reads, so a key it does not read is refused at setup rather than ignored.
// The records are checked against the options types, so a key the types gain must be added here. See
// `iamAssertKnownOptions`.
const ACCESS_OPTIONS: IamKnownOptions<IamNext.IWithAccessOptions> = {
  getEnvironment: true,
  getResourceAttributes: true,
  getResourceId: true,
  getScope: true,
  getUserId: true,
  onError: true,
  scope: true,
}
const MIDDLEWARE_OPTIONS: IamKnownOptions<IamNext.IMiddlewareOptions> = {
  basePath: true,
  getEnvironment: true,
  getResourceAttributes: true,
  getResourceId: true,
  getScope: true,
  getUserId: true,
  onDenied: true,
  onError: true,
  onUnauthorized: true,
  rules: true,
}
const RULE_OPTIONS: IamKnownOptions<IamNext.IMiddlewareOptions['rules'][number]> = {
  action: true,
  pattern: true,
  resource: true,
  scope: true,
}
const ADMIN_OPTIONS: IamKnownOptions<IamNext.IAdminOptions> = {
  allowStringActor: true,
  authorize: true,
  csrfCheck: true,
  getMutationActor: true,
  includeErrorMessage: true,
  onAdminMutation: true,
  onAuditHookError: true,
  onError: true,
  onUnauthorized: true,
  redactPath: true,
}
const CHECK_OPTIONS: IamKnownOptions<IamNext.ICheckOptions> = {
  attributes: true,
  environment: true,
  resourceId: true,
  scope: true,
}

/** The fields `POST /subjects/:id/roles` reads; a body with any other is refused with 400. */
const ASSIGN_BODY_FIELDS: readonly string[] = ['roleId', 'scope']

/** The admin reads' answer headers: no cache keeps the catalog. */
const NO_STORE: ResponseInit = { headers: { 'Cache-Control': 'no-store' } }
