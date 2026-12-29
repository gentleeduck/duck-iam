import type { IamEngine } from '../../core'
import { hasIamErrorCode, throwIamError } from '../../core/errors'
import { toError } from '../../core/errors/normalize'
import type { AccessControl, IamPrimitives, IamRequest } from '../../core/types'
import { refuseScopeInEnvironment } from '../../shared/environment-scope'
import {
  iamCanRouteId,
  iamNoticeNestedAttributes,
  iamNoticeResourceKeys,
  iamRouteIdFold,
} from '../../shared/guard-check'
import { canOnceSettled, iamErrorHookOr, iamRefusalHookOr, ignoreRejection, isThenable } from '../../shared/hook-answer'
import { resourceOfPath } from '../../shared/request-path'
import { iamPatternMayMatchSlash, resourceIdOf } from '../../shared/resource-id'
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
  iamAssertOnlyFields,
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
import { iamSettledAdminActorOptions } from '../generic/admin-actor'
import { iamAdminClientErrorOf } from '../generic/admin-client-error'
import {
  type IamKnownOptions,
  iamAssertBooleanOption,
  iamAssertKnownOptions,
  refuseAttributesBesideResource,
} from '../generic/known-options'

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
    /**
     * Derives the target resource from the context, in place of the one read from the path. To add the row's
     * attributes, pass `getResourceAttributes` instead, which keeps the path the middleware read.
     */
    getResource?: (c: HonoContext) => IamRequest.IResource<TResource>
    /**
     * The row's own attributes, for a rule reading `resource.attributes.*`: loaded by the type and the id the default
     * `getResource` read from the path. It may be async. Not called for a path the middleware refuses. Not with a
     * `getResource` of the app's own, which answers the attributes itself: the two are refused together at setup.
     * SECURITY: take owner, status and org from the row, never from the body, the query or a header, which the client
     * writes. A loader that throws or rejects refuses the request through `onError`.
     */
    getResourceAttributes?: (
      c: HonoContext,
      ctx: IamResourceAttributesContext<TAction, TResource, TScope>,
    ) => Readonly<IamPrimitives.Attributes> | Promise<Readonly<IamPrimitives.Attributes>>
    /** Derives the action being performed from the context. */
    getAction?: (c: HonoContext) => TAction
    /** Extracts environment context (IP, user-agent, etc.) from the context. */
    getEnvironment?: (c: HonoContext) => IamRequest.IEnvironment
    /**
     * The scope this check runs under. Without one, a scoped grant does not apply and a rule reading `scope` sees none.
     * SECURITY: a scope the request names, in a header, the path, the query or the body, is only a claim, and the
     * middleware never loads the record. Take it from the session, or look the record up inside this scope and
     * compare its own scope with it exactly, or deny in a policy when its own scope differs from `$scope`
     * (`SECURITY.md`, Scope sourcing).
     */
    getScope?: (c: HonoContext) => TScope | undefined
    /** Handles a denied request (defaults to 403 JSON). */
    onDenied?: OnRequestHandler
    /** Handles thrown errors during evaluation (defaults to 500 JSON). */
    onError?: OnErrorHandler
    /**
     * Reads `cf-connecting-ip` as the client IP. Off by default. A request without it gets no IP: its
     * `X-Forwarded-For` is not read in its place. Read only by the default `getEnvironment`, so `true` beside your own
     * `getEnvironment` is refused at setup, as is a value that is not a boolean.
     * SECURITY: trust it only when Cloudflare is the sole ingress; on a directly exposed app any client can set it.
     */
    trustCloudflareHeaders?: boolean
  }

  /**
   * Required admin gate. `true` or an actor (an object that names the caller, such as `{ id }`) lets the request
   * proceed; anything else refuses it with 401, a decision, a `Response` or an `Error` included, and a throw is a 500.
   * Prefer returning the actor over `true`, so the audit event and the write itself record who acted. A bare
   * string is refused unless `allowStringActor` is `true`. See `iamIsNameableActor` and `getMutationActor`.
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
 * `response`, saying `Cache-Control: no-store`.
 * SECURITY: the admin reads answered with no Cache-Control, so a cache in front of the app with a TTL rule that ignores
 * cookies kept the policy catalog and handed it to anyone.
 */
function noStore(response: Response): Response {
  try {
    response.headers.set('Cache-Control', 'no-store')
    return response
  } catch {
    // Headers that cannot change, as a fetched response's: the same answer, with headers of its own.
    const headers = new Headers(response.headers)
    headers.set('Cache-Control', 'no-store')
    return new Response(response.body, { headers, status: response.status, statusText: response.statusText })
  }
}

/** The answers a gate sends, built once from its hooks. See {@link gateAnswers}. */
interface IGateAnswers {
  readonly denied: (c: HonoContext) => Promise<Response>
  readonly error: (err: Error, c: HonoContext) => Promise<Response>
}

/**
 * The gate's `onDenied` and `onError`, each answering the default response when it answers nothing. A throwing
 * `onDenied` goes to `onError`, and a throwing `onError` gets the fixed 500. See {@link iamRefusalHookOr}.
 */
function gateAnswers(onDenied: IamHono.OnRequestHandler, onError: IamHono.OnErrorHandler): IGateAnswers {
  const error = iamErrorHookOr('hono', onError, internalError)
  const denied = iamRefusalHookOr(
    { framework: 'hono', name: 'onDenied' },
    onDenied,
    forbidden,
    error,
    onError === internalError,
  )
  return { denied, error }
}

/**
 * Maps the three failure phases from {@link iamRunAccessCheck} to the `Response` to send, or `undefined` when the
 * check allowed and the caller should go on to `next()`. Shared by {@link iamAccessMiddleware} and {@link iamGuard}.
 * SECURITY: only an allowing check gives `undefined`; a hook that answers nothing gets the default response.
 */
async function respondToAccessResult(
  result: IamAccessCheckResult,
  c: HonoContext,
  answers: IGateAnswers,
): Promise<Response | undefined> {
  if (result.phase === 'unauthorized') return unauthorized(c)
  if (result.phase === 'denied') return answers.denied(c)
  if (result.phase === 'error') return answers.error(result.error, c)
  return undefined
}

/**
 * Extracts the environment from a Hono context; apps behind their own proxy supply `ip` via `getEnvironment`.
 * SECURITY: `ip` is `undefined` unless `trustCloudflareHeaders` is set, since forwarding headers are client-set. With
 * it, `ip` is `cf-connecting-ip` alone: a request that lacks it did not come through Cloudflare, and the client wrote
 * any `X-Forwarded-For` or `X-Real-IP` it carries, so neither is read in its place.
 */
function defaultEnv(c: HonoContext, trustCloudflareHeaders = false): IamRequest.IEnvironment {
  return iamExtractEnvironment(
    {
      ip: trustCloudflareHeaders ? c.req.header('cf-connecting-ip') : undefined,
      headers: { 'user-agent': c.req.header('user-agent') },
      method: c.req.method,
      url: c.req.url,
    },
    { trustProxy: trustCloudflareHeaders },
  )
}

/**
 * Refuses a `trustCloudflareHeaders` that is not a boolean, and `true` beside a `getEnvironment` of the app's own.
 * SECURITY: anything but `true` read as off, so `'true'` from an env file gave no ip and an IP deny never fired. The
 * option is read only by the default `getEnvironment`, so beside the app's own it did nothing, without a word.
 */
function assertCloudflareOption(opts: { trustCloudflareHeaders?: unknown; getEnvironment?: unknown }, fn: string) {
  iamAssertBooleanOption(opts.trustCloudflareHeaders, 'trustCloudflareHeaders', { fn, framework: 'hono' })
  if (opts.trustCloudflareHeaders !== true || opts.getEnvironment === undefined) return
  throwIamError('IAM_SERVER_OPTION_INVALID', {
    detail:
      'trustCloudflareHeaders is read only by the default getEnvironment, so it does nothing beside your own: ' +
      "read c.req.header('cf-connecting-ip') in your getEnvironment, or leave getEnvironment out",
    fn,
    framework: 'hono',
    option: 'trustCloudflareHeaders',
    reason: 'ignored-beside-getEnvironment',
  })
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

/** The symbol-keyed getters of a prototype-less request: none. */
const NO_GETTERS: readonly symbol[] = []

/**
 * The route of entry `i` of what matched, read in place. Each entry of a match result is `[[handler, route], params]`,
 * as `matchedRoutes` in `hono/route` reads it, and each entry of Hono 4's `c.req.matchedRoutes` is the route itself.
 */
function routeAt(matched: readonly unknown[], i: number, nested: boolean): IHonoRoute | undefined {
  const entry: unknown = matched[i]
  const route: unknown = !nested ? entry : Array.isArray(entry) && Array.isArray(entry[0]) ? entry[0][1] : undefined
  return isHonoRoute(route) ? route : undefined
}

/** The entries of the match result whose entry `routeIndex` is the route that is running, as Hono matched them. */
function matchResultOf(req: object, routeIndex: number): readonly unknown[] | undefined {
  const proto: unknown = Object.getPrototypeOf(req)
  const keys = typeof proto === 'object' && proto !== null ? symbolGettersOf(proto) : NO_GETTERS
  for (let i = 0; i < keys.length; i++) {
    const match = readOrUndefined(req, keys[i] as symbol)
    const matched: unknown = Array.isArray(match) ? match[0] : undefined
    if (Array.isArray(matched) && routeAt(matched, routeIndex, true) !== undefined) return matched
  }
  return undefined
}

/** How a route reads the path, worked out once per route. Each list is the segments to read past, or `null`. */
interface IRouteReading {
  /** The segments of its pattern, past a `*` that ends it, which can match no segment at all. */
  readonly reach: readonly string[]
  /** Read as a route of its own: the base path of its app, or none where Hono recorded no base path. */
  readonly own: readonly string[] | null
  /** Read as a mount point: the part of its pattern before `/*`, for a route for every method; else `own`. */
  readonly mount: readonly string[] | null
  /** Whether it may be either, as a `/*` route for every method is, and the two read different segments. */
  readonly undecided: boolean
}

const readings = new WeakMap<IHonoRoute, IRouteReading>()

function segmentsOf(path: string): string[] {
  return path.split('/').filter((part) => part !== '')
}

/**
 * `segments`, or `null` where they cannot be laid over a path.
 * SECURITY: a regular expression, an optional parameter or a wildcard can cover another number of segments than one,
 * so where the segments end is unknown. So is a segment that is itself ambiguous.
 */
function layable(segments: readonly string[]): readonly string[] | null {
  const unreadable = segments.some((part) => /[*?{}]/.test(part) || (part[0] !== ':' && iamPathIsAmbiguous(part)))
  return unreadable ? null : segments
}

function sameSegments(a: readonly string[] | null, b: readonly string[] | null): boolean {
  if (a === null || b === null) return a === b
  return a.length === b.length && a.every((part, i) => part === b[i])
}

/**
 * What a route reads. A route for every method whose pattern ends in `/*` may be a mount point, at the part before it:
 * `app.use('/api/*')`, and the `*` of `app.route('/api', sub)` or `basePath('/api')`, which Hono registers as
 * `/api/*`. Any other route is a route of its own, such as `app.get('/api/admin/:id')` or `app.get('/files/*')`: it
 * sits on the base path of its app, as an Express route sits on the mount point of its router.
 * SECURITY: a route of one method is route-level use, and Express's `app.get('/files/*splat', mw, h)` checks
 * `files/<name>`. Read as a mount point, `app.get('/files/*', mw, h)` took the next segment the caller sent as the
 * type, and a deny on `files` never fired.
 * SECURITY: hono is not a peer dependency, and a Hono 4 that records no base path on its routes hands over the method
 * and the pattern alone. A route of its own there reads the whole path, as 6.0.0 did: refused, every such route was
 * 403 after the upgrade. A mount point needs no base path. A base path that is there but is not text is refused.
 */
function readingOf(route: IHonoRoute): IRouteReading {
  let reading = readings.get(route)
  if (reading === undefined) {
    const parts = segmentsOf(route.path)
    const reach = parts[parts.length - 1] === '*' ? parts.slice(0, -1) : parts
    const basePath = route.basePath
    const own = basePath === undefined ? [] : typeof basePath === 'string' ? layable(segmentsOf(basePath)) : null
    const mounts = route.method === HONO_ALL_METHODS && route.path.endsWith('/*')
    const mount = mounts ? layable(reach) : own
    reading = { mount, own, reach, undecided: mounts && !sameSegments(own, mount) }
    readings.set(route, reading)
  }
  return reading
}

/**
 * Whether a pattern that reaches `reach` lies strictly below a mount point at `mount`: more segments, with its first
 * ones the mount point's, where a `:param` segment matches any `:param` segment.
 * WARN: a literal segment does not match a `:param` segment, either way round, so such a route does not make the
 * running one a mount point. After `app.use('/orgs/:orgId/*', mw, logger)`, `app.get('/orgs/acme/posts')` leaves the
 * logger's route to decide, and `/orgs/acme/posts` is the type `orgs`. Taken as below, `app.get('/:type/:id')` after
 * `app.all('/files/*', mw, h)` would make `/files/report.pdf` the type `report.pdf`, where 6.0.0 read `files`.
 */
function reachesBelow(reach: readonly string[], mount: readonly string[]): boolean {
  if (reach.length <= mount.length) return false
  for (let i = 0; i < mount.length; i++) {
    const part = reach[i] as string
    const under = mount[i] as string
    if (part !== under && (part[0] !== ':' || under[0] !== ':')) return false
  }
  return true
}

/**
 * The segments of the path the running route, entry `routeIndex` of `matched`, reads past, or `null` where the request
 * is refused. A `/*` route for every method is a mount point or a route of its own, and Hono registers both the same
 * way, one route per handler, so the routes that matched after it decide. Nothing is copied.
 * SECURITY: a route below the mount point matched too, as `app.get('/api/admin/:id')` after `app.use('/api/*', mw)`,
 * with or without other middleware on `/api/*`: it is a mount point. Read whole, `/api/admin/1` was the type `api`,
 * with the real type as its id, and a deny on `admin` never fired.
 * WARN: `app.all('/files/*', mw, h)` registers what `app.use('/files/*', mw, logger)` registers, so a route below it,
 * as `app.get('/files/:name')` after it, makes it a mount point too, even where `h` answers and that route never runs:
 * on the requests both match, the path below `/files` is read, where 6.0.0 read `files`. A route of one method, as
 * `app.get('/files/*', mw, h)`, or `getResource` is the way out there.
 * SECURITY: a route for every method on the very same pattern and base path follows it, and none below: it is a route
 * of its own, and that route is its handler's, as in `app.all('/files/*', mw, h)`. Read as a mount point, the file
 * name the caller sent was the type, and a deny on `files` that 6.0.0 enforced never fired.
 * WARN: `app.use('/api/*', mw)` followed only by `app.all('/api/*', proxy)` has that very shape, and Hono keeps nothing
 * that tells the two apart, so it reads as 6.0.0 read it: `/api/admin/1` is the type `api`. Which routes follow is read
 * per request, so with a fallback on `/api/*` that holds on every request no route below `/api` matches. A sub-app or
 * a base path, whose mount point is the base path of its app and so reads no route after it, is the way out there, or
 * `getResource`.
 * SECURITY: a route that matched after it but cannot be read could be either, so the request is refused.
 */
function startOf(
  matched: readonly unknown[],
  routeIndex: number,
  nested: boolean,
  route: IHonoRoute,
): readonly string[] | null {
  const reading = readingOf(route)
  if (!reading.undecided) return reading.own
  let twin = false
  for (let i = routeIndex + 1; i < matched.length; i++) {
    const later = routeAt(matched, i, nested)
    if (later === undefined) return null
    if (reachesBelow(readingOf(later).reach, reading.reach)) return reading.mount
    twin ||=
      later !== route &&
      later.method === HONO_ALL_METHODS &&
      later.path === route.path &&
      later.basePath === route.basePath
  }
  return twin ? reading.own : reading.mount
}

/**
 * Whether `mount` lies over the start of `path`: each literal segment the same, and each `:param` segment over one
 * non-empty segment. Nothing is copied.
 * SECURITY: only the shape is checked here. The segments a parameter covered are checked for ambiguity with the rest
 * of the path, by `resourceOfPath`, since a mount point does not make an ambiguous path safe.
 */
function liesUnder(path: string, mount: readonly string[]): boolean {
  // `at` is the index of the `/` that starts the next segment of `path`.
  let at = 0
  for (let i = 0; i < mount.length; i++) {
    const segment = mount[i] as string
    if (path.charCodeAt(at) !== 47) return false
    const end = path.indexOf('/', at + 1)
    const stop = end === -1 ? path.length : end
    if (stop === at + 1) return false
    if (segment[0] !== ':' && (stop - at - 1 !== segment.length || !path.startsWith(segment, at + 1))) return false
    at = stop
  }
  return true
}

/**
 * {@link iamDefaultResource} of the path below the mount point of the running route, as Express reads `req.path`. It
 * is read from the whole path, past the segments of the mount point, so no check copies the path.
 * SECURITY: `c.req.path` is the whole path. Read whole, `app.use('/api/*', ...)` checked every request as the type
 * `api`, with the real type as its id, so a deny on a type never fired. A context with no `routeIndex` did not come
 * from Hono's router, so nothing mounted it: its whole path is read. A routed one whose mount point cannot be read is
 * refused.
 * INFO: what matched is read in place. A Hono 4 without the match-result getter has only `c.req.matchedRoutes`, which
 * copies the routes on every read.
 */
function routedResource(c: HonoContext): ReturnType<typeof iamDefaultResource> {
  const req = c.req
  const path = req.path
  const routeIndex: unknown = Reflect.get(req, 'routeIndex')
  if (typeof routeIndex !== 'number' || typeof path !== 'string') return iamDefaultResource(path)
  const result = matchResultOf(req, routeIndex)
  const found: unknown = result ?? readOrUndefined(req, 'matchedRoutes')
  const matched: readonly unknown[] | undefined = Array.isArray(found) ? found : undefined
  const nested = result !== undefined
  const route = matched === undefined ? undefined : routeAt(matched, routeIndex, nested)
  const start = matched === undefined || route === undefined ? null : startOf(matched, routeIndex, nested, route)
  if (start === null || !liesUnder(path, start)) return { attributes: {}, id: undefined, type: IAM_UNKNOWN_RESOURCE }
  return resourceOfPath(path, start.length)
}

/**
 * How a Hono route hands over the path that one of its parts matched across segments: the name of a parameter whose
 * own pattern spans segments (`/files/:path{.+}`), the segments before a trailing `*` (`/files/*`, which Hono hands
 * over as no parameter), `null` when no part of the route spans segments, or `false` when the guard cannot read it.
 */
type HonoWildcard = string | readonly string[] | null | false

/** How each route path seen reads, worked out once: a route path is one of the app's own routes. */
const honoWildcards = new Map<string, HonoWildcard>()

/** Past this many route paths a reading is no longer kept, so a stream of odd routes cannot grow the cache. */
const MAX_HONO_WILDCARDS = 1024

function readHonoWildcard(routePath: string): HonoWildcard {
  let spanning: string | null = null
  let spans = 0
  let stars = 0
  const labels = honoLabelsOf(routePath)
  for (let i = 0; i < labels.length; i++) {
    const label = labels[i] as string
    // Only a `?` that ends the route makes its last parameter optional; Hono registers the route with and without it.
    const optional = i === labels.length - 1 && label.endsWith('?')
    // Hono's own reading of a label: the pattern runs from the first `{` to the last `}`, so `{[a-z]{2}.+}` is whole.
    const param = /^:([^{}]+)(?:\{(.+)\})?$/.exec(optional ? label.slice(0, -1) : label)
    if (param !== null) {
      const name = param[1] as string
      // SECURITY: the routers disagree on a `*` or `?` in a name: the default one takes `:path*` as a one-segment
      // parameter named `path*`, and `hono/tiny` matches more than one segment with it.
      if (name.includes('*') || name.includes('?')) return false
      if (param[2] !== undefined && iamPatternMayMatchSlash(param[2])) {
        spans++
        spanning = name
      }
      // An optional parameter covers no segment or one, so a `*` after it cannot be laid over the path.
      labels[i] = optional ? `:${name}?` : `:${name}`
    } else if (label.includes('{') || label.includes('}')) {
      return false
    } else {
      stars += label.split('*').length - 1
    }
  }
  if (spans + stars > 1) return false
  if (spanning !== null) return spanning
  if (stars === 0) return null
  return labels[labels.length - 1] === '*' ? (layable(labels.slice(0, -1)) ?? false) : false
}

/**
 * The labels of a Hono route path, split as Hono's `splitRoutingPath` splits them: a `{...}` group is set aside
 * first, so a `/` inside a pattern does not split it.
 */
function honoLabelsOf(routePath: string): string[] {
  const groups: [string, string][] = []
  const marked = routePath.replace(/\{[^}]+\}/g, (group, index: number) => {
    const mark = `@${index}`
    groups.push([mark, group])
    return mark
  })
  const labels = segmentsOf(marked)
  for (let i = groups.length - 1; i >= 0; i--) {
    const [mark, group] = groups[i] as [string, string]
    for (let j = labels.length - 1; j >= 0; j--) {
      if ((labels[j] as string).includes(mark)) {
        labels[j] = (labels[j] as string).replace(mark, group)
        break
      }
    }
  }
  return labels
}

function honoWildcardOf(routePath: string): HonoWildcard {
  let reading = honoWildcards.get(routePath)
  if (reading === undefined) {
    reading = readHonoWildcard(routePath)
    if (honoWildcards.size < MAX_HONO_WILDCARDS) honoWildcards.set(routePath, reading)
  }
  return reading
}

function unreadableId(issue: string): never {
  return throwIamError('IAM_VALIDATION_FAILED', { kind: 'request', issues: [`resource.id: ${issue}`] })
}

/**
 * The guard's default id, read from the route running it: its `:id`, or else the path the part of it that spans
 * segments matched: `secret.txt` for `/files/secret.txt` under `app.get('/files/*')`, past the base path and every
 * segment before the `*`, or under `app.get('/files/:path{.+}')`, the parameter. `undefined` for a route where nothing
 * spans segments and that names no `:id`, a `*` that matched nothing, and a context that did not come from Hono's
 * router, whose `:id` is read as before.
 * SECURITY: Hono hands a `*` over as no parameter, so read only as `c.req.param('id')` such a route was checked with no
 * id, and a deny on `secret.txt` never fired. A route the guard cannot find, two parts that span segments, a `*` that
 * does not end the route, or one after a segment that covers another number of segments than one, cannot be read, so
 * the request is refused, as is a path that names the file in more than one way.
 * SECURITY: a guard mounted with `app.use('/posts/*')` runs in front of whatever route below it handles the request,
 * as `/posts/:id/comments`, and that route may open any part of the path: read whole, `held/comments` missed a deny on
 * the post `held`. So the request is refused, rather than an id made up from the path. So is any route of the guard's
 * whose pattern spans segments with another route after it. See {@link anotherRouteMayHandle}.
 * SECURITY: a route that names `:id` beside a part that spans segments, as `/files/:id/*`, may open the rest of the
 * path rather than the `id`, so it is refused once that part matched something.
 * @throws `IAM_VALIDATION_FAILED` for such a route or path.
 */
function guardIdOf(c: HonoContext): string | undefined {
  const req = c.req
  const path = req.path
  const id = req.param('id')
  const routeIndex: unknown = Reflect.get(req, 'routeIndex')
  if (typeof routeIndex !== 'number' || typeof path !== 'string') return id === undefined ? undefined : resourceIdOf(id)
  const result = matchResultOf(req, routeIndex)
  const found: unknown = result ?? readOrUndefined(req, 'matchedRoutes')
  const matched: readonly unknown[] | undefined = Array.isArray(found) ? found : undefined
  const nested = result !== undefined
  const route = matched === undefined ? undefined : routeAt(matched, routeIndex, nested)
  if (matched === undefined || route === undefined) {
    unreadableId('the guard cannot find the route it runs on; pass getResourceId')
  }
  const reading = honoWildcardOf(route.path)
  if (reading !== null && anotherRouteMayHandle(matched, routeIndex, nested, route)) {
    unreadableId(
      `the guard on ${JSON.stringify(route.path)} runs in front of another route, as one mounted with app.use does, ` +
        'and that route may open any part of the path; pass getResourceId',
    )
  }
  if (reading === false) {
    unreadableId(
      `the route ${JSON.stringify(route.path)} matches a path the guard cannot read the id from; ` +
        (id === undefined ? 'name the segment :id, or pass getResourceId' : 'pass getResourceId'),
    )
  }
  const rest = spannedOf(req, path, reading)
  if (id === undefined) return rest === undefined ? undefined : resourceIdOf(rest)
  if (rest !== undefined && reading !== 'id') {
    unreadableId(
      `the route ${JSON.stringify(route.path)} names :id beside a part of the path that spans segments, and the ` +
        'guard cannot tell which names the resource; pass getResourceId',
    )
  }
  return resourceIdOf(id)
}

/**
 * What the part of a route that spans segments matched: the parameter `reading` names, or the path past the segments
 * before a trailing `*`. `undefined` where nothing spans segments or it matched nothing.
 * @throws `IAM_VALIDATION_FAILED` for a path that does not lie under the route, or that names the file in more than one
 * way.
 */
function spannedOf(
  req: HonoContext['req'],
  path: string,
  reading: string | readonly string[] | null,
): string | undefined {
  if (reading === null) return undefined
  if (typeof reading === 'string') {
    const value = req.param(reading)
    return value === undefined || value === '' ? undefined : value
  }
  if (!liesUnder(path, reading)) unreadableId('the path does not lie under the route the guard runs on')
  let at = 0
  for (let i = 0; i < reading.length; i++) {
    const end = path.indexOf('/', at + 1)
    at = end === -1 ? path.length : end
  }
  const rest = path.slice(at + 1)
  if (rest === '') return undefined
  if (rest.includes('%') || iamPathIsAmbiguous(rest)) {
    unreadableId('a path still encoded, or with a `.` or `..` segment, is refused')
  }
  return rest
}

/**
 * Whether a route other than the guard's own may handle the request: a route after it in the match result that is not
 * its twin, the very same method, pattern and base path, as `app.get('/files/*', guard, handler)` registers.
 * SECURITY: every route in the match result matched this request, whatever its method or pattern, so a later one that
 * differs may be the handler, and it may open another part of the path than the guard reads, as
 * `app.get('/files/:id/comments')` behind `app.use('/files/*', guard)` does. A later route that cannot be read may be
 * one too.
 */
function anotherRouteMayHandle(
  matched: readonly unknown[],
  routeIndex: number,
  nested: boolean,
  route: IHonoRoute,
): boolean {
  for (let i = routeIndex + 1; i < matched.length; i++) {
    const later = routeAt(matched, i, nested)
    if (later === undefined) return true
    if (later.method !== route.method || later.path !== route.path || later.basePath !== route.basePath) return true
  }
  return false
}

/**
 * The middleware's check with `getResourceAttributes`: the resource {@link routedResource} read, with the attributes
 * `load` answers for it. A type the engine refuses is not loaded.
 */
async function canWithLoadedRow<
  TAction extends string,
  TResource extends string,
  TRole extends string,
  TScope extends string,
>(
  engine: IamEngine<TAction, TResource, TRole, TScope, AccessControl.Mode>,
  userId: string,
  c: HonoContext,
  extractors: {
    readonly getAction: (c: HonoContext) => TAction
    readonly getEnvironment: (c: HonoContext) => IamRequest.IEnvironment
    readonly getScope: ((c: HonoContext) => TScope | undefined) | undefined
    readonly load: NonNullable<IamHono.IOptions<TScope, TAction, TResource>['getResourceAttributes']>
  },
): Promise<boolean> {
  const routed = iamResourceAtCallerType<TResource>(routedResource(c))
  const action = await extractors.getAction(c)
  const environment = await extractors.getEnvironment(c)
  const scope = await extractors.getScope?.(c)
  refuseScopeInEnvironment(environment)
  if (routed.type === IAM_UNKNOWN_RESOURCE) return engine.can(userId, action, routed, environment, scope)
  const attributes = await extractors.load(c, { action, resource: routed.type, resourceId: routed.id, scope })
  iamNoticeNestedAttributes(attributes, 'hono', 'iamAccessMiddleware')
  return engine.can(userId, action, { attributes, id: routed.id, type: routed.type }, environment, scope)
}

/**
 * Builds Hono middleware that runs `engine.can(...)` on every request: 401 without a user, 403 on deny.
 * The default `getResource` reads the path below the middleware's mount point: under `app.use('/api/*', ...)`,
 * `app.route('/api', ...)` or `basePath('/api')`, `/api/posts/42` is the type `posts` with the id `42`. On a route of
 * its own, such as `app.get('/api/posts/:id', mw, handler)` or `app.get('/files/*', mw, handler)`, it reads the path
 * below the base path of the app, as an Express route does, and so does `app.all('/files/*', mw, handler)` on a request
 * no later route below `/files` matches.
 *
 * WARN: Hono registers `app.use('/api/*', mw)` followed by `app.all('/api/*', proxy)` as it registers
 * `app.all('/api/*', mw, proxy)`. On a request no route below `/api` matches, `/api/posts/42` is then the type `api`,
 * and a deny on `posts` does not apply. In front of a proxy, mount it with
 * `app.route('/api', new Hono().use('*', mw))` or `app.basePath('/api').use('*', mw)`, which read below `/api`
 * whatever follows on a Hono that records the base path of each route. The Hono integration page lists each shape
 * Hono registers alike, under "Shapes Hono registers alike".
 *
 * SECURITY: a rule reading `resource.attributes.*` sees only what `getResourceAttributes` loads, or what a
 * `getResource` of the app's own puts there. Without either a condition that needs a value is false, and a negated
 * one is true.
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
  iamAssertKnownOptions(opts, ACCESS_OPTIONS, { fn: 'iamAccessMiddleware', framework: 'hono' })
  assertCloudflareOption(opts, 'iamAccessMiddleware')
  const {
    // Read only from upstream-set `c.get('userId')`; never trust client headers.
    getUserId = (c) => (c.get('userId') as string | undefined) ?? null,
    getResource = (c) => iamResourceAtCallerType<TResource>(routedResource(c)),
    getAction = (c) => iamAsActionLiteral<TAction>(iamActionForMethod(c.req.method)),
    trustCloudflareHeaders = false,
    getEnvironment = (c: HonoContext) => defaultEnv(c, trustCloudflareHeaders),
    getResourceAttributes,
    getScope,
    onDenied = forbidden,
    onError = internalError,
  } = opts
  // A resource of the app's own is checked for keys the engine does not read; the middleware's own holds none.
  const ownResource = opts.getResource !== undefined
  if (getResourceAttributes !== undefined && ownResource) refuseAttributesBesideResource('hono')
  const loading =
    getResourceAttributes === undefined
      ? undefined
      : { getAction, getEnvironment, getScope, load: getResourceAttributes }
  const answers = gateAnswers(onDenied, onError)

  return async (c, next) => {
    // INFO: `getUserId` runs inside the shared check, like every other extractor, so a throwing `getUserId`
    // reaches `onError`.
    const result = await iamRunAccessCheck(c, getUserId, (userId) => {
      if (loading !== undefined) return canWithLoadedRow(engine, userId, c, loading)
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
          return canOnceSettled(engine, userId, action, resource, environment, scope, ownResource)
        }
        refuseScopeInEnvironment(environment)
        if (ownResource) iamNoticeResourceKeys(resource, 'hono', 'iamAccessMiddleware')
        return engine.can(userId, action, resource, environment, scope)
      } catch (err) {
        ignoreRejection(action)
        ignoreRejection(resource)
        ignoreRejection(environment)
        ignoreRejection(scope)
        throw err
      }
    })
    const response = await respondToAccessResult(result, c, answers)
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
  iamAssertKnownOptions(opts, ADMIN_OPTIONS, { fn: 'iamBindAdminRouter', framework: 'hono' })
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
  const effectiveCsrfCheck = iamResolveCsrfCheck(csrfCheck, { fn: 'iamBindAdminRouter', framework: 'hono' })
  iamAssertBooleanOption(includeErrorMessage, 'includeErrorMessage', { fn: 'iamBindAdminRouter', framework: 'hono' })
  const authzOptions = { allowStringActor: allowStringActor === true, getMutationActor }
  // SECURITY: see iamHookOr. A hook that answers nothing gets the default response, a throwing `onUnauthorized` goes to
  // `onError`, and a throwing `onError` gets the fixed 500.
  const onError = iamErrorHookOr('hono', opts.onError ?? internalError, internalError)
  const onUnauthorized = iamRefusalHookOr(
    { framework: 'hono', name: 'onUnauthorized' },
    opts.onUnauthorized ?? unauthorized,
    unauthorized,
    onError,
    opts.onError === undefined,
  )

  /**
   * CSRF + authorize phase shared by {@link gate} and {@link mutate}.
   * NOTE: tagged with `ok`, not distinguished by `instanceof Response`: a caller's context (like this file's own
   * test suite) may hand back a duck-typed stand-in for `Response` that fails that check.
   */
  const authorizeOrRespond = async (
    c: HonoAdminContext,
  ): Promise<{ ok: true; actor: IamAdminActor | undefined } | { ok: false; response: Response }> => {
    const authz = await iamRunAdminAuthz(c, effectiveCsrfCheck, authorize, authzOptions)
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
        // Any other code the registry files under a 4xx, such as a role the store does not hold, is the caller's too.
        const refused = iamAdminClientErrorOf(err)
        if (refused) return c.json({ code: refused.code, error: refused.error }, refused.status)
        return onError(toError(err), c)
      }
    }

  router.get(
    '/policies',
    gate(async (c) => noStore(c.json(await engine.admin.listPolicies()))),
  )
  router.get(
    '/roles',
    gate(async (c) => noStore(c.json(await engine.admin.listRoles()))),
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
        iamAssertOnlyFields(raw, ASSIGN_BODY_FIELDS)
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
  // SECURITY: shipped here, so a scoped revoke runs the router's CSRF check, `authorize` and audit. One an app added
  // beside the router, as the pages said to, ran none of them, and a signed-out caller lifted a scoped ban.
  router.delete(
    '/subjects/:id/roles/:roleId/scopes/:scope',
    mutate(
      'delete',
      'role-assignment',
      (c) => c.req.param('id'),
      async (c, _setTargetId, who) => {
        await engine.admin.revokeRole(
          iamRequirePathParam(c.req.param('id'), 'id'),
          iamAsRoleLiteral<TRole>(iamRequirePathParam(c.req.param('roleId'), 'roleId')),
          iamAsScopeLiteral<TScope>(iamRequirePathParam(c.req.param('scope'), 'scope')),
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
 * SECURITY: a rule reading `resource.attributes.*` sees only what `getResourceAttributes` returns. Without it a
 * condition that needs a value is false, and a negated one (`neq`, `nin`, `not_contains`, `not_exists`) is true.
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
     * `scope` is absent; without either, a scoped grant does not apply and a rule reading `scope` sees none.
     * SECURITY: a scope the request names is only a claim, and the guard never loads the record. Look the record up
     * inside this scope and compare its own scope with it exactly, or deny in a policy when its own scope differs from
     * `$scope` (`SECURITY.md`, Scope sourcing).
     */
    getScope?: (c: HonoContext) => TScope | undefined
    /**
     * The instance this check is about. The default reads the `:id` path param, which names the wrong row on a route
     * whose own id sits under another name (`/orgs/:id/posts/:postId`). On a route with no `:id` it reads the part of
     * the path that spans segments (`/files/*`). A route that names `:id` beside such a part, once that part matched
     * something, is refused.
     * SECURITY: a guard mounted with `app.use('/files/*')` or `app.use(guard)` runs in front of the route below it,
     * which may open any part of the path, so the default refuses it: such a guard needs this option, naming the file
     * the handler sends, as in front of `serveStatic`.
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
  iamAssertKnownOptions(opts, GUARD_OPTIONS, { fn: 'iamGuard', framework: 'hono' })
  assertCloudflareOption(opts, 'iamGuard')
  const {
    // Read only from upstream-set `c.get('userId')`; never trust client headers.
    getUserId = (c) => (c.get('userId') as string | undefined) ?? null,
    trustCloudflareHeaders = false,
    getEnvironment = (c: HonoContext) => defaultEnv(c, trustCloudflareHeaders),
    onDenied = forbidden,
    onError = internalError,
    getResourceAttributes,
    // SECURITY: Hono gives a `*` no parameter, so a route that matches a whole path names the file nowhere but in the
    // path, and a guard mounted with `app.use` cannot tell which part of it the route below opens. See `guardIdOf`.
    getResourceId,
    getScope,
    scope: staticScope,
  } = opts
  const answers = gateAnswers(onDenied, onError)

  return async (c, next) => {
    const result = await iamRunAccessCheck(c, getUserId, async (userId) => {
      // SECURITY: each extractor's answer is awaited when it is a promise, as in `iamAccessMiddleware`, and at once, so a
      // rejection reaches `onError` and none is left unhandled.
      // NOTE: one local per answer, awaited in place: each local is a slot of the frame this async callback keeps.
      // SECURITY: the default id is read, and refused where it must be, before any extractor of the app's own runs.
      // See `iamRouteIdFold`.
      const routeId = getResourceId === undefined ? guardIdOf(c) : undefined
      const fold = getResourceId === undefined ? iamRouteIdFold(routeId) : 'none'
      let scope = staticScope ?? getScope?.(c)
      if (isThenable(scope)) scope = await scope
      let resourceId = getResourceId === undefined ? routeId : getResourceId(c)
      if (isThenable(resourceId)) resourceId = await resourceId
      const attributes = getResourceAttributes
        ? await getResourceAttributes(c, { action, resource: resourceType, resourceId, scope })
        : {}
      iamNoticeNestedAttributes(attributes, 'hono', 'iamGuard')
      let environment = getEnvironment(c)
      if (isThenable(environment)) environment = await environment
      refuseScopeInEnvironment(environment)
      const resource = { type: resourceType, id: resourceId, attributes }
      // SECURITY: an id the default read from the route is checked in lower case too. See `iamCanRouteId`.
      if (fold === 'none') return engine.can(userId, action, resource, environment, scope)
      const attributesOf = getResourceAttributes
        ? (id: string) => getResourceAttributes(c, { action, resource: resourceType, resourceId: id, scope })
        : undefined
      return iamCanRouteId(engine, userId, action, resource, environment, scope, attributesOf, fold)
    })
    const response = await respondToAccessResult(result, c, answers)
    if (response !== undefined) return response
    // NOTE: outside the check, so a route's own error reaches the app's `app.onError`, not this `onError`.
    await next()
  }
}

// SECURITY: the option keys each setup reads, so a key it does not read is refused at setup rather than ignored.
// The records are checked against the options types, so a key the types gain must be added here. See
// `iamAssertKnownOptions`.
const ACCESS_OPTIONS: IamKnownOptions<IamHono.IOptions> = {
  getAction: true,
  getEnvironment: true,
  getResource: true,
  getResourceAttributes: true,
  getScope: true,
  getUserId: true,
  onDenied: true,
  onError: true,
  trustCloudflareHeaders: true,
}
const GUARD_OPTIONS: IamKnownOptions<NonNullable<Parameters<typeof iamGuard>[3]>> = {
  getEnvironment: true,
  getResourceAttributes: true,
  getResourceId: true,
  getScope: true,
  getUserId: true,
  onDenied: true,
  onError: true,
  scope: true,
  trustCloudflareHeaders: true,
}
const ADMIN_OPTIONS: IamKnownOptions<IamHono.IAdminOptions> = {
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

/** The fields `POST /subjects/:id/roles` reads; a body with any other is refused with 400. */
const ASSIGN_BODY_FIELDS: readonly string[] = ['roleId', 'scope']
