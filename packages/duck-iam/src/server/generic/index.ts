import type { IamEngine } from '../../core'
import { fail, type IamError, throwIamError } from '../../core/errors'
import { toError, toErrorMessage } from '../../core/errors/normalize'
import type { AccessControl, IamClient, IamPrimitives, IamRequest } from '../../core/types'
import { refuseScopeInEnvironment } from '../../shared/environment-scope'
import { isThenable } from '../../shared/hook-answer'
import { iamNormalizeIp } from '../../shared/ip'
import { normalizePathname, pathIsAmbiguous, resourceOfPath } from '../../shared/request-path'
import { IAM_RESERVED_REFUSAL } from '../../shared/reserved'
import { resourceIdOf } from '../../shared/resource-id'
import { type IamKnownOptions, iamAssertBooleanOption, iamAssertKnownOptions } from './known-options'

export { iamNormalizeIp } from '../../shared/ip'

/**
 * Audit types for the admin routers: `onAdminMutation` fires once per mutation (never on GET), on success or failure.
 * NOTE: the hook runs inline and is not awaited: its synchronous work delays the response, its errors never alter it.
 */
export namespace IamAdminAudit {
  /** Categorical action describing what changed. */
  export type Action = 'create' | 'update' | 'delete' | 'replace'
  /** Categorical target describing what kind of object was changed. */
  export type Target = 'policy' | 'role' | 'role-assignment'

  /** A single admin mutation event. */
  export interface IEvent {
    /** Whatever the adapter's `authorize` callback returned (often a user/JWT claims object). */
    actor?: unknown
    /** Semantic verb. */
    action: Action
    /** Semantic noun. */
    target: Target
    /**
     * Optional identifier of the target object: the policy or role id, or on a subject route the subject id.
     * SECURITY: {@link IOptions.redactPath} does not reach it, so a subject route's event names the subject here
     * unredacted; drop it in the hook when the sink must not see subject ids.
     */
    targetId?: string
    /** Event timestamp from `Date.now()`. */
    ts: number
    /** HTTP method that triggered the mutation. */
    method: string
    /**
     * Request path with route params expanded.
     * SECURITY: it may carry tenant or subject ids; strip them with {@link IOptions.redactPath}.
     */
    path: string
    /** Whether the handler completed without throwing or returning an HTTP refusal (>= 400). */
    success: boolean
    /**
     * Set when `success === false`: `HTTP <status>` for a returned refusal, else the thrown class name, or
     * `err.message` with {@link IOptions.includeErrorMessage}.
     */
    error?: string
  }

  /** Audit-hook signature. Sync or async; never awaited by the adapter. */
  export type Hook = (event: IEvent) => void | Promise<void>

  /** Audit-hook hardening options, composed into every adapter's admin-router options. All optional. */
  export interface IOptions {
    /**
     * Rewrites {@link IEvent.path} before the hook sees it; use it when the audit sink is outside your trust boundary.
     * If it throws, the hook is skipped and the error is reported like a hook error.
     *
     * @example
     * ```ts
     * // Replace the subject id in `/subjects/:id/roles/...` with `:id`.
     * redactPath: (p) => p.replace(/(\/subjects\/)[^/]+/, '$1:id')
     * ```
     */
    redactPath?: (path: string) => string
    /**
     * Receives errors the hook throws, sync or async; defaults to `console.error`.
     * Its own throws and rejections are logged to `console.error` and never propagate.
     */
    onAuditHookError?: (err: unknown, event: IEvent) => void
    /**
     * Puts `err.message` in {@link IEvent.error} instead of the class name. Only `true` turns it on, and a value that is
     * not a boolean, such as `'false'` from an env var, is refused when the router is built.
     * SECURITY: DB-driver messages can carry credentials or SQL; enable only if you control the throw sites and sink.
     */
    includeErrorMessage?: boolean
    /**
     * CSRF guard for admin routes. Defaults to {@link iamDefaultCsrfCheck}, which refuses a browser request from
     * another origin, a sibling subdomain included, a write whose body is not `application/json`, and a DELETE that
     * carries neither `Sec-Fetch-Site` nor `Origin` and does not say `Content-Type: application/json`. `false` disables
     * it (bearer-token or mTLS APIs), and a function replaces it. Only an answer of `true` lets the request through.
     *
     * @example
     * ```ts
     * // Default: the admin UI is served from the API's own origin
     * iamAdminRouter(engine, { authorize })
     *
     * // Disable (bearer-token API, no browser involved)
     * iamAdminRouter(engine, { authorize, csrfCheck: false })
     *
     * // The admin UI on admin.example.com, the API on api.example.com: allow that one origin as well
     * const ADMIN_ORIGINS = new Set(['https://admin.example.com'])
     * iamAdminRouter(engine, {
     *   authorize,
     *   csrfCheck: (req) => iamDefaultCsrfCheck(req) || ADMIN_ORIGINS.has(iamRequestHeader(req, 'origin') ?? ''),
     * })
     * ```
     */
    csrfCheck?: ((req: unknown) => boolean | Promise<boolean>) | false
  }
}

/** Per-process latch so the CSRF default notice fires at most once. */
let _CSRF_DEFAULT_NOTICED = false

/**
 * Logs, once per process, that the default CSRF check is on. Called by every admin router at construction; silent
 * when the operator passed any `csrfCheck`, including `false`.
 */
export function iamNoticeCsrfDefaultIfNeeded(csrfCheckPassed: boolean): void {
  if (csrfCheckPassed || _CSRF_DEFAULT_NOTICED) return
  _CSRF_DEFAULT_NOTICED = true
  console.info(
    '[@gentleduck/iam:generic] admin router: default CSRF check enabled - ' +
      'refusing browser requests from another origin, a sibling subdomain included, ' +
      'a POST, PUT or PATCH whose body is not application/json, and a DELETE with neither ' +
      'Sec-Fetch-Site nor Origin that does not send Content-Type: application/json. ' +
      'Pass `csrfCheck: false` for bearer-token/mTLS APIs, or supply a custom ' +
      'predicate. See SECURITY.md "Admin router CSRF" section. (stricter in 6.0.0)',
  )
}

/**
 * Resolves an options `csrfCheck` to the effective checker (or `null` to disable), firing the once-per-process
 * default notice. Every admin router calls this once at construction, so the four adapters share one rule: a function
 * is the check, `false` turns it off, and `undefined` or `true` is the default check.
 * SECURITY: `''`, `0` or `NaN` turned the check off with no notice, since the routers ran it only when it was truthy,
 * and `true` refused every request, since it was called as a function. Only `false` turns it off now, and any other
 * value that is neither a boolean nor a function throws, so the app does not start with it.
 * @param where - The router building it, named in the error.
 * @throws `IAM_SERVER_OPTION_INVALID` (`option: 'csrfCheck'`, `reason: 'not-a-function'`) for any other value.
 */
export function iamResolveCsrfCheck(
  csrfCheck: ((req: unknown) => boolean | Promise<boolean>) | boolean | undefined,
  where: { framework: 'next' | 'express' | 'hono' | 'nest' | 'generic'; fn: string } = {
    fn: 'iamResolveCsrfCheck',
    framework: 'generic',
  },
): ((req: unknown) => boolean | Promise<boolean>) | null {
  const given: unknown = csrfCheck
  if (given !== undefined && typeof given !== 'boolean' && typeof given !== 'function') {
    const shown = given === null ? 'null' : typeof given === 'string' ? JSON.stringify(given) : `a ${typeof given}`
    throwIamError('IAM_SERVER_OPTION_INVALID', {
      ...where,
      detail: `csrfCheck ${shown}: pass a function, false to turn the check off, or leave it out for the default`,
      option: 'csrfCheck',
      reason: 'not-a-function',
    })
  }
  iamNoticeCsrfDefaultIfNeeded(csrfCheck !== undefined)
  if (csrfCheck === false) return null
  return typeof csrfCheck === 'function' ? csrfCheck : iamDefaultCsrfCheck
}

/** The header the default CSRF predicate reads, lowercased for comparison. */
const SEC_FETCH_SITE = 'sec-fetch-site'

/** Narrows to something with a callable `get`, i.e. a fetch-API `Headers`. */
function hasHeaderGetter(value: unknown): value is { get: (name: string) => string | null } {
  return typeof value === 'object' && value !== null && typeof Reflect.get(value, 'get') === 'function'
}

/** Narrows to a hono-style context whose `req.header(name)` reads a header. */
function hasHeaderAccessor(value: unknown): value is { req: { header: (name: string) => string | undefined } } {
  if (typeof value !== 'object' || value === null) return false
  const inner: unknown = Reflect.get(value, 'req')
  if (typeof inner !== 'object' || inner === null) return false
  return typeof Reflect.get(inner, 'header') === 'function'
}

/** First usable string in a header value that may have arrived repeated. */
function headerString(value: unknown): string | undefined {
  if (typeof value === 'string') return value
  if (!Array.isArray(value)) return undefined
  for (const entry of value) if (typeof entry === 'string') return entry
  return undefined
}

/**
 * Reads a header, by its lowercase name, from any of the three header shapes adapters pass.
 * SECURITY: case-insensitive, since a missed header reads as "not a browser" and is allowed.
 */
function readHeader(req: unknown, name: string): string | undefined {
  if (typeof req !== 'object' || req === null) return undefined
  const headers: unknown = Reflect.get(req, 'headers')
  // Fetch-API `Headers` is already case-insensitive; ask it directly.
  if (hasHeaderGetter(headers)) {
    const found = headers.get(name)
    if (found !== null && found !== '') return found
  } else if (typeof headers === 'object' && headers !== null) {
    // Express/Nest-style Record. Own keys only, compared case-insensitively:
    // an inherited `constructor` is not a header.
    for (const [key, value] of Object.entries(headers)) {
      if (key.toLowerCase() !== name) continue
      const found = headerString(value)
      if (found !== undefined && found !== '') return found
    }
  }
  // Hono-style `c.req.header(name)`.
  if (hasHeaderAccessor(req)) {
    const found = req.req.header(name)
    if (found !== undefined && found !== '') return found
  }
  return undefined
}

/**
 * Reads a header from an Express, Nest or node request, a fetch `Request`, or a Hono context, in any letter case, as
 * {@link iamDefaultCsrfCheck} reads it. For a `csrfCheck` of your own, which is handed any of the three.
 *
 * @param req - The request, or a Hono context.
 * @param name - The header's name.
 * @returns The first non-empty value, or `undefined`.
 */
export function iamRequestHeader(req: unknown, name: string): string | undefined {
  return readHeader(req, name.toLowerCase())
}

/** A string field of the request, or of a hono context's `c.req`. */
function readRequestField(req: unknown, field: 'method' | 'url'): string | undefined {
  if (typeof req !== 'object' || req === null) return undefined
  const own: unknown = Reflect.get(req, field)
  if (typeof own === 'string') return own
  const inner: unknown = Reflect.get(req, 'req')
  if (typeof inner !== 'object' || inner === null) return undefined
  const value: unknown = Reflect.get(inner, field)
  return typeof value === 'string' ? value : undefined
}

/**
 * Whether `origin` is the host the request was sent to: its `Host` header, the first host a proxy forwarded in
 * `X-Forwarded-Host`, or the host of an absolute request URL. A host is read under the origin's scheme, so a default
 * port written out (`:443`) and letter case do not count.
 * SECURITY: a browser cannot send `X-Forwarded-Host` to another site without a CORS preflight, so only a proxy sets it.
 */
function originIsHost(req: unknown, origin: string): boolean {
  const url = parsedUrl(origin)
  if (url === undefined) return false // `null`, as a sandboxed frame or a redirect sends, or no URL at all
  const requestUrl = readRequestField(req, 'url')
  const hosts = [readHeader(req, 'host'), readHeader(req, 'x-forwarded-host')?.split(',', 1)[0]?.trim()]
  if (hosts[0] === undefined && requestUrl !== undefined) hosts[0] = parsedUrl(requestUrl)?.host
  return hosts.some((host) => host !== undefined && parsedUrl(`${url.protocol}//${host}`)?.host === url.host)
}

/**
 * `new URL(text)`, or `undefined` for text that is no URL.
 * NOTE: not `URL.canParse`, which Node has only from 18.17 and the package supports 18.0. There it threw a TypeError,
 * and the CSRF check refused every browser request that sent no `Sec-Fetch-Site`, the app's own included.
 */
function parsedUrl(text: string): URL | undefined {
  try {
    return new URL(text)
  } catch {
    return undefined
  }
}

/** The methods whose body a request carries in; an HTML form can send a POST to any site. */
const METHODS_WITH_A_BODY = new Set(['POST', 'PUT', 'PATCH'])

/** The methods that change nothing, which a page may send anywhere. */
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS'])

/**
 * `application/json`, with any parameters.
 * NOTE: not a `+json` type such as `application/merge-patch+json`: Express's and Nest's default body parser reads
 * `application/json` alone, so such a write was taken on Hono and Next and refused 400 on Express and Nest.
 */
function isJsonContentType(type: string | undefined): boolean {
  return type?.split(';', 1)[0]?.trim().toLowerCase() === 'application/json'
}

/**
 * Default admin CSRF check. It refuses a browser request from any other origin, a sibling subdomain included, a
 * POST, PUT or PATCH whose body is not `application/json`, and a DELETE or any other method that is not GET, HEAD or
 * OPTIONS that carries neither `Sec-Fetch-Site` nor `Origin` and does not say `Content-Type: application/json`.
 * SECURITY: page script cannot forge `Sec-Fetch-Site` or `Origin`. Without `Sec-Fetch-Site` the `Origin` must be the
 * host. An HTML form or `navigator.sendBeacon` sends a body to another site with no CORS preflight, but never as JSON,
 * and a request whose method cannot be read is taken for a POST.
 * SECURITY: a request with neither header was taken for a caller that is no browser. But a method override, such as
 * Hono's `methodOverride` in query mode, replays a no-cors HEAD from a page as DELETE: a HEAD carries no `Origin`, and a
 * browser sends no `Sec-Fetch-Site` over plain HTTP or before 2023. No page can send `application/json` without a
 * preflight, so a client that is no browser says it, as the package's own HTTP adapter does.
 *
 * @param req - The framework request, in any header shape {@link readHeader} reads.
 * @returns `true` when the request may proceed.
 */
export function iamDefaultCsrfCheck(req: unknown): boolean {
  const site = readHeader(req, SEC_FETCH_SITE)
  let fromBrowser = site !== undefined
  if (site !== undefined) {
    if (site !== 'same-origin' && site !== 'none') return false
  } else {
    const origin = readHeader(req, 'origin')
    if (origin !== undefined && !originIsHost(req, origin)) return false
    fromBrowser = origin !== undefined
  }
  const method = readRequestField(req, 'method')?.toUpperCase() ?? 'POST'
  if (SAFE_METHODS.has(method)) return true
  if (!METHODS_WITH_A_BODY.has(method) && fromBrowser) return true
  return isJsonContentType(readHeader(req, 'content-type'))
}

/**
 * The `id` of a policy or role body, for an audit event's `targetId`; `undefined` unless it is a non-empty string.
 * NOTE: reads the raw parsed body, before validation, so a body without a usable id records no target.
 */
export function iamAuditIdOf(body: unknown): string | undefined {
  if (body === null || typeof body !== 'object') return undefined
  const id: unknown = Reflect.get(body, 'id')
  return typeof id === 'string' && id.length > 0 ? id : undefined
}

/**
 * Status of a returned HTTP refusal (>= 400), so a refused write is not audited as a success.
 * Duck-typed on `status` because `Response` classes differ across realms.
 */
function refusalStatus(value: unknown): number | undefined {
  if (value === null || typeof value !== 'object') return undefined
  const status: unknown = Reflect.get(value, 'status')
  if (typeof status !== 'number' || !Number.isFinite(status) || status < 400) return undefined
  return status
}

/**
 * Runs an admin mutation and fires its audit event in `finally`, re-throwing any error for the adapter to answer.
 * SECURITY: a handler that returns an HTTP refusal is audited as a failure, never as a change that happened.
 *
 * @template T - Handler return type.
 * @param ctx - Audit payload and hooks shared across framework adapters.
 * @param handler - The mutation itself, e.g. `engine.admin.savePolicy`.
 */
export async function iamWithAdminAudit<T>(
  ctx: {
    actor: unknown
    action: IamAdminAudit.Action
    target: IamAdminAudit.Target
    targetId?: string
    method: string
    path: string
    onAdminMutation?: IamAdminAudit.Hook
    redactPath?: (path: string) => string
    onAuditHookError?: (err: unknown, event: IamAdminAudit.IEvent) => void
    includeErrorMessage?: boolean
  },
  handler: () => Promise<T>,
): Promise<T> {
  let success = false
  let errorMessage: string | undefined
  try {
    const out = await handler()
    // Returning normally is not the same as succeeding - see `refusalStatus`.
    const refused = refusalStatus(out)
    success = refused === undefined
    if (refused !== undefined) errorMessage = `HTTP ${refused}`
    return out
  } catch (err) {
    errorMessage = iamErrorToAuditString(err, ctx.includeErrorMessage)
    throw err
  } finally {
    iamFireAdminMutation(
      ctx.onAdminMutation,
      {
        actor: ctx.actor,
        action: ctx.action,
        target: ctx.target,
        targetId: ctx.targetId,
        ts: Date.now(),
        method: ctx.method,
        path: ctx.path,
        success,
        error: errorMessage,
      },
      { redactPath: ctx.redactPath, onAuditHookError: ctx.onAuditHookError },
    )
  }
}

/**
 * A value that names who made an admin mutation: a non-empty string (subject id) or an identifying object.
 * NOTE: some values satisfy this type but name no one, as a decision, a fetch `Response`, an `Error`, a `Map`, `{}`
 * and the text `'false'` do, so {@link iamRunAdminAuthz} admits only an answer that says who acts: see
 * {@link iamIsNameableActor}. A string is admitted only with `allowStringActor: true`.
 */
export type IamAdminActor = string | object

/**
 * What admin `authorize` may return: an {@link IamAdminActor}, `true` (allowed, no actor), or `false` to refuse.
 * Anything else refuses too, as every object {@link iamIsNameableActor} refuses does: in development mode
 * `engine.check()` answers a decision even when it denies.
 * NOTE: not `unknown`: a number names no one, and it used to authorize because it is truthy.
 */
export type IamAdminAuthzAnswer = IamAdminActor | boolean | null | undefined

/** The CSRF check refused the request, or threw. */
export interface IamIAdminAuthzForbidden {
  phase: 'forbidden'
}

/** The caller is not an admin: `authorize` returned something other than `true` or an actor, `false` included. */
export interface IamIAdminAuthzUnauthorized {
  phase: 'unauthorized'
}

/** `authorize` threw. Kept apart from `unauthorized` so a broken callback reports as a server fault, not a denial. */
export interface IamIAdminAuthzError {
  phase: 'error'
  error: Error
}

/**
 * The caller may proceed. `actor` is what `authorize` returned, or `undefined` when that names no one (e.g. `true`).
 */
export interface IamIAdminAuthzOk {
  phase: 'ok'
  actor: IamAdminActor | undefined
}

/** Every outcome of the shared admin gate. Exhaustive: adapters switch on `phase`. */
export type IamIAdminAuthzResult =
  | IamIAdminAuthzForbidden
  | IamIAdminAuthzUnauthorized
  | IamIAdminAuthzError
  | IamIAdminAuthzOk

/** What {@link iamRunAdminAuthz} needs beyond `authorize` to tell an actor from an answer that names no one. */
export interface IamIAdminAuthzOptions {
  /**
   * `getMutationActor`, from the router's options. When it is set, it decides for every object `authorize` answers:
   * the object is an actor only when this names someone in it. One it names no one in, such as a `pg` result with no
   * rows, is refused.
   */
  readonly getMutationActor?: ((actor: IamAdminActor) => string | undefined) | undefined
  /**
   * `allowStringActor`, from the router's options. Only `true` lets a bare string answer in, as the caller's subject
   * id. Off, a string is refused whatever it says, since nothing in it shows it names someone rather than a claim or a
   * role.
   */
  readonly allowStringActor?: boolean | undefined
}

/**
 * Runs the CSRF and authorize phases shared by every admin route; each adapter maps the result to its own response.
 *
 * @param options - How to tell an actor from an answer that names no one; see {@link IamIAdminAuthzOptions}. Without
 *   it, a string and an object of a class are refused.
 */
export async function iamRunAdminAuthz<TReq>(
  req: TReq,
  csrfCheck: ((req: TReq) => boolean | Promise<boolean>) | null,
  // NOTE: not `unknown | Promise<unknown>`, which collapses to `unknown` and types nothing.
  authorize: (req: TReq) => IamAdminAuthzAnswer | Promise<IamAdminAuthzAnswer>,
  options?: IamIAdminAuthzOptions,
): Promise<IamIAdminAuthzResult> {
  // SECURITY: only `null` (or `undefined`, from plain JavaScript) skips the check. Anything else that is no function,
  // such as `''` or `0` from a caller that skipped `iamResolveCsrfCheck`, refuses rather than turning it off.
  if (csrfCheck !== null && csrfCheck !== undefined) {
    if (typeof csrfCheck !== 'function') return { phase: 'forbidden' }
    // SECURITY: a predicate that throws (sync or async) has not said yes, so it refuses. Awaited, not just
    // called: an unawaited Promise is truthy, which would pass CSRF regardless of what it resolves to.
    let passed: unknown
    try {
      passed = await csrfCheck(req)
    } catch {
      return { phase: 'forbidden' }
    }
    // SECURITY: only `true` passes. Any truthy answer did, so `'yes'`, `{ valid: false }`, a Response, or
    // `iamDefaultCsrfCheck` returned uncalled let a request another site sent through to `authorize`.
    if (passed !== true) {
      if (passed) noticeCsrfAnswer(passed)
      return { phase: 'forbidden' }
    }
  }
  let actor: IamAdminAuthzAnswer
  let shape: string
  try {
    actor = await authorize(req)
    // INFO: inside the try, since telling an answer from an actor reads its fields, which may be getters that throw,
    // and asks the app's `getMutationActor` and the store, either of which may fail.
    const refused = await refusedActor(actor, options)
    if (refused === undefined) return { phase: 'ok', actor: actor as IamAdminActor }
    shape = refused
  } catch (err) {
    return { phase: 'error', error: toError(err) }
  }
  // `true` authorizes, but names no one, so it is not recorded as the actor.
  if (actor === true) {
    noticeUnnameableActor(shape)
    return { phase: 'ok', actor: undefined }
  }
  // SECURITY: only `true` or an actor says yes. Any truthy answer used to, and a development engine's `check()`
  // answers a decision object, which is truthy when it denies.
  if (actor) noticeRefusedAnswer(shape)
  return { phase: 'unauthorized' }
}

/** No subject id, or one `iamIsSubjectId` refuses. */
export interface IamAccessCheckUnauthorized {
  phase: 'unauthorized'
}

/** `engine.can` (run through the caller's `check`) returned false. */
export interface IamAccessCheckDenied {
  phase: 'denied'
}

/** `getUserId` or `check` threw. */
export interface IamAccessCheckError {
  phase: 'error'
  error: Error
}

/** The caller may proceed. */
export interface IamAccessCheckOk {
  phase: 'ok'
}

/** Every outcome of the shared access gate. Exhaustive: adapters switch on `phase`. */
export type IamAccessCheckResult =
  | IamAccessCheckUnauthorized
  | IamAccessCheckDenied
  | IamAccessCheckError
  | IamAccessCheckOk

/**
 * The resolved `(action, resource, resourceId, scope)` tuple a `getResourceAttributes` callback receives, once
 * the guard/middleware/router has picked which permission is under check. Shared by every adapter's option type,
 * so a callback typed against one keeps the caller's literal action/resource types instead of widening to `string`.
 */
export interface IamResourceAttributesContext<
  TAction extends string = string,
  TResource extends string = string,
  TScope extends string = string,
> {
  action: TAction
  resource: TResource
  resourceId: string | undefined
  scope: TScope | undefined
}

/**
 * Runs the subject-id and `engine.can` phases shared by every access middleware/guard (`iamAccessMiddleware`,
 * `iamGuard`, `withIamAccess`); each adapter maps the result to its own response, and decides what "ok" does
 * (`next()`, returning the wrapped handler, or returning `null` to pass through).
 *
 * NOTE: `getUserId` runs inside the same try as `check`, matching every adapter's own comment that a throwing
 * extractor must reach `onError` like a throwing check - an adapter with a synchronous `getUserId` still fits,
 * since awaiting a non-promise value resolves to it immediately.
 */
export async function iamRunAccessCheck<TReq>(
  req: TReq,
  getUserId: (req: TReq) => string | null | Promise<string | null>,
  check: (userId: string) => Promise<boolean>,
): Promise<IamAccessCheckResult> {
  try {
    const userId = await getUserId(req)
    if (!iamIsSubjectId(userId)) return { phase: 'unauthorized' }
    const allowed = await check(userId)
    return allowed ? { phase: 'ok' } : { phase: 'denied' }
  } catch (err) {
    return { phase: 'error', error: toError(err) }
  }
}

/** Per-process latch so the un-nameable-actor notice fires at most once. */
let _ACTOR_NOTICED = false

function noticeUnnameableActor(shape: string): void {
  if (_ACTOR_NOTICED) return
  _ACTOR_NOTICED = true
  console.warn(
    `[@gentleduck/iam:generic] admin router: \`authorize\` returned ${shape}, which names ` +
      'no one, so admin audit events for this router will record no actor. To make admin mutations ' +
      'attributable, return the actor, such as `{ id }`, in place of `true` when they are allowed, and ' +
      'still return `false` otherwise.',
  )
}

/** Per-process latch so the CSRF-answer notice fires at most once. */
let _CSRF_ANSWER_NOTICED = false

/** Says once that `csrfCheck` answered something truthy that is not `true`, which used to pass, and what to return. */
function noticeCsrfAnswer(answer: unknown): void {
  if (_CSRF_ANSWER_NOTICED) return
  _CSRF_ANSWER_NOTICED = true
  const shape =
    typeof answer === 'function'
      ? 'a function, such as `iamDefaultCsrfCheck` returned uncalled'
      : typeof answer === 'object'
        ? 'an object'
        : `a ${typeof answer}`
  console.warn(
    `[@gentleduck/iam:generic] admin router: \`csrfCheck\` returned ${shape}, which is not \`true\`, so the ` +
      'request was refused with 403. Return `true` to let it through and `false` to refuse, as ' +
      '`(req) => iamDefaultCsrfCheck(req) || allowed(req)` does.',
  )
}

/** Per-process latch so the refused-answer notice fires at most once. */
let _ANSWER_REFUSED_NOTICED = false

/**
 * Says once that `authorize` answered neither `true` nor an actor, which used to authorize, and what to return.
 * NOTE: in every mode, as the other notices are: an authorizer outside the engine can answer an object too.
 */
function noticeRefusedAnswer(shape: string): void {
  if (_ANSWER_REFUSED_NOTICED) return
  _ANSWER_REFUSED_NOTICED = true
  console.warn(
    `[@gentleduck/iam:generic] admin router: \`authorize\` returned ${shape}, which is neither \`true\` nor an ` +
      'actor, so the request was refused with 401. Return an object that names the caller, such as `{ id }`, or ' +
      '`true`, to let them in, and `false` to refuse. A bare subject id needs `allowStringActor: true`. ' +
      "An engine's `permissions()` answers a map, and in development mode its " +
      '`check()`, `authorize()` and `explain()` answer an object even when they deny: return `engine.can(...)`, ' +
      "which is a boolean in both modes, or a decision's `.allowed`.",
  )
}

/**
 * Why `answer` is not an actor, as the shape the notices name (never the value itself), or `undefined` when it is one.
 * SECURITY: an allowlist, which admits an answer only when it says who acts. A string only with `allowStringActor`, and
 * only one that is not a claim as text. An object only when `getMutationActor` names someone in it, or, without that
 * option, when it is a plain object with an own `id`, `sub` or `userId` that names someone. No row the store holds
 * takes part, so no write through the admin API can admit or lock out a caller.
 */
async function refusedActor(answer: unknown, options: IamIAdminAuthzOptions | undefined): Promise<string | undefined> {
  if (typeof answer === 'string') {
    if (options?.allowStringActor !== true) return STRING_SHAPE
    return stringShape(answer)
  }
  if (typeof answer !== 'object' || answer === null) return `a ${typeof answer}`
  const shape = answerShape(answer)
  if (shape !== undefined) return shape
  if (options?.getMutationActor) {
    const named = await options.getMutationActor(answer)
    return typeof named === 'string' && stringShape(named) === undefined ? undefined : MAPPED_SHAPE
  }
  if (!isPlainObject(answer)) return CLASS_SHAPE
  return actorIdOf(answer) === undefined ? NO_ID_SHAPE : undefined
}

/** What the notices call a string answer when the router takes none. */
const STRING_SHAPE = 'a string, which this router takes only with `allowStringActor: true`'
/** What the notices call an object `getMutationActor` named no one in. */
const MAPPED_SHAPE = 'an object that `getMutationActor` names no one in'
/** What the notices call an object of a class when `getMutationActor` is not set. */
const CLASS_SHAPE = 'an object of a class, such as a Map or a query result, with no `getMutationActor` to name it'
/** What the notices call a plain object with no field that names the caller. */
const NO_ID_SHAPE = 'an object with no `id`, `sub` or `userId` that names the caller'

/** The own fields of a plain object that name the caller, in the order they are read. */
const ACTOR_ID_FIELDS: readonly string[] = ['id', 'sub', 'userId']

/**
 * The text that names the caller in a plain object: its first own `id`, `sub` or `userId` that is not `null` or
 * `undefined`, when that is a string, a finite number or a BigInt that names someone. `undefined` when there is none.
 * A BigInt is what a bigint column gives in Prisma and in Drizzle's bigint mode.
 * SECURITY: own fields only, so a polluted `Object.prototype.id` does not turn `{}` into an actor. The first field
 * present decides, so `{ id: '', sub: 'admin' }` is refused rather than read further. A number or a BigInt is judged as
 * its text, so `0` and `0n` are refused as `'0'` is.
 */
function actorIdOf(value: object): string | undefined {
  for (const field of ACTOR_ID_FIELDS) {
    if (!Object.hasOwn(value, field)) continue
    const id: unknown = Reflect.get(value, field)
    if (id === undefined || id === null) continue
    const text = (typeof id === 'number' && Number.isFinite(id)) || typeof id === 'bigint' ? String(id) : id
    return typeof text === 'string' && stringShape(text) === undefined ? text : undefined
  }
  return undefined
}

/**
 * Text that reads as a yes, a no, a null or zero, compared trimmed and in lower case. An app that sends a claim as
 * text, as an IdP custom attribute or a form field does, answers one of these, and `'false'` and `'0'` refuse.
 * NOTE: not `'1'`, which is the first row's id in most databases, and often the first admin's.
 */
const CLAIM_TOKENS: ReadonlySet<string> = new Set([
  'true',
  'false',
  'yes',
  'no',
  'on',
  'off',
  'null',
  'undefined',
  'nan',
  '0',
])

/** Why the string `value` names no one, or `undefined` when it may. */
function stringShape(value: string): string | undefined {
  const text = value.trim()
  if (text.length === 0) return 'a blank string'
  return CLAIM_TOKENS.has(text.toLowerCase()) ? 'a string that reads as a claim, such as `false` or `0`' : undefined
}

/** Whether `value`'s prototype is a realm's `Object.prototype`, whose own prototype is `null`, or `null` itself. */
function isPlainObject(value: object): boolean {
  const proto: unknown = Object.getPrototypeOf(value)
  return proto === null || Object.getPrototypeOf(proto) === null
}

/** `Object.prototype.toString` tags of the boxed primitives, as `new Boolean(false)` is. */
const BOXED_TAGS: ReadonlySet<string> = new Set([
  '[object Boolean]',
  '[object Number]',
  '[object String]',
  '[object Symbol]',
  '[object BigInt]',
])

/** Fields that mark an answer to "may they?" or "did it work?", and the shape the notices call such an answer. */
const ANSWER_FIELDS: readonly (readonly [field: string, shape: string])[] = [
  ['allowed', 'an object with an `allowed` field, such as a decision'],
  ['ok', 'an object with an `ok` field, such as a fetch Response'],
  ['success', 'an object with a `success` field'],
  ['decision', 'an object with a `decision` field, such as an explain() result'],
]

/**
 * The shape of an object that answers rather than names someone, or `undefined` when it may name the caller.
 * SECURITY: each shape here is truthy, and says whether, or that something failed, without naming anyone, so each
 * used to authorize, the denying ones included. A field is read through the prototype, as a `Response`'s `ok` is.
 * NOTE: only a plain object is judged by its values. An object of a class is refused unless `getMutationActor` names
 * someone in it; see {@link refusedActor}.
 */
function answerShape(value: object): string | undefined {
  if (Array.isArray(value)) return 'an array'
  // The tag as well as `instanceof`, for an `Error` or a boxed value from another realm.
  const tag = Object.prototype.toString.call(value)
  if (value instanceof Error || tag === '[object Error]') return 'an Error'
  if (BOXED_TAGS.has(tag)) return 'a boxed primitive'
  for (const [field, shape] of ANSWER_FIELDS) {
    if (Reflect.get(value, field) !== undefined) return shape
  }
  if (!isPlainObject(value)) return undefined
  const keys = Reflect.ownKeys(value)
  if (keys.length === 0) return 'an empty object'
  for (const key of keys) {
    if (typeof Reflect.get(value, key) !== 'boolean') return undefined
  }
  return 'an object of booleans, such as a permissions() map'
}

/**
 * The `actor` an admin router hands `engine.admin.*`, so an HTTP write reaches the adapter's provenance columns.
 * The engine's actor is a string. `map` names it when given; without it a string actor is itself, and a plain object
 * is named by the `id`, `sub` or `userId` that let it through the gate. Anything else names no one.
 *
 * @param actor - What `authorize` returned, as {@link iamRunAdminAuthz} resolved it.
 * @param map - `getMutationActor`: picks the naming field out of an object actor.
 */
export function iamAdminActorOptions(
  actor: IamAdminActor | undefined,
  map?: (actor: IamAdminActor) => string | undefined,
): { actor?: string } {
  if (actor === undefined) return {}
  const named = map
    ? map(actor)
    : typeof actor === 'string'
      ? actor
      : isPlainObject(actor)
        ? actorIdOf(actor)
        : undefined
  return typeof named === 'string' && named.trim().length > 0 ? { actor: named } : {}
}

/**
 * Whether a value says who acts, on its own: a plain object with an own `id`, `sub` or `userId` that names someone,
 * or, with `allowStringActor: true`, a string that names someone. The admin-path counterpart of {@link iamIsSubjectId}.
 * SECURITY: an allowlist. A blank id is refused, and so is text that reads as a claim (`'true'`, `'false'`, `'yes'`,
 * `'no'`, `'on'`, `'off'`, `'null'`, `'undefined'`, `'NaN'` or `'0'`, in any case, trimmed), and the number `0`. An
 * object must be a plain one, so a `Map`, a `Set`, a `pg` result and a user entity of a class are refused. A plain
 * object that answers rather than names someone is refused even when it holds an id: an array, an `Error`, a boxed
 * primitive such as `new Boolean(false)`, and an object with an `allowed`, `ok`, `success` or `decision` field.
 * NOTE: {@link iamRunAdminAuthz} also admits an object of a class that `getMutationActor` names someone in, which
 * this cannot ask, since `getMutationActor` may be async. With `getMutationActor` set, it decides for plain ones too.
 */
export function iamIsNameableActor(
  value: unknown,
  options?: { readonly allowStringActor?: boolean | undefined },
): value is IamAdminActor {
  if (typeof value === 'string') return options?.allowStringActor === true && stringShape(value) === undefined
  if (typeof value !== 'object' || value === null) return false
  return answerShape(value) === undefined && isPlainObject(value) && actorIdOf(value) !== undefined
}

/**
 * Audit string for a thrown value: its class name, or with `includeMessage` its message (non-Errors tagged and capped).
 * SECURITY: the class-name default keeps credentials and SQL from driver messages out of audit sinks.
 */
export function iamErrorToAuditString(err: unknown, includeMessage?: boolean): string {
  // SECURITY: `=== true`, so `'false'` from an env var keeps driver messages, credentials included, out of the event.
  if (includeMessage === true) {
    if (err instanceof Error) return err.message
    if (err === undefined) return 'undefined'
    if (err === null) return 'null'
    // Tag non-Error throws and cap length so audit sinks never receive an
    // unbounded raw value (e.g. a thrown secret string).
    const raw = typeof err === 'string' ? err : safeStringify(err)
    const capped = raw.length > NON_ERROR_MESSAGE_CAP ? `${raw.slice(0, NON_ERROR_MESSAGE_CAP)}...` : raw
    return `<non-Error ${typeof err}> ${capped}`
  }
  if (err instanceof Error) {
    // The class behind an `IamError` is the error kit's, whose own name says nothing. Told apart by `name`, not
    // `instanceof`: a second copy of this package throws another class.
    return err.name === 'IamError' ? err.name : (err.constructor?.name ?? 'Error')
  }
  if (err === undefined) return 'undefined'
  if (err === null) return 'null'
  // Primitive throw: report its JS typeof so the sink still sees something
  // categorical (e.g. 'string', 'number') rather than the value itself.
  return typeof err
}

/** 256 chars is enough to identify a thrown shape without exfil. */
const NON_ERROR_MESSAGE_CAP = 256

/** `JSON.stringify` for detail, falling back to `String()` for circular or unserialisable values. */
function safeStringify(v: unknown): string {
  try {
    return JSON.stringify(v) ?? String(v)
  } catch {
    return String(v)
  }
}

/**
 * Calls an {@link IamAdminAudit.Hook} inline without awaiting it (a no-op without one); its errors never propagate.
 * SECURITY: `redactPath` runs first, and if it throws or rejects the hook is skipped, so an unredacted path never
 * reaches it.
 */
export function iamFireAdminMutation(
  hook: IamAdminAudit.Hook | undefined,
  event: IamAdminAudit.IEvent,
  opts?: Pick<IamAdminAudit.IOptions, 'redactPath' | 'onAuditHookError'>,
): void {
  if (!hook) return
  const onAuditHookError = opts?.onAuditHookError

  // Redact path before the hook ever sees it.
  if (opts?.redactPath) {
    try {
      const redacted = opts.redactPath(event.path)
      // SECURITY: one that is async in plain JavaScript or through a cast is awaited before the hook runs. The hook got
      // its promise for the path, and a rejection went unhandled, which stops the process.
      if (isThenable(redacted)) {
        redacted.then(
          (path) => {
            event.path = path
            callAuditHook(hook, event, onAuditHookError)
          },
          (err: unknown) => reportAuditHookError(err, event, onAuditHookError),
        )
        return
      }
      event.path = redacted
    } catch (err) {
      // Redactor itself blew up - treat as a hook error.
      reportAuditHookError(err, event, onAuditHookError)
      return
    }
  }

  callAuditHook(hook, event, onAuditHookError)
}

/** Calls `hook` with `event` without awaiting it, sending what it throws or rejects with to the error sink. */
function callAuditHook(
  hook: IamAdminAudit.Hook,
  event: IamAdminAudit.IEvent,
  onAuditHookError: IamAdminAudit.IOptions['onAuditHookError'],
): void {
  try {
    Promise.resolve(hook(event)).catch((err) => reportAuditHookError(err, event, onAuditHookError))
  } catch (err) {
    reportAuditHookError(err, event, onAuditHookError)
  }
}

/** Logs a prefixed error message, swallowing a throw from `console.error` itself (extremely unusual). */
function safeConsoleError(prefix: string, err: unknown): void {
  try {
    console.error(prefix, toErrorMessage(err))
  } catch {
    // ignore
  }
}

/** Sends a hook failure to `onAuditHookError`, else `console.error`; a sink that throws or rejects is logged too. */
function reportAuditHookError(
  err: unknown,
  event: IamAdminAudit.IEvent,
  sink: IamAdminAudit.IOptions['onAuditHookError'],
): void {
  if (sink) {
    try {
      const answer: unknown = sink(err, event)
      // SECURITY: an async sink's rejection is caught too. Left alone it is unhandled, and Node stops the process on
      // that by default, so one failing audit write took the server down.
      if (isThenable(answer)) {
        answer.then(undefined, (sinkErr: unknown) =>
          safeConsoleError('[@gentleduck/iam:generic] onAuditHookError sink threw:', sinkErr),
        )
      }
      return
    } catch (sinkErr) {
      // Sink itself threw - last-resort log, then stop.
      safeConsoleError('[@gentleduck/iam:generic] onAuditHookError sink threw:', sinkErr)
      return
    }
  }
  safeConsoleError('[@gentleduck/iam:generic] onAdminMutation hook threw:', err)
}
/**
 * Builds a server-side permission map for a subject; call once per request and forward the map to the client.
 *
 * @template TAction - Valid action strings.
 * @template TResource - Valid resource strings.
 * @template TRole - Valid role strings.
 * @template TScope - Valid scope strings.
 * @template TMode - Inferred from `engine`: a typed {@link IamClient.PermissionMap} in development, plain otherwise.
 * @returns A permission map keyed by `(action, resource, scope)` tuple.
 */
export async function generateIamPermissionMap<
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
  // SECURITY: a scope in the environment is read by no check in the map. See `refuseScopeInEnvironment`.
  refuseScopeInEnvironment(environment)
  return engine.permissions(subjectId, checks, environment)
}

/** The optional tail of a {@link createIamSubjectCan} checker's `with`, by name. */
export interface IamISubjectCanOptions<TScope extends string = string> {
  /** The instance the check is about. */
  readonly resourceId?: string
  /** The scope the check runs under. */
  readonly scope?: TScope
  /** The resource's own attributes, for rules on `resource.attributes.*`. */
  readonly attributes?: Readonly<IamPrimitives.Attributes>
}

/** The checker {@link createIamSubjectCan} returns, bound to one subject. */
export interface IamSubjectCan<TAction extends string, TResource extends string, TScope extends string> {
  /** Whether the subject may perform `action` on `resourceType`, or on the one with `resourceId`. */
  (action: TAction, resourceType: TResource, resourceId?: string): Promise<boolean>
  /**
   * The positional tail, kept for 6.0.0 callers.
   * @deprecated Past the id, call `can.with(action, resourceType, { resourceId, scope, attributes })`. Positionally, a
   * scope written in the id's place is taken as the id, and the check runs unscoped. It compiles, and a deny scoped to
   * that tenant is lost.
   */
  (
    action: TAction,
    resourceType: TResource,
    resourceId: string | undefined,
    scope?: TScope,
    attributes?: Readonly<IamPrimitives.Attributes>,
  ): Promise<boolean>
  /**
   * The same check, with the id, the scope and the attributes by name.
   *
   * @throws `IAM_SERVER_OPTION_INVALID` for a key it does not read, such as `scopes`.
   */
  with(action: TAction, resourceType: TResource, options?: IamISubjectCanOptions<TScope>): Promise<boolean>
}

/**
 * Builds a typed checker bound to one subject: `can(action, resourceType, resourceId?)`, and
 * `can.with(action, resourceType, { resourceId, scope, attributes })` past the id.
 *
 * SECURITY: a rule reading `resource.attributes.*` sees only the attributes passed to the returned checker. Without
 * them a condition that needs a value is false, and a negated one (`neq`, `nin`, `not_contains`, `not_exists`) is true.
 * SECURITY: the id is passed on as it is, so the engine refuses one that is not text. An object there is never read
 * as a named tail: an app that passes `body.id` must not let the caller pick the scope or the attributes.
 *
 * @template TAction - Valid action strings.
 * @template TResource - Valid resource strings.
 * @template TRole - Valid role strings.
 * @template TScope - Valid scope strings.
 * @example
 * ```ts
 * const can = createIamSubjectCan(engine, req.user.id)
 * if (await can('delete', 'post')) { ... }
 * if (await can.with('delete', 'post', { resourceId: post.id, scope: org.id, attributes: post })) { ... }
 * ```
 */
export function createIamSubjectCan<
  TAction extends string = string,
  TResource extends string = string,
  TRole extends string = string,
  TScope extends string = string,
>(
  engine: IamEngine<TAction, TResource, TRole, TScope, AccessControl.Mode>,
  subjectId: string,
  environment?: IamRequest.IEnvironment,
): IamSubjectCan<TAction, TResource, TScope> {
  // SECURITY: a scope in the environment is read by no check made with it. See `refuseScopeInEnvironment`.
  refuseScopeInEnvironment(environment)
  const check = (
    action: TAction,
    resourceType: TResource,
    resourceId?: string,
    scope?: TScope,
    attributes?: Readonly<IamPrimitives.Attributes>,
  ): Promise<boolean> =>
    engine.can(
      subjectId,
      action,
      { type: resourceType, id: resourceId, attributes: attributes ?? {} },
      environment,
      scope,
    )
  return Object.assign(check, {
    with(action: TAction, resourceType: TResource, options?: IamISubjectCanOptions<TScope>): Promise<boolean> {
      iamAssertKnownOptions(options, SUBJECT_CAN_OPTIONS, {
        fn: 'createIamSubjectCan',
        framework: 'generic',
        methodsAreOptions: false,
      })
      return check(action, resourceType, options?.resourceId, options?.scope, options?.attributes)
    },
  })
}

const SUBJECT_CAN_OPTIONS: IamKnownOptions<IamISubjectCanOptions> = { attributes: true, resourceId: true, scope: true }

/**
 * Extracts `{ ip, userAgent, timestamp }` from common request shapes.
 * SECURITY: `ip` is `undefined` without `trustProxy`; forwarding headers are client-set unless a proxy overwrites them.
 * SECURITY: under `trustProxy`, a request that has an `ip` field, as Express's, Nest's and Fastify's have, is read from
 * that field alone, even when it is `undefined`, as Express's is once the client has gone or on a Unix socket: read from
 * `X-Forwarded-For` then, the client picked the address an IP rule saw. Only a request with no `ip` field at all, such as
 * a fetch `Request`, is read from the leftmost `X-Forwarded-For` hop, then `X-Real-IP`.
 * SECURITY: the address is given in one spelling, see {@link iamNormalizeIp}, so a rule on `1.2.3.4` also sees the
 * client reported as `::ffff:1.2.3.4` or `1.2.3.4:5678`. Text that names no address gives `undefined`.
 *
 * @param req - Any request-like object with `ip` and/or `headers`.
 * @param opts - `trustProxy: true` reads the client address, as above. Off by default.
 * @throws `IAM_SERVER_OPTION_INVALID` for options that are not an object, a key other than `trustProxy`, or a
 *   `trustProxy` that is not a boolean, such as the text `'true'` an env file gives.
 * @example
 * ```ts
 * // Behind exactly one trusted proxy that appends the peer address:
 * getEnvironment: (req) => ({ ...iamExtractEnvironment(req), ip: trustedClientIp(req) })
 * // Or, if you have already told your framework about your proxies:
 * getEnvironment: (req) => iamExtractEnvironment(req, { trustProxy: true })
 * ```
 */
export function iamExtractEnvironment(
  req: {
    ip?: string
    headers?: Record<string, string | string[] | undefined> | Headers
    method?: string
    url?: string
  },
  opts?: { trustProxy?: boolean },
): IamRequest.IEnvironment {
  if (opts !== undefined) {
    iamAssertKnownOptions(opts, ENVIRONMENT_OPTIONS, {
      fn: 'iamExtractEnvironment',
      framework: 'generic',
      methodsAreOptions: false,
    })
    iamAssertBooleanOption(opts.trustProxy, 'trustProxy', { fn: 'iamExtractEnvironment', framework: 'generic' })
  }
  const getHeader = (name: string): string | undefined => {
    if (!req.headers) return undefined
    if (req.headers instanceof Headers) return req.headers.get(name) ?? undefined
    const val = req.headers[name]
    return Array.isArray(val) ? val[0] : val
  }

  return {
    // The leftmost XFF hop is the original client. `req.ip` is normalised too: an integration may fill it from a
    // platform header, and `ip` flows into `matches` conditions.
    ip:
      opts?.trustProxy !== true
        ? undefined
        : 'ip' in req
          ? normalizeForwardedFor(req.ip)
          : (normalizeForwardedFor(getHeader('x-forwarded-for')) ?? normalizeForwardedFor(getHeader('x-real-ip'))),
    userAgent: normalizeUserAgent(getHeader('user-agent')),
    timestamp: Date.now(),
  }
}

const ENVIRONMENT_OPTIONS: IamKnownOptions<{ trustProxy?: boolean }> = { trustProxy: true }

/**
 * Drops an empty or oversized `User-Agent`.
 * SECURITY: it is client-set and `matches` conditions throw above `MAX_REGEX_INPUT_LENGTH`.
 */
function normalizeUserAgent(raw: string | undefined): string | undefined {
  if (typeof raw !== 'string') return undefined
  return raw.length === 0 || raw.length > MAX_USER_AGENT_LENGTH ? undefined : raw
}

/** Longest `User-Agent` passed through to conditions; matches the `matches` operator's input cap. */
const MAX_USER_AGENT_LENGTH = 2048

/**
 * The leftmost client address of an `X-Forwarded-For` / `X-Real-IP` header or a framework's `ip`, in the one spelling
 * {@link iamNormalizeIp} gives. Returns undefined for missing, empty, oversized input, or text that names no address.
 */
function normalizeForwardedFor(raw: string | undefined): string | undefined {
  if (typeof raw !== 'string') return undefined
  if (raw.length === 0 || raw.length > 4096) return undefined
  const first = raw.split(',', 1)[0]
  if (first === undefined) return undefined
  const trimmed = first.trim()
  if (trimmed.length === 0) return undefined
  if (trimmed.length > 256) return undefined
  return iamNormalizeIp(trimmed)
}

/**
 * Action for a method missing from {@link IAM_METHOD_ACTION_MAP}, so it is denied rather than treated as `read`.
 * SECURITY: the engine refuses this reserved token outright; see {@link IAM_RESERVED_REFUSAL}.
 */
export const IAM_UNKNOWN_ACTION: typeof IAM_RESERVED_REFUSAL = IAM_RESERVED_REFUSAL

/** Default action for an HTTP method, matched case-insensitively; an unmapped one gets {@link IAM_UNKNOWN_ACTION}. */
export function iamActionForMethod(method: string | undefined): string {
  if (typeof method !== 'string') return IAM_UNKNOWN_ACTION
  return IAM_METHOD_ACTION_MAP[method.toUpperCase()] ?? IAM_UNKNOWN_ACTION
}

/**
 * Canonical pathname for prefix/regex matching: decodes once, as routers do, then collapses slashes and dot segments.
 * SECURITY: `new URL()` leaves `//admin` and `/%61dmin` intact, either of which would skip an `/admin` rule.
 */
export function iamNormalizePathname(pathname: string): string {
  return normalizePathname(pathname)
}

/**
 * Whether `getUserId` returned a usable subject id: a non-blank string.
 * NOTE: checked at runtime because the extractor is consumer code; a truthiness test would pass `42` or `{}` on.
 */
export function iamIsSubjectId(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0
}

/**
 * Resource type for a request path that cannot be trusted to name one.
 * SECURITY: the engine refuses this reserved token before any policy; see {@link IAM_RESERVED_REFUSAL}.
 */
export const IAM_UNKNOWN_RESOURCE: typeof IAM_RESERVED_REFUSAL = IAM_RESERVED_REFUSAL

/**
 * True when a raw path segment could be read one way here and another way by the router serving the request.
 * SECURITY: traversals are refused, not resolved: `/admin/../public` is checked as `public` but routed to `/admin`.
 */
export function iamPathIsAmbiguous(raw: string): boolean {
  return pathIsAmbiguous(raw)
}

/**
 * Default `{ type, id }` for a request path, shared by the framework adapters. `/` is the type `root`.
 * SECURITY: an ambiguous or still-encoded path gets {@link IAM_UNKNOWN_RESOURCE}, which the engine refuses outright,
 * and so does a request with no path, which was read as `/`.
 */
export function iamDefaultResource(pathname: string | undefined): {
  type: string
  id: string | undefined
  attributes: Record<string, never>
} {
  return resourceOfPath(pathname, 0)
}

/**
 * A route parameter that names the resource, read as the guards read their own `id`: the list a catch-all route gives
 * (`/files/*id` in Express 5, `[...id]` in Next) joined with `/`. Use it in a `getResourceId` of your own, which the
 * guards pass on as it is, to keep their checks.
 * SECURITY: a path with an empty, `.` or `..` segment, or with a `\`, names a file in more than one way: a deny on
 * `secret` does not see `x/../secret`, which `path.join` opens as `secret`. It is refused.
 *
 * @param param - The route parameter, as the framework hands it over.
 * @throws `IAM_VALIDATION_FAILED` for such a path; the guards answer it through `onError`, and never run the handler.
 *   Nest's guard denies it whatever its `onError` answers.
 */
export function iamResourceIdOf(param: string | string[] | undefined): string | undefined {
  return resourceIdOf(param)
}

/** Maps HTTP methods to default access actions used by the framework adapters. */
export const IAM_METHOD_ACTION_MAP: Readonly<Record<string, string>> = {
  GET: 'read',
  HEAD: 'read',
  OPTIONS: 'read',
  POST: 'create',
  PUT: 'update',
  PATCH: 'update',
  DELETE: 'delete',
}

/**
 * The longest an admin-supplied id may be.
 * NOTE: matches the engine's cap (`assertNonEmptyStringParam`), so the edge never refuses an id the engine accepts.
 */
export const IAM_MAX_ADMIN_FIELD_LENGTH = 1024

function assertJsonObjectBody(source: unknown, field: string): asserts source is object {
  if (typeof source !== 'object' || source === null || Array.isArray(source)) {
    throw fieldError('NOT_AN_OBJECT', field, 'cannot be read: the request body is not a JSON object')
  }
}

/**
 * The one place an admin-supplied id is checked: non-empty, non-blank, within {@link IAM_MAX_ADMIN_FIELD_LENGTH}.
 * NOTE: blank is refused, not trimmed; trimming would grant on an id the caller did not send.
 */
function assertFieldString(value: unknown, field: string, hint?: string): string {
  if (typeof value !== 'string' || value.length === 0) {
    throw fieldError('INVALID_FIELD', field, 'must be a non-empty string', hint)
  }
  if (value.trim().length === 0) {
    throw fieldError('BLANK_FIELD', field, 'must not be blank', hint)
  }
  if (value.length > IAM_MAX_ADMIN_FIELD_LENGTH) {
    throw fieldError('FIELD_TOO_LONG', field, `exceeds the ${IAM_MAX_ADMIN_FIELD_LENGTH}-char cap`, hint)
  }
  return value
}

/**
 * Builds the refusal for one bad request field.
 * NOTE: `issues` repeats the full explanation because it is the only part the adapters put in the response body.
 */
function fieldError(code: string, field: string, detail: string, hint?: string): IamError {
  const tail = hint === undefined ? '' : `; ${hint}`
  return fail('IAM_VALIDATION_FAILED', {
    kind: 'request',
    issues: [`${code} at "${field}": ${detail}${tail}`],
  })
}

/**
 * Parses an admin request body, turning malformed JSON into a 400 as the express and nest hosts already do.
 *
 * @param read - The framework's own parse call, e.g. `() => c.req.json()`.
 * @throws {IamError} When the body is not valid JSON.
 */
export async function iamReadJsonBody(read: () => Promise<unknown>): Promise<unknown> {
  try {
    return await read()
  } catch {
    // SECURITY: the parser's message quotes caller-controlled bytes, so it stays out of operator logs.
    throwIamError('IAM_VALIDATION_FAILED', { kind: 'request', issues: ['MALFORMED_JSON'] })
  }
}

/**
 * Reads a required string field from an admin request body, checked at the edge with a message naming the field.
 *
 * @returns The field's value, guaranteed a non-blank string.
 * @throws {IamError} If the body is not an object, or the field is missing, not a string, blank, or too long.
 */
export function iamRequireStringField(source: unknown, field: string): string {
  assertJsonObjectBody(source, field)
  return assertFieldString(ownField(source, field), field)
}

/**
 * {@link iamRequireStringField} for a field that may be absent; omitting it is how a caller says "unset".
 * SECURITY: an explicit `null` is refused, not read as absent, since a `null` grant scope would widen to global.
 *
 * @returns The value, or `undefined` when the field is absent.
 * @throws {IamError} If the body is not an object, or the field is present and not a valid string.
 */
export function iamOptionalStringField(source: unknown, field: string): string | undefined {
  assertJsonObjectBody(source, field)
  const value = ownField(source, field)
  if (value === undefined) return undefined
  return assertFieldString(value, field, 'omit the field entirely to mean "unset"')
}

/**
 * A field the body holds itself, or `undefined`.
 * SECURITY: never one from the prototype, so with `Object.prototype` already polluted elsewhere in the app, an admin
 * body `{}` names no role and no scope it never sent.
 */
function ownField(source: object, field: string): unknown {
  return Object.hasOwn(source, field) ? Reflect.get(source, field) : undefined
}

/**
 * Refuses an admin body that holds a field the route does not read.
 * SECURITY: `POST /subjects/:id/roles` reads only `roleId` and `scope`, so a body with `expiresAt`, `startsAt` or
 * `attributes` was answered 200 and stored a permanent grant with no attributes. Refused with 400, so the caller
 * learns the window was not stored; grant one through `engine.admin.assignRole`.
 *
 * @param source - The parsed request body.
 * @param known - The fields the route reads.
 * @throws {IamError} If the body is not an object, or holds a field outside `known`.
 */
export function iamAssertOnlyFields(source: unknown, known: readonly string[]): void {
  assertJsonObjectBody(source, known[0] ?? 'body')
  for (const key of Object.keys(source)) {
    if (known.includes(key)) continue
    throw fieldError(
      'INVALID_FIELD',
      key,
      'is not a field this route reads, so it would not be stored',
      `send only ${known.join(' and ')}; grant a window or attributes through engine.admin.assignRole`,
    )
  }
}

/**
 * A required path parameter, checked like {@link iamRequireStringField}; an unmatched route yields `undefined`.
 *
 * @param value - The raw parameter, as the framework hands it over.
 * @param name - The parameter's name, for the error message.
 * @throws {IamError} If it is absent, blank, or too long.
 */
export function iamRequirePathParam(value: unknown, name: string): string {
  if (typeof value !== 'string' || value.length === 0) {
    throw fieldError('MISSING_PARAM', name, 'is a required path parameter and is missing')
  }
  if (value.trim().length === 0) {
    throw fieldError('BLANK_PARAM', name, 'is a path parameter and must not be blank')
  }
  if (value.length > IAM_MAX_ADMIN_FIELD_LENGTH) {
    throw fieldError('PARAM_TOO_LONG', name, `exceeds the ${IAM_MAX_ADMIN_FIELD_LENGTH}-char cap`)
  }
  return value
}
