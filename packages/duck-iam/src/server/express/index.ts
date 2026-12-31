import type { IamEngine } from '../../core'
import { hasIamErrorCode, type IamError, throwIamError } from '../../core/errors'
import { toError } from '../../core/errors/normalize'
import type { AccessControl, IamPrimitives, IamRequest } from '../../core/types'
import { refuseScopeInEnvironment } from '../../shared/environment-scope'
import {
  iamCanRouteId,
  iamCaseFoldOf,
  iamNoticeNestedAttributes,
  iamNoticeResourceKeys,
  iamRefuseFurtherFolding,
  iamRouteIdFold,
} from '../../shared/guard-check'
import { ignoreRejection, isThenable } from '../../shared/hook-answer'
import { iamSpanHeld, iamTemplateParamsHeld, routeParamIdOf, wildcardIdOf } from '../../shared/resource-id'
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
  type IamIAdminAuthzOk,
  type IamResourceAttributesContext,
  iamActionForMethod,
  iamAssertOnlyFields,
  iamAuditIdOf,
  iamDefaultResource,
  iamExtractEnvironment,
  iamOptionalStringField,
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

/**
 * The request as an extractor or a hook reads it. A field your app adds, such as `req.session`, reads as `unknown`;
 * name Express's own `Request` as the parameter's type to read it as that too.
 */
export interface Req {
  method?: string
  path?: string
  url?: string
  ip?: string
  params?: Record<string, string>
  headers?: Record<string, string | string[] | undefined>
  body?: unknown
  user?: { id: string; [k: string]: unknown }
  [k: string]: unknown
}
/**
 * The request a gate and the admin router take from Express. Express's own `Request`, 4 or 5, is one, so they mount
 * with no cast. The gate reads it as {@link Req}, and hands it to the extractors and hooks as that or as the type they
 * name.
 * NOTE: no `params`, `body` or `query`: Express infers a route's params and body types from every handler mounted on
 * it, so a gate that named its own would retype the route handler after it. The index signature is `any`, since an
 * interface such as Express's `Request` meets no other, which lets a test hand a gate a request with fields of its own.
 */
export interface ExpressRequestLike {
  method?: string
  path?: string
  url?: string
  baseUrl?: unknown
  ip?: string
  headers?: Readonly<Record<string, string | string[] | undefined>>
  route?: unknown
  user?: unknown
  [k: string]: any
}
/** Minimal Express response shape. */
export interface Res {
  status(code: number): Res
  json(body: unknown): void
}
/** Express next function. */
export type Next = (err?: unknown) => void
/** Express middleware function: a gate, which Express mounts as a `RequestHandler`. */
export type Middleware = (req: ExpressRequestLike, res: Res, next: Next) => void

/**
 * Says `Cache-Control: no-store` on a response that can set a header.
 * SECURITY: the admin reads answered with no Cache-Control, so a cache in front of the app with a TTL rule that ignores
 * cookies kept the policy catalog and handed it to anyone.
 */
function noStore(res: Res): void {
  const setHeader: unknown = (res as { setHeader?: unknown }).setHeader
  if (typeof setHeader === 'function') setHeader.call(res, 'Cache-Control', 'no-store')
}

/** Minimal Express Router interface for admin routes. `express.Router()` is one. */
export interface ExpressRouterLike {
  get(path: string, handler: (req: ExpressRequestLike, res: Res) => void | Promise<void>): void
  put(path: string, handler: (req: ExpressRequestLike, res: Res) => void | Promise<void>): void
  post(path: string, handler: (req: ExpressRequestLike, res: Res) => void | Promise<void>): void
  delete(path: string, handler: (req: ExpressRequestLike, res: Res) => void | Promise<void>): void
}

/** Express server integration types. Type-only namespace - zero bundle cost. */
export namespace IamExpress {
  /**
   * A hook that answers a blocked request itself, without producing a value the caller inspects. It may be async: it is
   * awaited, and one that throws or rejects hands its error to `onError`. One that has sent nothing a second after it
   * returns gets the default answer, and an answer it sends later still is dropped.
   * NOTE: `void`, not `void | Promise<void>`, which takes an `async` hook as well but refuses one that returns what its
   * logger returned.
   *
   * @template TReq - The request as the hook reads it; see {@link IOptions}.
   */
  export type OnRequestHandler<TReq extends object = Req> = (req: Req & TReq, res: Res) => void
  /**
   * A hook that answers a request derailed by a thrown error. It may be async: one that throws or rejects is answered
   * with the default 500, and its error is logged. One that answers nothing gets the 500 a second after it returns.
   * SECURITY: `next` is not passed: calling it would resume the request with no decision made (fail open).
   *
   * @template TReq - The request as the hook reads it; see {@link IOptions}.
   */
  export type OnErrorHandler<TReq extends object = Req> = (err: Error, req: Req & TReq, res: Res) => void

  /**
   * Options for {@link iamAccessMiddleware} and {@link iamGuard}; every extractor has a default.
   * WARN: `TScope` stays first, unlike the engine's order, so existing `IOptions<MyScope>` keeps binding the scope.
   *
   * @template TScope    - Constrains valid scope strings.
   * @template TAction   - Constrains what `getAction` may return.
   * @template TResource - Constrains what `getResource` may name.
   * @template TReq      - What the extractors and hooks read on the request beyond {@link Req}: a callback whose
   *   parameter names another type, such as Express's `Request`, reads it as both. The gate hands them the request
   *   Express hands it, and does not check it against this type, as Express does not check a handler's own.
   *   NOTE: `Req & TReq`, not `TReq`, so a callback typed for any object leaves the others reading `Req`.
   */
  export interface IOptions<
    TScope extends string = string,
    TAction extends string = string,
    TResource extends string = string,
    TReq extends object = Req,
  > {
    /** Extracts the current user ID from the request. */
    getUserId?: (req: Req & TReq) => string | null
    /**
     * Derives the target resource from the request, in place of the one read from the path.
     * SECURITY: one of the app's own is checked as it answers: an upper-case type is not refused, and an upper-case
     * id is not checked in lower case too, though Express serves `/ADMIN/1` from the `/admin/:id` route and
     * `/users/EXPORT` from `/users/export`. To add the row's attributes, pass `getResourceAttributes` instead, which
     * keeps both checks.
     */
    getResource?: (req: Req & TReq) => IamRequest.IResource<TResource>
    /**
     * The row's own attributes, for a rule reading `resource.attributes.*`: loaded by the type and the id the default
     * `getResource` read from the path, which keeps its case checks. It may be async. An id checked in lower case as
     * well gets the attributes loaded for that id. Not called for a path the middleware refuses. Not with a
     * `getResource` of the app's own, which answers the attributes itself: the two are refused together at setup.
     * SECURITY: take owner, status and org from the row, never from the body, the query or a header, which the client
     * writes. A loader that throws or rejects refuses the request through `onError`.
     */
    getResourceAttributes?: (
      req: Req & TReq,
      ctx: IamResourceAttributesContext<TAction, TResource, TScope>,
    ) => Readonly<IamPrimitives.Attributes> | Promise<Readonly<IamPrimitives.Attributes>>
    /** Derives the action being performed from the request. */
    getAction?: (req: Req & TReq) => TAction
    /** Extracts environment context (IP, user-agent, etc.) from the request. */
    getEnvironment?: (req: Req & TReq) => IamRequest.IEnvironment
    /**
     * The scope this check runs under. Without one, a scoped grant does not apply and a rule reading `scope` sees none.
     * SECURITY: a scope the request names, in a header, the path, the query or the body, is only a claim, and the
     * middleware never loads the record. Take it from the session, or look the record up inside this scope and
     * compare its own scope with it exactly, or deny in a policy when its own scope differs from `$scope`
     * (`SECURITY.md`, Scope sourcing).
     */
    getScope?: (req: Req & TReq) => TScope | undefined
    /** Handles a denied request (defaults to 403 JSON). One that throws or rejects hands its error to `onError`. */
    onDenied?: OnRequestHandler<TReq>
    /** Handles thrown errors during evaluation, and an `onDenied` that fails (defaults to 500 JSON). */
    onError?: OnErrorHandler<TReq>
  }

  /**
   * Options for {@link iamGuard}: those of {@link IOptions} it reads, a static `scope`, and the instance's id and
   * attributes, which `iamAccessMiddleware` takes from `getResource` instead.
   *
   * @template TScope    - Constrains valid scope strings.
   * @template TAction   - The guard's action, as `getResourceAttributes` gets it.
   * @template TResource - The guard's resource type, as `getResourceAttributes` gets it.
   * @template TReq      - The request as the extractors and hooks read it; see {@link IOptions}.
   */
  export interface IGuardOptions<
    TScope extends string = string,
    TAction extends string = string,
    TResource extends string = string,
    TReq extends object = Req,
  > extends Pick<IOptions<TScope, TAction, TResource, TReq>, 'getUserId' | 'getEnvironment' | 'onDenied' | 'onError'> {
    scope?: TScope
    /**
     * The scope this check runs under, when the route names it (`/orgs/:orgId/...`). Consulted only when the static
     * `scope` is absent; without either, a scoped grant does not apply and a rule reading `scope` sees none.
     * SECURITY: a scope the request names is only a claim, and the guard never loads the record. Look the record up
     * inside this scope and compare its own scope with it exactly, or deny in a policy when its own scope differs from
     * `$scope` (`SECURITY.md`, Scope sourcing).
     */
    getScope?: (req: Req & TReq) => TScope | undefined
    /**
     * The instance this check is about. The default reads the `:id` path param, which names the wrong row on a route
     * whose own id sits under another name (`/orgs/:id/posts/:postId`). On a route with no `:id` it reads the part of
     * the path that spans segments (`/files/*rest`). A list of routes with a wildcard, or an optional wildcard that
     * matched nothing (`/files{/*rest}` on `/files`), is refused. An id with an upper-case letter is checked as sent
     * and in lower case, and both must allow, since Express routes in any case and a file system may fold it: a rule
     * on such an id must name it in lower case, or the app passes this option. An id a file system may fold further,
     * as `ſecret.txt` into `secret.txt`, is refused. A route that names `:id` beside a part that spans
     * segments (`/:id/*rest`), or a part of its own beside a parent's `:id` merged by `mergeParams`, is refused.
     * SECURITY: a guard mounted with `app.use`, as in front of `express.static`, runs on no route of its own, and the
     * default refuses it, as it does a guard called from a function of the app's own: it needs this option, naming the
     * file the handler sends, as
     * `app.use('/files', iamGuard(engine, 'read', 'file', { getResourceId: (req) => fileOf(req.path) }), express.static(dir))`
     * where `fileOf` decodes the path, adds `index.html` to one that ends in `/`, as `express.static` does, and folds it
     * to lower case on a file system that folds case.
     */
    getResourceId?: (req: Req & TReq) => string | undefined
    /**
     * The resource's own attributes for this check; receives the request and the resolved tuple.
     * Declared here, not on {@link IOptions}, because `iamAccessMiddleware` takes them from `getResource`.
     */
    getResourceAttributes?: (
      req: Req & TReq,
      ctx: IamResourceAttributesContext<TAction, TResource, TScope>,
    ) => Readonly<IamPrimitives.Attributes> | Promise<Readonly<IamPrimitives.Attributes>>
  }

  /**
   * Required admin gate. `true` or an actor (an object that names the caller, such as `{ id }`) lets the request
   * proceed; anything else refuses it with 401, a decision, a `Response` or an `Error` included, and a throw is a 500.
   * Prefer returning the actor over `true`, so the audit event and the write itself record who acted. A bare
   * string is refused unless `allowStringActor` is `true`. See `iamIsNameableActor` and `getMutationActor`.
   *
   * @template TReq - The request as `authorize` reads it; see {@link IOptions}.
   */
  export type IAdminAuthorize<TReq extends object = Req> = (
    req: Req & TReq,
  ) => IamAdminAuthzAnswer | Promise<IamAdminAuthzAnswer>

  /**
   * Describes options for {@link iamAdminRouter}. `authorize` is required.
   *
   * @template TReq - The request as `authorize` and the hooks read it; see {@link IOptions}.
   */
  export interface IAdminRouterOptions<TReq extends object = Req> extends IamAdminAudit.IOptions {
    /** Required. Runs before every admin handler (read or write). */
    authorize: IAdminAuthorize<TReq>
    /** Overrides the 401 unauthorized response. One that throws or rejects hands its error to `onError`. */
    onUnauthorized?: OnRequestHandler<TReq>
    /** Overrides the 500 internal error response; it also answers an `onUnauthorized` that fails. */
    onError?: OnErrorHandler<TReq>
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

/**
 * Answers `body` as JSON with `status`: through Express's `res.status().json()`, or, on a plain `node:http` response,
 * which has neither, through `statusCode`, `setHeader` and `end`.
 * SECURITY: called on a response without them, the default answer threw inside the gate, and the request was never
 * answered.
 */
function answerJson(res: Res, status: number, body: object): void {
  if (typeof Reflect.get(res, 'status') === 'function' && typeof Reflect.get(res, 'json') === 'function') {
    res.status(status).json(body)
    return
  }
  Reflect.set(res, 'statusCode', status)
  const setHeader: unknown = Reflect.get(res, 'setHeader')
  if (typeof setHeader === 'function') Reflect.apply(setHeader, res, ['content-type', 'application/json'])
  const end: unknown = Reflect.get(res, 'end')
  if (typeof end === 'function') Reflect.apply(end, res, [JSON.stringify(body)])
}

const FORBIDDEN_BODY = { error: 'Forbidden' }
const UNAUTHORIZED_BODY = { error: 'Unauthorized' }
const INTERNAL_ERROR_BODY = { error: 'Internal server error' }
const forbidden = (res: Res): void => answerJson(res, 403, FORBIDDEN_BODY)
const unauthorized = (res: Res): void => answerJson(res, 401, UNAUTHORIZED_BODY)
const internalError = (res: Res): void => answerJson(res, 500, INTERNAL_ERROR_BODY)

/**
 * How long a hook that returned with nothing sent is given to answer late, before the gate sends the default answer.
 * NOTE: a hook may answer after it returns, as `res.render` always does on Express 5 and as code that answers from a
 * callback does. Until it answers or this time is up, it cannot be told from a hook that only logs.
 */
const LATE_ANSWER_MS = 1000

/**
 * The response methods Node refuses once an answer has gone out. The first five throw once the headers are sent; the
 * last two emit an `'error'` that nothing listens for once the response has ended. Either stops the process.
 */
const HEADER_METHODS = ['setHeader', 'appendHeader', 'setHeaders', 'removeHeader', 'writeHead'] as const
const BODY_METHODS = ['write', 'end'] as const

/**
 * Express's methods that answer after they return, once the file they send or the view they render is found. Each can
 * fail on its own once the headers went out: a file method reads `headersSent` itself rather than call the methods
 * above, and `render` hands on a view it cannot find. The error goes to the callback, or without one to Express's error
 * handler, which destroys the connection: the next request on it fails. `sendfile` is Express 4's deprecated spelling,
 * which does not go through `sendFile`.
 */
const DEFERRED_METHODS = ['sendFile', 'download', 'sendfile', 'render'] as const

/** Responses whose late answers are already dropped, so a second hook that fails does not wrap them again. */
const guarded = new WeakSet<object>()

/** Responses cut off halfway through their body, whose `write` and `end` are dropped from then on. */
const cutOff = new WeakSet<object>()

/** Whether the headers went out and the body has not ended: a response that is still being written. */
function unfinished(res: Res): boolean {
  return headersSent(res) && Reflect.get(res, 'writableEnded') === false
}

/**
 * Cuts off a response still being written, so the client sees it fail, and marks it so that nothing ends it later.
 * NOTE: destroyed, not ended: ending would pass the half-written body off as a complete answer. A response answered in
 * full is left as it is.
 */
function cutOffIfUnfinished(res: Res): void {
  if (!unfinished(res) || cutOff.has(res)) return
  cutOff.add(res)
  try {
    const destroy: unknown = Reflect.get(res, 'destroy')
    if (typeof destroy === 'function') Reflect.apply(destroy, res, [])
  } catch {
    // The connection is gone already.
  }
}

/** Whether the answer has started to go out. Read, not typed: `Res` is a minimal shape, and Node's response reports it. */
function headersSent(res: Res): boolean {
  return Reflect.get(res, 'headersSent') === true
}

/** Whether nothing has gone out and the client is still there. A response that does not report it is never answered. */
function awaitingAnswer(res: Res): boolean {
  return Reflect.get(res, 'headersSent') === false && Reflect.get(res, 'destroyed') !== true
}

/** Logs what a hook did that nothing is left to answer. `console` can throw too, on a closed stdout. */
function logHook(level: 'error' | 'warn', message: string, err?: Error): void {
  try {
    if (level === 'warn') console.warn(`[@gentleduck/iam:express] ${message}`)
    else console.error(`[@gentleduck/iam:express] ${message}`, err)
  } catch {
    // Nothing is left to report to.
  }
}

/** Logs the failure of a hook that has nothing left to answer. */
function logHookFailure(message: string, err: Error): void {
  logHook('error', message, err)
}

/** The notices {@link answeredAlready} has logged, so each is logged once per process. */
const answeredNoticed = new Set<string>()

/**
 * Whether the request has been answered already, by code of the app's own: an extractor, a CSRF check, `authorize`,
 * `getMutationActor`, or a middleware in front of the gate such as a request timeout. Then nothing more is sent, and
 * nothing more runs. `notice` is logged the first time.
 * SECURITY: a second answer throws, and on Express 4 nothing catches it, so the process stops. A route or an admin
 * write run then does what the caller was told was refused, as an `authorize` that answers 403 itself and names the
 * caller let them replace a policy.
 * NOTE: `headersSent`, not {@link awaitingAnswer}: a client that left before an allowed check still gets the write it
 * asked for, as Express gives it.
 */
function answeredAlready(res: Res, notice: string): boolean {
  if (!headersSent(res)) return false
  if (!answeredNoticed.has(notice)) {
    answeredNoticed.add(notice)
    logHook('warn', notice)
  }
  return true
}

/** What the gates log when the request was answered before their check ended. */
const GATE_ANSWERED =
  'the request was answered before the access check ended, so the gate sent nothing and did not call next()'

/** What the admin router logs when the request was answered before its operation. */
const ADMIN_ANSWERED =
  'the request was answered by csrfCheck, authorize or getMutationActor, so the admin operation did not run. ' +
  'Refuse by returning false from authorize, and answer the refusal in onUnauthorized.'

/** What the admin router logs when the request was answered while its write ran, and the write was done. */
const WRITE_RAN_ANSWERED =
  'the request was answered while the admin write ran, as a request timeout answers it, so the write was done and ' +
  'its answer was not sent'

/** What the admin router logs when the request was answered while its write ran, and the write failed. */
const WRITE_FAILED_ANSWERED =
  'the request was answered while the admin write ran, and the write failed: it may have landed. onError gets the ' +
  'error, and nothing more is sent'

/**
 * Thrown by the admin router before its operation when the request was answered already, so nothing ran.
 * NOTE: a class of its own, so the router tells it from a failure of the write itself, which may have landed.
 */
class AnsweredBeforeWrite extends Error {
  override readonly name = 'AnsweredBeforeWrite'
}

/**
 * Makes an answer that comes after the request was answered harmless: a call Node or Express would refuse is dropped,
 * and the first one is logged. Every other call goes through as before.
 * SECURITY: a hook can answer from a timer or a callback, outside anything the gate awaits. Once the gate or `onError`
 * has answered for it, Node refuses that answer with a throw nothing catches, or an `'error'` nothing listens for, and
 * either stops the process: one request could take the server down. Express refuses a file it is asked to send then,
 * and a view it cannot find, and closes the connection.
 */
function dropLateAnswers(res: Res, hook: string): void {
  if (guarded.has(res)) return
  guarded.add(res)
  let logged = false
  const drop = (method: string): void => {
    if (logged) return
    logged = true
    logHook(
      'warn',
      `dropped a late ${method}() after ${hook}: the request had already been answered. A hook must answer before ` +
        `it returns or within ${LATE_ANSWER_MS} ms.`,
    )
  }
  for (const method of HEADER_METHODS) dropOnceRefused(res, method, 'headers', drop)
  for (const method of BODY_METHODS) dropOnceRefused(res, method, 'end', drop)
  for (const method of DEFERRED_METHODS) dropDeferredOnceSent(res, method, drop, hook)
}

/**
 * Wraps `res[method]` so it is dropped once Node would refuse it: after the headers went out, or after the end, or once
 * the response was cut off. Before that it runs as it did.
 * SECURITY: a header refused on a body still being written cuts the response off, as a hook that throws there does, and
 * its `write` and `end` are then dropped: ended, the half-written body would pass for a complete answer. A `write` or an
 * `end` alone may still finish the body.
 */
function dropOnceRefused(res: Res, method: string, after: 'headers' | 'end', drop: (method: string) => void): void {
  const original: unknown = Reflect.get(res, method)
  if (typeof original !== 'function') return
  Reflect.set(res, method, function dropped(this: unknown, ...args: unknown[]): unknown {
    const refused =
      after === 'headers' ? headersSent(res) : Reflect.get(res, 'writableEnded') === true || cutOff.has(res)
    if (!refused) return Reflect.apply(original, this, args)
    if (after === 'headers') cutOffIfUnfinished(res)
    drop(method)
    // `write` answers whether to go on writing: yes, so a pipe drains into nothing rather than wait forever.
    return method === 'write' ? true : this
  })
}

/**
 * Wraps one of the {@link DEFERRED_METHODS} so it is dropped once the headers went out, as the methods above are. Its
 * callback, if it has one, is then called on a later turn, as Express calls it, and with no error: one that passes its
 * error on to `next`, as Express's own default does, would have Express destroy the connection after all.
 */
function dropDeferredOnceSent(res: Res, method: string, drop: (method: string) => void, hook: string): void {
  const original: unknown = Reflect.get(res, method)
  if (typeof original !== 'function') return
  Reflect.set(res, method, function dropped(this: unknown, ...args: unknown[]): unknown {
    if (!headersSent(res)) return Reflect.apply(original, this, args)
    cutOffIfUnfinished(res)
    drop(method)
    // Express takes the first function after the path or the view as the callback: `(path, fn)`, `(path, options, fn)`,
    // for `download` also `(path, filename, options, fn)`, and for `render` `(view, fn)` and `(view, locals, fn)`.
    const last = method === 'download' ? 4 : 3
    const callback = args.slice(1, last).find((arg): arg is () => unknown => typeof arg === 'function')
    if (callback) queueMicrotask(() => callDropped(callback, method, hook))
    return undefined
  })
}

/**
 * Calls the callback of a dropped file method or `render`, as {@link hookFailure} runs a hook: what it throws, and
 * what the promise it answers rejects with, is logged.
 * SECURITY: it runs outside anything that would catch it, and nothing else awaits its answer, so either would stop the
 * process.
 */
function callDropped(callback: () => unknown, method: string, hook: string): void {
  const report = (err: unknown): void =>
    logHookFailure(`the callback of a late ${method}() after ${hook} threw`, toError(err))
  try {
    const answer = callback()
    if (isThenable(answer)) answer.then(undefined, report)
  } catch (err) {
    report(err)
  }
}

/**
 * Resolves once `res` finishes or closes, or after {@link LATE_ANSWER_MS}, whichever comes first. A response that does
 * not emit those events is given the whole time.
 */
function lateAnswer(res: Res): Promise<void> {
  return new Promise((resolve) => {
    const once: unknown = Reflect.get(res, 'once')
    const off: unknown = Reflect.get(res, 'removeListener')
    const listen = typeof once === 'function' && typeof off === 'function'
    const done = (): void => {
      clearTimeout(timer)
      if (listen) {
        Reflect.apply(off, res, ['finish', done])
        Reflect.apply(off, res, ['close', done])
      }
      resolve()
    }
    const timer = setTimeout(done, LATE_ANSWER_MS)
    if (listen) {
      Reflect.apply(once, res, ['finish', done])
      Reflect.apply(once, res, ['close', done])
    }
  })
}

/** Responses a hook started to send a file on, or to render a view on, before the gate answered for it. */
const answeringLater = new WeakSet<object>()

/** Responses whose {@link DEFERRED_METHODS} are noted already, so a second hook on one does not wrap them again. */
const noting = new WeakSet<object>()

/**
 * Notes on `res` that one of the {@link DEFERRED_METHODS} was called, and runs the call as it did. Its headers go out
 * only once the file or the view is found, after the call returns, so one the hook started in time can be found after
 * the time is up. Installed before the hook runs, so a call it makes before it returns is noted too.
 */
function noteDeferredAnswers(res: Res): void {
  if (noting.has(res)) return
  noting.add(res)
  for (const method of DEFERRED_METHODS) {
    const original: unknown = Reflect.get(res, method)
    if (typeof original !== 'function') continue
    Reflect.set(res, method, function noted(this: unknown, ...args: unknown[]): unknown {
      answeringLater.add(res)
      return Reflect.apply(original, this, args)
    })
  }
}

/**
 * Sends `fallback` for a hook that returned with nothing sent, once it has had {@link LATE_ANSWER_MS} to answer late,
 * as Hono and Next send theirs; a file it started to send, or a view to render, before it returned or in that time
 * gets the time once more. An answer that comes later still is dropped. Nothing is sent once the client has left.
 * NOTE: its callers run {@link noteDeferredAnswers} before the hook.
 */
async function answerIfSilent(res: Res, fallback: (res: Res) => void, hook: string): Promise<void> {
  if (!awaitingAnswer(res)) return dropOnceAnswered(res, hook)
  await lateAnswer(res)
  // Sent the default while the file or the view is looked up, Express would refuse the file, or hand on a missing view,
  // and close the connection.
  if (answeringLater.has(res) && awaitingAnswer(res)) await lateAnswer(res)
  if (!awaitingAnswer(res)) return dropOnceAnswered(res, hook)
  dropLateAnswers(res, hook)
  fallback(res)
}

/**
 * After a hook that answered, in time or late: a second answer it sends from a timer is dropped.
 * SECURITY: without it, that answer wrote to a sent response, and Node's throw reached no one.
 */
function dropOnceAnswered(res: Res, hook: string): void {
  if (headersSent(res)) dropLateAnswers(res, hook)
}

/**
 * After `onError` returned on a response whose body had started and not ended, as a handler streaming one leaves it
 * when it fails: the hook may end it, in its time; else it is cut off, so the client sees the answer fail.
 * SECURITY: never ended for it, which would pass the half-written body off as a complete answer.
 */
async function endedOrCutOff(res: Res, hook: string): Promise<void> {
  if (unfinished(res)) await lateAnswer(res)
  if (!unfinished(res) || Reflect.get(res, 'destroyed') === true) return
  logHook('warn', `${hook} did not end a response that had started - the response was cut off`)
  cutOffIfUnfinished(res)
}

/**
 * Runs a hook that answers through `res`, awaiting it when it is async, and returns what it threw or rejected with,
 * boxed as `{ error }`.
 * SECURITY: never throws or rejects. Express 4 ignores the promise a middleware returns, so a hook that threw there
 * stopped the process under Node's default rule for an unhandled rejection. Express 5 catches that promise, but not
 * the rejection of a hook nobody awaited.
 * SECURITY: boxed, since an async function's answer is resolved as a promise is. An `Error` that is also a thenable,
 * returned as it is, was adopted: a `then` that throws rejected the gate, one that never calls back left the request
 * open, and one that resolves to `undefined` read as a hook that had answered nothing.
 */
async function hookFailure(hook: () => unknown): Promise<{ error: Error } | undefined> {
  try {
    const answer = hook()
    if (isThenable(answer)) await answer
    return undefined
  } catch (err) {
    return { error: toError(err) }
  }
}

/**
 * After a hook failed once its answer had started to go out: an answer it left unfinished is cut off, so the client is
 * not left waiting on it, and the error is logged either way.
 * NOTE: destroyed, not ended: ending would pass the half-written body off as a complete answer.
 */
function answeredBeforeFailing(res: Res, hook: string, err: Error): void {
  if (Reflect.get(res, 'writableEnded') !== false) {
    logHookFailure(`${hook} hook threw after it answered`, err)
    return
  }
  logHookFailure(`${hook} hook threw halfway through its answer - the response was cut off`, err)
  cutOffIfUnfinished(res)
}

/**
 * Answers `err` through `onError`. One that answers nothing gets the default 500 once its time is up; one that fails
 * gets it at once, and its error is logged.
 */
async function answerError<TReq extends object>(
  err: Error,
  req: Req & TReq,
  res: Res,
  onError: IamExpress.OnErrorHandler<TReq>,
): Promise<void> {
  noteDeferredAnswers(res)
  // SECURITY: once the headers went out, as a request timeout or a handler streaming a body sends them, nothing `onError`
  // does may throw where nothing catches it, which stops the process: a refused call is dropped, and on a body still
  // being written it cuts the response off. A `write` or an `end` alone may finish that body; one the hook leaves
  // unfinished is cut off once its time is up.
  const started = unfinished(res)
  if (headersSent(res)) dropLateAnswers(res, 'onError')
  const failed = await hookFailure(() => onError(err, req, res))
  if (failed === undefined) {
    return started ? endedOrCutOff(res, 'onError') : answerIfSilent(res, internalError, 'onError')
  }
  // The failed hook may still answer from a timer it set, after the 500 below.
  dropLateAnswers(res, 'onError')
  if (headersSent(res)) return answeredBeforeFailing(res, 'onError', failed.error)
  logHookFailure('onError hook threw - answered with the default 500', failed.error)
  internalError(res)
}

/**
 * The default `onError` of the gates and the admin router. A hook's error that reaches it is logged first, as Hono and
 * Next log a hook that throws: otherwise a broken hook is a 500 nobody can explain. The gate's own errors are not.
 */
function defaultOnError(_err: Error, _req: unknown, res: Res): void {
  // Once the request was answered, as a timeout answers it, there is nothing left to send.
  if (headersSent(res)) return
  internalError(res)
}

/**
 * Answers a refused request through `hook`, or with `fallback` once a hook that answers nothing has had its time, as
 * Hono and Next do. One that throws or rejects hands its error to `onError`, where the gate's own errors go, unless its
 * answer had started to go out: then there is no other answer to send, and the error is logged.
 */
async function answerThrough<TReq extends object>(
  name: string,
  hook: () => unknown,
  fallback: (res: Res) => void,
  req: Req & TReq,
  res: Res,
  onError: IamExpress.OnErrorHandler<TReq>,
): Promise<void> {
  // Before the hook runs: a file it starts to send, or a view it starts to render, before it returns gets the extra
  // time as well. Only refused requests get here, so an allowed check pays nothing for it.
  noteDeferredAnswers(res)
  const failed = await hookFailure(hook)
  if (failed === undefined) return answerIfSilent(res, fallback, name)
  // The failed hook may still answer from a timer it set, after `onError` has answered.
  dropLateAnswers(res, name)
  if (headersSent(res)) return answeredBeforeFailing(res, name, failed.error)
  if (onError === defaultOnError) logHookFailure(`${name} hook threw - answered with the default 500`, failed.error)
  await answerError(failed.error, req, res, onError)
}

/**
 * Answers the three refusal phases from {@link iamRunAccessCheck}. Shared by {@link iamAccessMiddleware} and
 * {@link iamGuard}.
 * SECURITY: a request answered already gets neither the 401 nor `onDenied`, whose work is that answer; see
 * {@link answeredAlready}. `onError` still runs, since it reports the error as well.
 */
async function respondToRefusal<TReq extends object>(
  result: Exclude<IamAccessCheckResult, { phase: 'ok' }>,
  req: Req & TReq,
  res: Res,
  onDenied: IamExpress.OnRequestHandler<TReq>,
  onError: IamExpress.OnErrorHandler<TReq>,
): Promise<void> {
  if (result.phase === 'error') return answerError(result.error, req, res, onError)
  if (answeredAlready(res, GATE_ANSWERED)) return
  if (result.phase === 'unauthorized') return unauthorized(res)
  return answerThrough('onDenied', () => onDenied(req, res), forbidden, req, res, onError)
}

/**
 * {@link iamDefaultResource} of `req.path`, refusing a type that holds an upper-case letter.
 *
 * SECURITY: Express matches routes regardless of case, so `/ADMIN/1` runs the `/admin/:id` handler, and a deny on
 * `admin` would miss the check on `ADMIN`. Lower-casing the type is no fix: an app whose resources are named `Posts`
 * would lose every deny on them. Nor is the app's `case sensitive routing`: a router made with `express.Router()` ignores
 * case inside an app that sets it. The id keeps its case, since a `:id` handler gets it as it was sent; a literal
 * segment, which Express serves in any case, is checked in lower case as well, by {@link canInEitherCase}.
 */
function routedResource(req: Req): ReturnType<typeof iamDefaultResource> {
  const resource = iamDefaultResource(req.path)
  // SECURITY: `/admin` under `app.use('/admin', mw)` has the path `/` below the mount: the mount's own index page, not
  // the home page, whose type `root` a grant for one area's index would open for every other area's.
  const belowMount = typeof req.baseUrl === 'string' && req.baseUrl !== '' && req.baseUrl !== '/'
  if (resource.type === resource.type.toLowerCase() && !(belowMount && resource.type === 'root')) return resource
  return { attributes: {}, id: undefined, type: IAM_UNKNOWN_RESOURCE }
}

/**
 * `engine.can` for the resource {@link routedResource} read, asked once more with the id in lower case when the id holds
 * an upper-case letter. Both must allow.
 * SECURITY: Express serves a literal route in any case, so `/users/EXPORT` runs the `/users/export` handler, and a deny
 * on the id `export` has to apply there. The middleware runs before the route is matched, so it cannot tell a literal
 * segment from a `:id` one, nor see how the route spells its literal: it checks the id as sent and in lower case, which
 * only adds denies. So a rule on a literal id must be written in lower case: one on `Export` is missed by both checks
 * for `/users/EXPORT`. `iamGuard` on a literal route reads no id from the path, and has no such gap.
 */
async function canInEitherCase<
  TAction extends string,
  TResource extends string,
  TRole extends string,
  TScope extends string,
>(
  engine: IamEngine<TAction, TResource, TRole, TScope, AccessControl.Mode>,
  userId: string,
  action: TAction,
  resource: IamRequest.IResource<TResource>,
  id: string,
  environment: IamRequest.IEnvironment | undefined,
  scope: TScope | undefined,
): Promise<boolean> {
  if (!(await engine.can(userId, action, resource, environment, scope))) return false
  return engine.can(userId, action, { ...resource, id: id.toLowerCase() }, environment, scope)
}

/**
 * The middleware's check, on extractor answers that have settled. With `foldsCase`, which holds while the resource is
 * the one {@link routedResource} read, an id with an upper-case letter goes through {@link canInEitherCase}.
 * NOTE: module-level, and handed every value it reads, so the check callback allocates no context for it.
 */
function canFolding<TAction extends string, TResource extends string, TRole extends string, TScope extends string>(
  engine: IamEngine<TAction, TResource, TRole, TScope, AccessControl.Mode>,
  userId: string,
  action: TAction,
  resource: IamRequest.IResource<TResource>,
  environment: IamRequest.IEnvironment | undefined,
  scope: TScope | undefined,
  foldsCase: boolean,
): Promise<boolean> {
  refuseScopeInEnvironment(environment)
  if (!foldsCase) iamNoticeResourceKeys(resource, 'express', 'iamAccessMiddleware')
  if (foldsCase) {
    const id = resource.id
    const fold = typeof id === 'string' ? iamCaseFoldOf(id) : 'none'
    // SECURITY: an id the file system may fold further than lower case does names a file no check covers.
    if (fold === 'refuse') iamRefuseFurtherFolding()
    if (fold === 'lower') return canInEitherCase(engine, userId, action, resource, id as string, environment, scope)
  }
  return engine.can(userId, action, resource, environment, scope)
}

/**
 * {@link canFolding} once every extractor answer has settled, for a check where one of them answered a promise. It
 * rejects with the first answer that rejects, and the others are handled, as `Promise.all` handles them.
 * SECURITY: the same check as the synchronous path, so an async `getScope`, `getEnvironment` or `getAction` does not
 * skip the lower-case check, which let `/users/EXPORT` past a deny on `export`.
 */
function canFoldingOnceSettled<
  TAction extends string,
  TResource extends string,
  TRole extends string,
  TScope extends string,
>(
  engine: IamEngine<TAction, TResource, TRole, TScope, AccessControl.Mode>,
  userId: string,
  action: TAction,
  resource: IamRequest.IResource<TResource>,
  environment: IamRequest.IEnvironment,
  scope: TScope | undefined,
  foldsCase: boolean,
): Promise<boolean> {
  return Promise.all([action, resource, environment, scope]).then(([a, r, e, s]) =>
    canFolding(engine, userId, a, r, e, s, foldsCase),
  )
}

/**
 * A tag of this copy of the module in every guard's name, so two copies loaded side by side, as a CommonJS and an ES
 * module build of one app can be, never name two guards alike.
 */
const GUARD_NAME_TAG = Math.random().toString(36).slice(2, 10)

/** How many guards this copy of the module has made, so each takes a name of its own. */
let guardsMade = 0

/**
 * Whether `guard` runs on a route of its own: the route Express set on `req.route` holds it in its stack, as itself or
 * as a layer under its name, which Express copies from the handler it is given.
 * SECURITY: Express leaves `req.route` set by a route that ran before and called `next`, as a catch-all logger on
 * `app.all('/{*any}')` does, and a guard mounted with `app.use` after it sees that route. Read from it, the id was the
 * stale route's, none at all for the catch-all, and a deny on the file behind the mount never applied. A route that does
 * not hold the guard, as one that calls it from a function of the app's own, or that has no stack, is not the guard's.
 * The name counts because `express-async-errors` puts a wrapper of each handler in the layer and
 * `express-promise-router` registers one, both under the handler's name, and the guard found only the wrapper and
 * refused every request. Each guard's name is its own, so a route holding another guard is still not this one's.
 */
function runsOnRoute(route: unknown, guard: Middleware): boolean {
  if (typeof route !== 'object' || route === null) return false
  const stack: unknown = Reflect.get(route, 'stack')
  if (!Array.isArray(stack)) return false
  for (let i = 0; i < stack.length; i++) {
    const layer: unknown = stack[i]
    if (typeof layer !== 'object' || layer === null) continue
    if (Reflect.get(layer, 'handle') === guard || Reflect.get(layer, 'name') === guard.name) return true
  }
  return false
}

/**
 * Whether `route` is one Express 4 built: its layers carry the `regexp` path-to-regexp 0.1 made, where Express 5's
 * carry `matchers`. Express 4 names a parameter with `\w+`, so `:año` sets `params.a` there.
 * SECURITY: `false` when it cannot tell, so a parameter is looked for under the name Express 5 sets, and a route
 * Express 4 runs is refused rather than passed on a name the running version never set.
 */
function builtByExpress4(route: unknown): boolean {
  const stack: unknown = typeof route === 'object' && route !== null ? Reflect.get(route, 'stack') : undefined
  if (!Array.isArray(stack) || stack.length === 0) return false
  const layer: unknown = stack[0]
  if (typeof layer !== 'object' || layer === null) return false
  return Reflect.get(layer, 'regexp') instanceof RegExp && Reflect.get(layer, 'matchers') === undefined
}

/**
 * The guard's default id: the `:id` or the wildcard of the route running it, as 6.0.0 read them. See
 * {@link routeParamIdOf} and {@link wildcardIdOf}.
 * SECURITY: only on a route proven to be the one running the guard: it holds the guard in its stack, every parameter
 * of its template is in `req.params`, and a wildcard it reads matched something or is one the route requires. A list
 * of routes with a wildcard is refused. A guard mounted with `app.use`, as in front of `express.static`, runs on
 * no route of its own, and the handler below the mount may open any part of the path, so the request is refused rather
 * than checked with no id: such a guard needs `getResourceId`. So is a route Express left set by one that ran before.
 * @throws `IAM_VALIDATION_FAILED` for such a request, or for a route whose id cannot be read.
 */
function defaultGuardResourceId(req: Req, guard: Middleware): string | undefined {
  const params = req.params
  const template = routeTemplateOf(req)
  const held = iamTemplateParamsHeld(template, params, builtByExpress4(req.route))
  if (!runsOnRoute(req.route, guard) || !held || !iamSpanHeld(template, params)) {
    throwIamError('IAM_VALIDATION_FAILED', {
      kind: 'request',
      issues: [
        'resource.id: the guard runs on no route of its own, as one mounted with app.use does, so it cannot tell ' +
          'which part of the path the handler opens; pass getResourceId',
      ],
    })
  }
  return params?.id !== undefined ? routeParamIdOf(template, params ?? {}) : wildcardIdOf(template, params)
}

/**
 * The template of the route that matched, as Express sets `req.route.path`: text, a list or a RegExp. `undefined`
 * outside a route, as `app.use` gives, and `null` for a route whose template cannot be read, which refuses the request.
 */
function routeTemplateOf(req: Req): unknown {
  const route: unknown = req.route
  if (route === undefined) return undefined
  return typeof route === 'object' && route !== null ? (Reflect.get(route, 'path') ?? null) : null
}

/**
 * The middleware's check with `getResourceAttributes`: the resource {@link routedResource} read, with the attributes
 * `load` answers for it, and the lower-case id, where there is one, with its own.
 * SECURITY: an id a file system may fold further than lower case does is refused before any extractor runs, and a
 * type the engine refuses is not loaded.
 */
async function canWithLoadedRow<
  TAction extends string,
  TResource extends string,
  TRole extends string,
  TScope extends string,
  TReq extends Req,
>(
  engine: IamEngine<TAction, TResource, TRole, TScope, AccessControl.Mode>,
  userId: string,
  req: TReq,
  extractors: {
    readonly getAction: (req: TReq) => TAction
    readonly getEnvironment: (req: TReq) => IamRequest.IEnvironment
    readonly getScope: ((req: TReq) => TScope | undefined) | undefined
    readonly load: NonNullable<IamExpress.IOptions<TScope, TAction, TResource, TReq>['getResourceAttributes']>
  },
): Promise<boolean> {
  const routed = iamResourceAtCallerType<TResource>(routedResource(req))
  const fold = iamRouteIdFold(routed.id)
  const action = await extractors.getAction(req)
  const environment = await extractors.getEnvironment(req)
  const scope = await extractors.getScope?.(req)
  refuseScopeInEnvironment(environment)
  if (routed.type === IAM_UNKNOWN_RESOURCE) return engine.can(userId, action, routed, environment, scope)
  const { load } = extractors
  const type = routed.type
  const attributes = await load(req, { action, resource: type, resourceId: routed.id, scope })
  iamNoticeNestedAttributes(attributes, 'express', 'iamAccessMiddleware')
  const resource = { attributes, id: routed.id, type }
  if (fold === 'none') return engine.can(userId, action, resource, environment, scope)
  const attributesOf = (id: string) => load(req, { action, resource: type, resourceId: id, scope })
  return iamCanRouteId(engine, userId, action, resource, environment, scope, attributesOf, fold)
}

/**
 * Builds global Express middleware that runs `engine.can(...)` on every request: 401 without a user, 403 on deny.
 *
 * SECURITY: a rule reading `resource.attributes.*` sees only what `getResourceAttributes` loads, or what a
 * `getResource` of the app's own puts there. Without either a condition that needs a value is false, and a negated
 * one is true.
 * SECURITY: Express routes in any case, so with the default `getResource` an id that holds an upper-case letter is
 * checked as sent and again in lower case, and both must allow. A rule on a literal id, such as the `export` of
 * `/users/export`, must be written in lower case: the middleware cannot see how the route spells it, so one on `Export`
 * is missed. Guard a literal route with {@link iamGuard}, which reads no id from the path.
 *
 * @template TAction - Constrains valid action strings.
 * @template TResource - Constrains valid resource strings.
 * @template TRole - Constrains valid role strings.
 * @template TScope - Constrains valid scope strings.
 * @template TReq - What the extractors and hooks read on the request beyond {@link Req}, such as Express's `Request`
 *   when one names it as its parameter's type.
 * @param engine - Provides the access engine to consult.
 * @param opts - Configures extractors and error hooks.
 * @returns An Express middleware function, which Express mounts with no cast.
 * @example
 * ```ts
 * app.use(iamAccessMiddleware(engine, {
 *   getUserId: (req) => req.user?.id ?? null,
 * }))
 * ```
 */
export function iamAccessMiddleware<
  TAction extends string = string,
  TResource extends string = string,
  TRole extends string = string,
  TScope extends string = string,
  TReq extends object = Req,
>(
  engine: IamEngine<TAction, TResource, TRole, TScope, AccessControl.Mode>,
  opts: IamExpress.IOptions<NoInfer<TScope>, NoInfer<TAction>, NoInfer<TResource>, TReq> = {},
): Middleware {
  iamAssertKnownOptions(opts, ACCESS_OPTIONS, { fn: 'iamAccessMiddleware', framework: 'express' })
  // Every extractor, the defaults included, reads the request Express hands the middleware as `Req & TReq`.
  const {
    getUserId = (req) => req.user?.id ?? null,
    getResource = (req) => iamResourceAtCallerType<TResource>(routedResource(req)),
    getAction = (req) => iamAsActionLiteral<TAction>(iamActionForMethod(req.method)),
    getEnvironment = iamExtractEnvironment,
    getResourceAttributes,
    getScope,
    onDenied = (_, res) => forbidden(res),
    onError = defaultOnError,
  }: IamExpress.IOptions<TScope, TAction, TResource, TReq> = opts
  // Only the resource this module reads from the path is checked in either case; one the app's `getResource` answers
  // is checked as it answers.
  const foldsCase = opts.getResource === undefined
  if (getResourceAttributes !== undefined && !foldsCase) refuseAttributesBesideResource('express')
  const loading =
    getResourceAttributes === undefined
      ? undefined
      : { getAction, getEnvironment, getScope, load: getResourceAttributes }

  return async (incoming, res, next) => {
    // NOTE: taken on trust, as Express takes a handler's own `Request<P>`; see `ExpressRequestLike`.
    const req = incoming as Req & TReq
    // INFO: `getUserId` runs inside the shared check because it may do I/O, and Express 4 answers nothing for a
    // rejected middleware promise, leaving the client to time out.
    const result = await iamRunAccessCheck(req, getUserId, (userId) => {
      if (loading !== undefined) return canWithLoadedRow(engine, userId, req, loading)
      // SECURITY: an extractor typed as synchronous may still be async, in plain JavaScript or through a cast. The
      // engine took its promise for the action, resource, environment or scope, and a rejection went unhandled, which
      // stops the process. Such an answer is awaited inside the check's try; a synchronous one is not, so the usual
      // path does not wait a turn.
      let action: TAction | undefined
      let resource: IamRequest.IResource<TResource> | undefined
      let environment: IamRequest.IEnvironment | undefined
      let scope: TScope | undefined
      try {
        action = getAction(req)
        resource = getResource(req)
        environment = getEnvironment(req)
        scope = getScope?.(req)
        if (isThenable(action) || isThenable(resource) || isThenable(environment) || isThenable(scope)) {
          return canFoldingOnceSettled(engine, userId, action, resource, environment, scope, foldsCase)
        }
        return canFolding(engine, userId, action, resource, environment, scope, foldsCase)
      } catch (err) {
        ignoreRejection(action)
        ignoreRejection(resource)
        ignoreRejection(environment)
        ignoreRejection(scope)
        throw err
      }
    })
    if (result.phase !== 'ok') return respondToRefusal(result, req, res, onDenied, onError)
    // SECURITY: an extractor that answered the request, as a redirect does, must not have the route answer it again.
    if (answeredAlready(res, GATE_ANSWERED)) return
    // NOTE: outside the check, as in the hono and next guards, so a route's own error reaches Express's error
    // middleware rather than being answered here as an authorization failure.
    next()
  }
}

/**
 * Builds per-route middleware that checks `(action, resourceType)` for the
 * current user, pulling the resource ID from `req.params.id` unless `opts.getResourceId` names another source.
 *
 * SECURITY: a rule reading `resource.attributes.*` sees only what `getResourceAttributes` returns. Without it a
 * condition that needs a value is false, and a negated one (`neq`, `nin`, `not_contains`, `not_exists`) is true.
 *
 * @template TAction - Constrains valid action strings.
 * @template TResource - Constrains valid resource strings.
 * @template TRole - Constrains valid role strings.
 * @template TScope - Constrains valid scope strings.
 * @template TReq - What the extractors and hooks read on the request beyond {@link Req}, such as Express's `Request`
 *   when one names it as its parameter's type.
 * @param engine - Provides the access engine to consult.
 * @param action - Specifies the action being performed.
 * @param resourceType - Specifies the resource type required for the check.
 * @param opts - Configures optional extractors and `scope` override.
 * @returns An Express middleware function, which Express mounts with no cast.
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
  TReq extends object = Req,
>(
  engine: IamEngine<TAction, TResource, TRole, TScope, AccessControl.Mode>,
  action: TAction,
  resourceType: TResource,
  opts: IamExpress.IGuardOptions<TScope, TAction, TResource, TReq> = {},
): Middleware {
  iamAssertKnownOptions(opts, GUARD_OPTIONS, { fn: 'iamGuard', framework: 'express' })
  // Every extractor, the defaults included, reads the request as `Req & TReq`, as in `iamAccessMiddleware`.
  const {
    getUserId = (req) => req.user?.id ?? null,
    getEnvironment = iamExtractEnvironment,
    onDenied = (_, res) => forbidden(res),
    // SECURITY: a fixed 500 body, not `next(err)`: without an app error handler, express's finalhandler writes
    // `err.stack` into the response outside production.
    onError = defaultOnError,
    getResourceAttributes,
    // SECURITY: a route that matches a whole path names the file in its wildcard, and a guard mounted with `app.use`
    // names it in the path below the mount. See `defaultGuardResourceId`.
    getResourceId,
    getScope,
    scope: staticScope,
  }: IamExpress.IGuardOptions<TScope, TAction, TResource, TReq> = opts

  const guard: Middleware = async (incoming, res, next) => {
    // NOTE: taken on trust, as in `iamAccessMiddleware`.
    const req = incoming as Req & TReq
    const result = await iamRunAccessCheck(req, getUserId, async (userId) => {
      // SECURITY: each extractor's answer is awaited when it is a promise, as in `iamAccessMiddleware`, and at once, so a
      // rejection reaches `onError` and none is left unhandled.
      // NOTE: one local per answer, awaited in place: each local is a slot of the frame this async callback keeps.
      // SECURITY: the default id is read, and refused where it must be, before any extractor of the app's own runs.
      // See `iamRouteIdFold`.
      const routeId = getResourceId === undefined ? defaultGuardResourceId(req, guard) : undefined
      const fold = getResourceId === undefined ? iamRouteIdFold(routeId) : 'none'
      let scope = staticScope ?? getScope?.(req)
      if (isThenable(scope)) scope = await scope
      let resourceId = getResourceId === undefined ? routeId : getResourceId(req)
      if (isThenable(resourceId)) resourceId = await resourceId
      const attributes = getResourceAttributes
        ? await getResourceAttributes(req, { action, resource: resourceType, resourceId, scope })
        : {}
      iamNoticeNestedAttributes(attributes, 'express', 'iamGuard')
      let environment = getEnvironment(req)
      if (isThenable(environment)) environment = await environment
      refuseScopeInEnvironment(environment)
      const resource = { type: resourceType, id: resourceId, attributes }
      if (fold === 'none') return engine.can(userId, action, resource, environment, scope)
      const attributesOf = getResourceAttributes
        ? (id: string) => getResourceAttributes(req, { action, resource: resourceType, resourceId: id, scope })
        : undefined
      return iamCanRouteId(engine, userId, action, resource, environment, scope, attributesOf, fold)
    })
    if (result.phase !== 'ok') return respondToRefusal(result, req, res, onDenied, onError)
    // SECURITY: as in the middleware above.
    if (answeredAlready(res, GATE_ANSWERED)) return
    // NOTE: outside the check, for the same reason as the middleware above.
    next()
  }
  Object.defineProperty(guard, 'name', { value: `iamGuard ${GUARD_NAME_TAG}.${++guardsMade}` })
  return guard
}

/**
 * Builds an Express router for the duck-iam admin API, as a factory taking `Router` so express is never imported.
 * It reads `req.body` as a body parser left it, so mount it behind one, such as `express.json()`: without it every
 * write is answered 400, as a body that is not a JSON object.
 *
 * @template TAction - Constrains valid action strings.
 * @template TResource - Constrains valid resource strings.
 * @template TRole - Constrains valid role strings.
 * @template TScope - Constrains valid scope strings.
 * @template TReq - What `authorize` and the hooks read on the request beyond {@link Req}, such as Express's `Request`
 *   when one names it as its parameter's type.
 * @param engine - Provides the access engine whose `admin` operations are exposed.
 * @param opts - Must include `authorize`; mounting unauthenticated is rejected.
 * @returns A factory `(Router) => router` that wires admin endpoints on the router `Router` makes, and returns that
 *   router, which Express mounts with no cast.
 * @throws Error when `opts.authorize` is not a function.
 * @example
 * ```ts
 * import express, { Router } from 'express'
 * app.use('/api/access-admin', express.json(), iamAdminRouter(engine, {
 *   authorize: (req) => req.user?.role === 'admin',
 *   onAdminMutation: (e) => auditLog.write(e),
 * })(Router))
 * ```
 * @example
 * Rate limiting is out of scope; compose it at the mount point, e.g. with `express-rate-limit`:
 * ```ts
 * import rateLimit from 'express-rate-limit'
 * const adminLimiter = rateLimit({ windowMs: 60_000, max: 30 })
 * app.use('/api/access-admin', express.json(), adminLimiter, iamAdminRouter(engine, { authorize })(Router))
 * ```
 */
export function iamAdminRouter<
  TAction extends string = string,
  TResource extends string = string,
  TRole extends string = string,
  TScope extends string = string,
  TReq extends object = Req,
>(
  engine: IamEngine<TAction, TResource, TRole, TScope, AccessControl.Mode>,
  opts: IamExpress.IAdminRouterOptions<TReq>,
): <TRouter extends ExpressRouterLike>(Router: () => TRouter) => TRouter {
  if (!opts || typeof opts.authorize !== 'function') {
    throwIamError('IAM_SERVER_ADMIN_AUTHORIZE_REQUIRED', { framework: 'express', fn: 'iamAdminRouter' })
  }
  iamAssertKnownOptions(opts, ADMIN_OPTIONS, { fn: 'iamAdminRouter', framework: 'express' })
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
  const onUnauthorized = opts.onUnauthorized ?? ((_, res) => unauthorized(res))
  const onError = opts.onError ?? defaultOnError
  const onForbidden = (res: Res) => res.status(403).json({ error: 'Forbidden (CSRF check failed)' })
  const onBadRequest = (res: Res, err: Error & { meta: IamError.Meta<'IAM_VALIDATION_FAILED'> }) =>
    res.status(400).json({ error: `Invalid ${err.meta.kind}`, issues: err.meta.issues })
  const effectiveCsrfCheck = iamResolveCsrfCheck(csrfCheck, { fn: 'iamAdminRouter', framework: 'express' })
  iamAssertBooleanOption(includeErrorMessage, 'includeErrorMessage', { fn: 'iamAdminRouter', framework: 'express' })
  const authzOptions = { allowStringActor: allowStringActor === true, getMutationActor }

  /**
   * CSRF + authorize phase shared by {@link gate} and {@link mutate}: answers the response itself and returns
   * `undefined` for any non-'ok' phase, else the authorized result.
   */
  const authorizeOrRespond = async (req: Req & TReq, res: Res): Promise<IamIAdminAuthzOk | undefined> => {
    const authz = await iamRunAdminAuthz(req, effectiveCsrfCheck, authorize, authzOptions)
    if (authz.phase === 'error') {
      await answerError(authz.error, req, res, onError)
      return undefined
    }
    // SECURITY: `csrfCheck` and `authorize` are the app's own, and may answer through `req.res`, as an Express
    // `requireAdmin` reused here does. The caller has had their answer, so neither the operation nor a second answer
    // follows it, whatever `authorize` returned. See `answeredAlready`.
    if (answeredAlready(res, ADMIN_ANSWERED)) return undefined
    if (authz.phase === 'forbidden') {
      onForbidden(res)
      return undefined
    }
    if (authz.phase === 'unauthorized') {
      await answerThrough('onUnauthorized', () => onUnauthorized(req, res), unauthorized, req, res, onError)
      return undefined
    }
    return authz
  }

  /** Read gate: the same CSRF and `authorize` phase as {@link mutate}, with no audit event. */
  const gate = (handler: (req: Req, res: Res) => Promise<void>) => async (incoming: ExpressRequestLike, res: Res) => {
    // NOTE: taken on trust, as in `iamAccessMiddleware`.
    const req = incoming as Req & TReq
    const authz = await authorizeOrRespond(req, res)
    if (!authz) return
    try {
      await handler(req, res)
    } catch (err) {
      await answerError(toError(err), req, res, onError)
    }
  }

  /** Mutation gate: the CSRF and `authorize` phase, then an `onAdminMutation` event on success or failure. */
  const mutate =
    (
      action: IamAdminAudit.Action,
      target: IamAdminAudit.Target,
      getTargetId: ((req: Req) => string | undefined) | undefined,
      handler: (req: Req, who: { actor?: string }) => Promise<unknown>,
    ) =>
    async (incoming: ExpressRequestLike, res: Res) => {
      // NOTE: taken on trust, as in `iamAccessMiddleware`.
      const req = incoming as Req & TReq
      const authz = await authorizeOrRespond(req, res)
      if (!authz) return
      // NOTE: the handler gives the answer, and it is sent once the write is audited, so a request answered while the
      // write ran, as a timeout answers it, is audited as the write went and gets no second answer.
      let answer: unknown
      try {
        answer = await iamWithAdminAudit(
          {
            actor: authz.actor,
            action,
            target,
            targetId: getTargetId?.(req),
            method: req.method ?? '',
            path: req.path ?? req.url ?? '',
            onAdminMutation,
            redactPath,
            onAuditHookError,
            includeErrorMessage,
          },
          async () => {
            const who = await iamSettledAdminActorOptions(authz.actor, getMutationActor)
            // SECURITY: `getMutationActor` is the app's own as well; see `authorizeOrRespond`. Audited as a failure.
            if (headersSent(res)) throw new AnsweredBeforeWrite('the request was answered before the admin write')
            return handler(req, who)
          },
        )
      } catch (err) {
        if (err instanceof AnsweredBeforeWrite) {
          answeredAlready(res, ADMIN_ANSWERED)
          return
        }
        if (answeredAlready(res, WRITE_FAILED_ANSWERED)) {
          await answerError(toError(err), req, res, onError)
          return
        }
        // A rejected body is the caller's mistake: answer 400, since a 500 invites retrying what can never succeed.
        if (hasIamErrorCode(err, 'IAM_VALIDATION_FAILED')) return onBadRequest(res, err)
        // Any other code the registry files under a 4xx, such as a role the store does not hold, is the caller's too.
        const refused = iamAdminClientErrorOf(err)
        if (refused) return res.status(refused.status).json({ code: refused.code, error: refused.error })
        await answerError(toError(err), req, res, onError)
        return
      }
      if (answeredAlready(res, WRITE_RAN_ANSWERED)) return
      res.json(answer)
    }

  return <TRouter extends ExpressRouterLike>(Router: () => TRouter): TRouter => {
    const router = Router()

    router.get(
      '/policies',
      gate(async (_, res) => {
        const policies = await engine.admin.listPolicies()
        noStore(res)
        res.json(policies)
      }),
    )

    router.get(
      '/roles',
      gate(async (_, res) => {
        const roles = await engine.admin.listRoles()
        noStore(res)
        res.json(roles)
      }),
    )

    router.put(
      '/policies',
      mutate(
        'replace',
        'policy',
        // NOTE: not a cast on `body.id`: the event fires even for a refused policy, so the id needs its own check.
        (req) => iamAuditIdOf(req.body),
        async (req, who) => {
          // The document is not checked here: `savePolicy` validates it before writing.
          await engine.admin.savePolicy(req.body as AccessControl.IPolicy<TAction, TResource, TRole>, who)
          return { ok: true }
        },
      ),
    )

    router.put(
      '/roles',
      mutate(
        'replace',
        'role',
        // See the note on `PUT /policies` above.
        (req) => iamAuditIdOf(req.body),
        async (req, who) => {
          await engine.admin.saveRole(req.body as AccessControl.IRole<TAction, TResource, TRole, TScope>, who)
          return { ok: true }
        },
      ),
    )

    router.post(
      '/subjects/:id/roles',
      mutate(
        'create',
        'role-assignment',
        (req) => req.params?.id,
        async (req, who) => {
          iamAssertOnlyFields(req.body, ASSIGN_BODY_FIELDS)
          const scope = iamOptionalStringField(req.body, 'scope')
          await engine.admin.assignRole(
            iamRequirePathParam(req.params?.id, 'id'),
            iamAsRoleLiteral<TRole>(iamRequireStringField(req.body, 'roleId')),
            scope === undefined ? undefined : iamAsScopeLiteral<TScope>(scope),
            who,
          )
          return { ok: true }
        },
      ),
    )

    router.delete(
      '/subjects/:id/roles/:roleId',
      mutate(
        'delete',
        'role-assignment',
        (req) => req.params?.id,
        async (req, who) => {
          await engine.admin.revokeRole(
            iamRequirePathParam(req.params?.id, 'id'),
            iamAsRoleLiteral<TRole>(iamRequirePathParam(req.params?.roleId, 'roleId')),
            undefined,
            who,
          )
          return { ok: true }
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
        (req) => req.params?.id,
        async (req, who) => {
          await engine.admin.revokeRole(
            iamRequirePathParam(req.params?.id, 'id'),
            iamAsRoleLiteral<TRole>(iamRequirePathParam(req.params?.roleId, 'roleId')),
            iamAsScopeLiteral<TScope>(iamRequirePathParam(req.params?.scope, 'scope')),
            who,
          )
          return { ok: true }
        },
      ),
    )

    return router
  }
}

// SECURITY: the option keys each setup reads, so a key it does not read is refused at setup rather than ignored.
// The records are checked against the options types, so a key the types gain must be added here. See
// `iamAssertKnownOptions`.
const ACCESS_OPTIONS: IamKnownOptions<IamExpress.IOptions> = {
  getAction: true,
  getEnvironment: true,
  getResource: true,
  getResourceAttributes: true,
  getScope: true,
  getUserId: true,
  onDenied: true,
  onError: true,
}
const GUARD_OPTIONS: IamKnownOptions<IamExpress.IGuardOptions> = {
  getEnvironment: true,
  getResourceAttributes: true,
  getResourceId: true,
  getScope: true,
  getUserId: true,
  onDenied: true,
  onError: true,
  scope: true,
}
const ADMIN_OPTIONS: IamKnownOptions<IamExpress.IAdminRouterOptions> = {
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
