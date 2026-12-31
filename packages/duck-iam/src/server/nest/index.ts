import type { IamEngine } from '../../core'
import { hasIamErrorCode, throwIamError } from '../../core/errors'
import { toError } from '../../core/errors/normalize'
import type { AccessControl, IamPrimitives, IamRequest } from '../../core/types'
import { refuseScopeInEnvironment } from '../../shared/environment-scope'
import { iamCanRouteId, iamNoticeNestedAttributes, iamRouteIdFold } from '../../shared/guard-check'
import { isThenable } from '../../shared/hook-answer'
import { resourceIdOf, routeParamIdOf, wildcardIdOf } from '../../shared/resource-id'
import {
  iamAsActionLiteral,
  iamAsResourceLiteral,
  iamAsRoleLiteral,
  iamAsScopeLiteral,
} from '../../shared/tenant-literals'
import {
  IAM_UNKNOWN_RESOURCE,
  type IamAdminActor,
  type IamAdminAudit,
  type IamAdminAuthzAnswer,
  type IamResourceAttributesContext,
  iamActionForMethod,
  iamAssertOnlyFields,
  iamAuditIdOf,
  iamDefaultResource,
  iamExtractEnvironment,
  iamIsSubjectId,
  iamOptionalStringField,
  iamPathIsAmbiguous,
  iamRequirePathParam,
  iamRequireStringField,
  iamResolveCsrfCheck,
  iamRunAdminAuthz,
  iamWithAdminAudit,
} from '../generic'
import { iamSettledAdminActorOptions } from '../generic/admin-actor'
import { iamAdminClientErrorOf } from '../generic/admin-client-error'
import { type IamKnownOptions, iamAssertBooleanOption, iamAssertKnownOptions } from '../generic/known-options'

// Reflect.defineMetadata/getMetadata come from reflect-metadata (used by NestJS)
declare namespace Reflect {
  function defineMetadata(key: string, value: unknown, target: object): void
  function getMetadata(key: string, target: object): unknown
  // NOTE: the ES2015 built-in, not reflect-metadata; redeclared because this namespace shadows the global `Reflect`.
  function get(target: object, key: string): unknown
}

// NestJS is a peer dep; these are the minimum shapes the guard touches.

/** Minimal NestJS request shape. */
export interface NestRequest {
  user?: { id?: string; sub?: string; [key: string]: unknown }
  params?: Record<string, string>
  method: string
  /** Express's path. Fastify's request has none. */
  path?: string
  /** Express's matched route. */
  route?: { path?: string }
  /** The URL with its query: Fastify's only path. */
  url?: string
  /** Fastify's matched route; `url` is its template. */
  routeOptions?: { url?: string }
  headers?: Record<string, string | string[] | undefined>
  ip?: string
  /** Populated by session middleware (e.g. express-session). */
  session?: { identityId?: string; id?: string; [key: string]: unknown }
  /** Populated by auth middleware (e.g. duck-auth). */
  identity?: { id?: string; [key: string]: unknown } | null
  [key: string]: unknown
}

/** Minimal NestJS execution context. */
export interface NestExecutionContext {
  switchToHttp(): { getRequest(): NestRequest }
  // NestJS returns Function; we use `object` as the compatible supertype.
  getHandler(): object
  /** The controller class. Nest's context always has it; `infer: true` reads the controller's path from it. */
  getClass?(): object
  /**
   * The transport: `'http'`, `'rpc'`, `'ws'` or `'graphql'`. Nest's context always has it; one without it is read as
   * HTTP. The guard is for HTTP routes, and refuses a decorated handler on any other.
   */
  getType?(): string
}

/**
 * Metadata key for the @IamAuthorize decorator. The guard reads it off the handler, so `@SetMetadata` with it on a
 * method with no `@IamAuthorize` is a requirement too. Set on a controller class, or on a handler over its own
 * `@IamAuthorize`, it is refused: every request to that controller, or to that handler, is denied.
 */
export const IAM_ACCESS_METADATA_KEY = 'duck-iam:authorize'

/** NestJS server integration types. Type-only namespace - zero bundle cost. */
export namespace IamNest {
  /**
   * Builds the error thrown for a refused request, matching every other adapter's "401 without a user" contract
   * (or a CSRF 403, for {@link IAdminOptions.onForbidden}). Return an `HttpException`: Nest's base filter answers any
   * other `Error` with a 500 unless it has `status`, `statusCode` and a boolean `expose`.
   */
  export type RequestErrorBuilder = (request: NestRequest) => Error

  /**
   * Describes the metadata payload attached by the {@link IamAuthorize} decorator.
   *
   * @template TAction - Constrains valid action strings.
   * @template TResource - Constrains valid resource strings.
   * @template TScope - Constrains valid scope strings.
   */
  export interface IAuthorizeMeta<
    TAction extends string = string,
    TResource extends string = string,
    TScope extends string = string,
  > {
    /** Specifies the required action (e.g. `'delete'`, `'manage'`). */
    action?: TAction
    /** Specifies the target resource type (e.g. `'post'`, `'user'`). */
    resource?: TResource
    /** Optional scope constraint applied to the check. */
    scope?: TScope
    /** When `true`, infers action from HTTP method and resource from route path. */
    infer?: boolean
  }

  /**
   * The guard {@link iamNestAccessGuard} builds: a `canActivate` body, which is a Nest `CanActivate` itself as well, so
   * it may be registered as it is, with `APP_GUARD` (`useValue` or `useClass`), `useGlobalGuards` or `@UseGuards`,
   * with no cast. Nest builds a function given to `@UseGuards` or `useClass` as a class when the app starts; an
   * instance it builds is a guard too, and checks each request the same way.
   */
  export type AccessGuard = ((context: NestExecutionContext) => Promise<boolean>) &
    (new () => { readonly canActivate: (context: NestExecutionContext) => Promise<boolean> }) & {
      readonly canActivate: (context: NestExecutionContext) => Promise<boolean>
    }

  /**
   * Options for {@link iamNestAccessGuard}; every extractor has a default.
   *
   * @template TScope - Constrains valid scope strings.
   * @template TAction - Narrows `getResourceAttributes`'s `ctx.action` to the guard's own inferred action type.
   * @template TResource - Narrows `getResourceAttributes`'s `ctx.resource` to the guard's own inferred resource type.
   */
  export interface IGuardOptions<
    TScope extends string = string,
    TAction extends string = string,
    TResource extends string = string,
  > {
    /** Extracts the current user ID from the request. */
    getUserId?: (request: NestRequest) => string | null
    /** Extracts environment context (IP, user-agent, etc.) from the request. */
    getEnvironment?: (request: NestRequest) => IamRequest.IEnvironment
    /**
     * Extracts the resource ID from the request. The default reads the route's `:id`, or else its wildcard. A route
     * that names `:id` beside a wildcard that matched something (`files/:id/*`) is refused.
     */
    getResourceId?: (request: NestRequest) => string | undefined
    /**
     * The scope this check runs under, consulted only when the decorator carries no `scope`. Without either, a scoped
     * grant does not apply and a rule reading `scope` sees none.
     * SECURITY: a scope the request names, in a header, the path, the query or the body, is only a claim, and the guard
     * never loads the record. Take it from the session, or look the record up inside this scope and compare its own
     * scope with it exactly, or deny in a policy when its own scope differs from `$scope` (`SECURITY.md`, Scope
     * sourcing).
     */
    getScope?: (request: NestRequest) => TScope | undefined
    /**
     * Extra `resource.attributes` merged in before `engine.can()`; receives the resolved action, resource and scope.
     * Values must be `AttributeValue`: use `null` for "absent", not `undefined`.
     */
    getResourceAttributes?: (
      request: NestRequest,
      ctx: IamResourceAttributesContext<TAction, TResource, TScope>,
    ) => Readonly<IamPrimitives.Attributes> | Promise<Readonly<IamPrimitives.Attributes>>
    /** Defaults to a 401. */
    onUnauthorized?: RequestErrorBuilder
    /**
     * Handles thrown errors during evaluation; return `true` to allow. Anything else denies, so a hook that only logs
     * and returns what the logger returned denies too. May be async.
     * SECURITY: a refusal is reported here too, and denied whatever this answers: `@IamAuthorize` metadata the guard
     * cannot read, or placed where it does not read it, and `IAM_VALIDATION_FAILED` for the request, such as a path the
     * default id reader or `iamResourceIdOf` refuses. `true` decides only a failure, such as a store that is down.
     */
    onError?: (err: Error, request: NestRequest) => boolean | Promise<boolean>
  }

  /**
   * Required admin gate. `true` or an actor (an object that names the caller, such as `{ id }`) lets the operation
   * proceed; anything else refuses it through `onUnauthorized` (401), a decision or a returned `UnauthorizedException`
   * included, and a throw goes to `onError` (500).
   * Prefer returning the actor over `true`, so the audit event and the write itself record who acted. A bare
   * string is refused unless `allowStringActor` is `true`. See `iamIsNameableActor` and `getMutationActor`.
   */
  export type IAdminAuthorize = (request: NestRequest) => IamAdminAuthzAnswer | Promise<IamAdminAuthzAnswer>

  /** Describes options for {@link createIamAdminOperations}. `authorize` is required. */
  export interface IAdminOptions extends IamAdminAudit.IOptions {
    /** Required. Runs before every admin operation. */
    authorize: IAdminAuthorize
    /** Audit hook fired after every mutation (not the list reads), on success or failure; see {@link IamAdminAudit}. */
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
    /** Defaults to a 401. */
    onUnauthorized?: RequestErrorBuilder
    /** Defaults to a 403. */
    onForbidden?: RequestErrorBuilder
    /**
     * Maps an internal failure (a throwing `authorize`, an engine fault) to the thrown error; defaults to a fixed 500.
     * SECURITY: the default keeps the original only as `cause`; `includeErrorMessage` covers just the audit string.
     */
    onError?: (err: Error, request: NestRequest) => Error
  }
}

/**
 * A handler's authorize metadata, and whether it carries any at all.
 * SECURITY: no decorator allows, but a decorator with unreadable metadata must not, so the two are kept apart.
 */
interface IHandlerMeta {
  /** A `__accessMeta` property or reflect entry existed, or one was recorded, whatever its shape. */
  readonly present: boolean
  /** The metadata, when it is actually usable. */
  readonly meta: IamNest.IAuthorizeMeta | undefined
  /** Why the guard refuses metadata that is present, when it is not that it cannot read it. */
  readonly refusal?: string
}

/**
 * Whether a raw metadata value is a readable {@link IamNest.IAuthorizeMeta}: extra keys pass, but no field the guard
 * reads (`action`, `resource`, `scope`, `infer`) may have the wrong type, since each one steers the decision.
 */
function isAuthorizeMeta(value: unknown): value is IamNest.IAuthorizeMeta {
  // SECURITY: an array passed the field checks below as `{}` does, or as the object its own fields make it, so
  // `Object.assign(['x'], { action, resource })` was checked as that object and `[]` was denied without `onError`.
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false
  const action = Reflect.get(value, 'action')
  const resource = Reflect.get(value, 'resource')
  const scope = Reflect.get(value, 'scope')
  const infer = Reflect.get(value, 'infer')
  if (action !== undefined && typeof action !== 'string') return false
  if (resource !== undefined && typeof resource !== 'string') return false
  if (scope !== undefined && typeof scope !== 'string') return false
  if (infer !== undefined && typeof infer !== 'boolean') return false
  return nearMissOf(value) === undefined
}

/**
 * The first key `meta` holds that is a near miss of one the guard reads and leaves missing, with the key it was meant as.
 * SECURITY: every key is checked, own or inherited, enumerable or not, up to `Object.prototype`, as the guard reads its
 * four through the prototype: read only as own enumerable keys, `actions` held as a getter of a class was skipped.
 * PERF: a plain object, as a literal gives, is walked in place and allocates nothing, since the guard asks on every
 * request.
 */
function nearMissOf(meta: object): readonly [key: string, meant: string] | undefined {
  const proto: unknown = Object.getPrototypeOf(meta)
  if (proto === Object.prototype || proto === null) {
    for (const key in meta) {
      if (!Object.hasOwn(meta, key)) continue
      const meant = metaNearMiss(meta, key)
      if (meant !== undefined) return [key, meant]
    }
    return undefined
  }
  for (let level: object | null = meta; level !== null && level !== Object.prototype; ) {
    for (const key of Object.getOwnPropertyNames(level)) {
      if (level !== meta && key === 'constructor') continue
      const meant = metaNearMiss(meta, key)
      if (meant !== undefined) return [key, meant]
    }
    level = Object.getPrototypeOf(level)
  }
  return undefined
}

/** The four keys the guard reads in `@IamAuthorize` metadata. */
const META_KEYS = ['action', 'resource', 'scope', 'infer'] as const

/**
 * The key the guard reads that `key` of `meta` was most likely meant as: one letter away from it or two letters swapped,
 * in any case (`actions`, `Action`, `acton`, `actoin`), or a name for the resource type (`type`, `resourceType`), when
 * the guard reads that key as `undefined`. `undefined` for one of the four, and for a key of the app's own, which the
 * docs promise stays allowed. Beside a key that is set, a near miss is one of those: `actsOn` next to `action` changes
 * nothing the guard reads.
 * SECURITY: `{ actions: 'approve', resource: 'invoice' }` read as no action, which falls back to the one the method
 * implies, so a user who may create an invoice approved one. A key is missing when the guard reads `undefined` for it,
 * as `{ action: undefined, actsOn: 'approve' }` holds it, since the default then applies the same way.
 * Allocation-free, as the guard asks it on every request.
 */
function metaNearMiss(meta: object, key: string): string | undefined {
  for (let i = 0; i < META_KEYS.length; i++) {
    if (key === META_KEYS[i]) return undefined
  }
  for (let i = 0; i < META_KEYS.length; i++) {
    const known = META_KEYS[i] as string
    if (withinOneEdit(key, known) && defaultApplies(meta, known)) return known
  }
  if (!sameIgnoringCase(key, 'type') && !sameIgnoringCase(key, 'resourceType')) return undefined
  return defaultApplies(meta, 'resource') ? 'resource' : undefined
}

/**
 * Whether the guard reads `known` of `meta` and finds no value, so a default takes its place: it reads `undefined`.
 * Under `infer: true` the guard reads neither `action` nor `resource`, as the method's action and the inferred type
 * apply however they are spelled, so a slip on one of them changes nothing there.
 */
function defaultApplies(meta: object, known: string): boolean {
  if (Reflect.get(meta, known) !== undefined) return false
  return !((known === 'action' || known === 'resource') && Reflect.get(meta, 'infer') === true)
}

/** The char code of an ASCII letter in lower case, any other unchanged. */
function lowerCode(code: number): number {
  return code >= 65 && code <= 90 ? code + 32 : code
}

function sameIgnoringCase(a: string, b: string): boolean {
  if (a.length !== b.length) return false
  for (let i = 0; i < a.length; i++) {
    if (lowerCode(a.charCodeAt(i)) !== lowerCode(b.charCodeAt(i))) return false
  }
  return true
}

/**
 * Whether `a` becomes `b` by at most one inserted, removed or changed letter, or by two letters side by side swapped,
 * in any case.
 * SECURITY: a swap is as common a slip as one letter off, and `{ actoin: 'approve' }` kept in a constant, which
 * TypeScript does not refuse, read as no action, so the method's own one applied.
 */
function withinOneEdit(a: string, b: string): boolean {
  if (Math.abs(a.length - b.length) > 1) return false
  let i = 0
  let j = 0
  let edits = 0
  while (i < a.length && j < b.length) {
    if (lowerCode(a.charCodeAt(i)) === lowerCode(b.charCodeAt(j))) {
      i++
      j++
      continue
    }
    if (++edits > 1) return false
    if (a.length > b.length) i++
    else if (a.length < b.length) j++
    else if (
      i + 1 < a.length &&
      lowerCode(a.charCodeAt(i)) === lowerCode(b.charCodeAt(j + 1)) &&
      lowerCode(a.charCodeAt(i + 1)) === lowerCode(b.charCodeAt(j))
    ) {
      i += 2
      j += 2
    } else {
      i++
      j++
    }
  }
  return edits + (a.length - i) + (b.length - j) <= 1
}

/**
 * Marks a controller method with access requirements, via `reflect-metadata` when available and always as
 * `__accessMeta`, so the guard works without that package.
 *
 * @template TAction - Constrains valid action strings.
 * @template TResource - Constrains valid resource strings.
 * @template TScope - Constrains valid scope strings.
 * @param meta - Configures the access metadata; defaults to `{ infer: true }`.
 * @returns A NestJS `MethodDecorator`.
 * @throws `IAM_SERVER_OPTION_INVALID` (`reason: 'decorated-twice'`) for a second `@IamAuthorize` on one handler.
 */
export function IamAuthorize<
  TAction extends string = string,
  TResource extends string = string,
  TScope extends string = string,
>(
  meta: IamNest.IAuthorizeMeta<TAction, TResource, TScope> = { infer: true } as IamNest.IAuthorizeMeta<
    TAction,
    TResource,
    TScope
  >,
): MethodDecorator {
  return (target, propertyKey, descriptor) => {
    // SECURITY: TypeScript applies stacked decorators to the one descriptor, and each wrote over the last, so only the
    // top `@IamAuthorize` was checked and the other requirement was dropped without a word. The second is refused here,
    // when the class is defined, so the app does not start with it. It reads what the guard reads, so a wrapping
    // decorator between the two, which copies the Reflect entry onto a new function, does not hide the first.
    // SECURITY: a decorator between the two that wraps the method and copies nothing leaves no trace on the new
    // function, so the first is found where it was recorded, by the prototype and the method.
    const value: unknown = descriptor.value
    if (
      ((typeof value === 'function' || (typeof value === 'object' && value !== null)) &&
        rawHandlerMeta(value) !== undefined) ||
      isRecorded(target, propertyKey)
    ) {
      throwIamError('IAM_SERVER_OPTION_INVALID', {
        detail:
          `${String(propertyKey)} carries @IamAuthorize already: a handler takes one. Ask for the other permission ` +
          'with engine.can in the handler, or guard the route with a second guard',
        fn: 'IamAuthorize',
        framework: 'nest',
        option: 'meta',
        reason: 'decorated-twice',
      })
    }
    // SECURITY: a near miss of a key the guard reads, such as `actions`, read as no action, and the method's own one
    // applied. Refused here, so the app does not start with it; the guard denies one set by hand through `onError`.
    const nearMiss = typeof meta === 'object' && meta !== null ? nearMissOf(meta) : undefined
    if (nearMiss !== undefined) {
      const [key, meant] = nearMiss
      throwIamError('IAM_SERVER_OPTION_INVALID', {
        detail: `@IamAuthorize on ${String(propertyKey)} has no key ${JSON.stringify(key)}; did you mean ${JSON.stringify(meant)}?`,
        fn: 'IamAuthorize',
        framework: 'nest',
        option: key,
        reason: 'unknown-option',
      })
    }
    // SECURITY: metadata the guard cannot read denies every request to the handler. Refused here, so the app does not
    // start with it, and nothing the guard would take for no decorator, such as `null`, is ever recorded.
    if (!isAuthorizeMeta(meta)) {
      throwIamError('IAM_SERVER_OPTION_INVALID', {
        detail:
          `@IamAuthorize on ${String(propertyKey)} takes an object with optional string action, resource and scope and ` +
          `boolean infer, got ${meta === null ? 'null' : Array.isArray(meta) ? 'an array' : `a ${typeof meta}`}`,
        fn: 'IamAuthorize',
        framework: 'nest',
        option: 'meta',
        reason: 'not-readable',
      })
    }
    if (Reflect?.defineMetadata) {
      Reflect.defineMetadata(IAM_ACCESS_METADATA_KEY, meta, descriptor.value as object)
    }
    if (descriptor.value != null) {
      Object.defineProperty(descriptor.value, '__accessMeta', { value: meta, configurable: true, writable: true })
      recordAuthorized(target, propertyKey, meta)
    }
    return descriptor
  }
}

/**
 * The methods {@link IamAuthorize} decorated, by the prototype it was handed, as key and metadata pairs, for
 * {@link lostMetaOf}.
 */
const authorizedMethods = new WeakMap<object, [PropertyKey, unknown][]>()

function recordAuthorized(target: unknown, key: PropertyKey, meta: unknown): void {
  if ((typeof target !== 'object' && typeof target !== 'function') || target === null) return
  const methods = authorizedMethods.get(target)
  if (methods === undefined) authorizedMethods.set(target, [[key, meta]])
  else methods.push([key, meta])
}

/** Whether {@link IamAuthorize} was applied to `key` of `target` already. */
function isRecorded(target: unknown, key: PropertyKey): boolean {
  if ((typeof target !== 'object' && typeof target !== 'function') || target === null) return false
  const methods = authorizedMethods.get(target)
  if (methods === undefined) return false
  for (let i = 0; i < methods.length; i++) {
    if ((methods[i] as [PropertyKey, unknown])[0] === key) return true
  }
  return false
}

/** {@link lostMetaOf}'s answer for a handler no recorded method stands at. */
const NOT_FOUND: unique symbol = Symbol('not found')

/**
 * {@link lostMetaOf}'s answer for a handler more than one recorded method stands at: no readable metadata, so the guard
 * denies.
 */
const AMBIGUOUS: unique symbol = Symbol('ambiguous')

/** What {@link lostMetaOf} found for a handler, by the controller it serves. */
const lostMetas = new WeakMap<object, WeakMap<object, unknown>>()

/**
 * The metadata {@link IamAuthorize} gave the method `handler` stands at, or `undefined` for none: `handler` is what a
 * prototype of `controller` holds as its own at a key the decorator was applied to. A handler more than one such
 * method stands at gets {@link AMBIGUOUS}, which the guard cannot read, so it denies.
 * SECURITY: a decorator listed above `@IamAuthorize` that wraps the method in a new function and copies none of its
 * metadata, as a hand-written timing or retry decorator does, left a handler the guard read as undecorated, so the
 * route ran unchecked. An override declared with no decorator of its own stands at its own prototype, and is not
 * taken for the base method.
 * PERF: worked out once per handler and controller; a controller none of whose prototypes was decorated costs a
 * lookup per prototype and allocates nothing.
 */
function lostMetaOf(handler: object, controller: unknown): unknown {
  if (typeof controller !== 'function') return undefined
  let decorated = false
  for (let level: unknown = controller.prototype; isPrototype(level); level = Object.getPrototypeOf(level)) {
    if (authorizedMethods.has(level)) {
      decorated = true
      break
    }
  }
  if (!decorated) return undefined
  let byController = lostMetas.get(handler)
  let found: unknown = byController?.get(controller)
  if (found === undefined) {
    found = NOT_FOUND
    for (let level: unknown = controller.prototype; isPrototype(level); level = Object.getPrototypeOf(level)) {
      for (const [key, meta] of authorizedMethods.get(level) ?? []) {
        const own = Object.getOwnPropertyDescriptor(level, key)
        if (own === undefined || !('value' in own) || own.value !== handler) continue
        found = found === NOT_FOUND ? meta : AMBIGUOUS
      }
    }
    if (byController === undefined) {
      byController = new WeakMap()
      lostMetas.set(handler, byController)
    }
    byController.set(controller, found)
  }
  return found === NOT_FOUND ? undefined : found
}

/** Whether `level` is a prototype a controller's chain walk stops short of: an object below `Object.prototype`. */
function isPrototype(level: unknown): level is object {
  return typeof level === 'object' && level !== null && level !== Object.prototype
}

/**
 * What a handler carries as authorize metadata, as the guard reads it: `__accessMeta`, else the Reflect entry. Also
 * what {@link IamAuthorize} reads to refuse a second decorator, so the two cannot disagree on what is there.
 */
function rawHandlerMeta(handler: object): unknown {
  if ('__accessMeta' in handler) return Reflect.get(handler, '__accessMeta')
  return Reflect?.getMetadata ? Reflect.getMetadata(IAM_ACCESS_METADATA_KEY, handler) : undefined
}

/**
 * Reads a handler's authorize metadata, reporting presence separately from readability. A handler that carries none
 * gets what {@link IamAuthorize} gave the method it stands at; see {@link lostMetaOf}.
 */
function getHandlerMeta(handler: object, controller: unknown): IHandlerMeta {
  const own = rawHandlerMeta(handler)
  const recorded = lostMetaOf(handler, controller)
  // SECURITY: a wrapper above `@IamAuthorize` that put a requirement of its own on the new function hid the recorded
  // one. A wrapper that copies the metadata hands on the same object, and passes.
  if (own !== undefined && recorded !== undefined && own !== recorded) return TWO_REQUIREMENTS_META
  // Only `undefined` (what an unset reflect key answers) means "no decorator"; `null`, `0`, `''` or an array means
  // something was attached, so not `??`.
  const raw = own !== undefined ? own : recorded
  if (raw === undefined) return NO_META
  return { meta: isAuthorizeMeta(raw) ? raw : undefined, present: true }
}

const NO_META: IHandlerMeta = { meta: undefined, present: false }

/**
 * Why the guard cannot take a requirement set with {@link IAM_ACCESS_METADATA_KEY} where it does not read it, or
 * `undefined` when there is none: on the controller class, or on the handler beside a different `__accessMeta`.
 * SECURITY: the guard reads the requirement off the handler alone, `__accessMeta` first. One that `@SetMetadata` set on
 * the controller class was ignored, so every method of it ran unchecked, and one it set on the handler above
 * `@IamAuthorize` was dropped without a word.
 * PERF: no allocation: two reads of the Reflect store and one property read.
 */
function misplacedMetaOf(handler: object, controller: unknown): string | undefined {
  if (!Reflect?.getMetadata) return undefined
  if (typeof controller === 'function' && Reflect.getMetadata(IAM_ACCESS_METADATA_KEY, controller) !== undefined) {
    return CLASS_META
  }
  if (!('__accessMeta' in handler)) return undefined
  const reflected = Reflect.getMetadata(IAM_ACCESS_METADATA_KEY, handler)
  return reflected !== undefined && reflected !== Reflect.get(handler, '__accessMeta') ? TWO_REQUIREMENTS : undefined
}

/** What the guard reports for {@link IAM_ACCESS_METADATA_KEY} on a controller class. */
const CLASS_META =
  `[@gentleduck/iam:nest] the controller class carries ${IAM_ACCESS_METADATA_KEY} metadata, which the guard does ` +
  'not read: put @IamAuthorize on each method instead; denying.'

/** What the guard reports for a handler whose two metadata entries disagree. */
const TWO_REQUIREMENTS =
  `[@gentleduck/iam:nest] the handler carries two requirements: its @IamAuthorize, and ${IAM_ACCESS_METADATA_KEY} ` +
  'metadata a decorator above it set, as @SetMetadata does. A handler takes one; denying.'

const TWO_REQUIREMENTS_META: IHandlerMeta = { meta: undefined, present: true, refusal: TWO_REQUIREMENTS }

/**
 * Builds a NestJS `canActivate` that reads {@link IamAuthorize} metadata off the handler and runs `engine.can(...)`.
 * Handlers without metadata are allowed. It is for HTTP routes: a decorated handler on a microservice, gateway or
 * GraphQL context is refused, whatever `onError` answers.
 *
 * SECURITY: a rule reading `resource.attributes.*` sees only what `getResourceAttributes` returns. Without it a
 * condition that needs a value is false, and a negated one (`neq`, `nin`, `not_contains`, `not_exists`) is true.
 *
 * @template TAction - Constrains valid action strings.
 * @template TResource - Constrains valid resource strings.
 * @template TRole - Constrains valid role strings.
 * @template TScope - Constrains valid scope strings.
 * @param engine - Provides the access engine to consult.
 * @param opts - Configures optional extractors and error handler.
 * @returns The guard: a function for a guard's `canActivate`, which is a guard itself too, through its own `canActivate`.
 * @example
 * ```ts
 * @Injectable()
 * class AccessGuard implements CanActivate {
 *   canActivate = iamNestAccessGuard(engine)
 * }
 * // Or register it as it is:
 * providers: [{ provide: APP_GUARD, useFactory: (engine) => iamNestAccessGuard(engine), inject: [ENGINE] }]
 * ```
 */
export function iamNestAccessGuard<
  TAction extends string = string,
  TResource extends string = string,
  TRole extends string = string,
  TScope extends string = string,
>(
  engine: IamEngine<TAction, TResource, TRole, TScope, AccessControl.Mode>,
  opts: IamNest.IGuardOptions<TScope, TAction, TResource> = {},
): IamNest.AccessGuard {
  // SECURITY: a class that names the factory itself as its `canActivate` has Nest call it with the request's context
  // in place of the engine. It would answer a function, which Nest takes as a yes. Refused here, the request gets a 500.
  if (typeof engine !== 'object' || engine === null || typeof Reflect.get(engine, 'can') !== 'function') {
    throwIamError('IAM_SERVER_OPTION_INVALID', {
      detail: `expected an IamEngine, got ${engine === null ? 'null' : `a ${typeof engine}`}: call iamNestAccessGuard(engine)`,
      fn: 'iamNestAccessGuard',
      framework: 'nest',
      option: 'engine',
      reason: 'not-an-engine',
    })
  }
  iamAssertKnownOptions(opts, GUARD_OPTIONS, { fn: 'iamNestAccessGuard', framework: 'nest' })
  void loadNestCommon()
  const {
    getUserId = (req: NestRequest) => (req.user?.id as string) ?? (req.user?.sub as string) ?? null,
    getEnvironment = (req: NestRequest) => iamExtractEnvironment(req),
    getResourceId,
    getResourceAttributes,
    getScope,
    onUnauthorized = () => nestHttpError('Unauthorized', 401),
    onError = () => false,
  } = opts
  /**
   * Whether `onError` lets the request through.
   * SECURITY: Nest allows on any truthy answer, and a hook that only logs often returns one, such as a winston logger
   * returning itself. Only `true` allows.
   */
  const allowsOnError = async (err: Error, request: NestRequest): Promise<boolean> =>
    (await onError(err, request)) === true
  /**
   * Denies a request the guard refuses on its own reading of the setup or of the request, after `onError` has heard
   * of it, so the operator sees why instead of a silent 403.
   * SECURITY: `onError`'s answer is not taken here. One that answers `true`, to let requests through while the store
   * is down, let every request to a route with a broken decorator through unchecked, signed-out ones included, and
   * any client that sent a path the id reader refuses.
   */
  const refuses = async (err: Error, request: NestRequest): Promise<false> => {
    await onError(err, request)
    return false
  }
  /**
   * A throw inside the check: a refusal of the request, which {@link refuses} denies, or a failure, which `onError`
   * decides.
   * SECURITY: a refusal is `IAM_VALIDATION_FAILED` for the request, whoever threw it: the default id reader, the app's
   * own `getResourceId` through `iamResourceIdOf`, any other extractor, or the engine. Taken from `onError`, one that
   * answers `true` let any client that sent such a path through unchecked.
   */
  const failed = (thrown: unknown, request: NestRequest): Promise<boolean> => {
    // Normalized first: a thrown value may be anything, a Proxy whose every read throws included.
    const err = toError(thrown)
    return hasIamErrorCode(err, 'IAM_VALIDATION_FAILED') && err.meta.kind === 'request'
      ? refuses(err, request)
      : allowsOnError(err, request)
  }

  const check = async (context: NestExecutionContext): Promise<boolean> => {
    const request = context.switchToHttp().getRequest()
    const handler = context.getHandler()
    const controller: unknown = typeof context.getClass === 'function' ? context.getClass() : undefined

    // SECURITY: before the handler's own metadata, so a requirement on the controller class closes its undecorated
    // methods too, whatever `onError` answers.
    const misplaced = misplacedMetaOf(handler, controller)
    if (misplaced !== undefined) return refuses(new Error(misplaced), request)

    const handlerMeta = getHandlerMeta(handler, controller)
    const { meta, present } = handlerMeta

    if (!present) return true // No @IamAuthorize decorator: allow.
    // SECURITY: on any other transport `switchToHttp().getRequest()` is not a request. On a microservice message it is
    // the message's own data, so the sender picked its subject; on a gateway it is the socket, whose `params` hold no
    // message id; on a GraphQL field resolver it is the parent row, whose `user` field was taken for the caller.
    const type: unknown = typeof context.getType === 'function' ? context.getType() : 'http'
    if (type !== 'http') return refuses(new Error(notHttpMessage(type)), request)
    // SECURITY: decorated but unreadable is a check that cannot run, so it is refused, whatever `onError` answers.
    if (meta === undefined) return refuses(new Error(handlerMeta.refusal ?? UNREADABLE_META), request)

    let userId: unknown
    try {
      // Inside its own try, like every other extractor, so a throwing `getUserId` reaches `onError`.
      // SECURITY: awaited when it is async, as the other adapters await theirs. A promise names no subject, so every
      // request got a 401, and its rejection went unhandled, which stops the process under Node's default rule.
      userId = getUserId(request)
      if (isThenable(userId)) userId = await userId
    } catch (err) {
      return failed(err, request)
    }
    // SECURITY: kept outside both try blocks, so `onUnauthorized`'s default 401 reaches Nest's exception filter
    // directly - matching every other adapter's "401 without a user, 403 on deny" - instead of being re-caught
    // below and folded into `onError`'s plain `false` (Nest's default 403 for a guard that returns false).
    // SECURITY: awaited, as the builders below are: one that is async in plain JavaScript or through a cast threw its
    // promise, which Nest answers with a 500, and a rejection went unhandled, which stops the process.
    if (!iamIsSubjectId(userId)) throw await onUnauthorized(request)

    try {
      // `isAuthorizeMeta` proved these are strings, not members of the erased union, so they widen through the named
      // helpers the other adapters use.
      // SECURITY: an undeclared action falls back to the method, as `createIamNextMiddleware` does. Defaulting to
      // 'read' would let `@IamAuthorize({ resource })` on a DELETE route pass on read permission alone.
      const action = iamAsActionLiteral<TAction>(
        meta.infer || meta.action === undefined ? iamActionForMethod(request.method) : meta.action,
      )
      const resource = iamAsResourceLiteral<TResource>(
        meta.infer ? inferResource(request, controller, handler) : (meta.resource ?? 'unknown'),
      )
      // SECURITY: an extractor typed as synchronous may still be async, in plain JavaScript or through a cast. The
      // engine took its promise for the scope, id or environment, and a rejection went unhandled, which stops the
      // process. Each answer is awaited when it is a promise, and at once, so a rejection reaches `onError`.
      // NOTE: one local per answer, awaited in place: each local is a slot of the frame this async guard keeps.
      // SECURITY: the default id is read, and refused where it must be, before any extractor of the app's own runs,
      // so one that fails on such an id cannot turn the refusal into a failure that `onError` decides.
      const routeId =
        getResourceId !== undefined
          ? undefined
          : request.params?.id !== undefined
            ? paramIdOf(request)
            : wildcardOf(request)
      const fold = getResourceId !== undefined ? 'none' : iamRouteIdFold(routeId)

      let scope = (meta.scope === undefined ? undefined : iamAsScopeLiteral<TScope>(meta.scope)) ?? getScope?.(request)
      if (isThenable(scope)) scope = await scope

      let resourceId = getResourceId !== undefined ? getResourceId(request) : routeId
      if (isThenable(resourceId)) resourceId = await resourceId
      const attributes = getResourceAttributes
        ? await getResourceAttributes(request, { action, resource, resourceId, scope })
        : {}
      iamNoticeNestedAttributes(attributes, 'nest', 'iamNestAccessGuard')
      let environment = getEnvironment(request)
      if (isThenable(environment)) environment = await environment
      refuseScopeInEnvironment(environment)
      const checked = { type: resource, id: resourceId, attributes }
      // SECURITY: an id the default read from the route is checked in lower case too. See `iamCanRouteId`.
      const allowed =
        fold === 'none'
          ? await engine.can(userId, action, checked, environment, scope)
          : await iamCanRouteId(
              engine,
              userId,
              action,
              checked,
              environment,
              scope,
              getResourceAttributes
                ? (id: string) => getResourceAttributes(request, { action, resource, resourceId: id, scope })
                : undefined,
              fold,
            )
      // SECURITY: an extractor that answered through `req.res`, as a redirect does, must not have the handler answer
      // again. Refused here, Nest's filter sends nothing for a response that went out already.
      return allowed && !answeredAlready(request, GUARD_ANSWERED)
    } catch (err) {
      return failed(err, request)
    }
  }
  /**
   * The guard: a plain function, so Nest can build it as a class.
   * NOTE: Nest takes a function handed to `@UseGuards` or to `useClass` as a class, and builds it with `new` when the
   * app starts. An async arrow function is no constructor, so the app did not start.
   */
  function guard(context: NestExecutionContext): Promise<boolean> {
    if (new.target !== undefined) return undefined as never
    return check(context)
  }
  // SECURITY: an instance Nest builds is a guard of its own, which checks each request. Under
  // `{ provide: APP_GUARD, useClass: guard }` Nest calls the instance's `canActivate`; with none, it skipped the guard
  // without a word, and every `@IamAuthorize` route ran unchecked.
  ;(guard.prototype as { canActivate: typeof check }).canActivate = check
  // SECURITY: Nest keeps a guard only when it has a `name` or a `canActivate`, and drops any other without a word. An
  // anonymous function registered as it is, through `APP_GUARD` or `useGlobalGuards`, was dropped, so every
  // `@IamAuthorize` route ran unchecked. With a `canActivate` that is itself, it is a guard in every one of those places,
  // `@UseGuards` included, and still the body a guard class assigns to its own `canActivate`.
  // NOTE: a function declaration is a constructor at run time, which TypeScript does not type; the cast says so.
  return Object.assign(guard, { canActivate: guard }) as IamNest.AccessGuard
}

/** What the guard reports for a decorated handler that runs on a transport other than HTTP. */
function notHttpMessage(type: unknown): string {
  return (
    `[@gentleduck/iam:nest] @IamAuthorize on a ${typeof type === 'string' ? JSON.stringify(type) : 'non-HTTP'} ` +
    'handler: the guard reads the request of an HTTP route, and checks no other transport. Call engine.can in the ' +
    'handler; denying.'
  )
}

/** What the guard reports for a handler whose `@IamAuthorize` metadata it cannot read. */
const UNREADABLE_META =
  '[@gentleduck/iam:nest] handler carries @IamAuthorize metadata that is not readable ' +
  '(expected an object with optional string action/resource/scope and boolean infer); denying.'

/**
 * The path a wildcard route, such as `@Get('files/*')`, matched. The guard reads it when the route names no `:id`, as
 * it reads the list Express 5's `/files/*id` gives. On Fastify it is `params['*']`, and `/files/` itself names no file.
 * On Express, Nest renames a wildcard, `/files/{*path}` at the end, the name its own warning recommends, and
 * `/files/*path9/raw` in the middle, so it is the one wildcard of the matched route, whatever its name: see
 * `wildcardIdOf`. On Express 4 it stays unnamed, as `params[0]`.
 * SECURITY: read only as `params.id`, the check ran with no id, and a deny on `secret.txt` never fired. Read only at
 * the end of the route, a `*` mid-path was checked with no id the same way. A route with two wildcards is refused.
 */
function wildcardOf(request: NestRequest): string | undefined {
  const params = request.params
  const fastify = params?.['*']
  if (fastify !== undefined) return fastify === '' ? undefined : resourceIdOf(fastify)
  // A route whose template cannot be read refuses the request: `null` is no template `wildcardIdOf` reads.
  const route = request.route
  const template = route !== undefined ? (route?.path ?? null) : request.routeOptions?.url
  return wildcardIdOf(template, params)
}

/**
 * The route's `:id`.
 * SECURITY: beside a wildcard that matched something, as `@Get('files/:id/*')`, the handler may open the rest of the
 * path rather than the `id`, and the guard cannot tell which names the resource, so the request is refused. With no
 * route template to read, the `id` is read as before.
 * @throws `IAM_VALIDATION_FAILED` for such a route, or for a path {@link resourceIdOf} refuses.
 */
function paramIdOf(request: NestRequest): string | undefined {
  const params = request.params as Record<string, unknown>
  const fastify = params['*']
  if (fastify !== undefined) {
    if (fastify !== '') {
      throwIamError('IAM_VALIDATION_FAILED', {
        kind: 'request',
        issues: [
          'resource.id: the route names :id beside a wildcard, and the guard cannot tell which names the resource; ' +
            'pass getResourceId',
        ],
      })
    }
    return resourceIdOf(params.id as string | string[])
  }
  const route = request.route
  const template = route !== undefined ? (route?.path ?? null) : request.routeOptions?.url
  return template === undefined ? resourceIdOf(params.id as string | string[]) : routeParamIdOf(template, params)
}

/**
 * The path the request went to: Express's `path`, or Fastify's `url` without its query.
 * SECURITY: `@nestjs/platform-fastify` hands over Fastify's request, which has no `path`. Read as Express's, every route
 * was `/`, and an ambiguous path was never refused.
 */
function requestPath(request: NestRequest): string | undefined {
  if (typeof request.path === 'string') return request.path
  if (typeof request.url !== 'string') return undefined
  const end = request.url.search(/[?#]/)
  return end === -1 ? request.url : request.url.slice(0, end)
}

/** The template of the route that matched: Express's `route.path`, or Fastify's `routeOptions.url`. */
function routeTemplate(request: NestRequest): string | undefined {
  const template = request.route?.path ?? request.routeOptions?.url
  return typeof template === 'string' ? template : undefined
}

/** The non-empty segments of a route path. */
function segmentsOf(path: string): string[] {
  return path.split('/').filter((segment: string) => segment.length > 0)
}

/**
 * Router syntax in a segment of a route path: a wildcard `*`, a group `{}`, a regular expression `()` or `[]`, a
 * modifier `?`, `+` or `!`, a parameter `:` past the segment's start, an escape `\`, or a `%`.
 */
const ROUTER_SYNTAX = /[*{}()[\]?+!:\\%]/

/**
 * Resource type from the first literal segment of a route path: `root` with none.
 * SECURITY: a segment with router syntax in it gives {@link IAM_UNKNOWN_RESOURCE}. It matches other text than itself,
 * so it names no type: `'*'` is the engine's wildcard pattern, and read as text, `@Controller('posts{/:slug}')` was the
 * type `posts{`, which a deny on `posts` does not cover.
 */
function typeOfSegments(segments: readonly string[]): string {
  const first = segments.find((segment: string) => !segment.startsWith(':'))
  if (first === undefined) return 'root'
  return ROUTER_SYNTAX.test(first) ? IAM_UNKNOWN_RESOURCE : first
}

/** Nest's metadata key for the paths `@Controller()` and `@Get()` record: `PATH_METADATA` in `@nestjs/common`. */
const NEST_PATH_METADATA = 'path'

/** Nest's metadata key for the host `@Controller({ host })` records: `HOST_METADATA` in `@nestjs/common`. */
const NEST_HOST_METADATA = 'host'

/** One path Nest registers a handler at, from the controller's path and the handler's, and the type it names. */
interface IOwnPath {
  readonly segments: readonly string[]
  readonly type: string
}

/**
 * What a route's own paths say about its type: the one type they all name, or the paths, for the template to pick
 * from, or `absent` for a context that carries no paths, which Nest's router never runs.
 */
type IOwnRoute =
  | { readonly kind: 'absent' }
  | { readonly kind: 'type'; readonly type: string }
  | { readonly kind: 'paths'; readonly paths: readonly IOwnPath[]; readonly byTemplate: Map<string, string> }

const ABSENT: IOwnRoute = { kind: 'absent' }
const UNREADABLE: IOwnRoute = { kind: 'type', type: IAM_UNKNOWN_RESOURCE }

/** The templates a route keeps the answer for. Nest registers a route at a few of them, so this is never reached. */
const MAX_TEMPLATES = 32

/**
 * The answers by handler, then by controller class: a handler a base class declares serves every controller that
 * extends it.
 */
const ownRoutes = new WeakMap<object, WeakMap<object, IOwnRoute>>()

/** The paths `target` records: `undefined` for none, `null` for what is not a string or a non-empty list of them. */
function nestPathsOf(target: object): readonly string[] | null | undefined {
  const raw: unknown = Reflect?.getMetadata ? Reflect.getMetadata(NEST_PATH_METADATA, target) : undefined
  if (raw === undefined) return undefined
  if (typeof raw === 'string') return [raw]
  return Array.isArray(raw) && raw.length > 0 && raw.every((path) => typeof path === 'string') ? raw : null
}

/**
 * The paths Nest registers a handler at, below the global prefix, the version and the module's path: every pair of
 * a controller path and a handler path, as Nest's `RoutePathFactory` joins them.
 */
function ownRouteOf(controller: object, handler: object): IOwnRoute {
  let byController = ownRoutes.get(handler)
  let route = byController?.get(controller)
  if (route !== undefined) return route
  const controllerPaths = nestPathsOf(controller)
  const handlerPaths = nestPathsOf(handler)
  if (controllerPaths === undefined || handlerPaths === undefined) {
    route = ABSENT
  } else if (controllerPaths === null || handlerPaths === null) {
    route = UNREADABLE
  } else {
    // SECURITY: a controller bound to a host serves its routes on that host alone, so none of them is the home page.
    const hosted = Reflect?.getMetadata ? Reflect.getMetadata(NEST_HOST_METADATA, controller) !== undefined : false
    const paths = controllerPaths.flatMap((controllerPath) =>
      handlerPaths.map((handlerPath) => {
        const segments = [...segmentsOf(controllerPath), ...segmentsOf(handlerPath)]
        const type = typeOfSegments(segments)
        return { segments, type: hosted && type === 'root' ? IAM_UNKNOWN_RESOURCE : type }
      }),
    )
    const type = paths[0]?.type ?? IAM_UNKNOWN_RESOURCE
    // A route that is `root` by its own paths is the home page only where nothing sits in front of them, which the
    // template says, so it is left to the template.
    route =
      type !== 'root' && paths.every((path) => path.type === type)
        ? { kind: 'type', type }
        : { byTemplate: new Map(), kind: 'paths', paths }
  }
  if (byController === undefined) {
    byController = new WeakMap()
    ownRoutes.set(handler, byController)
  }
  byController.set(controller, route)
  return route
}

/**
 * The type of the one path, of several, that the matched template ends in.
 * SECURITY: when none does, or paths of different types do, nothing says which one matched, and it is refused.
 */
/** What Nest on Express 5 renames a legacy `*` to: `{*path}` at the end of a route, `*path<offset>` within one. */
const RENAMED_STAR = /^(?:\{\*[A-Za-z_$][\w$]*\}|\*[A-Za-z_$][\w$]*)$/

/**
 * Whether `own`, a segment of the route's own path, is the one the matched template holds as `matched`: the same text,
 * or a legacy `*` that Nest renamed.
 * SECURITY: compared as text, `@Get('files/*')` under `@Controller(['posts', 'articles'])` matched no own path on
 * Express 5 and every request on it was refused. Only a wildcard stands for a wildcard, and every literal segment
 * must still be equal.
 */
function sameSegment(own: string, matched: string | undefined): boolean {
  return own === matched || (own === '*' && matched !== undefined && RENAMED_STAR.test(matched))
}

function typeByTemplate(route: { paths: readonly IOwnPath[]; byTemplate: Map<string, string> }, template: string) {
  const known = route.byTemplate.get(template)
  if (known !== undefined) return known
  const segments = segmentsOf(template)
  let type: string | undefined
  for (const path of route.paths) {
    const offset = segments.length - path.segments.length
    if (offset < 0 || !path.segments.every((segment, i) => sameSegment(segment, segments[offset + i]))) continue
    // SECURITY: a path with no literal segment is `root` only at the root of the app. Under a RouterModule path, a
    // global prefix or a URI version, which the template starts with, a user who may read the home page read it.
    const matched = path.type === 'root' && offset !== 0 ? IAM_UNKNOWN_RESOURCE : path.type
    if (type !== undefined && type !== matched) {
      type = IAM_UNKNOWN_RESOURCE
      break
    }
    type = matched
  }
  type ??= IAM_UNKNOWN_RESOURCE
  if (route.byTemplate.size < MAX_TEMPLATES) route.byTemplate.set(template, type)
  return type
}

/**
 * Resource type from the route's own path: the first literal segment of the controller's path and the handler's.
 * SECURITY: the matched template starts with the global prefix, the URI version and the RouterModule path. Read from
 * it, every route under `app.setGlobalPrefix('api')` was the type `api`, and a deny on `admin` never fired.
 * SECURITY: a route with no literal segment of its own is `root`, the home page's type, only at the root of the app:
 * under a RouterModule path, a global prefix, a URI version or a host it is refused, and needs
 * `@IamAuthorize({ resource })`.
 * A context with no paths to read, which Nest's router never runs, falls back to the template's first literal segment,
 * else to {@link iamDefaultResource} on the raw path.
 */
function inferResource(request: NestRequest, controller: unknown, handler: object): string {
  const path = requestPath(request)
  // SECURITY: before the template branch: a matched template does not make an ambiguous target safe
  // (`/public/../admin` matches `/public/*`).
  if (path !== undefined && iamPathIsAmbiguous(path)) return IAM_UNKNOWN_RESOURCE
  const route = typeof controller === 'function' ? ownRouteOf(controller, handler) : ABSENT
  if (route.kind === 'type') return route.type
  const template = routeTemplate(request)
  if (route.kind === 'paths') return template === undefined ? IAM_UNKNOWN_RESOURCE : typeByTemplate(route, template)
  if (template === undefined) return iamDefaultResource(path).type
  return typeOfSegments(segmentsOf(template))
}

/** DI token for the access Engine in NestJS. */
export const IAM_ACCESS_ENGINE_TOKEN = 'ACCESS_ENGINE'

/**
 * Builds a NestJS provider descriptor bound to {@link IAM_ACCESS_ENGINE_TOKEN}.
 *
 * @template TAction - Constrains valid action strings.
 * @template TResource - Constrains valid resource strings.
 * @template TRole - Constrains valid role strings.
 * @template TScope - Constrains valid scope strings.
 * @template TMode - Inferred from `factory`, so the engine keeps the type of its mode.
 * @param factory - Provides the sync or async engine factory.
 * @returns A `{ provide, useFactory }` descriptor for NestJS DI.
 */
export function createIamEngineProvider<
  TAction extends string = string,
  TResource extends string = string,
  TRole extends string = string,
  TScope extends string = string,
  TMode extends AccessControl.Mode = 'production',
>(
  factory: () =>
    | IamEngine<TAction, TResource, TRole, TScope, TMode>
    | Promise<IamEngine<TAction, TResource, TRole, TScope, TMode>>,
) {
  return {
    provide: IAM_ACCESS_ENGINE_TOKEN,
    useFactory: factory,
  }
}

/** The notices {@link answeredAlready} has logged, so each is logged once per process. */
const answeredNoticed = new Set<string>()

/** What the guard logs when the request was answered before its check ended. */
const GUARD_ANSWERED = 'guard: the request was answered before the access check ended, so the handler did not run'

/** What the admin operations log when the request was answered before the operation. */
const ADMIN_ANSWERED =
  'admin operations: the request was answered by csrfCheck, authorize or getMutationActor, so the admin ' +
  'operation did not run. Refuse by returning false from authorize.'

/**
 * Whether code of the app's own has answered the request already, logging `notice` the first time. On Express, Nest
 * hands over Express's request, whose `res` reports it; Fastify's request has no `res`, so there it never has.
 * SECURITY: an `authorize` or `getMutationActor` that answers through `req.res`, as an Express `requireAdmin` reused
 * there does, has told the caller the request was refused. The operation must not run after that, whatever it returned,
 * and neither may a handler after an extractor answered.
 */
function answeredAlready(request: NestRequest, notice: string): boolean {
  const res: unknown = Reflect.get(request, 'res')
  if (typeof res !== 'object' || res === null || Reflect.get(res, 'headersSent') !== true) return false
  if (!answeredNoticed.has(notice)) {
    answeredNoticed.add(notice)
    try {
      console.warn(`[@gentleduck/iam:nest] ${notice}`)
    } catch {
      // Nothing is left to report to.
    }
  }
  return true
}

/**
 * Builds an error Nest's base filter answers with `statusCode` and this message: below 500, Nest's own
 * `HttpException` once {@link loadNestCommon} has loaded it, else an `Error`.
 * SECURITY: the filter logs every error that is no `HttpException` as an unhandled ERROR with its stack, so each
 * signed-out request to an `@IamAuthorize` route, which anyone can send, wrote one, and the logs could be filled at
 * will. An `HttpException` is answered and not logged. A 500 stays an `Error`, which is logged.
 * NOTE: up to Nest 11 the filter reads `statusCode` alone; from Nest 12 an `Error` also needs `status` and a boolean
 * `expose`, as the `http-errors` package sets them. Without all three it answers 500. The `HttpException` carries them
 * too, so a filter of another copy of `@nestjs/common`, to which it is no `HttpException`, still answers its status.
 */
function adminHttpError(message: string, statusCode: number): Error {
  const fields = { expose: statusCode < 500, status: statusCode, statusCode }
  const HttpException = statusCode < 500 ? nestHttpException : undefined
  if (HttpException === undefined) return Object.assign(new Error(message), fields)
  return Object.assign(new HttpException({ message, statusCode }, statusCode), fields)
}

/** Nest's `HttpException`, once {@link loadNestCommon} has loaded `@nestjs/common` from here. */
let nestHttpException: (new (response: object, status: number) => Error) | undefined

/** The one load of `@nestjs/common`, started when a guard or the admin operations are built. */
let nestCommonLoad: Promise<void> | undefined

/**
 * Loads `@nestjs/common`, which every Nest app has, for its `HttpException`. Where it cannot be loaded from this
 * package, as under a package manager that keeps undeclared packages out of reach, the errors stay plain `Error`s.
 * NOTE: imported when first asked, not at the top of the module, so this entry loads without it.
 */
function loadNestCommon(): Promise<void> {
  nestCommonLoad ??= import('@nestjs/common').then(
    (common: unknown) => {
      const HttpException: unknown =
        typeof common === 'object' && common !== null ? Reflect.get(common, 'HttpException') : undefined
      if (typeof HttpException === 'function') nestHttpException = HttpException as typeof nestHttpException
    },
    () => undefined,
  )
  return nestCommonLoad
}

/** {@link adminHttpError}, once {@link loadNestCommon} has settled. */
async function nestHttpError(message: string, statusCode: number): Promise<Error> {
  await loadNestCommon()
  return adminHttpError(message, statusCode)
}

/**
 * Builds admin operations to wire into `@Controller` methods, since Nest routes by decorator, not router.
 * Requires `authorize` at construction, so the controller cannot be built unguarded.
 * SECURITY: `listPolicies` and `listRoles` say `Cache-Control: no-store` on Express, through `req.res`. A Fastify
 * request carries no reply, so there put `@Header('Cache-Control', 'no-store')` on the two controller methods.
 *
 * @template TAction - Constrains valid action strings.
 * @template TResource - Constrains valid resource strings.
 * @template TRole - Constrains valid role strings.
 * @template TScope - Constrains valid scope strings.
 * @param engine - Provides the access engine whose `admin` operations are exposed.
 * @param opts - Must include `authorize`.
 * @returns A record of `(req, ...args) => Promise` admin handlers.
 * @throws Error when `opts.authorize` is not a function.
 * @example
 * ```ts
 * @Controller('admin')
 * class IamAdminController {
 *   private h = createIamAdminOperations(engine, {
 *     authorize: (req) => isAdmin(req.user),
 *     onAdminMutation: (e) => auditLog.write(e),
 *   })
 *   @Get('policies') listPolicies(@Req() req) { return this.h.listPolicies(req) }
 * }
 * ```
 * @example
 * Rate limiting is out of scope; compose with `@nestjs/throttler` or a global guard (pseudocode):
 * ```ts
 * @UseGuards(ThrottlerGuard)
 * @Throttle({ default: { limit: 30, ttl: 60_000 } })
 * @Controller('admin') class IamAdminController { ... }
 * ```
 */
export function createIamAdminOperations<
  TAction extends string = string,
  TResource extends string = string,
  TRole extends string = string,
  TScope extends string = string,
>(engine: IamEngine<TAction, TResource, TRole, TScope, AccessControl.Mode>, opts: IamNest.IAdminOptions) {
  if (!opts || typeof opts.authorize !== 'function') {
    throwIamError('IAM_SERVER_ADMIN_AUTHORIZE_REQUIRED', { framework: 'nest', fn: 'createIamAdminOperations' })
  }
  iamAssertKnownOptions(opts, ADMIN_OPTIONS, { fn: 'createIamAdminOperations', framework: 'nest' })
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
  const effectiveCsrfCheck = iamResolveCsrfCheck(csrfCheck, { fn: 'createIamAdminOperations', framework: 'nest' })
  iamAssertBooleanOption(includeErrorMessage, 'includeErrorMessage', {
    fn: 'createIamAdminOperations',
    framework: 'nest',
  })
  const authzOptions = { allowStringActor: allowStringActor === true, getMutationActor }

  void loadNestCommon()
  const onUnauthorized = opts.onUnauthorized ?? (() => nestHttpError('Unauthorized', 401))
  const onForbidden = opts.onForbidden ?? (() => nestHttpError('Forbidden (CSRF check failed)', 403))
  // The original rides along as `cause`: kept for a logger that walks the chain, out of the response.
  const onError =
    opts.onError ?? ((err: Error) => Object.assign(adminHttpError('Internal server error', 500), { cause: err }))

  /**
   * A validation failure becomes a 400 carrying `issues`, which describe the caller's own document and are safe to
   * return; on a write, any other code the registry files under a 4xx becomes that status, carrying the code; anything
   * else goes through `onError`. A read takes nothing from the caller, so a 4xx code there is the store's fault.
   */
  const asThrowable = async (err: unknown, req: NestRequest, write: boolean): Promise<Error> => {
    await loadNestCommon()
    if (hasIamErrorCode(err, 'IAM_VALIDATION_FAILED')) {
      return Object.assign(adminHttpError(`Invalid ${err.meta.kind}`, 400), { cause: err, issues: err.meta.issues })
    }
    const refused = write ? iamAdminClientErrorOf(err) : undefined
    if (refused) {
      return Object.assign(adminHttpError(`${refused.error}: ${refused.code}`, refused.status), {
        cause: err,
        code: refused.code,
      })
    }
    return await onError(toError(err), req)
  }

  /**
   * The shared {@link iamRunAdminAuthz} gate, returning the nameable actor for the audit event.
   * Throws `onForbidden` (CSRF), `onUnauthorized` (refused), or `onError` (a throwing `authorize`).
   */
  const gateWithActor = async (req: NestRequest): Promise<IamAdminActor | undefined> => {
    // SECURITY: CSRF runs before authorize, so a cookie-based authorize cannot be ridden by a cross-origin POST.
    const authz = await iamRunAdminAuthz(req, effectiveCsrfCheck, authorize, authzOptions)
    // SECURITY: each builder is awaited before its error is thrown. One that is async in plain JavaScript or through a
    // cast threw its promise, which Nest answers with a 500, and a rejection went unhandled, which stops the process.
    // One that fails throws its own error.
    // A throwing `authorize` is a server fault, not the caller's: `onError` gives it a status, keeping it as `cause`.
    if (authz.phase === 'error') throw await onError(authz.error, req)
    if (authz.phase === 'forbidden') throw await onForbidden(req)
    // SECURITY: refused once the request was answered, whatever `authorize` returned. Nest's filter sends nothing for a
    // response that went out already, so the error thrown only stops the operation.
    if (authz.phase === 'unauthorized' || answeredAlready(req, ADMIN_ANSWERED)) throw await onUnauthorized(req)
    return authz.actor
  }

  /** Runs a mutation through the audit wrapper, so the event lands even when the handler throws. */
  const runMutation = async <T>(
    req: NestRequest,
    action: IamAdminAudit.Action,
    target: IamAdminAudit.Target,
    targetId: string | undefined,
    handler: (who: { actor?: string }) => Promise<T>,
  ): Promise<T> => {
    // A gate refusal throws before the wrapper, so no audit event fires: the mutation never started.
    const actor = await gateWithActor(req)
    // Shared audit wrapper.
    try {
      return await iamWithAdminAudit(
        {
          actor,
          action,
          target,
          targetId,
          method: req.method,
          path: routeTemplate(req) ?? requestPath(req) ?? '',
          onAdminMutation,
          redactPath,
          onAuditHookError,
          includeErrorMessage,
        },
        async () => {
          const who = await iamSettledAdminActorOptions(actor, getMutationActor)
          // SECURITY: `getMutationActor` is the app's own as well; see `gateWithActor`. Audited as a failure.
          if (answeredAlready(req, ADMIN_ANSWERED)) throw new Error('the request was answered before the admin write')
          return handler(who)
        },
      )
    } catch (err) {
      // The wrapper has already audited the failure; `asThrowable` only decides what the framework sees.
      throw await asThrowable(err, req, true)
    }
  }

  /** Read gate: the same CSRF and `authorize` phase as a mutation, and the same error mapping, with no audit event. */
  const runRead = async <T>(req: NestRequest, read: () => Promise<T>): Promise<T> => {
    await gateWithActor(req)
    let answer: T
    try {
      answer = await read()
    } catch (err) {
      throw await asThrowable(err, req, false)
    }
    noStore(req)
    return answer
  }

  return {
    async listPolicies(req: NestRequest) {
      return runRead(req, () => engine.admin.listPolicies())
    },
    async listRoles(req: NestRequest) {
      return runRead(req, () => engine.admin.listRoles())
    },
    async savePolicy(req: NestRequest, body: AccessControl.IPolicy<TAction, TResource, TRole>) {
      // `iamAuditIdOf`, not a cast: the declared type is only what the controller promises, not the JSON that arrived.
      return runMutation(req, 'replace', 'policy', iamAuditIdOf(body), async (who) => {
        await engine.admin.savePolicy(body, who)
        return { ok: true as const }
      })
    },
    async saveRole(req: NestRequest, body: AccessControl.IRole<TAction, TResource, TRole, TScope>) {
      return runMutation(req, 'replace', 'role', iamAuditIdOf(body), async (who) => {
        await engine.admin.saveRole(body, who)
        return { ok: true as const }
      })
    },
    /**
     * Validates the id and body at the edge, since `@Param`/`@Body` types are unchecked promises; inside `runMutation`,
     * so a refusal is audited as a failure.
     */
    async assignRole(req: NestRequest, subjectId: string, body: { roleId: TRole; scope?: TScope }) {
      return runMutation(req, 'create', 'role-assignment', subjectId, async (who) => {
        iamAssertOnlyFields(body, ASSIGN_BODY_FIELDS)
        const scope = iamOptionalStringField(body, 'scope')
        await engine.admin.assignRole(
          iamRequirePathParam(subjectId, 'id'),
          iamAsRoleLiteral<TRole>(iamRequireStringField(body, 'roleId')),
          scope === undefined ? undefined : iamAsScopeLiteral<TScope>(scope),
          who,
        )
        return { ok: true as const }
      })
    },
    async revokeRole(req: NestRequest, subjectId: string, roleId: TRole) {
      return runMutation(req, 'delete', 'role-assignment', subjectId, async (who) => {
        await engine.admin.revokeRole(
          iamRequirePathParam(subjectId, 'id'),
          iamAsRoleLiteral<TRole>(iamRequirePathParam(roleId, 'roleId')),
          undefined,
          who,
        )
        return { ok: true as const }
      })
    },
    // SECURITY: here, so a scoped revoke runs the CSRF check, `authorize` and audit, as every other write does.
    async revokeScopedRole(req: NestRequest, subjectId: string, roleId: TRole, scope: TScope) {
      return runMutation(req, 'delete', 'role-assignment', subjectId, async (who) => {
        await engine.admin.revokeRole(
          iamRequirePathParam(subjectId, 'id'),
          iamAsRoleLiteral<TRole>(iamRequirePathParam(roleId, 'roleId')),
          iamAsScopeLiteral<TScope>(iamRequirePathParam(scope, 'scope')),
          who,
        )
        return { ok: true as const }
      })
    },
  }
}

// SECURITY: the option keys each setup reads, so a key it does not read is refused at setup rather than ignored.
// The records are checked against the options types, so a key the types gain must be added here. See
// `iamAssertKnownOptions`.
const GUARD_OPTIONS: IamKnownOptions<IamNest.IGuardOptions> = {
  getEnvironment: true,
  getResourceAttributes: true,
  getResourceId: true,
  getScope: true,
  getUserId: true,
  onError: true,
  onUnauthorized: true,
}
const ADMIN_OPTIONS: IamKnownOptions<IamNest.IAdminOptions> = {
  allowStringActor: true,
  authorize: true,
  csrfCheck: true,
  getMutationActor: true,
  includeErrorMessage: true,
  onAdminMutation: true,
  onAuditHookError: true,
  onError: true,
  onForbidden: true,
  onUnauthorized: true,
  redactPath: true,
}

/** The fields `POST /subjects/:id/roles` reads; a body with any other is refused with 400. */
const ASSIGN_BODY_FIELDS: readonly string[] = ['roleId', 'scope']

/**
 * Says `Cache-Control: no-store` on the response of an Express request, which carries it as `req.res`.
 * SECURITY: the admin reads answered with no Cache-Control, so a cache in front of the app with a TTL rule that ignores
 * cookies kept the policy catalog and handed it to anyone.
 * NOTE: a Fastify request carries no reply, so there the controller says it, with `@Header('Cache-Control', 'no-store')`.
 */
function noStore(req: NestRequest): void {
  const res: unknown = (req as { res?: unknown }).res
  if (typeof res !== 'object' || res === null) return
  const setHeader: unknown = (res as { setHeader?: unknown }).setHeader
  if (typeof setHeader === 'function') setHeader.call(res, 'Cache-Control', 'no-store')
}
