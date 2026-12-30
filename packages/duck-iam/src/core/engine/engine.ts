import { IamLRUCache, iamSteadyNow } from '../../shared/cache'
import { iamBuildPermissionKey } from '../../shared/keys'
import { IAM_RESERVED_REFUSAL_REASON, iamIsReservedRefusal } from '../../shared/reserved'
import { iamClearSharedCaches } from '../../shared/shared-caches'
import { iamAsActionLiteral, iamAsResourceLiteral, iamAsRoleLiteral } from '../../shared/tenant-literals'
import { isKeepableText } from '../../shared/well-formed'
import { hasIamErrorCode, throwIamError } from '../errors'
import { toErrorMessage } from '../errors/normalize'
import { VALID_POLICY_COMBINES } from '../evaluate'
import { evaluate } from '../evaluate/evaluate'
import {
  assertFailOpenOptIn,
  assertOwnRequest,
  assertReadableRequest,
  assertReadableRows,
} from '../evaluate/evaluate.libs'
import type { Explain } from '../explain'
import { isPlain, readField } from '../resolve/resolve'
import type { AccessControl, IamAdapter, IamClient, IamRequest } from '../types'
import { lookup } from './compiled/compiled.lookup'
import type { CompiledTable } from './compiled/compiled.types'
import { type Bound, buildBoundEngine, type ISharedTarget } from './engine.bound'
import { readEngineConfig, warnFailOpenOnce } from './engine.config'
import {
  DEFAULT_HOOK_TIMEOUT_MS,
  emitMetrics,
  type IHookBudget,
  reportToPolicyHook,
  safeHookCall,
  settledBox,
  thenOf,
} from './engine.hooks'
import {
  applyInvalidateEvent,
  type IEngineCacheBag,
  type IEngineInFlightBag,
  type IInvalidateOptions,
  type IOwnPublish,
  invalidateAll,
  invalidateEverySubject,
  invalidatePolicies,
  invalidateRoles,
  invalidateSubject,
} from './engine.invalidation'
import {
  assertNonEmptyStringParam,
  assertReadableChecks,
  callAdapter,
  createAdmin,
  detachedDecision,
  detachedLoaded,
  detachedSubject,
  detachedTrace,
  enrichSubjectWithScopedRoles,
  environmentWithNow,
  joinInFlight,
  NO_GRANTS,
  ownCopy,
  plainCopy,
  plainParts,
  plainRequest,
  plainWith,
  quoted,
  readableRejection,
  refusedWrite,
  reportableRequest,
  reportableSubject,
  reportDeadConditionPaths,
  reportDeadPolicyTargets,
  reportUnmatchableRules,
  reportUnreachableRoleTargets,
  rowCapsOf,
  runSingleFlight,
  VALID_MODES,
  VALID_SCOPE_COMBINES,
  VALID_SCOPE_MODES,
  withFields,
  withinTimeout,
  withRoles,
  withSubject,
} from './engine.libs'
import { disposeInvalidator, preloadEngine, releasedInvalidator, runHealthCheck } from './engine.lifecycle'
import {
  cachedRoles,
  closedSubject,
  closureInputsOf,
  deniedAlong,
  expiryOf,
  type IAdapterReads,
  type IHandedRoles,
  type IIamLoaderDeps,
  type ISubjectLoad,
  lapseOf,
  loadAllPolicies,
  loadPolicies,
  loadRoles,
  mergePolicies,
  rbacPolicyOf,
  rederivedSubject,
  reportUndefinedGiven,
  resolveSubject,
  rolesMergedInto,
} from './engine.loaders'
import {
  type IStatsSnapshot,
  resetStats as resetStatsHelper,
  statsSnapshot as statsSnapshotHelper,
} from './engine.stats'
import type { IamEngineTypes } from './engine.types'

/** The compiled table, and what it was built from. */
interface IBuiltTable {
  readonly table: CompiledTable
  /**
   * What the interpreter reads, made from the same rows, as newer ones could rightly disagree with `table`. Empty in
   * production, as it never runs there.
   */
  readonly policies: AccessControl.IPolicy[]
  /** The role list the rest was made from, which a check closes its subject's roles over. */
  readonly roles: readonly AccessControl.IRole[]
  /** How many times the engine had dropped its table when these were read. A drop since means newer rows. */
  readonly drops: number
  /** Epoch ms at which the first of the two cached lists lapses, and all of this with it. */
  readonly expiresAt: number
  /** The same on `iamSteadyNow()`. The table lapses at whichever comes first, so a wall clock set back cannot keep it. */
  readonly lapsesAt: number
}

/**
 * What one check hands from step to step. The evaluation sets `failOpen` and `evaluated`. The rest says how
 * {@link IamEngine._evaluated} closes the subject's roles over the rows the check evaluates, once they are read.
 * PERF: carried here, as an argument or a local more makes the frame of every check bigger, `can()`'s too. Each check
 * makes it with every field, so setting one later allocates nothing, and four fields take what an empty object does.
 */
interface ICheckSignals<
  TAction extends string = string,
  TResource extends string = string,
  TScope extends string = string,
> {
  /** The request the evaluation read, which the trailing hooks are handed. Set before every verdict. */
  evaluated: IamRequest.IAccessRequest<TAction, TResource, TScope> | undefined
  failOpen: boolean | undefined
  /**
   * A subject this engine loaded, closed again only when the rows are not those it was closed over. With none, and no
   * `beforeEvaluate`, the subject its caller built is closed and its scoped roles merged once the rows are read.
   */
  loaded: IamRequest.ISubject | undefined
  /** With `beforeEvaluate`: what the subject held before the engine closed it, and what the hook was handed. */
  handed: IHandedRoles | undefined
}

/** The most role ids no role defines that an engine remembers having reported; see `_reportUndefinedAssignedRole`. */
const MAX_REPORTED_UNDEFINED_ROLES = 1024

/**
 * What one evaluation answers. The request it evaluated is on the check's {@link ICheckSignals}.
 * PERF: a production verdict is one field, as in 6.0.0, since every check allocates one.
 */
interface IVerdict {
  readonly allowed: boolean
  readonly decision?: AccessControl.IDecision
}

/** {@link ICheckSignals} for a check of `loaded`, a subject this engine loaded, or of one its caller built. */
function checkSignals<TAction extends string, TResource extends string, TScope extends string>(
  loaded: IamRequest.ISubject | undefined,
): ICheckSignals<TAction, TResource, TScope> {
  return { evaluated: undefined, failOpen: undefined, handed: undefined, loaded }
}

/**
 * `req` with `subject`, at `scope` as read once.
 * SECURITY: a plain request, whatever `req` is. A request of a class, or one with no prototype, is read through, so a
 * scope set again while the check runs, or a getter that answers another each time, was read once for the merge of
 * the scoped roles and again for the evaluation. A condition reads no other field of a request.
 */
function requestAt<TAction extends string, TResource extends string, TScope extends string>(
  req: IamRequest.IAccessRequest<TAction, TResource, TScope>,
  subject: IamRequest.ISubject,
  scope: TScope | undefined,
): IamRequest.IAccessRequest<TAction, TResource, TScope> {
  return { action: req.action, environment: req.environment, resource: req.resource, scope, subject }
}

/**
 * `next`, what `beforeEvaluate` returned, as a plain request: each field read once, as {@link readField} reads it. A
 * plain subject or environment other than the one the hook was handed, in `handed`, is copied one level deep, as
 * {@link plainWith} copies. What the hook leaves out of these is the field it was handed: the `scope` and the
 * `environment` of the request, and the `attributes` of a subject with the id it was handed. One it sets to
 * `undefined` is none. An `action`, a `resource` or a `subject` it leaves out is refused, by the checks that read them.
 * SECURITY: a request of a class, or a getter, read again later could answer another scope than the one the scoped
 * roles are merged at. And the engine spreads a subject and an environment of a request to add to them, which leaves
 * out a key that is not enumerable, so a deny on one that a hook set so missed. A scope the hook left out was read as
 * none, so a ban held there no longer applied, and an environment or attributes left out lifted a deny on a field of
 * them, though a field the hook leaves out takes nothing away.
 * @throws `IAM_VALIDATION_FAILED` when the hook returned no request, or a subject that is no object.
 */
function pinnedRequest<TAction extends string, TResource extends string, TScope extends string>(
  next: IamRequest.IAccessRequest<TAction, TResource, TScope>,
  handed: IamRequest.IAccessRequest<TAction, TResource, TScope>,
): IamRequest.IAccessRequest<TAction, TResource, TScope> {
  if (typeof next !== 'object' || next === null) refuseHookResult('returned no request')
  const read = <T>(name: string): T => readField(next, name, name) as T
  const kept = <T>(name: string, given: T): T => (holdsField(next, name) ? read<T>(name) : given)
  const pinned: Own<IamRequest.IAccessRequest<TAction, TResource, TScope>> = {
    action: read('action'),
    environment: kept('environment', handed.environment),
    resource: read('resource'),
    scope: kept('scope', handed.scope),
    subject: read('subject'),
  }
  const subject: unknown = pinned.subject
  if (typeof subject !== 'object' || subject === null) refuseHookResult('returned a `subject` that is no object')
  pinned.environment = ownLevel(pinned.environment, handed.environment)
  pinned.subject = ownLevel(pinned.subject, handed.subject)
  if (pinned.subject !== handed.subject && pinned.subject.id === handed.subject.id) {
    const attributes = holdsField(pinned.subject, 'attributes') ? pinned.subject.attributes : undefined
    if (attributes === undefined && handed.subject.attributes !== undefined) {
      pinned.subject = withAttributes(pinned.subject, handed.subject.attributes)
    }
  }
  return pinned
}

/**
 * Whether `value` holds `name`: as its own field, or as a field of what it inherits, other than what every object
 * does. {@link readField} reads a getter of a class, and refuses any other such field that is a value.
 */
function holdsField(value: object, name: string): boolean {
  if (Object.hasOwn(value, name)) return true
  for (let from = Object.getPrototypeOf(value); from !== null && from !== Object.prototype; ) {
    if (Object.hasOwn(from, name)) return true
    from = Object.getPrototypeOf(from)
  }
  return false
}

/** `subject`, a plain copy `pinnedRequest` made or one of a class, with `attributes`. */
function withAttributes(
  subject: IamRequest.ISubject,
  attributes: IamRequest.ISubject['attributes'],
): IamRequest.ISubject {
  const proto = Object.getPrototypeOf(subject)
  if (proto === Object.prototype || proto === null) {
    ;(subject as Own<IamRequest.ISubject>).attributes = attributes
    return subject
  }
  return withFields(subject, { attributes }, 'subject.')
}

/** Throws `IAM_VALIDATION_FAILED` for what `beforeEvaluate` returned, saying `what` is wrong with it. */
function refuseHookResult(what: string): never {
  throwIamError('IAM_VALIDATION_FAILED', { kind: 'request', issues: [`\`beforeEvaluate\` ${what}`] })
}

/**
 * `value`, or a copy of it one level deep when it is a plain object, or one without a prototype, other than `handed`;
 * see {@link pinnedRequest}.
 */
function ownLevel<T>(value: T, handed: unknown): T {
  if (value === handed || typeof value !== 'object' || value === null) return value
  const proto = Object.getPrototypeOf(value)
  return proto === Object.prototype || proto === null ? plainWith(value, {}) : value
}

/** A request or an environment the engine made, which it may add to before the evaluation reads it. */
type Own<T> = { -readonly [K in keyof T]: T[K] }

/**
 * What a hook that is handed the request gets a copy of, when it runs: nothing when the request holds the engine's
 * copies alone, `'subject'` when it holds the cached subject, and `'request'` when it holds the caller's own objects, as
 * no hook that is handed the request was wired at the call. `'loaded'` is `'request'` with a subject the engine made, which it copies
 * as {@link detachedLoaded} does. See {@link handedRequest}.
 */
type Detach = 'none' | 'subject' | 'request' | 'loaded'

/**
 * `req` as a hook is handed it: a copy, by `detach`, of what it holds that is not the engine's own copy. `reporting`
 * for `onError`'s report of a failure, whose copy never throws; see reportableSubject.
 * SECURITY: a hook that redacts in place wrote to the cached subject, which every later check of that person read, or
 * to the caller's objects, which the caller hands to its next check.
 */
function handedRequest<TAction extends string, TResource extends string, TScope extends string>(
  req: IamRequest.IAccessRequest<TAction, TResource, TScope>,
  detach: Detach,
  reporting: boolean,
): IamRequest.IAccessRequest<TAction, TResource, TScope> {
  if (detach === 'none') return req
  if (detach === 'subject') {
    return withSubject(req, reporting ? reportableSubject(req.subject) : detachedLoaded(req.subject))
  }
  if (reporting) return reportableRequest(req)
  return plainRequest(req, detach === 'loaded' ? detachedLoaded(req.subject) : detachedSubject(req.subject))
}

/**
 * Whether `bag`'s one own enumerable key is `attributes`, and it holds an object that is no list. A bag of a class is
 * the caller's, so its `attributes` is read only as a value, and a getter is not run.
 */
function nestsOneBag(bag: object): boolean {
  const field = Object.getOwnPropertyDescriptor(bag, 'attributes')
  const inner: unknown = field !== undefined && 'value' in field ? field.value : undefined
  if (typeof inner !== 'object' || inner === null || Array.isArray(inner)) return false
  for (const key in bag) if (key !== 'attributes' && Object.hasOwn(bag, key)) return false
  return true
}

/** `key`, a key of the caller's, as a warning names it: printable ASCII only, and at most 64 characters. */
function printable(key: string): string {
  return key.slice(0, 64).replace(/[^\x20-\x7e]/g, '?')
}

/**
 * `request`, the caller's, read into a request of the engine's own, each field once, as {@link readField} reads it
 * once assertOwnRequest has passed it, and what decides the check copied one level deep; see {@link resourceRead},
 * {@link subjectRead} and {@link bagRead}.
 * SECURITY: read again after an await, a scope the caller set again while the check ran, or a getter that answered
 * another each time, was read once for the merge of the scoped roles and again for the evaluation.
 */
function requestRead<TAction extends string, TResource extends string, TScope extends string>(
  request: IamRequest.IAccessRequest<TAction, TResource, TScope>,
  onKeyBeside: (key: string) => void,
): IamRequest.IAccessRequest<TAction, TResource, TScope> {
  const { action, environment, resource, scope, subject } = request
  return {
    action,
    environment: bagRead(environment),
    resource: resourceRead(resource, onKeyBeside),
    scope,
    subject: subjectRead(subject),
  }
}

/**
 * `value`, an environment or the attributes of the caller's, copied one level deep when it is plain or has no
 * prototype: every own key read once, one that is not enumerable too, and no prototype where it had none. What it holds
 * is the caller's. One of a class is kept, as a condition reads its getters, which a copy lacks.
 * SECURITY: a check reads the caller's request after its first await. An app that reuses one request object for its
 * checks, as a session's cached subject, and changes it for the next while one runs, changed the one under way. A value
 * nested below this level is read when the conditions run, as 6.0.0 read it, so it must not change until the check
 * answers.
 */
function bagRead<T>(value: T): T {
  if (typeof value !== 'object' || value === null) return value
  const proto = Object.getPrototypeOf(value)
  return proto === Object.prototype || proto === null ? ownCopy(value) : value
}

/**
 * `list`, a list of the caller's, as {@link bagRead} copies a value: a new list of its items. One that holds a field
 * other than its items, or a hole, or is of a class or of another realm, is copied as the hooks are handed one.
 * PERF: to find every field of a list costs more than the copy of its items on Node, so a list is copied as it is read.
 */
function listRead(list: unknown): unknown {
  if (!Array.isArray(list)) return list
  if (Object.getPrototypeOf(list) === Array.prototype) {
    const keys = Object.getOwnPropertyNames(list)
    const length = list.length
    if (keys.length === length + 1 && keys[length] === 'length') {
      const items: unknown[] = []
      for (let i = 0; i < length; i++) items.push(list[i])
      return items
    }
  }
  return plainCopy(list)
}

/** `grants`, the scoped roles of a subject of the caller's: the list, and each grant in it, as {@link bagRead} copies. */
function grantsRead(grants: unknown): unknown {
  const list = listRead(grants)
  if (!Array.isArray(list)) return list
  for (let i = 0; i < list.length; i++) {
    const grant: unknown = list[i]
    if (typeof grant !== 'object' || grant === null || Array.isArray(grant)) continue
    const proto = Object.getPrototypeOf(grant)
    list[i] =
      proto === Object.prototype || proto === null
        ? ownCopy(grant)
        : withFields(
            grant as IamRequest.IScopedRole,
            {
              attributes: readField(grant, 'attributes', `subject.scopedRoles.${i}.attributes`),
              role: readField(grant, 'role', `subject.scopedRoles.${i}.role`),
              scope: readField(grant, 'scope', `subject.scopedRoles.${i}.scope`),
            } as Partial<IamRequest.IScopedRole>,
            `subject.scopedRoles.${i}.`,
          )
  }
  return list
}

/**
 * `resource`, the caller's, read once into one of the engine's own: its type and its id, which the check is looked up
 * by, and its attributes, which the conditions read, copied as {@link bagRead} copies them. Every own key is kept, also
 * one that is not enumerable, and a resource without a prototype gets a copy without one. One of a class is read
 * through, as 6.0.0 read it, but for these three, which are read once, as {@link readField} reads them.
 * SECURITY: see bagRead. A resource the caller reused for its next check while this one ran, its id and its attributes
 * set again, was checked as that one.
 * PERF: a plain resource that holds no key besides these three, the usual one, is read into an object of one shape.
 * `onKeyBeside` is handed the first other key of a plain resource, which the conditions never read; see
 * IamEngine._reportKeyBeside. It costs nothing on the usual path, whose keys are walked already.
 */
function resourceRead<TResource extends string>(
  resource: IamRequest.IResource<TResource>,
  onKeyBeside: (key: string) => void,
): IamRequest.IResource<TResource> {
  if (typeof resource !== 'object' || resource === null) return resource
  if (!isPlain(resource)) {
    if (Object.getPrototypeOf(resource) !== null) {
      return withFields(
        resource,
        {
          attributes: bagRead(readField(resource, 'attributes', 'resource.attributes')),
          id: readField(resource, 'id', 'resource.id'),
          type: readField(resource, 'type', 'resource.type'),
        } as Partial<IamRequest.IResource<TResource>>,
        'resource.',
      )
    }
    return withBag(ownCopy(resource))
  }
  // Read only where it is the resource's own, as readField reads it: a key it lacks is not read off Object.prototype.
  const keys = Object.getOwnPropertyNames(resource)
  let held = 0
  for (let i = 0; i < keys.length; i++) {
    const key = keys[i] as string
    if (key === 'type' || key === 'attributes') held++
    else if (key !== 'id') {
      onKeyBeside(key)
      return withBag(ownCopy(resource))
    }
  }
  if (held !== 2) return withBag(ownCopy(resource))
  const { type } = resource
  const attributes = bagRead(resource.attributes)
  return keys.length === 3 ? { attributes, id: resource.id, type } : { attributes, type }
}

/** `copy`, a copy the engine made of a resource or a subject, with its own `attributes` copied as bagRead copies. */
function withBag<T extends { attributes?: unknown }>(copy: T): T {
  if (Object.hasOwn(copy, 'attributes')) (copy as Own<T>).attributes = bagRead(copy.attributes) as T['attributes']
  return copy
}

/**
 * `subject`, one `authorize()` was handed, read as {@link resourceRead} reads a resource: its id, and its roles, its
 * scoped roles and its attributes, which decide what it holds and what the conditions read, copied one level deep;
 * see {@link listRead} and {@link grantsRead}. Its `grants` are the engine's: none until the scoped roles are merged at
 * the request's scope, and what the caller set there is not read.
 * SECURITY: see bagRead. A subject the caller filled in again for its next check while this one ran, or whose role
 * list it changed, was checked with that one's id and roles.
 */
function subjectRead(subject: IamRequest.ISubject): IamRequest.ISubject {
  if (typeof subject !== 'object' || subject === null) return subject
  if (!isPlain(subject)) {
    if (Object.getPrototypeOf(subject) !== null) {
      return withFields(
        subject,
        {
          attributes: bagRead(readField(subject, 'attributes', 'subject.attributes')),
          grants: NO_GRANTS,
          id: readField(subject, 'id', 'subject.id'),
          roles: listRead(readField(subject, 'roles', 'subject.roles')),
          scopedRoles: grantsRead(readField(subject, 'scopedRoles', 'subject.scopedRoles')),
        } as Partial<IamRequest.ISubject>,
        'subject.',
      )
    }
    return subjectLists(ownCopy(subject))
  }
  const keys = Object.getOwnPropertyNames(subject)
  let held = 0
  for (let i = 0; i < keys.length; i++) {
    const key = keys[i]
    if (key === 'id' || key === 'roles' || key === 'attributes') held++
    else if (key !== 'scopedRoles') return subjectLists(ownCopy(subject))
  }
  if (held !== 3) return subjectLists(ownCopy(subject))
  const { id } = subject
  const roles = listRead(subject.roles) as string[]
  if (keys.length === 3) return { attributes: bagRead(subject.attributes), grants: NO_GRANTS, id, roles }
  const scopedRoles = grantsRead(subject.scopedRoles) as IamRequest.IScopedRole[]
  return { attributes: bagRead(subject.attributes), grants: NO_GRANTS, id, roles, scopedRoles }
}

/**
 * `copy`, a copy the engine made of a subject, with its own lists and attributes copied as {@link subjectRead} does,
 * and none of the `grants` the caller set.
 */
function subjectLists(copy: IamRequest.ISubject): IamRequest.ISubject {
  const own = copy as Own<IamRequest.ISubject>
  if (Object.hasOwn(copy, 'roles')) own.roles = listRead(copy.roles) as string[]
  if (Object.hasOwn(copy, 'scopedRoles')) own.scopedRoles = grantsRead(copy.scopedRoles) as IamRequest.IScopedRole[]
  own.grants = NO_GRANTS
  return withBag(own)
}

/**
 * `req`, a request the engine made, with `environment.now` set to the current epoch ms when it holds none, as
 * {@link ensureEnvNow} sets it, on `req` itself.
 * NOTE: every request this is handed is the engine's own: its copy at the call, the one it read the fields of the
 * caller's into, one `pinnedRequest` made, or one check of `permissions()`. So is every environment of one that is
 * plain or has no prototype, as each of those copied it, and the clock goes on it in place. One of a class is kept and
 * read through, and one a hook froze or gave a `now` key of its own cannot be added to, so those are copied as
 * `ensureEnvNow` copies one.
 * PERF: so a check allocates nothing here but the environment it had none of.
 * @param onSeconds - Told of a `now` given that no clock in milliseconds reads; see {@link SECONDS_CLOCK_BELOW}.
 */
function withNow<TAction extends string, TResource extends string, TScope extends string>(
  req: IamRequest.IAccessRequest<TAction, TResource, TScope>,
  onSeconds: (now: number) => void,
): IamRequest.IAccessRequest<TAction, TResource, TScope> {
  const given = req.environment
  if (given == null) {
    ;(req as Own<typeof req>).environment = { now: Date.now() }
    return req
  }
  const now = given.now
  if (now != null) {
    if (typeof now === 'number' && now < SECONDS_CLOCK_BELOW) onSeconds(now)
    return req
  }
  if (!ownedEnvironment(given)) {
    ;(req as Own<typeof req>).environment = environmentWithNow(given)
    return req
  }
  ;(given as Own<IamRequest.IEnvironment>).now = Date.now()
  return req
}

/** Epoch ms of March 1973. A `now` below it reads as a clock in seconds, which no clock in milliseconds reads. */
const SECONDS_CLOCK_BELOW = 1e11

/** What `permissions()` reads of its batch; see {@link batchOf}. */
interface IBatch<TAction extends string, TResource extends string, TScope extends string> {
  /** Each check read once, with a copy of its attributes, or the attributes it was given where `refused` says why. */
  readonly reads: IamClient.IPermissionCheck<TAction, TResource, TScope>[]
  /** The environment the checks read, a copy, undefined for none or one that could not be copied. */
  readonly environment: IamRequest.IEnvironment | undefined
  /** The environment a report of the batch is handed: the one above, or an empty one in place of one not copied. */
  readonly reported: IamRequest.IEnvironment | undefined
  /** Per check, why it is denied unevaluated: what could not be copied. Undefined when every copy was made. */
  readonly refused: ({ error: unknown } | undefined)[] | undefined
}

/**
 * The batch `permissions()` reads: each check read once, and a copy of its attributes and of the environment, made by
 * `copy`: {@link plainCopy} when a hook is handed the requests, else {@link bagRead}. What cannot be copied, such as a
 * value nested too deep or a getter that throws, is refused for the checks that read it, so it denies them and no other.
 */
function batchOf<TAction extends string, TResource extends string, TScope extends string>(
  checks: readonly IamClient.IPermissionCheck<TAction, TResource, TScope>[],
  environment: IamRequest.IEnvironment | undefined,
  copy: <T>(value: T) => T,
): IBatch<TAction, TResource, TScope> {
  let refused: ({ error: unknown } | undefined)[] | undefined
  let copied: IamRequest.IEnvironment | undefined
  let reported: IamRequest.IEnvironment | undefined
  try {
    copied = copy(environment)
    reported = copied
  } catch (error) {
    refused = new Array(checks.length).fill({ error })
    reported = {}
  }
  const reads: IamClient.IPermissionCheck<TAction, TResource, TScope>[] = []
  for (let i = 0; i < checks.length; i++) {
    const { action, attributes, resource, resourceId, scope } = checks[i] as IamClient.IPermissionCheck<
      TAction,
      TResource,
      TScope
    >
    let read = attributes
    try {
      read = copy(attributes)
    } catch (error) {
      refused ??= new Array(checks.length).fill(undefined)
      refused[i] ??= { error }
    }
    reads.push({ action, attributes: read, resource, resourceId, scope })
  }
  return { environment: copied, refused, reads, reported }
}

/**
 * `environment`, a copy the engine made or none, with its clock set when it holds none: one the engine may add to in
 * place. One of a class is read through, so it is left to `withNow` to copy for each check.
 */
function clocked(environment: IamRequest.IEnvironment | undefined): IamRequest.IEnvironment | undefined {
  if (environment == null) return { now: Date.now() }
  if (environment.now != null || !ownedEnvironment(environment)) return environment
  ;(environment as Own<IamRequest.IEnvironment>).now = Date.now()
  return environment
}

/** Whether `withNow` may set `now` on `environment` in place: plain or without a prototype, open, with no own `now`. */
function ownedEnvironment(environment: IamRequest.IEnvironment): boolean {
  const proto = Object.getPrototypeOf(environment)
  return (
    (proto === Object.prototype || proto === null) &&
    Object.isExtensible(environment) &&
    !Object.hasOwn(environment, 'now')
  )
}

/** Whether `can()` and `check()` refuse `subjectId` before they load anything: no text, empty, or past 1024 chars. */
function refusedSubjectId(subjectId: unknown): boolean {
  return typeof subjectId !== 'string' || subjectId.length === 0 || subjectId.length > 1024
}

/** The subject of a copy `can()` and `check()` make before the subject is loaded, which replaces it. Read by nothing. */
const NO_SUBJECT: IamRequest.ISubject = Object.freeze({
  attributes: Object.freeze({}),
  id: '',
  roles: Object.freeze([]),
})

/**
 * Default cap on concurrent cold-subject adapter loads; `0` means unbounded.
 * NOTE: shedding denies real traffic, so keep this well above normal concurrency.
 */
const DEFAULT_MAX_CONCURRENT_SUBJECT_LOADS = 512

/**
 * Clears the process-global regex and dot-path caches used by direct `evaluate()` and `explainEvaluation()` calls that
 * pass no caches of their own, of every copy of this package the process loaded, such as the ESM and the CommonJS
 * build.
 * NOTE: an engine's checks and its `explain()` use per-instance caches this does not touch, so it is not a
 * multi-tenancy measure.
 */
export function iamFlushSharedCaches(): void {
  iamClearSharedCaches()
}

/** Latched per process: a static configuration fact needs one findable log line, not one per engine built. */
let developmentModeWarned = false

/** Same, per option, for the guards `0` turns off. */
const disabledGuardsWarned = new Set<string>()

/** @internal Test seam: the disabled-guard warnings are latched for the process. */
export function _resetDisabledGuardWarnings(): void {
  disabledGuardsWarned.clear()
}

/**
 * Announces a guard switched off by a legal `0`, the way the other permissive configurations announce themselves.
 * SECURITY: each of these disables a fail-closed mechanism, and `Number('')` is 0, so an environment variable that
 * is set but empty lands here rather than on the non-finite guard above it.
 */
function warnGuardDisabled(option: string, consequence: string): void {
  if (disabledGuardsWarned.has(option)) return
  disabledGuardsWarned.add(option)
  console.warn(
    `[@gentleduck/iam:engine] ${option}: 0 turns it off. ${consequence} ` +
      "`Number('')` is 0, so an environment variable that is set but empty lands here. Reported once per process.",
  )
}

/** @internal Test seam: the development-mode warning is latched for the process. */
export function _resetDevelopmentModeWarning(): void {
  developmentModeWarned = false
}

/** Shape check for {@link IamEngine.setInvalidator}, so a missing `subscribe` fails now, not as lost invalidations. */
function isInvalidatorLike<TRole extends string>(value: unknown): value is IamEngineTypes.IInvalidator<TRole> {
  if (value === null || typeof value !== 'object') return false
  if (!('publish' in value) || !('subscribe' in value)) return false
  return typeof value.publish === 'function' && typeof value.subscribe === 'function'
}

/**
 * Reads an invalidator's optional `status()` for {@link IamEngine.healthCheck}; `broken` flags a bad implementation.
 * NOTE: never throws, so a broken invalidator cannot take down the health probe.
 */
function readInvalidatorSubscribed(
  invalidator: unknown,
): { ok: true; subscribed: boolean } | { ok: false; broken: boolean } {
  if (invalidator === null || typeof invalidator !== 'object') return { broken: false, ok: false }
  if (!('status' in invalidator) || invalidator.status === undefined) return { broken: false, ok: false }
  if (typeof invalidator.status !== 'function') return { broken: true, ok: false }
  let reported: unknown
  try {
    reported = invalidator.status()
  } catch {
    return { broken: true, ok: false }
  }
  if (reported === null || typeof reported !== 'object') return { broken: true, ok: false }
  if (!('subscribed' in reported) || typeof reported.subscribed !== 'boolean') return { broken: true, ok: false }
  return { ok: true, subscribed: reported.subscribed }
}

/**
 * Throws `IAM_ENGINE_INVALID_CONFIG` unless `value` is finite, `>= min` and `<= max`; shared by the engine's numeric
 * options.
 */
function assertFiniteAtLeast(
  field: string,
  value: number,
  min: number,
  constraint: string,
  max: number = Number.POSITIVE_INFINITY,
): void {
  if (!Number.isFinite(value) || value < min || value > max) {
    throwIamError('IAM_ENGINE_INVALID_CONFIG', { field, got: value, constraint })
  }
}

/**
 * The longest delay `setTimeout` waits for as asked. Past it Node, browsers and Workers run the timer after 1 ms.
 * SECURITY: a timeout that runs at once fails every call, and a late clear that runs at once clears before the store
 * has applied the write.
 */
const MAX_TIMER_MS = 2_147_483_647

/** The largest `adapterTimeoutMs`: twice it, the late clear's delay, still fits {@link MAX_TIMER_MS}. */
const MAX_ADAPTER_TIMEOUT_MS = 1_073_741_823

/** What `adapterTimeoutMs` and `hookTimeoutMs` may be, as a refusal of either says. */
const ADAPTER_TIMEOUT_RANGE = `finite number >= 0 and <= ${MAX_ADAPTER_TIMEOUT_MS}`
const HOOK_TIMEOUT_RANGE = `finite number >= 0 and <= ${MAX_TIMER_MS}`

/** The reason on a deny the engine returned without evaluating; `IDecision.failure` carries the same three names. */
const UNEVALUATED_DENY_REASON = {
  evaluation: 'Evaluation error',
  input: 'invalid subjectId',
  resolution: 'Subject resolution error',
} as const

/**
 * What failed when the subject or the table could not be loaded. A row that cannot be read is no adapter outage, and
 * neither is a subject id the load refused, which the caller passed: 'input', as for an empty id.
 * PERF: asked only once a load has failed, so a check that passes pays nothing for it.
 */
function failureOf(err: Error, subjectId: string): 'input' | 'evaluation' | 'resolution' {
  if (!isKeepableText(subjectId)) return 'input'
  try {
    return hasIamErrorCode(err, 'IAM_POLICY_COMPILE_FAILED') ? 'evaluation' : 'resolution'
  } catch {
    // A field that throws when it is read: no compile failure says so.
    return 'resolution'
  }
}

/** The `reason` of a check denied as {@link evaluationFailureOf} says. */
const EVALUATION_DENY_REASON = { evaluation: 'Evaluation error', input: 'invalid request' } as const

/**
 * What a check that threw while it was evaluated failed at: `'input'` for a request the engine cannot read, as the
 * caller gave it or `beforeEvaluate` returned it, and `'evaluation'` for anything else.
 */
function evaluationFailureOf(err: Error): 'input' | 'evaluation' {
  try {
    return hasIamErrorCode(err, 'IAM_VALIDATION_FAILED') && err.meta?.kind === 'request' ? 'input' : 'evaluation'
  } catch {
    // A field that throws when it is read: nothing says it is the request.
    return 'evaluation'
  }
}

/** What a call that timed out is told when it settles after all: whether it failed, and with what. */
type LateSettle = (failed: boolean, error: unknown) => void

/**
 * Runs `late` once `call` settles, either way, if `raced` lost to the timeout, which alone aborts `signal`.
 * PERF: a function of its own, so the closures of `_withTimeout` hold nothing more for the loaders' calls.
 */
function whenSettledLate(raced: Promise<unknown>, call: unknown, signal: AbortSignal, late: LateSettle): void {
  raced.then(undefined, () => {
    if (signal.aborted) {
      Promise.resolve(call).then(
        () => late(false, undefined),
        (error: unknown) => late(true, error),
      )
    }
  })
}

/** Whether an admin call only reads, by the label `createAdmin` gives it: `admin.get*` and `admin.list*`. */
function adminReadOnly(label: string): boolean {
  return label.startsWith('admin.get') || label.startsWith('admin.list')
}

/**
 * How long after a write fails with no coded refusal the engine clears every cache once more: twice `adapterTimeoutMs`,
 * or twice its default of 5,000 when it is 0.
 * When the adapter gives up first, the write went out at most `adapterTimeoutMs` before, as the engine would have timed
 * out otherwise. Twice that again lets a store that is still working on it take three times what the operator allows
 * one call. A longer window keeps the answer of a write that did land in that time stale for longer, and past
 * `cacheTTL` a clear changes nothing, as the entries have lapsed by then. A failure after the engine's timeout gets the
 * same window from when it comes.
 */
function lateWriteGraceMs(adapterTimeoutMs: number): number {
  return Math.min(2 * (adapterTimeoutMs > 0 ? adapterTimeoutMs : 5_000), MAX_TIMER_MS)
}

/**
 * Evaluates access requests against RBAC roles and ABAC policies loaded and cached from its adapter.
 * Decisions combine across policies per `policyCombine` (default `'and'`; see {@link AccessControl.PolicyCombine}).
 *
 * @template TAction   - Union of valid action strings.
 * @template TResource - Union of valid resource strings.
 * @template TRole     - Union of valid role IDs.
 * @template TScope    - Union of valid scope strings.
 * @template TMode     - `'production'` returns `boolean`; `'development'` returns `IDecision`.
 *
 * @example
 * ```ts
 * // `explain()` needs `mode: 'development'`; a production engine throws `IAM_ENGINE_EXPLAIN_UNAVAILABLE`.
 * const engine = new IamEngine({ adapter, defaultEffect: 'deny', mode: 'development' })
 *
 * const allowed = await engine.can('user-1', 'read', { type: 'post', attributes: {} })
 * const decision = await engine.check('user-1', 'update', post)
 * const trace = await engine.explain('user-1', 'delete', post)
 * ```
 */
export class IamEngine<
  TAction extends string = string,
  TResource extends string = string,
  TRole extends string = string,
  TScope extends string = string,
  // SECURITY: `out` keeps the published types as strict as these sources. A declaration file prints private members
  // without their types, so TMode is read there only through conditional types, and TypeScript let an engine of
  // either mode pass where a production engine was expected: a check() typed `boolean` returned a decision object.
  out TMode extends AccessControl.Mode = 'production',
> {
  private _adapter: IamAdapter.IAdapter<TAction, TResource, TRole, TScope>
  private _defaultEffect: AccessControl.Effect
  private _mode: AccessControl.Mode
  private _policyCombine: AccessControl.PolicyCombine
  private _scopeMode: 'flat' | 'hierarchical'
  private _scopeCombine: 'union' | 'override'
  /** The verdict source in both modes. Built on first use; rebuilt after a policy/role invalidation or `cacheTTL`. */
  private _compiledTable: IBuiltTable | null = null
  /** How many times the table was dropped; see {@link IBuiltTable.drops}. */
  private _tableDrops = 0
  private _hooks: IamEngineTypes.IHooks<TAction, TResource, TScope>
  private _maxPolicies: number
  private _maxRoles: number
  private _adapterTimeoutMs: number
  private _hookTimeoutMs: number
  private _maxConcurrentSubjectLoads: number
  private _invalidator?: IamEngineTypes.IInvalidator<TRole>
  /** A copy taken at construction, so {@link IamEngine.withTransaction} re-makes this engine with only the adapter swapped. */
  private readonly _config: IamEngineTypes.IConfig<TAction, TResource, TRole, TScope, TMode>
  private _invalidatorUnsub: (() => void) | null = null
  /** One-shot: a broken `status()` is warned about once, not once per probe. */
  private _invalidatorStatusWarned = false
  private _policyCache: IamLRUCache<AccessControl.IPolicy[]>
  private _roleCache: IamLRUCache<AccessControl.IRole[]>
  private _rbacPolicyCache: IamLRUCache<AccessControl.IPolicy>
  private _mergedPolicyCache: IamLRUCache<AccessControl.IPolicy[]>
  private _subjectCache: IamLRUCache<IamRequest.ISubject>
  // Single-flight slots, so concurrent cache misses share one adapter call. Cleared once the promise settles.
  private _inFlight: IEngineInFlightBag = {
    policies: { value: null },
    roles: { value: null },
    merged: { value: null },
    subjects: new Map(),
  }
  /** The subject loads that count against `maxConcurrentSubjectLoads`; see ISubjectLoad. */
  private _subjectLoads = new Set<ISubjectLoad>()
  /** SECURITY: per-instance regex and path caches, so one tenant's engine cannot flood another's. */
  private _caches: { regex: Map<string, RegExp>; path: Map<string, string[] | null> } = {
    regex: new Map(),
    path: new Map(),
  }

  /**
   * Cache invalidation, for writes made outside `engine.admin`.
   * Pass `{ broadcast: false }` when applying an event received from another instance.
   *
   * @since 3.0.0
   */
  readonly cache = {
    /** Clear every cache + in-flight resolver. */
    invalidate: (opts: { broadcast?: boolean } = {}): void => this._invalidateAll(opts),
    /** Clear one subject's cached resolved roles + attributes. */
    invalidateSubject: (subjectId: string, opts: { broadcast?: boolean } = {}): void =>
      this._invalidateSubject(subjectId, opts),
    /** Clear cached policies (after policy CRUD). */
    invalidatePolicies: (opts: { broadcast?: boolean } = {}): void => this._invalidatePolicies(opts),
    /** Clear cached roles + RBAC policy; selectively drops affected subjects. */
    invalidateRoles: (roleId?: TRole, opts: { broadcast?: boolean } = {}): void => this._invalidateRoles(roleId, opts),
  }

  /**
   * Per-cache hit, miss and size counters.
   *
   * @since 3.0.0
   */
  readonly stats = {
    /**
     * Snapshot per-cache counters. Counters accumulate from construction.
     * NOTE: kept as a fresh object-literal return type (not {@link IStatsSnapshot}) on purpose: only a literal
     * type gets TS's implicit index signature, which is what lets the devtools `IamIDevtoolsEngine` contract's
     * deliberately looser `Record<string, ...>` accept it.
     */
    get: (): {
      policies: { hits: number; misses: number; size: number }
      roles: { hits: number; misses: number; size: number }
      rbacPolicy: { hits: number; misses: number; size: number }
      mergedPolicies: { hits: number; misses: number; size: number }
      subjects: { hits: number; misses: number; size: number }
    } => this._statsSnapshot(),
    /** Zero the counters returned by `stats.get`. */
    reset: (): void => this._resetStats(),
  }

  /**
   * Throws on an invalid config, such as a key the engine does not read, an unknown `policyCombine`, a hook that is no
   * function, or `defaultEffect: 'allow'` without opt-in.
   */
  constructor(input: IamEngineTypes.IConfig<TAction, TResource, TRole, TScope, TMode>) {
    // SECURITY: read once, by name, wherever `input` holds each option; see readEngineConfig. `withTransaction` built
    // each transaction's engine from the caller's object as it stood then, so a field changed after construction,
    // `mode: 'development'` say, reached those engines and not this one. The hooks object stays shared, as this
    // engine reads it in place, so the two agree.
    const config = readEngineConfig(input)
    this._config = config
    this._adapter = config.adapter
    this._defaultEffect = config.defaultEffect ?? 'deny'
    this._mode = config.mode ?? 'production'
    this._policyCombine = config.policyCombine ?? 'and'
    // SECURITY: `null` is refused below, not read as unset: each default is the wider choice somewhere. `'flat'` drops
    // a ban granted at a parent scope, and `'union'` hands a subject every ancestor scope's roles.
    this._scopeMode = config.scopeMode === undefined ? 'flat' : config.scopeMode
    this._scopeCombine = config.scopeCombine === undefined ? 'union' : config.scopeCombine
    this._hooks = config.hooks ?? {}

    // SECURITY: unvalidated, a typo fell through to the default. `'prodution'` selected development, where
    // `check()` answers a decision object that is truthy even for a deny, and `explain()` becomes callable.
    if (!VALID_MODES.includes(this._mode)) {
      throwIamError('IAM_ENGINE_INVALID_CONFIG', { field: 'mode', got: this._mode, allowed: VALID_MODES })
    }
    // SECURITY: the other fail-open configuration, and the one a log search used to miss. `defaultEffect: 'allow'`
    // still answers `false` for a deny; here a deny comes back as a truthy object.
    if (this._mode === 'development' && !developmentModeWarned) {
      developmentModeWarned = true
      console.warn(
        "[@gentleduck/iam:engine] engine configured with mode: 'development'. `check()` and `authorize()` answer a " +
          'decision object that is truthy even for a deny, so `if (await engine.check(...))` allows every request; ' +
          'read `.allowed`, or use `can()`, which is a boolean in both modes. `explain()` is also callable and ' +
          'returns policy internals. Reported once per process.',
      )
    }
    // SECURITY: `scopeCombine` defaults to the *wider* branch, so `'overide'` hands a subject every ancestor
    // scope's roles instead of the most specific level's.
    if (!VALID_SCOPE_MODES.includes(this._scopeMode)) {
      throwIamError('IAM_ENGINE_INVALID_CONFIG', {
        field: 'scopeMode',
        got: this._scopeMode,
        allowed: VALID_SCOPE_MODES,
      })
    }
    if (!VALID_SCOPE_COMBINES.includes(this._scopeCombine)) {
      throwIamError('IAM_ENGINE_INVALID_CONFIG', {
        field: 'scopeCombine',
        got: this._scopeCombine,
        allowed: VALID_SCOPE_COMBINES,
      })
    }
    // SECURITY: the interpreter would treat an unknown value as first-applicable, the most permissive combine, and the
    // table as 'and'.
    if (!VALID_POLICY_COMBINES.includes(this._policyCombine)) {
      throwIamError('IAM_ENGINE_INVALID_CONFIG', {
        field: 'policyCombine',
        got: this._policyCombine,
        allowed: VALID_POLICY_COMBINES,
      })
    }

    // The table cannot represent first-applicable; fail at construction.
    if (this._mode === 'production' && this._policyCombine === 'first-applicable') {
      throwIamError('IAM_ENGINE_POLICY_COMBINE_INCOMPATIBLE', { mode: this._mode, policyCombine: this._policyCombine })
    }

    // `defaultEffect: 'allow'` is a fail-open footgun; require explicit opt-in, as the boolean `true`.
    assertFailOpenOptIn(this._defaultEffect, config.allowFailOpen)
    // Warn even with the opt-in, so a log search for fail-open configs finds it; once per process, as each
    // transaction builds an engine of its own.
    if (this._defaultEffect === 'allow') warnFailOpenOnce()

    const { maxPolicies, maxRoles } = rowCapsOf(config)
    this._maxPolicies = maxPolicies
    this._maxRoles = maxRoles
    this._adapterTimeoutMs = config.adapterTimeoutMs ?? 5_000
    this._hookTimeoutMs = config.hookTimeoutMs ?? DEFAULT_HOOK_TIMEOUT_MS
    this._maxConcurrentSubjectLoads = config.maxConcurrentSubjectLoads ?? DEFAULT_MAX_CONCURRENT_SUBJECT_LOADS

    // SECURITY: reject non-finite caps; `NaN > x` is always false, so a NaN limit disables the bound.
    assertFiniteAtLeast('maxPolicies', this._maxPolicies, 1, 'finite number >= 1')
    assertFiniteAtLeast('maxRoles', this._maxRoles, 1, 'finite number >= 1')
    // SECURITY: past what `setTimeout` takes, a timer runs after 1 ms, so every call would time out at once.
    const adapterMs = this._adapterTimeoutMs
    const hookMs = this._hookTimeoutMs
    assertFiniteAtLeast('adapterTimeoutMs', adapterMs, 0, ADAPTER_TIMEOUT_RANGE, MAX_ADAPTER_TIMEOUT_MS)
    assertFiniteAtLeast('hookTimeoutMs', hookMs, 0, HOOK_TIMEOUT_RANGE, MAX_TIMER_MS)
    // 0 means unbounded, the same convention `adapterTimeoutMs` and `hookTimeoutMs` use; anything else is a cap.
    if (
      !Number.isFinite(this._maxConcurrentSubjectLoads) ||
      (this._maxConcurrentSubjectLoads !== 0 && this._maxConcurrentSubjectLoads < 1)
    ) {
      throwIamError('IAM_ENGINE_INVALID_CONFIG', {
        field: 'maxConcurrentSubjectLoads',
        got: this._maxConcurrentSubjectLoads,
        constraint: '0 (unbounded) or a finite number >= 1',
      })
    }

    if (this._adapterTimeoutMs === 0) {
      warnGuardDisabled(
        'adapterTimeoutMs',
        'An adapter that stops answering then hangs every check instead of denying it.',
      )
    }
    if (this._hookTimeoutMs === 0) {
      warnGuardDisabled('hookTimeoutMs', 'A hook whose promise never settles then hangs every evaluation.')
    }
    if (this._maxConcurrentSubjectLoads === 0) {
      warnGuardDisabled(
        'maxConcurrentSubjectLoads',
        'Uncached subject loads are unbounded, so a cache-miss burst is never shed.',
      )
    }

    const ttl = (config.cacheTTL ?? 60) * 1000
    const maxSize = config.maxCacheSize ?? 1000

    this._policyCache = new IamLRUCache(1, ttl) // single entry
    this._roleCache = new IamLRUCache(1, ttl)
    this._rbacPolicyCache = new IamLRUCache(1, ttl)
    this._mergedPolicyCache = new IamLRUCache(1, ttl)
    this._subjectCache = new IamLRUCache(maxSize, ttl)

    // Through the setter, so construction and late attach validate and subscribe the same way.
    if (config.invalidator) this.setInvalidator(config.invalidator)
  }

  /**
   * Runs an adapter call under `adapterTimeoutMs`, aborting its signal and rejecting on expiry. A throw before the call
   * returns a promise rejects too. `late` runs when a call that timed out settles after all, fulfilled or rejected.
   * SECURITY: the timeout error reaches the entry point's catch, which denies.
   */
  private _withTimeout<T>(
    fn: (opts: { signal: AbortSignal }) => Promise<T>,
    label: string,
    late?: LateSettle,
    reads?: IAdapterReads,
  ): Promise<T> {
    if (this._adapterTimeoutMs <= 0) {
      const call = callAdapter(fn, new AbortController().signal)
      reads?.started(call)
      return call
    }
    const ctrl = new AbortController()
    // SECURITY: called before the timer is set, and a throw comes back as a rejection. An adapter method that throws
    // before it returns a promise left the timer running, and when it ran out it rejected a promise nobody held, which
    // ends the process by default. See callAdapter for the calls beside it.
    const call = callAdapter(fn, ctrl.signal)
    reads?.started(call)
    let timer: ReturnType<typeof setTimeout> | null = null
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        reads?.gaveUp()
        ctrl.abort()
        reject(new Error(`[@gentleduck/iam:engine] ${label} timed out after ${this._adapterTimeoutMs}ms`))
      }, this._adapterTimeoutMs)
    })
    const raced = Promise.race<T>([call, timeout]).finally(() => {
      if (timer) clearTimeout(timer)
    })
    if (late !== undefined) whenSettledLate(raced, call, ctrl.signal, late)
    return raced
  }

  /** The event this engine is handing its invalidator; see IOwnPublish. */
  private readonly _publishing: IOwnPublish = { event: undefined }

  /** @internal Build the cache-bag the helper modules use to mutate state. */
  private _cacheBag(): IEngineCacheBag<TRole> {
    return {
      ...this._cachesForStats(),
      inFlight: this._inFlight,
      ...(this._invalidator !== undefined && { invalidator: this._invalidator }),
      publishing: this._publishing,
    }
  }

  /**
   * Apply a cross-instance invalidate event to local caches.
   * Keys off the kind actually applied, never the inbound value: the value came off an operator's transport and
   * an event this engine cannot place is applied as a full drop.
   */
  private _applyInvalidateEvent(event: unknown): void {
    const applied = applyInvalidateEvent(this._cacheBag(), event)
    if (applied === 'all' || applied === 'policies' || applied === 'roles') this._dropCompiledTable()
  }

  /**
   * Attaches, replaces or detaches the invalidator after construction, for a client built after the engine.
   * The previous one is unsubscribed first. Transaction views flush through whatever is attached at flush time.
   *
   * @param invalidator - The broadcaster to attach, or `null` to detach.
   * @throws When `invalidator` is neither `null` nor an object with `publish` and `subscribe` methods.
   */
  setInvalidator(invalidator: IamEngineTypes.IInvalidator<TRole> | null): void {
    if (invalidator !== null && !isInvalidatorLike(invalidator)) {
      throwIamError('IAM_ENGINE_INVALIDATOR_SHAPE_INVALID')
    }
    // Unsubscribe first, so a throwing `subscribe` cannot leave the old subscription attached.
    this._invalidatorUnsub = disposeInvalidator(this._invalidatorUnsub).unsub
    this._invalidator = undefined
    if (invalidator === null) return
    // SECURITY: attached only once `subscribe` returns. An engine holding one that threw publishes its own
    // revocations and applies nobody else's - stale forever, fleet-wide, and no health field says so.
    const unsub = invalidator.subscribe((event) => this._applyInvalidateEvent(event))
    this._invalidator = invalidator
    if (typeof unsub === 'function') {
      this._invalidatorUnsub = unsub
      return
    }
    this._invalidatorUnsub = null
    console.warn(
      '[@gentleduck/iam:engine] setInvalidator: `subscribe` returned no teardown function, so this subscription ' +
        'cannot be released. It keeps delivering into this engine after `dispose()` and after another invalidator ' +
        'replaces it.',
    )
  }

  /**
   * Release the invalidator subscription and detach the invalidator. Call when discarding the engine, once nothing
   * sends it requests: it still answers checks, from caches no peer's revoke reaches any more.
   * Detaches both directions: an engine that still publishes but can no longer receive is the worse half.
   * An engine that had an invalidator then reports `invalidator: { subscribed: false }` from `healthCheck()`, until
   * `setInvalidator` attaches another or detaches it.
   */
  dispose(): void {
    const had = this._invalidator !== undefined
    this._invalidatorUnsub = disposeInvalidator(this._invalidatorUnsub).unsub
    this._invalidator = had ? releasedInvalidator<TRole>() : undefined
  }

  private _deps: IIamLoaderDeps<TAction, TResource, TRole, TScope> | undefined

  /**
   * @internal What the loaders need. PERF: built once, since every check loads its subject through it. The bag is built
   * elsewhere, so this stays small: the optimizer inlines it into every check, and its closures would cost each call.
   */
  private _loaderDeps(): IIamLoaderDeps<TAction, TResource, TRole, TScope> {
    if (this._lateClears.length !== 0) this._clearIfLate()
    return this._deps ?? this._buildLoaderDeps()
  }

  /** {@link _loaderDeps}, the first time. */
  private _buildLoaderDeps(): IIamLoaderDeps<TAction, TResource, TRole, TScope> {
    this._deps = {
      adapter: this._adapter,
      ...this._cachesForStats(),
      inFlight: this._inFlight,
      joinWithinMs: this._adapterTimeoutMs,
      maxPolicies: this._maxPolicies,
      maxRoles: this._maxRoles,
      maxConcurrentSubjectLoads: this._maxConcurrentSubjectLoads,
      reportUndefinedAssignedRole: (subjectId, roleId, given) =>
        this._reportUndefinedAssignedRole(subjectId, roleId, given),
      refuseBrokenRows: (policies, roles) => this._readOrReport(() => assertReadableRows(policies, roles)),
      // One read, as the table build makes: `_readOrReport` logs again after any read that works.
      refuseUnusableRows: async (policies, roles) => {
        const { assertTableFits } = await import('./compiled/compiled.compile')
        this._readOrReport(() => {
          assertReadableRows(policies, roles)
          assertTableFits(roles, policies)
        })
      },
      reportPolicyTargetProblems: (policies, roles) => this._reportPolicyTargetProblems(policies, roles),
      scopeCombine: this._scopeCombine,
      scopeMode: this._scopeMode,
      subjectLoads: this._subjectLoads,
      withTimeout: (fn, label, reads) => this._withTimeout(fn, label, undefined, reads),
    }
    return this._deps
  }

  private _reportedSecondsClock = false

  /**
   * Warns, once, of a pinned `environment.now` that reads as seconds.
   * SECURITY: compared with dates in milliseconds, it reads as 1970, so a deny on a date before the clock never fires,
   * and an expired share link still opens. Advisory: the check runs with the clock as given.
   */
  private _reportSecondsClock = (now: number): void => {
    if (this._reportedSecondsClock) return
    this._reportedSecondsClock = true
    try {
      console.warn(
        `[@gentleduck/iam:engine] environment.now is ${now}, which as epoch milliseconds is before March 1973. ` +
          'Conditions compare it with dates in milliseconds, so a clock in seconds reads as 1970, and a deny on a date ' +
          'before it never fires. Pin `now` in milliseconds, as Date.now() reads. Reported once per engine.',
      )
    } catch {}
  }

  /**
   * Keyed by role id, not by subject: the absent definition is the thing to repair, and every holder shares it. One set
   * for the subjects the engine loads, and one for those a caller hands to `authorize()`.
   */
  private _reportedUndefinedRoles = new Set<string>()
  private _reportedGivenUndefinedRoles = new Set<string>()

  /**
   * @internal Reports a grant of a role nothing defines. The id still counts as an effective role, so an ABAC rule
   * naming it still matches; what is gone is everything it inherits, and with it any deny targeting those.
   * @param given - Whether the subject is one a caller handed to `authorize()`.
   */
  private _reportUndefinedAssignedRole(subjectId: string, roleId: string, given = false): void {
    const reported = given ? this._reportedGivenUndefinedRoles : this._reportedUndefinedRoles
    if (reported.has(roleId)) return
    // SECURITY: the ids of a subject handed to `authorize()` come from its caller, which may pass a new one on every
    // call, so what is remembered has a bound. Past it one line says so, once, and no id is listed again. Forgetting
    // what was reported made a subject holding more ids than the bound warn for each on every check. Those ids have a
    // set of their own, so a caller that fills it cannot silence a role a subject the engine loads holds.
    if (reported.size > MAX_REPORTED_UNDEFINED_ROLES) return
    reported.add(roleId)
    const err =
      reported.size > MAX_REPORTED_UNDEFINED_ROLES
        ? new Error(
            `[@gentleduck/iam:engine] more than ${MAX_REPORTED_UNDEFINED_ROLES} role ids that no stored role defines ` +
              `are held${given ? ' by subjects handed to authorize()' : ''}, the last ${quoted(roleId)} by subject ` +
              `${quoted(subjectId)}. No more of them are reported. Each still matches a rule naming it, but confers ` +
              'no role it inherits.',
          )
        : new Error(
            `[@gentleduck/iam:engine] subject ${quoted(subjectId)} holds role ${quoted(roleId)}, which no ` +
              'stored role defines. The id still matches a rule naming it, but its `inherits` cannot be walked, so ' +
              'every role it confers is absent - including one a deny targets. While a rule names the id, the grant ' +
              'is in force: restore the role, or move its grants to the role that replaced it, and revoke only a ' +
              'grant meant to end.',
          )
    // Advisory: it decides nothing, so a throwing hook must not become the verdict.
    if (reportToPolicyHook(this._hooks, err, roleId)) return
    try {
      console.warn(err.message)
    } catch {}
  }

  /**
   * Targets/rules already reported, so each warning is one line per bad target, not one per cache fill.
   * SECURITY: one set per report function, not shared - `reportDeadConditionPaths`' key embeds a user-controlled
   * dot-path with no fixed prefix of its own, so a field literally named e.g. "unmatchable" could otherwise collide
   * with another function's fixed-suffix key for the same policy/rule and silently swallow its distinct warning,
   * including one about a deny rule that can never fire.
   */
  private _reportedRoleTargets = new Set<string>()
  private _reportedDeadTargets = new Set<string>()
  private _reportedDeadConditionPaths = new Set<string>()
  private _reportedUnmatchableRules = new Set<string>()

  /** @internal Both evaluator paths call this; either can be the only one that runs for a given config. */
  private _reportPolicyTargetProblems(
    policies: readonly AccessControl.IPolicy[],
    roles: readonly AccessControl.IRole[],
  ): void {
    // Advisory: they decide nothing, so a throwing hook must not become the verdict.
    const report = (err: Error, policyId: string): void => {
      if (reportToPolicyHook(this._hooks, err, policyId)) return
      try {
        console.warn(err.message)
      } catch {}
    }
    reportUnreachableRoleTargets(policies, roles, this._reportedRoleTargets, report)
    reportDeadPolicyTargets(policies, this._reportedDeadTargets, report)
    reportDeadConditionPaths(policies, this._reportedDeadConditionPaths, report)
    reportUnmatchableRules(policies, this._reportedUnmatchableRules, report)
  }

  private _resolveSubject(subjectId: string): Promise<IamRequest.ISubject> {
    return resolveSubject(this._loaderDeps(), subjectId)
  }

  private _loadAllPolicies(): Promise<AccessControl.IPolicy[]> {
    return loadAllPolicies(this._loaderDeps())
  }

  private _loadRoles(): Promise<AccessControl.IRole[]> {
    return loadRoles(this._loaderDeps())
  }

  /** Gets ready what every check needs, so a batch that would fail fails once. */
  private async _loadForChecks(): Promise<void> {
    if ((await this._getCompiledTable()) === null) await this._loadAllPolicies()
  }

  /** The build in flight, so concurrent cold callers share one compile. */
  private _compiledTableBuild: Promise<IBuiltTable> | null = null

  /** Drops the table, and the build in flight with it, so a build that read the old rows is never kept. */
  private _dropCompiledTable(): void {
    this._compiledTable = null
    this._compiledTableBuild = null
    this._tableDrops++
  }

  /**
   * The current compiled table, rebuilt when missing or past `cacheTTL`. `null` under `'first-applicable'`, which only
   * development accepts. SECURITY: a table that cannot be built throws, and so denies.
   */
  private async _getCompiledTable(): Promise<IBuiltTable | null> {
    // `lookup()` would fold 'first-applicable' as 'and', and development takes the table as authoritative,
    // so the interpreter takes the whole combine.
    if (this._policyCombine === 'first-applicable') return null
    if (this._lateClears.length !== 0) this._clearIfLate()
    const built = this._compiledTable
    if (built !== null && Date.now() < built.expiresAt && iamSteadyNow() < built.lapsesAt) return built
    return this._rebuildCompiledTable()
  }

  /**
   * One evaluation. The compiled table gives the verdict in both modes; development also runs the interpreter
   * for `reason`/`policy`/`rule`, and throws if they disagree. Under `'first-applicable'` it runs the interpreter alone.
   * SECURITY: the reserved refusal token (an unmappable method or path) is denied before any policy, since a `'*'`
   * rule would match it.
   */
  private async _evaluateOnce(
    req: IamRequest.IAccessRequest<TAction, TResource, TScope>,
    onPolicyError: ((err: Error, policy: AccessControl.IPolicy) => void) | undefined,
    signals: ICheckSignals<TAction, TResource, TScope>,
  ): Promise<IVerdict> {
    if (iamIsReservedRefusal(req.action) || iamIsReservedRefusal(req.resource?.type)) {
      signals.evaluated = req
      return { allowed: false, decision: this._syntheticDenyDecision('input', IAM_RESERVED_REFUSAL_REASON) }
    }

    // PERF: what follows the reads is in methods of their own, so their locals do not make the frame of every check
    // bigger: an async function keeps all of its locals for each await.
    const built = await this._getCompiledTable()
    if (built === null) return this._interpretedOnce(req, onPolicyError, signals)
    // SECURITY: the subject's roles are closed over the rows read, after the last read, so the merge of the scoped roles
    // and the evaluation read one scope with no await between. A drop of the table since it was built, as on a revoke
    // published while it was read or while the subject was, by a getter of its caller, means newer rows: they are read
    // once more, so the revoke applies to the check.
    const evaluated = this._evaluated(req, built.roles, signals)
    if (built.drops === this._tableDrops) return this._tableVerdict(built, evaluated, onPolicyError, signals)
    const newer = (await this._getCompiledTable()) ?? built
    return this._tableVerdict(newer, this._evaluated(req, newer.roles, signals), onPolicyError, signals)
  }

  /**
   * The verdict of `built` for `req`, as {@link _tableVerdictOf} answers it, and when that allows, for `req` with the
   * roles a deny aimed at counts against; see {@link _deniedAlong}.
   */
  private _tableVerdict(
    built: IBuiltTable,
    req: IamRequest.IAccessRequest<TAction, TResource, TScope>,
    onPolicyError: ((err: Error, policy: AccessControl.IPolicy) => void) | undefined,
    signals: ICheckSignals<TAction, TResource, TScope>,
  ): IVerdict {
    const verdict = this._tableVerdictOf(built, req, onPolicyError, signals)
    const along = verdict.allowed ? this._deniedAlong(req, built.roles) : undefined
    if (along === undefined) return verdict
    const failOpen = signals.failOpen
    signals.failOpen = undefined
    const denied = this._tableVerdictOf(built, along, onPolicyError, signals)
    if (!denied.allowed) return denied
    signals.evaluated = req
    signals.failOpen = failOpen
    return verdict
  }

  /**
   * `req` with the roles a deny aimed at counts against at its scope added to its subject's, or `undefined` for none.
   * SECURITY: see deniedAlong. Evaluated after an allow, and a deny it answers stands. An allow it answers is not taken,
   * so these roles grant nothing.
   */
  private _deniedAlong(
    req: IamRequest.IAccessRequest<TAction, TResource, TScope>,
    allRoles: readonly AccessControl.IRole[],
  ): IamRequest.IAccessRequest<TAction, TResource, TScope> | undefined {
    const along = deniedAlong(this._loaderDeps(), allRoles, req.subject, req.scope)
    return along === undefined ? undefined : withSubject(req, withRoles(req.subject, [...req.subject.roles, ...along]))
  }

  /**
   * The verdict of `built` for `req`, as the check evaluates it: the table's, and in development the interpreter's too,
   * which must agree. Sets `signals.evaluated`.
   */
  private _tableVerdictOf(
    built: IBuiltTable,
    req: IamRequest.IAccessRequest<TAction, TResource, TScope>,
    onPolicyError: ((err: Error, policy: AccessControl.IPolicy) => void) | undefined,
    signals: ICheckSignals<TAction, TResource, TScope>,
  ): IVerdict {
    signals.evaluated = req
    const compiled = lookup(
      built.table,
      req.action,
      req.resource.type,
      req,
      this._defaultEffect,
      onPolicyError,
      signals,
      this._caches,
    )

    if (this._mode === 'production') return { allowed: compiled }

    // The explanatory run is silent: no `onPolicyError` (the table run already reported; the handler never changes
    // the verdict) and its own `signals`.
    const interpreterSignals: { failOpen?: boolean } = {}
    const decision = this._interpret(built.policies, req, undefined, interpreterSignals)

    if (decision.allowed !== compiled) {
      const message =
        `[@gentleduck/iam:engine] compiled table and interpreter disagree on ` +
        `${req.action} ${req.resource.type}${req.resource.id === undefined ? '' : `:${req.resource.id}`}` +
        `${req.scope === undefined ? '' : ` @${req.scope}`} for roles [${req.subject.roles.join(', ')}]: ` +
        `table=${compiled ? 'allow' : 'deny'}, interpreter=${decision.allowed ? 'allow' : 'deny'} ` +
        `(interpreter reason: ${decision.reason}). This is a duck-iam bug - production would have ` +
        `answered "${compiled ? 'allow' : 'deny'}" while this development run says ` +
        `"${decision.allowed ? 'allow' : 'deny'}". Please report it with the policy set that reproduces it.`
      // Printed as well as thrown: `authorize()` turns the throw into a generic deny. Not rate-limited, since
      // it fires only on a duck-iam bug.
      console.error(message)
      throwIamError('IAM_ENGINE_INTERPRETER_DISAGREEMENT', { compiled, interpreted: decision.allowed, detail: message })
    }

    // Report the interpreter's decision for its provenance; a fail-open seen by either run counts.
    if (interpreterSignals.failOpen === true) signals.failOpen = true
    return { allowed: compiled, decision }
  }

  /**
   * {@link _evaluateOnce} under `'first-applicable'`, which has no table: the interpreter reads the merged policies,
   * made from the roles the subject is closed over. SECURITY: as there, a drop since the rows were read means newer
   * rows, read once more.
   */
  private async _interpretedOnce(
    req: IamRequest.IAccessRequest<TAction, TResource, TScope>,
    onPolicyError: ((err: Error, policy: AccessControl.IPolicy) => void) | undefined,
    signals: ICheckSignals<TAction, TResource, TScope>,
  ): Promise<IVerdict> {
    const drops = this._tableDrops
    let policies = await this._loadAllPolicies()
    let allRoles = rolesMergedInto(policies) ?? (await this._loadRoles())
    let evaluated = this._evaluated(req, allRoles, signals)
    if (drops !== this._tableDrops) {
      policies = await this._loadAllPolicies()
      allRoles = rolesMergedInto(policies) ?? (await this._loadRoles())
      evaluated = this._evaluated(req, allRoles, signals)
    }
    signals.evaluated = evaluated
    const decision = this._interpret(policies, evaluated, onPolicyError, signals)
    // See _tableVerdict.
    const along = decision.allowed ? this._deniedAlong(evaluated, allRoles) : undefined
    if (along !== undefined) {
      const alongSignals: { failOpen?: boolean } = {}
      const denied = this._interpret(policies, along, onPolicyError, alongSignals)
      if (!denied.allowed) {
        signals.evaluated = along
        signals.failOpen = alongSignals.failOpen
        return { allowed: false, decision: denied }
      }
    }
    return { allowed: decision.allowed, decision }
  }

  /** The interpreter path, shared by every caller so the two can never drift. */
  private _interpret(
    allPolicies: AccessControl.IPolicy[],
    req: IamRequest.IAccessRequest<TAction, TResource, TScope>,
    onPolicyError: ((err: Error, policy: AccessControl.IPolicy) => void) | undefined,
    signals: { failOpen?: boolean },
  ): AccessControl.IDecision {
    return evaluate(allPolicies, req, this._defaultEffect, this._policyCombine, onPolicyError, signals, this._caches)
  }

  /** Set while the stored rows cannot be used, so the log carries one line per failure, not one per request. */
  private _unusableRowsReported = false

  /**
   * Runs `read` over the stored policies and roles, or reports why it cannot, since every request then denies. Every
   * failure is rethrown.
   * A broken policy or role goes to `onPolicyError` when that is set; anything else is logged, once until a read works.
   */
  private _readOrReport<T>(read: () => T): T {
    try {
      const result = read()
      this._unusableRowsReported = false
      return result
    } catch (err) {
      let why = toErrorMessage(err)
      if (hasIamErrorCode(err, 'IAM_POLICY_COMPILE_FAILED')) {
        const { detail, policyId } = err.meta
        // Sync, so not `_safeHookCall`; a throwing hook must not replace the compile error.
        if (reportToPolicyHook(this._hooks, err, policyId)) throw err
        why = `Policy ${JSON.stringify(policyId)}: ${detail}`
      }
      if (!this._unusableRowsReported) {
        this._unusableRowsReported = true
        console.error(
          `[@gentleduck/iam:engine] the stored policies and roles cannot be used; every request will be denied until this is fixed. ${why}`,
        )
      }
      throw err
    }
  }

  /** Builds the table from roles and raw policies (not the RBAC-merged view, which would double-count `__rbac__`). */
  private _rebuildCompiledTable(): Promise<IBuiltTable> {
    if (this._compiledTableBuild) {
      const joined = joinInFlight(this._compiledTableBuild, this._adapterTimeoutMs, 'the table build')
      if (joined) return joined
    }
    return runSingleFlight(
      () => this._compiledTableBuild,
      (build) => {
        this._compiledTableBuild = build
      },
      async () => {
        // Before the reads, so that a drop while they run marks what they read as old.
        const drops = this._tableDrops
        const [roles, policies] = await Promise.all([this._loadRoles(), loadPolicies(this._loaderDeps())])
        const { compileTable } = await import('./compiled/compiled.compile')
        const table = this._readOrReport(() => compileTable(roles, policies, this._policyCombine, this._scopeMode))
        // After the compiler, which refuses a row nobody can read and names it.
        this._reportPolicyTargetProblems(policies, roles)
        return {
          drops,
          expiresAt: expiryOf(roles, policies),
          lapsesAt: lapseOf(roles, policies),
          // PERF: production never runs the interpreter.
          policies: this._mode === 'production' ? [] : mergePolicies(rbacPolicyOf(roles, this._scopeMode), policies),
          roles,
          table,
        }
      },
      (built) => {
        this._compiledTable = built
      },
    )
  }

  /** Bridges the runtime `this._mode` branch to `AccessControl.ModeResult<TMode>`; the one place that asserts it. */
  private _asResult(value: boolean | AccessControl.IDecision): AccessControl.ModeResult<TMode> {
    return value as AccessControl.ModeResult<TMode>
  }

  /** `permissions()`'s counterpart to `_asResult`: bridges a built map to `ModePermissionMap<TMode, ...>`. */
  private _asPermissionMap(
    value: Record<string, boolean>,
  ): AccessControl.ModePermissionMap<TMode, TAction, TResource, TScope> {
    return value as AccessControl.ModePermissionMap<TMode, TAction, TResource, TScope>
  }

  /**
   * Checks a complete {@link IamRequest.IAccessRequest}: a `boolean` in production, an `IDecision` in development.
   * SECURITY: any evaluation error is reported to `onError` and denies.
   */
  authorize(request: IamRequest.IAccessRequest<TAction, TResource, TScope>): Promise<AccessControl.ModeResult<TMode>> {
    // PERF: production answers with a `boolean`, so it gets the promise as it is. A closure here would cost every call.
    return this._authorize(request, 'authorize', this._hooksGetRequests())
  }

  /**
   * {@link authorize}, for `caller`. `can()` and `check()` pass a subject this engine loaded, whose roles are known to
   * be text. `can()` reads the verdict alone. Any other caller gets the decision, and in development a copy of its own.
   * `copied` when the caller read a hook that is handed the request as wired, at the call: `can()` and `check()` copied
   * the request then, and `authorize()` copies it here.
   * PERF: one argument says both, as each argument makes the frame of every check bigger. It is always text, so the
   * optimizer sees one type.
   */
  private async _authorize(
    request: IamRequest.IAccessRequest<TAction, TResource, TScope>,
    caller: 'authorize' | 'can' | 'check',
    copied: boolean,
  ): Promise<AccessControl.ModeResult<TMode>> {
    // SECURITY: with a hook wired that is handed the request, the check reads one plain copy of it, made at the call,
    // before the first await: `can()` and `check()` made theirs before they loaded the subject, and `authorize()` makes
    // it below. Every field is read once, every own key is kept, and every list and plain object of the subject, the
    // resource and the environment is new, so what a hook writes to them reaches neither the caller nor the cache, and
    // what the caller changes in them while the check runs does not reach the check. With none, what decides the check
    // is copied one level deep at the call, so the caller's changes to it do not reach the check either: `authorize()`
    // reads the request into one of its own here, and `can()` and `check()` read their parts before they load the
    // subject; see bagRead. A value nested deeper is read when the conditions run, as 6.0.0 read it, so an app must not
    // change it until the check answers. Nothing writes to the caller's: the clock goes on the engine's copy of the
    // environment. A hook wired since the call is handed a copy made when it runs; see Detach.
    // PERF: a subject this engine loaded, the cached one, is copied only for a hook that is handed it: here for
    // `beforeEvaluate`, and for another when it runs, so a check that runs none, such as an allow with only `onError`
    // wired, copies nothing of it.
    const hooked = this._hooks.beforeEvaluate !== undefined
    // Also for `afterEvaluate`/`onDeny`, whose production decision needs a real `duration`.
    const t0 = this._observerT0()

    const signals = checkSignals<TAction, TResource, TScope>(caller === 'authorize' ? undefined : request.subject)
    // What a hook that runs after the hooks were read is handed a copy of.
    let detach: Detach = copied ? 'none' : 'request'
    // NOTE: for a subject this engine loaded, made before the `try`, so a copy that fails is reported by `can()` and
    // `check()` as for a subject that could not be loaded, with its id alone, and the cached one is handed to no hook.
    if (caller !== 'authorize') {
      if (!hooked) detach = copied ? 'subject' : 'loaded'
      else if (copied) (request as Own<typeof request>).subject = detachedLoaded(request.subject)
      else {
        // A `beforeEvaluate` wired since the call: copied now, so it is handed no object of the caller's.
        request = plainRequest(request, detachedLoaded(request.subject))
        detach = 'none'
      }
    }
    let req = request
    let verdict: IVerdict
    try {
      if (caller === 'authorize') {
        assertOwnRequest(request)
        if (copied) {
          req = plainRequest(request, detachedSubject(request.subject, true))
          this._noticeKeysBeside(req.resource)
        } else req = requestRead(request, this._reportKeyBeside)
      }
      if (req.subject.roles == null) req = withSubject(req, withRoles(req.subject, []))
      // SECURITY: see closedSubject. One this engine loaded is closed already. The roles are closed over the rows the
      // check evaluates, once they are read; see _evaluated.
      if (hooked) req = await this._handOver(req, signals)
      else if (caller !== 'authorize' && req.scope != null && req.subject.scopedRoles?.length !== 0) {
        // PERF: spares most subjects the call. Only an empty list is passed over: what is no list must be refused.
        const enriched = enrichSubjectWithScopedRoles(req.subject, req.scope, this._scopeMode, this._scopeCombine)
        if (enriched !== req.subject) req = withSubject(req, enriched)
      }
      req = await this._prepare(req, caller !== 'authorize', hooked)
      verdict = await this._evaluateOnce(req, this._onPolicyErrorAdapter(), signals)
      // SECURITY: see detachedDecision. A development decision names the rule the cached policies hold. Copied in this
      // try, so a rule that cannot be copied, such as one with a getter that throws, is an evaluation error like any
      // other. The hooks copy this copy for themselves, so what they write is not handed out.
      if (caller !== 'can' && verdict.decision !== undefined) {
        verdict = { ...verdict, decision: detachedDecision(verdict.decision) }
      }
    } catch (error) {
      const err = readableRejection(error)
      // A request `authorize()` could not read is reported as `reportableRequest` makes it, so no hook is handed the
      // caller's own objects.
      const unread = req === request && caller === 'authorize'
      const reported = unread ? reportableRequest(request) : req
      // Wrapped, so a throwing `onError` cannot escape the fail-closed deny.
      await this._safeHookCall(
        () => this._hooks.onError?.(err, unread ? reported : handedRequest(reported, detach, true)),
        'onError',
      )
      this._emitMetrics(reported, false, t0, false)
      // NOTE: `afterEvaluate`/`onDeny` do not fire on the error path; `onError` reports it.
      if (this._mode === 'production') return this._asResult(false)
      const failure = evaluationFailureOf(err)
      return this._asResult(this._syntheticDenyDecision(failure, EVALUATION_DENY_REASON[failure]))
    }

    // Outside the evaluation try, each hook wrapped, so a hook throw cannot rewrite the decision or skip the others.
    // Production has no `IDecision`, so one is built from the verdict.
    const { allowed, decision = null } = verdict
    // PERF: called only when it has a hook to fire. As a call the optimizer did not fold in, it costs a promise.
    if (this._hooks.afterEvaluate || this._hooks.onDeny || this._hooks.onMetrics) {
      await this._fireTrailingHooks(
        signals.evaluated ?? req,
        decision,
        allowed,
        t0,
        signals.failOpen === true,
        true,
        detach,
      )
    }
    // NOTE: the caller's own copy, except for `can()`, which gets the decision the engine holds and does not return it.
    return this._asResult(this._mode === 'production' || decision === null ? allowed : decision)
  }

  /**
   * The request `beforeEvaluate` is handed, from `req`, a plain copy: its subject closed over `inherits` when its caller
   * built it, and its scoped roles merged at its scope, as before 6.1.0. Records in `signals` what the subject held
   * before that and what the hook was handed, for {@link _evaluated}.
   */
  private async _handOver(
    req: IamRequest.IAccessRequest<TAction, TResource, TScope>,
    signals: ICheckSignals<TAction, TResource, TScope>,
  ): Promise<IamRequest.IAccessRequest<TAction, TResource, TScope>> {
    const subject = req.subject
    let given: readonly unknown[]
    let givenScoped: unknown
    if (signals.loaded === undefined) {
      // Copies, as the hook is handed these very lists when the roles inherit nothing, and may write to them.
      given = Array.isArray(subject.roles) ? [...subject.roles] : []
      givenScoped = Array.isArray(subject.scopedRoles)
        ? subject.scopedRoles.map((grant) =>
            typeof grant === 'object' && grant !== null && isPlain(grant) ? { ...grant } : grant,
          )
        : subject.scopedRoles
      req = this._closedGiven(req, cachedRoles(this._loaderDeps()) ?? (await this._loadRoles()))
    } else {
      ;({ given, givenScoped } = this._givenOf(signals.loaded))
    }
    if (req.scope != null && req.subject.scopedRoles?.length !== 0) {
      const enriched = enrichSubjectWithScopedRoles(req.subject, req.scope, this._scopeMode, this._scopeCombine)
      if (enriched !== req.subject) req = withSubject(req, enriched)
    }
    const list = req.subject.roles
    const handed = Array.isArray(list) ? [...list] : []
    signals.handed = { given, givenScoped, handed, id: subject.id, list, scope: req.scope }
    return req
  }

  /**
   * `req` with the subject its caller built closed over `inherits`, against `allRoles`, its scoped roles included; see
   * closedSubject. Before its scoped roles are merged, so that they are closed too.
   */
  private _closedGiven(
    req: IamRequest.IAccessRequest<TAction, TResource, TScope>,
    allRoles: readonly AccessControl.IRole[],
  ): IamRequest.IAccessRequest<TAction, TResource, TScope> {
    const closed = closedSubject(this._loaderDeps(), req.subject, allRoles)
    return closed === req.subject ? req : withSubject(req, closed)
  }

  /** What `loaded`, a subject this engine loaded, held before it was closed over `inherits`. */
  private _givenOf(loaded: IamRequest.ISubject): { given: readonly unknown[]; givenScoped: unknown } {
    const inputs = closureInputsOf(loaded)
    // One the loader did not make is closed already, and closing it again changes nothing.
    return inputs === undefined
      ? { given: [...loaded.roles], givenScoped: loaded.scopedRoles }
      : { given: inputs.roles, givenScoped: inputs.scopedRoles }
  }

  /**
   * `req` as the check evaluates it against `allRoles`, the role list of the rows it reads: its subject's roles closed
   * over `inherits` and its scoped roles merged at its scope, read once. Runs once the rows are read, with no await
   * before the evaluation.
   * SECURITY: closed against an older list, a subject kept an `inherits` edge a write removed while `beforeEvaluate` ran
   * or the rows loaded. And a scope read again later, as a request of a class reads it, could answer another than the
   * one the scoped roles were merged at. See rederivedSubject.
   * PERF: a subject this engine loaded against the list it was closed over, the usual case, is the request as it is.
   */
  private _evaluated(
    req: IamRequest.IAccessRequest<TAction, TResource, TScope>,
    allRoles: readonly AccessControl.IRole[],
    signals: ICheckSignals<TAction, TResource, TScope>,
  ): IamRequest.IAccessRequest<TAction, TResource, TScope> {
    const scope = req.scope
    const deps = this._loaderDeps()
    let subject = req.subject
    if (signals.handed !== undefined) {
      const handed = signals.handed
      if (signals.loaded === undefined) {
        reportUndefinedGiven(deps, subject.id, allRoles, handed.given, handed.givenScoped)
      }
      subject = rederivedSubject(deps, subject, allRoles, handed, true, scope)
    } else if (signals.loaded === undefined) {
      reportUndefinedGiven(deps, subject.id, allRoles, subject.roles, subject.scopedRoles)
      subject = closedSubject(deps, subject, allRoles)
      // PERF: spares most subjects the call. Only an empty list is passed over: what is no list must be refused.
      if (scope != null && subject.scopedRoles?.length !== 0) {
        subject = enrichSubjectWithScopedRoles(subject, scope, this._scopeMode, this._scopeCombine)
      }
    } else if (signals.loaded !== undefined) {
      const inputs = closureInputsOf(signals.loaded)
      if (inputs === undefined || inputs.over === allRoles) return req
      const given = {
        given: inputs.roles,
        givenScoped: inputs.scopedRoles,
        handed: [],
        id: subject.id,
        list: [],
        scope,
      }
      subject = rederivedSubject(deps, subject, allRoles, given, false, scope)
    }
    return subject === req.subject && isPlain(req) ? req : requestAt(req, subject, scope)
  }

  /** A synthesized fail-closed decision for a non-evaluation deny: engine failure, not a policy vote. */
  private _syntheticDenyDecision(
    failure: NonNullable<AccessControl.IDecision['failure']>,
    reason: string,
  ): AccessControl.IDecision {
    return {
      allowed: false,
      effect: 'deny',
      failure,
      reason,
      duration: 0,
      timestamp: Date.now(),
    }
  }

  /**
   * The verdict-only decision production passes to `afterEvaluate`/`onDeny`, built only when one is wired.
   * No `policy` or `rule`: see {@link IamEngineTypes.IHooks.afterEvaluate}.
   */
  private _verdictOnlyDecision(allowed: boolean, t0: number): AccessControl.IDecision {
    return {
      allowed,
      effect: allowed ? 'allow' : 'deny',
      reason: allowed
        ? 'Allowed (production mode; compiled table does not retain policy identity)'
        : 'Denied (production mode; compiled table does not retain policy identity)',
      duration: iamSteadyNow() - t0,
      timestamp: Date.now(),
    }
  }

  /**
   * Whether any hook wants the evaluation clock; `0` keeps the clock off a path nobody observes.
   * NOTE: `iamSteadyNow`, as a runtime such as the edge middleware of Next 14.0 to 14.1.2 has no `performance`.
   */
  private _observerT0(): number {
    return this._hooks.onMetrics || this._hooks.afterEvaluate || this._hooks.onDeny ? iamSteadyNow() : 0
  }

  /**
   * Fires `afterEvaluate`, `onDeny` and `onMetrics` for a deny the engine returned without evaluating.
   * SECURITY: these are the fail-closed denies - a malformed subject id, an adapter that will not answer. Skipping
   * them makes an outage look like a traffic drop instead of a deny spike.
   */
  private async _emitUnevaluatedDeny(
    req: IamRequest.IAccessRequest<TAction, TResource, TScope>,
    failure: 'input' | 'resolution' | 'evaluation',
    t0: number,
    telemetry = true,
    budget?: IHookBudget,
    reason: string = UNEVALUATED_DENY_REASON[failure],
  ): Promise<void> {
    if (this._hooks.afterEvaluate || this._hooks.onDeny) {
      const d: AccessControl.IDecision = {
        allowed: false,
        effect: 'deny',
        failure,
        reason,
        duration: iamSteadyNow() - t0,
        timestamp: Date.now(),
      }
      await this._safeHookCall(() => this._hooks.afterEvaluate?.(req, d), 'afterEvaluate', budget)
      await this._safeHookCall(() => this._hooks.onDeny?.(req, d), 'onDeny', budget)
    }
    if (telemetry) this._emitMetrics(req, false, t0, false)
  }

  /** Denies a check of `can`/`check` whose subject could not be loaded, and says what failed. */
  private async _denyUnresolved(
    error: unknown,
    req: IamRequest.IAccessRequest<TAction, TResource, TScope>,
    t0: number,
  ): Promise<'input' | 'evaluation' | 'resolution'> {
    const err = readableRejection(error)
    const failure = failureOf(err, req.subject.id)
    // Wrapped, so a throwing `onError` cannot escape the deny.
    await this._safeHookCall(() => this._hooks.onError?.(err, req), 'onError')
    await this._emitUnevaluatedDeny(req, failure, t0)
    return failure
  }

  /**
   * The request a check of `can()` or `check()` that was not evaluated is reported with: a subject of `subjectId` alone,
   * and the check's resource and environment as `copied` holds them, the copy made at the call. Without one, a copy is
   * made here when a hook is handed the request, as {@link reportableRequest} makes it.
   * PERF: built only for a check that fails, or whose subject id is refused.
   */
  private _stubRequest(
    subjectId: string,
    action: TAction,
    resource: IamRequest.IResource<TResource>,
    environment: IamRequest.IEnvironment | undefined,
    scope: TScope | undefined,
    copied?: IamRequest.IAccessRequest<TAction, TResource, TScope>,
  ): IamRequest.IAccessRequest<TAction, TResource, TScope> {
    const subject = { attributes: {}, id: typeof subjectId === 'string' ? subjectId : '', roles: [] }
    if (copied !== undefined) {
      return { action, environment: copied.environment, resource: copied.resource, scope, subject }
    }
    const req = { action, environment, resource, scope, subject }
    return this._hooksGetRequests() ? reportableRequest(req) : req
  }

  /** {@link safeHookCall} with this engine's `hookTimeoutMs`, and the `budget` of a call that runs many hooks. */
  private async _safeHookCall(fn: () => unknown, hookName: string, budget?: IHookBudget): Promise<void> {
    await safeHookCall(fn, hookName, this._hookTimeoutMs, budget)
  }

  /** Whether a hook is wired that gets the request, and so could write to the subject in it. */
  private _hooksGetRequests(): boolean {
    const hooks = this._hooks
    return (
      hooks.beforeEvaluate !== undefined ||
      hooks.afterEvaluate !== undefined ||
      hooks.onDeny !== undefined ||
      hooks.onError !== undefined
    )
  }

  /** Runs `beforeEvaluate` bounded by `hookTimeoutMs`; a timeout rejects into the caller's fail-closed catch. */
  private async _runBeforeEvaluate(
    req: IamRequest.IAccessRequest<TAction, TResource, TScope>,
  ): Promise<{ readonly value: unknown }> {
    const hooks = this._hooks
    if (hooks.beforeEvaluate === undefined) return { value: req }
    const next: unknown = hooks.beforeEvaluate(req)
    // SECURITY: boxed, by the `then` read once; see settledBox. Returned bare, the `await` of the caller read `then`
    // again, and one that appeared only then was adopted past the timeout and never settled.
    const then = thenOf(next)
    if (then === undefined) return { value: next }
    const settled = settledBox(next, then)
    if (this._hookTimeoutMs <= 0) return settled
    const timeoutMs = this._hookTimeoutMs
    let timer: ReturnType<typeof setTimeout> | undefined
    const expired = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        reject(
          new Error(
            `[@gentleduck/iam:engine] beforeEvaluate hook did not settle within ${timeoutMs}ms (hookTimeoutMs)`,
          ),
        )
      }, timeoutMs)
    })
    try {
      return await Promise.race([settled, expired])
    } finally {
      clearTimeout(timer)
    }
  }

  /**
   * Runs `beforeEvaluate` if wired, refuses a request that cannot be read, and defaults its evaluation clock. The hook
   * comes first: it may repair the request, and a `now` it pins wins. Shared by `authorize()`, `explain()` and
   * `permissions()`'s per-check loop. `loaded` when this engine loaded the subject, as its roles are known to be text
   * then; a hook may have changed them since. `hooked` as the caller read the hooks when it made its copy, so a hook
   * wired while the check runs is not handed what was not copied for it. The environment of `req` is the engine's own,
   * a copy, or one of a class it reads through; see withNow.
   */
  private async _prepare(
    req: IamRequest.IAccessRequest<TAction, TResource, TScope>,
    loaded: boolean,
    hooked: boolean,
  ): Promise<IamRequest.IAccessRequest<TAction, TResource, TScope>> {
    if (hooked) {
      req = pinnedRequest(
        (await this._runBeforeEvaluate(req)).value as IamRequest.IAccessRequest<TAction, TResource, TScope>,
        req,
      )
      // SECURITY: a hook can lose the role list. Read as "no roles", every deny that targets a role is skipped.
      if (!Array.isArray(req.subject.roles)) {
        throwIamError('IAM_VALIDATION_FAILED', {
          kind: 'request',
          issues: ['`beforeEvaluate` returned a `subject.roles` that is not an array'],
        })
      }
    }
    assertReadableRequest(req, loaded && !hooked)
    if (!this._reportedNestedBag) this._noticeNestedBag(req.resource)
    // What `beforeEvaluate` returned is the engine's own too: pinnedRequest copies an environment other than the one the
    // hook was handed, and the one it was handed is a copy.
    return withNow(req, this._reportSecondsClock)
  }

  private _reportedKeyBeside = false
  private _reportedNestedBag = false

  /**
   * Warns, once per engine, of a resource that holds `key` beside `type`, `id` and `attributes`.
   * SECURITY: the conditions read `resource.attributes`, so an attribute put beside `type`, as a guard's `getResource`
   * may return it, reads as absent, and a deny on it, such as a locked post, never fires. Advisory: the check runs with
   * the resource as given.
   */
  private _reportKeyBeside = (key: string): void => {
    if (this._reportedKeyBeside) return
    this._reportedKeyBeside = true
    try {
      console.warn(
        `[@gentleduck/iam:engine] a check was handed a resource with the key ${printable(key)} outside its ` +
          'attributes. Conditions read only resource.attributes, so that key reads as absent, and a deny on it never ' +
          'fires. Put it under attributes. Reported once per engine.',
      )
    } catch {}
  }

  /**
   * {@link _reportKeyBeside} for a resource the engine copied whole, where no key was walked: `resource` is the copy, so
   * no getter of the caller's runs.
   */
  private _noticeKeysBeside(resource: IamRequest.IResource<TResource>): void {
    if (this._reportedKeyBeside || typeof resource !== 'object' || resource === null) return
    for (const key in resource) {
      if (key === 'type' || key === 'id' || key === 'attributes' || !Object.hasOwn(resource, key)) continue
      this._reportKeyBeside(key)
      return
    }
  }

  /** `parts`, once {@link _noticeKeysBeside} has looked at its resource. */
  private _noticedParts(
    parts: IamRequest.IAccessRequest<TAction, TResource, TScope>,
  ): IamRequest.IAccessRequest<TAction, TResource, TScope> {
    this._noticeKeysBeside(parts.resource)
    return parts
  }

  /**
   * Warns, once per engine, of a resource whose `attributes` holds nothing but a bag under `attributes`.
   * SECURITY: the conditions read `resource.attributes.<name>`, so attributes nested a level down, as code copied from a
   * `getResourceAttributes` returns them, read as absent, and a deny on one never fires. Advisory, as above.
   * NOTE: `resource` is the engine's copy, and a bag of a class is read as a value only, so no getter of the caller's
   * runs. PERF: one lookup while nothing is wrong; the bag's keys are walked only when it holds one named `attributes`.
   */
  private _noticeNestedBag(resource: IamRequest.IResource<TResource>): void {
    if (typeof resource !== 'object' || resource === null) return
    try {
      const bag: unknown = resource.attributes
      if (typeof bag !== 'object' || bag === null || !Object.hasOwn(bag, 'attributes') || !nestsOneBag(bag)) return
      this._reportedNestedBag = true
      console.warn(
        '[@gentleduck/iam:engine] a check was handed a resource whose attributes are nested a level down, at ' +
          'resource.attributes.attributes. Conditions read resource.attributes.<name>, so each of them reads as ' +
          'absent, and a deny on one never fires. Hand over the attributes themselves. Reported once per engine.',
      )
    } catch {}
  }

  /** The last `onPolicyError` seen and its wrapper. */
  private _policyErrorReporter:
    | {
        readonly hook: NonNullable<IamEngineTypes.IHooks<TAction, TResource, TScope>['onPolicyError']>
        readonly report: (err: Error, policy: AccessControl.IPolicy) => void
      }
    | undefined

  /**
   * Wraps `onPolicyError` to take the policy object `_evaluateOnce` has in hand, extracting just its `id`.
   * NOTE: one wrapper per hook, not one per check: a throwing hook is reported once, and the wrapper is what that
   * is remembered by.
   */
  private _onPolicyErrorAdapter(): ((err: Error, policy: AccessControl.IPolicy) => void) | undefined {
    const hooks = this._hooks
    const hook = hooks.onPolicyError
    if (!hook) return undefined
    if (this._policyErrorReporter?.hook !== hook) {
      // As a method of the hooks, so a hook of a class instance keeps `this`.
      this._policyErrorReporter = { hook, report: (err, policy) => Reflect.apply(hook, hooks, [err, policy.id]) }
    }
    return this._policyErrorReporter.report
  }

  /**
   * Builds one batch check's request, varying only `subject` across the three `permissions()` sites that need
   * this shape: the placeholder subject before resolution, the scope-enriched subject, and the plain resolved one.
   */
  private _checkRequest(
    subject: IamRequest.ISubject,
    c: IamClient.IPermissionCheck<TAction, TResource, TScope>,
    environment: IamRequest.IEnvironment | undefined,
  ): IamRequest.IAccessRequest<TAction, TResource, TScope> {
    return {
      subject,
      action: c.action,
      resource: { type: c.resource, id: c.resourceId, attributes: c.attributes ?? {} },
      environment,
      scope: c.scope,
    }
  }

  /** Fires `onMetrics`, if set, with the caller's `t0` (`0` when no hook needed the clock). */
  private _emitMetrics(
    req: IamRequest.IAccessRequest<TAction, TResource, TScope>,
    allowed: boolean,
    t0: number,
    failOpen: boolean,
  ): void {
    emitMetrics(this._hooks, req, allowed, t0, failOpen, this._mode)
  }

  /**
   * Fires `afterEvaluate`/`onDeny` (if either is wired) and `onMetrics` (if `telemetry`) for one evaluated request.
   * Shared by `authorize()` and `permissions()`'s per-check loop, so the two can never drift on when a hook fires.
   * `detach` says what `req` holds that is not the engine's copy: the two hooks then share one copy of it, made when a
   * hook is to run.
   */
  private async _fireTrailingHooks(
    req: IamRequest.IAccessRequest<TAction, TResource, TScope>,
    decisionForHooks: AccessControl.IDecision | null,
    allowed: boolean,
    t0: number,
    failOpen: boolean,
    telemetry: boolean,
    detach: Detach,
    budget?: IHookBudget,
  ): Promise<void> {
    // PERF: an allow with only `onDeny` wired runs no hook, so it copies and builds nothing.
    if (this._hooks.afterEvaluate || (!allowed && this._hooks.onDeny)) {
      let d = decisionForHooks ?? this._verdictOnlyDecision(allowed, t0)
      let copy: IamRequest.IAccessRequest<TAction, TResource, TScope>
      // SECURITY: see detachedSubject and detachedDecision. The decision first, so no hook gets the one the engine
      // holds. Production's decision is made for the hooks and names no rule, so it is not copied. One that cannot be
      // copied, such as a rule whose getter throws, skips both hooks, and `onError` gets the error once, as `authorize()`
      // reports a copy it cannot make. The verdict stands: the check itself was evaluated.
      try {
        if (this._mode !== 'production') d = detachedDecision(d)
        copy = handedRequest(req, detach, false)
      } catch (error) {
        const err = readableRejection(error)
        await this._safeHookCall(() => this._hooks.onError?.(err, handedRequest(req, detach, true)), 'onError', budget)
        if (telemetry) this._emitMetrics(req, allowed, t0, failOpen)
        return
      }
      await this._safeHookCall(() => this._hooks.afterEvaluate?.(copy, d), 'afterEvaluate', budget)
      // The engine's verdict, as a hook may have written to the decision.
      if (!allowed) {
        await this._safeHookCall(() => this._hooks.onDeny?.(copy, d), 'onDeny', budget)
      }
    }
    if (telemetry) this._emitMetrics(req, allowed, t0, failOpen)
  }

  /**
   * Whether the subject may perform `action` on `resource`, as a `boolean` in every mode.
   * SECURITY: an invalid `subjectId` or a failed subject load returns `false`, never a rejection.
   */
  async can(
    subjectId: string,
    action: TAction,
    resource: IamRequest.IResource<TResource>,
    environment?: IamRequest.IEnvironment,
    scope?: TScope,
  ): Promise<boolean> {
    const t0 = this._observerT0()
    if (refusedSubjectId(subjectId)) {
      await this._emitUnevaluatedDeny(this._stubRequest(subjectId, action, resource, environment, scope), 'input', t0)
      return false
    }
    // SECURITY: see _authorize. The copy it reads, made before the subject is loaded, the first await, when a hook is
    // wired that is handed the request. Else one level deep: the resource read once, with its attributes, and the
    // environment.
    const copied = this._hooksGetRequests()
    let req: IamRequest.IAccessRequest<TAction, TResource, TScope> | undefined
    try {
      req = copied
        ? this._noticedParts(plainParts(action, resource, environment, scope, NO_SUBJECT))
        : {
            action,
            environment: bagRead(environment),
            resource: resourceRead(resource, this._reportKeyBeside),
            scope,
            subject: NO_SUBJECT,
          }
      ;(req as Own<typeof req>).subject = await this._resolveSubject(subjectId)
      const result = await this._authorize(req, 'can', copied)
      return typeof result === 'boolean' ? result : result.allowed
    } catch (error) {
      // Subject resolution runs outside authorize()'s catch, so deny here too.
      const stub = this._stubRequest(subjectId, action, resource, environment, scope, copied ? req : undefined)
      await this._denyUnresolved(error, stub, t0)
      return false
    }
  }

  /**
   * The subject's roles closed over `inherits`, plus scoped roles matching `scope`, as `can`/`check` see them.
   * Uses the subject cache; returns `[]` for an invalid `subjectId`.
   * @throws When the roles cannot be loaded, or `scope` is not text: what is missing from the list cannot be denied.
   * Also when a stored policy or role cannot be read, or two share an id, as `explain()` does, since every check then
   * denies. It reports that through `onPolicyError`. It also rejects where the checks' load stops at a cap, which
   * 6.0.0 did not run here: `IAM_TABLE_TOO_LARGE` past `IAM_MAX_TABLE_PAIRS`, `IAM_ENGINE_ROW_CAP_EXCEEDED` past
   * `maxPolicies`.
   */
  async getEffectiveRoles(subjectId: string, scope?: TScope): Promise<readonly TRole[]> {
    if (typeof subjectId !== 'string' || subjectId.length === 0 || subjectId.length > 1024) return []
    const subject = await this._resolveSubject(subjectId)
    const enriched = enrichSubjectWithScopedRoles(subject, scope, this._scopeMode, this._scopeCombine)
    // SECURITY: the subject's closure is read by id, the last of two roles with one id winning, and reads no permissions.
    // Every check refuses such rows, so a list built from them names roles nobody holds. This loads what the checks load,
    // with the same row checks, from the cache when they have run.
    await this._loadForChecks()
    return enriched.roles.map((r) => iamAsRoleLiteral<TRole>(r))
  }

  /** {@link IamEngine.can}, returning an {@link AccessControl.IDecision} in development mode and a `boolean` in production. */
  async check(
    subjectId: string,
    action: TAction,
    resource: IamRequest.IResource<TResource>,
    environment?: IamRequest.IEnvironment,
    scope?: TScope,
  ): Promise<AccessControl.ModeResult<TMode>> {
    const t0 = this._observerT0()
    if (refusedSubjectId(subjectId)) {
      // Fail-closed: in production mode return false; otherwise a synthesized deny.
      await this._emitUnevaluatedDeny(this._stubRequest(subjectId, action, resource, environment, scope), 'input', t0)
      if (this._mode === 'production') return this._asResult(false)
      return this._asResult(this._syntheticDenyDecision('input', 'invalid subjectId'))
    }
    // SECURITY: see can().
    const copied = this._hooksGetRequests()
    let req: IamRequest.IAccessRequest<TAction, TResource, TScope> | undefined
    try {
      req = copied
        ? this._noticedParts(plainParts(action, resource, environment, scope, NO_SUBJECT))
        : {
            action,
            environment: bagRead(environment),
            resource: resourceRead(resource, this._reportKeyBeside),
            scope,
            subject: NO_SUBJECT,
          }
      ;(req as Own<typeof req>).subject = await this._resolveSubject(subjectId)
      return await this._authorize(req, 'check', copied)
    } catch (error) {
      const stub = this._stubRequest(subjectId, action, resource, environment, scope, copied ? req : undefined)
      const failure = await this._denyUnresolved(error, stub, t0)
      if (this._mode === 'production') return this._asResult(false)
      return this._asResult(this._syntheticDenyDecision(failure, UNEVALUATED_DENY_REASON[failure]))
    }
  }

  /**
   * A development-mode trace of why a check was allowed or denied: matched policies, fired rules, condition values.
   * Runs `beforeEvaluate`. No other hook fires, except `onPolicyError` when loading finds a broken row.
   *
   * @throws In production mode, when `subjectId` is not a non-empty string of at most 1024 chars, and when a check would
   * be denied because the request, or a stored policy or role, cannot be read.
   */
  // SECURITY: the first receiver names the class's own parameters. With the generic one alone, TypeScript let a helper
  // that infers the unions from the engine and from a literal, `iamGuard(engine, 'delte', 'post')`, widen the union
  // with the typo, so a misspelt deny compiled and never fired.
  explain(
    this: IamEngine<TAction, TResource, TRole, TScope, 'development'>,
    subjectId: string,
    action: TAction,
    resource: IamRequest.IResource<TResource>,
    environment?: IamRequest.IEnvironment,
    scope?: TScope,
  ): Promise<Explain.IResult>
  // An engine that may run in development, a NODE_ENV-driven one included, may ask; one typed production may not.
  // At runtime, production mode throws. The receiver is generic so TMode stays out of it, as `out` requires.
  explain<TSelf extends IamEngine<TAction, TResource, TRole, TScope, AccessControl.Mode>>(
    this: TSelf & (TSelf extends IamEngine<any, any, any, any, 'production'> ? never : unknown),
    subjectId: string,
    action: TAction,
    resource: IamRequest.IResource<TResource>,
    environment?: IamRequest.IEnvironment,
    scope?: TScope,
  ): Promise<Explain.IResult>
  async explain(
    subjectId: string,
    action: TAction,
    resource: IamRequest.IResource<TResource>,
    environment?: IamRequest.IEnvironment,
    scope?: TScope,
  ): Promise<Explain.IResult> {
    if (this._mode === 'production') {
      throwIamError('IAM_ENGINE_EXPLAIN_UNAVAILABLE')
    }
    assertNonEmptyStringParam('explain(): subjectId', subjectId)
    // SECURITY: see can(): copied before the subject is loaded.
    const parts = this._noticedParts(plainParts(action, resource, environment, scope, NO_SUBJECT))
    const early = this._hooks.beforeEvaluate !== undefined
    const loaded = await this._resolveSubject(subjectId)
    // SECURITY: the trace hands the subject's attributes to the caller, and `beforeEvaluate` gets them too.
    let req = withSubject(parts, detachedLoaded(loaded))
    const signals = checkSignals<TAction, TResource, TScope>(loaded)
    if (early) req = await this._handOver(req, signals)
    else if (scope != null)
      req = withSubject(req, enrichSubjectWithScopedRoles(req.subject, scope, this._scopeMode, this._scopeCombine))
    req = await this._prepare(req, true, early)

    const allPolicies = await this._loadAllPolicies()
    // SECURITY: the roles the decision used, closed over the rows it reads and after `beforeEvaluate`, as a check
    // closes them. A trace that showed the roles from before the hook named roles the decision never read.
    const allRoles = rolesMergedInto(allPolicies) ?? (await this._loadRoles())
    const inputs = signals.handed ?? { ...this._givenOf(loaded), handed: [], id: loaded.id, list: [], scope }
    const hooked = signals.handed !== undefined
    const deps = this._loaderDeps()
    const unscoped = rederivedSubject(deps, req.subject, allRoles, inputs, hooked, undefined)
    const evaluated = requestAt(
      req,
      rederivedSubject(deps, req.subject, allRoles, inputs, hooked, req.scope),
      req.scope,
    )
    const originalRoles = unscoped.roles
    const scopedRolesApplied = evaluated.subject.roles.filter((r) => !originalRoles.includes(r))

    // PERF: imported lazily so production bundles can split the explain chunk out.
    const { explainEvaluation } = await import('../explain')

    const traced = (request: typeof evaluated, applied: string[]): Explain.IResult =>
      explainEvaluation(
        allPolicies,
        request,
        this._defaultEffect,
        { subjectId, originalRoles, scopedRolesApplied: applied },
        this._policyCombine,
        this._config.allowFailOpen === true,
        // PERF: the checks' own caches, so neither compiles a pattern the other kept.
        this._caches,
      )
    let trace = traced(evaluated, scopedRolesApplied)
    // SECURITY: as a check answers; see _tableVerdict. A deny the roles a deny aimed at count against answer is traced
    // with them.
    const along = trace.decision.allowed ? this._deniedAlong(evaluated, allRoles) : undefined
    if (along !== undefined) {
      const denied = traced(
        along,
        along.subject.roles.filter((r) => !originalRoles.includes(r)),
      )
      if (!denied.decision.allowed) trace = denied
    }
    // SECURITY: see detachedTrace.
    return detachedTrace(trace)
  }

  /**
   * Evaluates many checks for one subject, loading its data once; each check gets the same hooks as `authorize()`.
   * Keyed by `[@scope:]action:resource[:resourceId]` (see `iamBuildPermissionKey`); a load failure denies them all.
   *
   * @throws When `subjectId` is invalid, `checks` exceeds 1024 or one of them holds something else where text belongs,
   * or text longer than 1,024 characters: a caller bug, not a deny.
   */
  async permissions(
    subjectId: string,
    checks: readonly IamClient.IPermissionCheck<TAction, TResource, TScope>[],
    environment?: IamRequest.IEnvironment,
    opts: { telemetry?: boolean } = {},
  ): Promise<AccessControl.ModePermissionMap<TMode, TAction, TResource, TScope>> {
    assertNonEmptyStringParam('permissions(): subjectId', subjectId)
    // SECURITY: capped so an attacker-driven batch cannot force thousands of evaluations.
    if (checks.length > 1024) {
      throwIamError('IAM_ENGINE_BATCH_TOO_LARGE', { count: checks.length, limit: 1024 })
    }
    // PERF: `telemetry: false` skips the per-check `onMetrics`, about a tenth of a batch when that hook is wired.
    // Use it to keep a hot UI gate out of telemetry, not for speed.
    const telemetry = opts.telemetry !== false
    // SECURITY: a copy per check, as in authorize(), so what a hook writes is not held by the cache or the next check.
    // That is the subject for `beforeEvaluate`, and for any hook the environment and the attributes, which the checks of
    // a batch may share. PERF: the subject is copied up front only for `beforeEvaluate`, as there. The hooks are read once
    // here, so a hook wired while the batch runs is not handed what was not copied for it.
    const early = this._hooks.beforeEvaluate !== undefined
    const detach = this._hooksGetRequests()
    // SECURITY: with such a hook wired, the batch reads one plain copy of what it was given, made here before the first
    // await, as authorize() reads one of its request: each check read once, with a copy of its attributes, and a copy of
    // the environment. A caller that changes them while the batch runs changes no check of it. A check whose attributes
    // cannot be copied, or every check when the environment cannot be, is denied and reported on its own, as an
    // evaluation error. With none, the copy is one level deep, as authorize() makes it with none; see bagRead. A hook
    // wired while the batch runs is handed a copy of its check when it runs.
    const batch = batchOf(checks, environment, detach ? plainCopy : bagRead)
    const reads = batch.reads
    // The checks as read, so what is keyed is what was checked.
    assertReadableChecks(reads)
    // SECURITY: see safeHookCall. The hooks of the batch wait `hookTimeoutMs` in all, not once per check.
    const budget: IHookBudget = { endsAt: undefined }
    // Outer try synthesises all-deny on subject/policy load failure.
    let subject: IamRequest.ISubject
    try {
      // Up front, so a failure denies the whole batch; `_evaluateOnce` reads the warmed cache.
      ;[subject] = await Promise.all([this._resolveSubject(subjectId), this._loadForChecks()])
    } catch (error) {
      const err = readableRejection(error)
      const failClosed: Record<string, boolean> = {}
      for (const c of reads) {
        failClosed[iamBuildPermissionKey(c.action, c.resource, c.resourceId, c.scope)] = false
      }
      // SECURITY: what the hooks get is the batch's copy, or a copy each when a hook is handed the request, as on the
      // evaluated path. Never the caller's own environment or attributes, which an in-place redaction would change.
      const stub = (): IamRequest.ISubject => ({ attributes: {}, id: subjectId, roles: [] })
      const action = reads[0]?.action ?? iamAsActionLiteral<TAction>('')
      const resource = reads[0]?.resource ?? iamAsResourceLiteral<TResource>('')
      // Read now, so a hook wired since the batch began is handed a copy too.
      const copy = this._hooksGetRequests()
      const errReq = this._reportedCheck(stub(), { action, attributes: {}, resource }, batch.reported, copy)
      await this._safeHookCall(() => this._hooks.onError?.(err, errReq), 'onError', budget)
      const failure = failureOf(err, subjectId)
      // One observed deny per map entry, as the evaluated path emits, so a batch under an outage is countable.
      const t0 = this._observerT0()
      for (let i = 0; i < reads.length; i++) {
        const read = reads[i] as IamClient.IPermissionCheck<TAction, TResource, TScope>
        const c = batch.refused?.[i] === undefined ? read : { ...read, attributes: {} }
        const reported = this._reportedCheck(stub(), c, batch.reported, copy)
        await this._emitUnevaluatedDeny(reported, failure, t0, telemetry, budget)
      }
      return this._asPermissionMap(failClosed)
    }
    // NOTE: after the load, as each check's clock was read after it. Every check of the batch reads this one: the copy
    // with its clock set. One of a class gets a copy with a clock of its own for each check; see withNow.
    const environmentCopy = clocked(batch.environment)

    const map: Record<string, boolean> = {}
    // Memo per scope: N checks sharing a scope must not rebuild the merged role list N times.
    const enrichedByScope = new Map<TScope, IamRequest.ISubject>()

    // Forward onPolicyError so batch checks report per-policy throws too.
    const onPolicyError = this._onPolicyErrorAdapter()

    for (let i = 0; i < reads.length; i++) {
      const read = reads[i] as (typeof reads)[number]
      const { resource, resourceId, scope } = read
      const key = iamBuildPermissionKey(read.action, resource, resourceId, scope)
      const t0 =
        (telemetry && this._hooks.onMetrics) || this._hooks.afterEvaluate || this._hooks.onDeny ? iamSteadyNow() : 0

      const signals = checkSignals<TAction, TResource, TScope>(subject)
      let req: IamRequest.IAccessRequest<TAction, TResource, TScope>
      let verdict: IVerdict

      try {
        const refused = batch.refused?.[i]
        if (refused !== undefined) throw refused.error
        let enrichedSubject = subject
        if (scope != null) {
          const cached = enrichedByScope.get(scope)
          if (cached) {
            enrichedSubject = cached
          } else {
            enrichedSubject = enrichSubjectWithScopedRoles(subject, scope, this._scopeMode, this._scopeCombine)
            enrichedByScope.set(scope, enrichedSubject)
          }
        }

        // With a hook that is handed the request, the check's own copy of the environment, which every check shares. Its
        // resource is new, and holds the batch's copy of its attributes, which no other check reads.
        req = this._checkRequest(
          early ? detachedLoaded(enrichedSubject) : enrichedSubject,
          read,
          detach ? plainCopy(environmentCopy) : environmentCopy,
        )
        if (early) {
          const list = req.subject.roles
          signals.handed = { ...this._givenOf(subject), handed: [...list], id: subject.id, list, scope }
        }
        req = await this._prepare(req, true, early)
        verdict = await this._evaluateOnce(req, onPolicyError, signals)
      } catch (error) {
        // First, so nothing the report does can leave this check allowed.
        map[key] = false
        const err = readableRejection(error)
        const environmentRead = batch.refused?.[i] ? batch.reported : environmentCopy
        const errReq = this._reportedCheck(subject, read, environmentRead, this._hooksGetRequests())
        await this._safeHookCall(() => this._hooks.onError?.(err, errReq), 'onError', budget)
        const failure = evaluationFailureOf(err)
        await this._emitUnevaluatedDeny(errReq, failure, t0, telemetry, budget, EVALUATION_DENY_REASON[failure])
        continue
      }

      // SECURITY: checks that share a key, as ones that differ only in their attributes do, share one answer. It is an
      // allow only when each of them is allowed, so none lends another its allow.
      map[key] = verdict.allowed && map[key] !== false
      // Outside the try, as in authorize(), so a hook throw cannot rewrite the verdict.
      const { allowed, decision = null } = verdict
      await this._fireTrailingHooks(
        signals.evaluated ?? req,
        decision,
        allowed,
        t0,
        signals.failOpen === true,
        telemetry,
        early ? 'none' : detach ? 'subject' : 'loaded',
        budget,
      )
    }

    return this._asPermissionMap(map)
  }

  /**
   * The request a failed check of `permissions()` is reported with: a copy when a hook is handed it, else the request
   * as built. SECURITY: never throws, as it runs where the check has failed already. What cannot be copied, such as an
   * environment nested too deep, is reported empty, as {@link reportableSubject} reports a subject.
   */
  private _reportedCheck(
    subject: IamRequest.ISubject,
    check: IamClient.IPermissionCheck<TAction, TResource, TScope>,
    environment: IamRequest.IEnvironment | undefined,
    detach: boolean,
  ): IamRequest.IAccessRequest<TAction, TResource, TScope> {
    if (!detach) return this._checkRequest(subject, check, environment)
    const reported = reportableSubject(subject)
    try {
      const req = this._checkRequest(reported, check, environment)
      return plainRequest(req, req.subject)
    } catch {
      const { action, resource, resourceId, scope } = check
      const type = resource
      return { action, environment: {}, resource: { attributes: {}, id: resourceId, type }, scope, subject: reported }
    }
  }

  private _admin?: IamEngineTypes.IAdmin<TAction, TResource, TRole, TScope>

  /** Lazily-built admin interface for CRUD operations on policies, roles, subjects. */
  get admin(): IamEngineTypes.IAdmin<TAction, TResource, TRole, TScope> {
    this._admin ??= createAdmin<TAction, TResource, TRole, TScope>(this._adapter, {
      cache: this.cache,
      dropEverySubject: () => this._invalidateEverySubject(),
      rowCaps: { maxPolicies: this._maxPolicies, maxRoles: this._maxRoles },
      orderedPolicies: this._policyCombine === 'first-applicable',
      withTimeout: (fn, label) => this._adminCall(fn, label),
      adapterTimeoutMs: this._adapterTimeoutMs,
      // SECURITY: the hook is read when an event is sent, as a method of the hooks object. Left out when no hook was
      // set at the first read of `admin`, a hook added later never heard a direct write.
      // PERF: `listening` is asked first, so without `onMutation` no event is built.
      mutations: {
        emit: (event: IamEngineTypes.IMutationEvent<TRole, TScope>) =>
          this._safeHookCall(() => this._hooks.onMutation?.(event), 'onMutation'),
        listening: () => this._hooks.onMutation !== undefined,
      },
    })
    return this._admin
  }

  /**
   * One admin adapter call under `adapterTimeoutMs`.
   * SECURITY: a write that failed may still land. The engine invalidated and published when it failed, so a check run
   * since cached the old answer again, here and on every engine that heard it: for a revoke, the grant, until
   * `cacheTTL` ends. So a write that timed out clears every cache, published, once it settles after all, either way.
   * And a write that fails with no coded refusal, by the engine's timeout or by the adapter's own, or that settles late
   * with one, clears them once more {@link lateWriteGraceMs} later: the adapter may have given up before the engine
   * did, so the engine sees no settling it can wait for. A read changes nothing in the store, so it gets neither.
   */
  private _adminCall<T>(fn: (opts: { signal: AbortSignal }) => Promise<T>, label: string): Promise<T> {
    // The adapter's write checks, `admin.assertWritable...` and `admin.idsKeptAsOne`, change nothing either.
    if (adminReadOnly(label) || label.startsWith('admin.assert') || label === 'admin.idsKeptAsOne') {
      return this._withTimeout(fn, label)
    }
    const raced = this._withTimeout(fn, label, (failed, error) => {
      this._invalidateAll({})
      if (failed) this._clearAgainLater(error)
    })
    raced.then(undefined, (error: unknown) => this._clearAgainLater(error))
    return raced
  }

  /**
   * `iamSteadyNow()` instants at which a clear of {@link _clearAgainLater} is due, soonest first.
   * SECURITY: Workers drop a timer with the request that set it, so the next read past one clears in its place.
   */
  private _lateClears: number[] = []

  /** Clears every cache, published, {@link lateWriteGraceMs} from now, unless `error` refused the write. */
  private _clearAgainLater(error: unknown): void {
    if (refusedWrite(error)) return
    const delay = lateWriteGraceMs(this._adapterTimeoutMs)
    const due = iamSteadyNow() + delay
    let at = this._lateClears.length
    while (at > 0 && (this._lateClears[at - 1] as number) > due) at--
    this._lateClears.splice(at, 0, due)
    const timer: { unref?: () => void } | number = setTimeout(() => {
      // Not when a read past it has cleared already.
      const index = this._lateClears.indexOf(due)
      if (index === -1) return
      this._lateClears.splice(index, 1)
      this._invalidateAll({})
    }, delay)
    // No reason for the process to stay up.
    if (typeof timer === 'object') timer.unref?.()
  }

  /** Clears every cache, published, when a clear of {@link _clearAgainLater} is due, as its timer would. */
  private _clearIfLate(): void {
    const now = iamSteadyNow()
    let due = 0
    while (due < this._lateClears.length && (this._lateClears[due] as number) <= now) due++
    if (due === 0) return
    this._lateClears.splice(0, due)
    this._invalidateAll({})
  }

  /**
   * A view whose adapter runs on the transaction handle `client` and whose invalidations buffer into `pending`.
   * Its caches are its own and start empty, so it reads what the transaction has written. Each `perms.admin` write
   * clears them; a row written with `client` itself after a read is not seen.
   *
   * ```ts
   * try {
   *   const pending = await db.transaction(async (tx) => {
   *     const perms = iam.withTransaction(tx)
   *     await perms.admin.assignRole(userId, 'admin', orgId)
   *     await tx.insert(members).values({ userId, orgId })
   *     return perms.pending
   *   })
   *   await pending.flush() // invalidate and broadcast only after the commit
   * } catch (err) {
   *   iam.cache.invalidate() // the COMMIT may have landed: clear every cache, here and on the peers
   *   throw err
   * }
   * ```
   *
   * A failed COMMIT is an unknown outcome, not a rollback, and the callback never hands back `pending`, so the `catch`
   * clears every cache. better-sqlite3 and `bun:sqlite` cannot hold an async callback: better-sqlite3 throws, and the
   * writes go on outside the transaction, and `bun:sqlite` commits each write at once. Prisma's D1 adapter, and a
   * drizzle sqlite-proxy that keeps no connection per transaction, roll nothing back. On those drivers write through
   * `engine.admin` without a transaction.
   *
   * A rollback needs no cleanup, unless this engine reads on the transaction's connection, as on one SQLite
   * connection: then call `pending.discard()`, which clears here what the transaction wrote, as this engine may have
   * read it. A nested `perms.engine.withTransaction(sp)` writes into the outer transaction too, and its invalidations
   * sit in the outer `pending` at once. Only the outermost flush, after the commit, clears the shared caches, tells
   * the peers and sends events. Flush a nested `pending` once its savepoint is released: that hands its events to the
   * outer `pending`. Discard it after a rollback to the savepoint: that drops them, takes back what an earlier flush
   * handed up, and clears this view and the outer one. An outer discard drops them all. The outer flush sends no event
   * of a nested `pending` neither flushed nor discarded, and logs that it found one.
   * WARN: on one connection shared by the process, as one SQLite connection, an open transaction takes in every
   * statement the process sends, from other requests too: its rollback undoes their writes, a ban that already
   * resolved included, `discard()` cannot mend that, and their reads see its middle state. Give each transaction a
   * connection of its own, make other statements wait while one is open, or do not use `withTransaction` there.
   *
   * @param client - Opaque driver handle, passed straight to the adapter.
   * @throws When the adapter has no `withClient`, rather than writing outside the transaction.
   */
  withTransaction(client: unknown): Bound.IamEngine<TAction, TResource, TRole, TScope, TMode> {
    const bind = this._adapter.withClient
    if (!bind) {
      throwIamError('IAM_ENGINE_ADAPTER_NOT_TRANSACTIONAL')
    }
    return buildBoundEngine(
      this._sharedTarget(),
      bind.call(this._adapter, client),
      this._config,
      (cfg) => new IamEngine(cfg),
    )
  }

  /**
   * @internal What a transaction's invalidations do to this engine: after its commit, clear and publish, resolving
   * once every publish has; after its rollback, clear here alone.
   * SECURITY: `flush()` swallowed a failed broadcast, so it resolved and kept nothing to retry, and the peers kept
   * the old answer until their TTL ended.
   */
  private _sharedTarget(): ISharedTarget<TRole> {
    const sent = (clear: (opts: IInvalidateOptions) => void): Promise<void> | undefined => {
      const publishes: Promise<unknown>[] = []
      clear({ sent: publishes })
      if (publishes.length === 0) return undefined
      // SECURITY: bounded, so a publish that never settles fails the entry, which `flush()` then keeps for a retry.
      return withinTimeout(Promise.all(publishes), this._adapterTimeoutMs, 'invalidator.publish')
    }
    const here = { broadcast: false }
    return {
      committed: {
        invalidatePolicies: () => sent((opts) => this._invalidatePolicies(opts)),
        invalidateRoles: (roleId) => sent((opts) => this._invalidateRoles(roleId, opts)),
        invalidateSubject: (subjectId) => sent((opts) => this._invalidateSubject(subjectId, opts)),
      },
      rolledBack: {
        invalidatePolicies: () => this._invalidatePolicies(here),
        invalidateRoles: (roleId) => this._invalidateRoles(roleId, here),
        invalidateSubject: (subjectId) => this._invalidateSubject(subjectId, here),
      },
    }
  }

  /** @internal The engine's five LRU caches, shared by the stats helper and spread into `_cacheBag`/`_loaderDeps`. */
  private _cachesForStats() {
    return {
      policyCache: this._policyCache,
      roleCache: this._roleCache,
      rbacPolicyCache: this._rbacPolicyCache,
      mergedPolicyCache: this._mergedPolicyCache,
      subjectCache: this._subjectCache,
    }
  }

  /** @internal Snapshot per-cache counters. Reached via `stats.get`. */
  private _statsSnapshot(): IStatsSnapshot {
    return statsSnapshotHelper(this._cachesForStats())
  }

  /** @internal Zero per-cache counters. Reached via `stats.reset`. */
  private _resetStats(): void {
    resetStatsHelper(this._cachesForStats())
  }

  /** @internal Clear all caches + in-flight resolvers. Reached via `cache.invalidate`. */
  private _invalidateAll(opts: IInvalidateOptions = {}): void {
    invalidateAll(this._cacheBag(), opts)
    this._dropCompiledTable()
  }

  /** @internal Clear one subject's cached data. Reached via `cache.invalidateSubject`. */
  private _invalidateSubject(subjectId: string, opts: IInvalidateOptions = {}): void {
    invalidateSubject(this._cacheBag(), subjectId, opts)
  }

  /** @internal Clear every cached subject, published as `{ kind: 'roles' }`. Reached via the admin's subject writes. */
  private _invalidateEverySubject(opts: IInvalidateOptions = {}): void {
    invalidateEverySubject(this._cacheBag(), opts)
  }

  /** @internal Clear cached policies. Reached via `cache.invalidatePolicies`. */
  private _invalidatePolicies(opts: IInvalidateOptions = {}): void {
    invalidatePolicies(this._cacheBag(), opts)
    this._dropCompiledTable()
  }

  /** @internal Clear cached roles + selectively drop affected subjects. Reached via `cache.invalidateRoles`. */
  private _invalidateRoles(roleId?: TRole, opts: IInvalidateOptions = {}): void {
    invalidateRoles(this._cacheBag(), roleId, opts)
    this._dropCompiledTable()
  }

  /**
   * Warms policies and the compiled permission table (read in both modes) at startup; call once.
   * A policy or role the table cannot compile throws here, at boot.
   * `validator: true` also loads the validators and runs them over every stored policy and role, throwing on the
   * first boot where any is invalid — the only check on rows seeded into a memory adapter or read by one of your own.
   */
  async preload(opts: { validator?: boolean } = {}): Promise<void> {
    await preloadEngine({
      loadForChecks: () => this._loadForChecks(),
      // The stored ones alone: the policy generated from the roles may hold more rules than an operator's.
      // Raw, so a list the checks refuse is handed on and the validators can name every row in it.
      loadPolicies: () => loadPolicies(this._loaderDeps(), true),
      loadRoles: () => loadRoles(this._loaderDeps(), true),
      loadValidator: opts.validator === true,
    })
  }

  /**
   * Health probe for `/healthz`: one timed `listPolicies` plus a table build; `ok: false` when either fails.
   * `invalidator` reports a degradation without failing it, and is absent when healthy.
   */
  async healthCheck(): Promise<IamEngineTypes.IHealth> {
    const health = await runHealthCheck(this._cachesForStats(), async () => {
      await this._withTimeout((opts) => this._adapter.listPolicies(opts), 'healthCheck.listPolicies')
      // Every check is denied when this fails, so the probe fails with it.
      await this._loadForChecks()
    })
    // The adapter probe cannot see a failed subscription; `ok` is left alone, see `IHealth.invalidator`.
    const status = readInvalidatorSubscribed(this._invalidator)
    if (!status.ok) {
      if (status.broken && !this._invalidatorStatusWarned) {
        this._invalidatorStatusWarned = true
        console.warn(
          '[@gentleduck/iam:engine] healthCheck: the attached invalidator has a `status` that is not a function returning `{ subscribed: boolean }`. Its subscription state is omitted from the health report, so a node that stops receiving invalidations will look healthy.',
        )
      }
      return health
    }
    if (status.subscribed) return health
    return { ...health, invalidator: { subscribed: false } }
  }
}

/**
 * Factory for {@link IamEngine} that keeps every type parameter, so `mode: 'production'` makes `explain` a type error.
 */
export function iamEngine<
  TAction extends string = string,
  TResource extends string = string,
  TRole extends string = string,
  TScope extends string = string,
  TMode extends AccessControl.Mode = 'production',
>(
  config: IamEngineTypes.IConfig<TAction, TResource, TRole, TScope, TMode>,
): IamEngine<TAction, TResource, TRole, TScope, TMode> {
  return new IamEngine<TAction, TResource, TRole, TScope, TMode>(config)
}
