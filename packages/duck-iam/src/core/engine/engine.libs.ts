import { IAM_NOT_ATOMIC_CONSTRAINT, iamFoldedId, iamSubjectWithManyRoles } from '../../shared/assignment-entries'
import { iamUnknownRoleError } from '../../shared/assignment-target'
import { iamAttributesProblem } from '../../shared/attributes'
import { type IamLoadStart, iamSteadyNow } from '../../shared/cache'
import { iamCopyLossIssue, iamCopyRow, iamUnwritableAsJson } from '../../shared/row-copy'
import { iamAssertAssignableScope } from '../../shared/scope'
import { assertStorableRow } from '../../shared/storable'
import { iamAsRoleLiteral } from '../../shared/tenant-literals'
import { textListProblem } from '../../shared/text-list'
import { assertWellFormedId, isKeepableText, unkeptRequestText } from '../../shared/well-formed'
import type { Batch } from '../batch'
import { appliedRows, batchResult, loopFallback } from '../batch'
import { leafAlwaysHolds, leafNeverHolds, matchesUnconditionally } from '../conditions/conditions'
import { definesKey, MAX_CONDITION_DEPTH } from '../conditions/conditions.libs'
import { type IamKnownOptions, iamOptionsProblem } from '../config/read-options'
import { fail, hasIamErrorCode, type IamError, throwIamError, throwIamValidationFailed } from '../errors'
import { MAX_REQUEST_TEXT_LENGTH } from '../evaluate/evaluate.libs'
import type { Explain } from '../explain/explain.types'
import { IAM_RBAC_POLICY_ID } from '../rbac/rbac.libs'
import { BLOCKED_SEGMENTS, hasEmptySegment, isPlain, matchesScope, readField } from '../resolve/resolve'
import type { AccessControl, IamAdapter, IamClient, IamPrimitives, IamRequest } from '../types'
import { isResolvablePath } from '../validate/validate.libs'
import type { IamValidate } from '../validate/validate.types'
import { IAM_INDEX_ENTRY_COST, IAM_MAX_TABLE_PAIRS } from './compiled/compiled.types'
import { settledBox, thenOf } from './engine.hooks'
import type { IamEngineTypes } from './engine.types'

/**
 * Stands in for the engine's abort signal when an admin facade was built without a timeout. Made on first use.
 * SECURITY: Cloudflare Workers refuses `new AbortController()` while a Worker's top level runs, so made at load, as up
 * to 6.0.0, it kept every Worker that imported the engine from starting.
 */
let neverAborted: AbortSignal | undefined

/** {@link neverAborted}, made the first time it is asked for. */
function neverAbortedSignal(): AbortSignal {
  if (neverAborted === undefined) neverAborted = new AbortController().signal
  return neverAborted
}

/**
 * `fn` called with `signal`, and a throw before it returns a promise given back as a rejection, as an async method
 * gives one back.
 * SECURITY: such a throw left the `Promise.all` it was a part of unbuilt, so the calls already started beside it were
 * held by nothing. One that then rejected, or ran out its timeout, was a rejection nobody handled, which ends the
 * process by default.
 */
export function callAdapter<T>(fn: (opts: { signal: AbortSignal }) => Promise<T>, signal: AbortSignal): Promise<T> {
  try {
    const answer: unknown = fn({ signal })
    // SECURITY: settled by the `then` read once, and a value that holds one by then refused; see settledBox. The race
    // of a timeout took an answer whose `then` was not there yet as a value, and the `await` after it adopted the one
    // that appeared, which never settled, so the timeout could no longer reject.
    const then = thenOf(answer)
    const boxed = then === undefined ? Promise.resolve({ value: answer }) : settledBox<unknown>(answer, then)
    return boxed.then(unboxedAnswer<T>)
  } catch (error) {
    return Promise.reject(error)
  }
}

/** The value an adapter call settled to, refused when it holds a `then`, which the `await` of the caller would adopt. */
function unboxedAnswer<T>(box: { readonly value: unknown }): T {
  if (thenOf(box.value) !== undefined)
    throw new Error('[@gentleduck/iam:engine] an adapter answered a promise of a promise')
  return box.value as T
}

/**
 * A copy of `value`, an instance of a class, with other `fields`.
 * SECURITY: `...` would leave out what the class defines, and a deny that names such a field would miss it. Each is read
 * from `value` itself, as {@link readField} does and only when it is asked for.
 */
function copyWith<T extends object>(value: T, fields: Partial<T>, path = ''): T {
  // No prototype, so that a copy of this copy is made here too.
  const copy = Object.assign(Object.create(null), fields)
  for (
    let from: object | null = value;
    from !== null && from !== Object.prototype;
    from = Object.getPrototypeOf(from)
  ) {
    for (const [key, field] of Object.entries(Object.getOwnPropertyDescriptors(from))) {
      const isMethod = from !== value && typeof field.value === 'function'
      if (isMethod || BLOCKED_SEGMENTS.has(key) || Object.hasOwn(copy, key)) continue
      Object.defineProperty(copy, key, { enumerable: true, get: () => readField(value, key, `${path}${key}`) })
    }
  }
  return copy
}

/** {@link copyWith}: `value`, an object of a class, with other `fields`, read through. */
export function withFields<T extends object>(value: T, fields: Partial<T>, path: string): T {
  return copyWith(value, fields, path)
}

/**
 * A copy of `value`, a plain object, with `fields` over its own: every own text key, one that is not enumerable too, read
 * once. A copy of one without a prototype has none either.
 * SECURITY: `...` leaves out a key that is not enumerable, and a deny that reads one missed. A `then` getter is not
 * read; see {@link copiedField}.
 * PERF: for an object the engine did not make. The engine's own copies hold no key `...` leaves out, so they spread.
 */
export function plainWith<T extends object>(value: T, fields: Partial<T>): T {
  const copy: Record<string, unknown> = Object.getPrototypeOf(value) === null ? Object.create(null) : {}
  const keys = Object.getOwnPropertyNames(value)
  for (let i = 0; i < keys.length; i++) {
    const key = keys[i] as string
    if (!Object.hasOwn(fields, key)) copiedField(value, copy, key, sameItem)
  }
  return Object.assign(copy, fields) as T
}

/**
 * {@link plainWith} of `value` with no other fields: a copy of a plain object, or of one without a prototype, one level
 * deep.
 * PERF: on the path of every check with no hook wired, for the environment and each bag of attributes, so the usual
 * key is set as it is read.
 */
export function ownCopy<T extends object>(value: T): T {
  const copy: Record<string, unknown> = Object.getPrototypeOf(value) === null ? Object.create(null) : {}
  const keys = Object.getOwnPropertyNames(value)
  for (let i = 0; i < keys.length; i++) {
    const key = keys[i] as string
    if (key === 'then' || key === '__proto__') copiedField(value, copy, key, sameItem)
    else copy[key] = (value as Record<string, unknown>)[key]
  }
  return copy as T
}

/** The item as it is, for a copy one level deep. */
function sameItem(item: unknown): unknown {
  return item
}

/**
 * Sets the own field `key` of `from` on `to`, its copy, as `copy` makes it of the value read once. An own `then` that is
 * a getter or a setter is not read: the copy holds a `then` that refuses the check that reads it, with
 * `IAM_VALIDATION_FAILED`.
 * SECURITY: `await`, a gate of the server integrations and the engine's hook wrapper read `then` to tell a promise from
 * a value, each once. Read once more by the copy, a getter there could answer another, which is the double read the
 * copy exists to keep out. Left out of the copy, a deny on `then` would miss, so it is refused rather than dropped.
 */
function copiedField(from: object, to: Record<string, unknown>, key: string, copy: (item: unknown) => unknown): void {
  if (key === 'then') {
    const field = Object.getOwnPropertyDescriptor(from, key)
    if (field !== undefined && !('value' in field)) {
      Object.defineProperty(to, key, { configurable: true, enumerable: field.enumerable === true, get: refusedThen })
      return
    }
  }
  put(to, key, copy((from as Record<string, unknown>)[key]))
}

/** The `then` of a copy whose original holds a `then` getter or setter; see {@link copiedField}. */
function refusedThen(): never {
  throwIamError('IAM_VALIDATION_FAILED', {
    issues: ['a value of the request has a `then` that is a getter, which the engine does not read'],
    kind: 'request',
  })
}

/**
 * `request` with another `subject`.
 * NOTE: here and in {@link withRoles} and {@link withHeldRoles}, a plain object is spread, so it must be one the engine
 * made: its copy of a request (see {@link plainRequest}), a subject it loaded, or what `beforeEvaluate` returned, which
 * `pinnedRequest` copies. A spread leaves out a key that is not enumerable.
 */
export function withSubject<TAction extends string, TResource extends string, TScope extends string>(
  request: IamRequest.IAccessRequest<TAction, TResource, TScope>,
  subject: IamRequest.ISubject,
): IamRequest.IAccessRequest<TAction, TResource, TScope> {
  return isPlain(request) ? { ...request, subject } : copyWith(request, { subject })
}

/** `subject` with other `roles`. */
export function withRoles(subject: IamRequest.ISubject, roles: readonly string[]): IamRequest.ISubject {
  return isPlain(subject) ? { ...subject, roles } : copyWith(subject, { roles }, 'subject.')
}

/** `subject` with other `roles` and `scopedRoles`. */
export function withHeldRoles(
  subject: IamRequest.ISubject,
  roles: readonly string[],
  scopedRoles: readonly IamRequest.IScopedRole[],
): IamRequest.ISubject {
  return isPlain(subject) ? { ...subject, roles, scopedRoles } : copyWith(subject, { roles, scopedRoles }, 'subject.')
}

/**
 * The `grants` of a subject the engine reads with no scope, or with none held at it: one empty list, frozen, for each
 * such subject no hook is handed. A hook is handed a list of its own; see {@link detachedLoaded}.
 */
export const NO_GRANTS: readonly IamRequest.IScopedRole[] = Object.freeze([])

/** `subject` with other `roles` and `grants`, and other `scopedRoles` when they are given. */
export function withGrants(
  subject: IamRequest.ISubject,
  roles: readonly string[],
  grants: readonly IamRequest.IScopedRole[],
  scopedRoles?: readonly IamRequest.IScopedRole[],
): IamRequest.ISubject {
  if (scopedRoles === undefined) {
    return isPlain(subject) ? { ...subject, grants, roles } : copyWith(subject, { grants, roles }, 'subject.')
  }
  return isPlain(subject)
    ? { ...subject, grants, roles, scopedRoles }
    : copyWith(subject, { grants, roles, scopedRoles }, 'subject.')
}

/**
 * A copy of a cached subject that a hook or a caller may write to: every list and plain object in it is new, at any
 * depth, since a condition can read at any depth. An object of a class is kept, as the engine reads it through, but for
 * a subject, or a grant among its scoped roles, of a class: its copy reads it through, with the fields that decide a
 * check copied, read once; see pinnedCopy. `given` for a subject the caller built, whose `grants` the engine sets: the
 * copy holds an empty list of its own there, in place of what the caller set.
 * SECURITY: the cached subject serves every check of that person until `cacheTTL` ends. A role a hook pushed onto it
 * would be held on all of them, and one it spliced out would stay out.
 */
export function detachedSubject(subject: IamRequest.ISubject, given = false): IamRequest.ISubject {
  const copy = pinnedCopy(subject, SUBJECT_FIELDS, 'subject.', given)
  const grants: unknown = typeof copy === 'object' && copy !== null ? copy.scopedRoles : undefined
  // The list is a copy, so its grants may be set on it.
  if (Array.isArray(grants)) {
    for (let i = 0; i < grants.length; i++) {
      grants[i] = pinnedCopy(grants[i], GRANT_FIELDS, `subject.scopedRoles.${i}.`)
    }
  }
  return copy
}

/** The fields of a subject, a resource and a grant that decide a check; see {@link pinnedCopy}. */
const SUBJECT_FIELDS = ['attributes', 'id', 'roles', 'scopedRoles'] as const
const RESOURCE_FIELDS = ['attributes', 'id', 'type'] as const
const GRANT_FIELDS = ['attributes', 'role', 'scope'] as const

/**
 * {@link copyRoot} of `value`, a subject, a resource or a grant. One of a class is read through, as {@link copyWith}
 * reads it, but for `fields`, which are read once, as {@link readField} reads them, and copied. `given` for a subject
 * the caller built: the copy holds a list of grants of its own, empty, in place of what `value` holds there, which one
 * of a class does not read.
 * SECURITY: a check reads the request after its first await. Read through, a subject of a class whose roles the caller
 * set again for its next check while this one ran was checked with that one's roles.
 * PERF: what `given` sets is made here, as a list of fields to set cost a check three objects.
 */
function pinnedCopy<T>(value: T, fields: readonly string[], path: string, given = false): T {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return copyRoot(value) as T
  const proto = Object.getPrototypeOf(value)
  if (proto === Object.prototype || proto === null) {
    const copy = copyRoot(value) as T
    if (given) put(copy as Record<string, unknown>, 'grants', [])
    return copy
  }
  const pinned: Record<string, unknown> = given ? { grants: [] } : {}
  for (const key of fields) pinned[key] = copyRoot(readField(value, key, `${path}${key}`))
  return copyWith(value, pinned as Partial<T & object>, path) as T
}

/**
 * {@link detachedSubject} of a subject the engine made: one it loaded, the cached one, or one it made of that, such as
 * by merging the scoped roles held at a scope. Its role list, its scoped roles and its `grants` are the engine's own,
 * which hold no field but their items, so they are copied item by item, each item as detachedSubject copies it. The
 * attributes, and each grant, are copied as detachedSubject copies them, as they hold what the adapter answered.
 * PERF: to find every field of a list, as a list of the caller's may hold one, costs more than the copy of its items on
 * Node. A list that is not as the engine makes one is copied as detachedSubject copies it.
 */
export function detachedLoaded(subject: IamRequest.ISubject): IamRequest.ISubject {
  if (!isPlain(subject)) return detachedSubject(subject)
  const { attributes, grants, roles, scopedRoles } = subject
  const copy: { -readonly [K in keyof IamRequest.ISubject]: IamRequest.ISubject[K] } = { ...subject }
  copy.roles = (ownList(roles) ? itemsCopied(roles) : copyRoot(roles)) as string[]
  if (scopedRoles !== undefined) {
    copy.scopedRoles = (ownList(scopedRoles) ? itemsCopied(scopedRoles) : copyRoot(scopedRoles)) as typeof scopedRoles
  }
  // NOTE: a list of its own, also for `NO_GRANTS`, which is frozen, so a hook may write to it as to the others.
  if (grants !== undefined) {
    copy.grants = (ownList(grants) ? itemsCopied(grants) : copyRoot(grants)) as typeof grants
  }
  copy.attributes = copyRoot(attributes) as IamRequest.ISubject['attributes']
  return copy
}

/** A new list of the items of `list`, a list the engine made, each copied as {@link detachedSubject} copies a value. */
function itemsCopied(list: readonly unknown[]): unknown[] {
  const items: unknown[] = []
  for (let i = 0; i < list.length; i++) items.push(copyRoot(list[i]))
  return items
}

/** Whether `list` is a list of this realm's `Array`, as the engine makes one. */
function ownList(list: unknown): list is readonly unknown[] {
  return Array.isArray(list) && Object.getPrototypeOf(list) === Array.prototype
}

/**
 * A plain copy of `request` with `subject` that a hook may write to: each field read once, and the environment and the
 * resource copied as {@link detachedSubject} copies a subject, at any depth. An object of a class among them is kept,
 * as the engine reads it through.
 * SECURITY: an app hands one resource it read, or one environment, to many checks, and a batch shares its environment
 * between its checks. What a hook wrote to one, also inside a list or an object it holds, applied to every later check
 * given it.
 */
export function plainRequest<TAction extends string, TResource extends string, TScope extends string>(
  request: IamRequest.IAccessRequest<TAction, TResource, TScope>,
  subject: IamRequest.ISubject,
): IamRequest.IAccessRequest<TAction, TResource, TScope> {
  const { action, environment, resource, scope } = request
  return plainParts(action, resource, environment, scope, subject)
}

/** {@link plainRequest} of a request in its parts, read once each by the caller. */
export function plainParts<TAction extends string, TResource extends string, TScope extends string>(
  action: TAction,
  resource: IamRequest.IResource<TResource>,
  environment: IamRequest.IEnvironment | undefined,
  scope: TScope | undefined,
  subject: IamRequest.ISubject,
): IamRequest.IAccessRequest<TAction, TResource, TScope> {
  return {
    action,
    environment: copyRoot(environment) as IamRequest.IEnvironment | undefined,
    resource: pinnedCopy(resource, RESOURCE_FIELDS, 'resource.'),
    scope,
    subject,
  }
}

/** {@link detachedSubject} of any value: a copy of each list and plain object in it. */
export function plainCopy<T>(value: T): T {
  return copyRoot(value) as T
}

/**
 * A {@link detachedSubject} for `onError`'s report of a failure. One that cannot be copied, such as one whose attribute
 * has a getter that throws, is reported by its id and its roles alone, read so that nothing in them can throw again.
 * NOTE: it never throws, so the report reaches `onError`, and the hook's wrapper does not blame the hook for a throw of
 * the engine's own.
 */
export function reportableSubject(subject: IamRequest.ISubject): IamRequest.ISubject {
  try {
    return detachedSubject(subject)
  } catch {
    let id = ''
    let roles: string[] = []
    try {
      id = String(subject.id)
      roles = Array.from(subject.roles, String)
    } catch {}
    return { attributes: {}, id, roles }
  }
}

/**
 * A {@link plainRequest} for `onError`'s report of a check whose request could not be copied, such as one with a getter
 * that throws or a value nested too deep. What cannot be copied is reported empty, as {@link reportableSubject} reports
 * a subject.
 * NOTE: it never throws, so no hook is handed the caller's own objects.
 */
export function reportableRequest<TAction extends string, TResource extends string, TScope extends string>(
  request: IamRequest.IAccessRequest<TAction, TResource, TScope>,
): IamRequest.IAccessRequest<TAction, TResource, TScope> {
  const read = <T>(field: () => T): T | undefined => {
    try {
      return field()
    } catch {
      return undefined
    }
  }
  const given: unknown = read(() => request.subject)
  const subject =
    typeof given === 'object' && given !== null
      ? reportableSubject(given as IamRequest.ISubject)
      : { attributes: {}, id: '', roles: [] }
  const copied = read(() => plainRequest(request, subject))
  if (copied !== undefined) return copied
  const action = read(() => request.action)
  const scope = read(() => request.scope)
  const id = read(() => request.resource.id)
  const type = read(() => request.resource.type)
  return {
    action: action as TAction,
    environment: {},
    resource: { attributes: {}, id: typeof id === 'string' ? id : undefined, type: type as TResource },
    scope: typeof scope === 'string' ? scope : undefined,
    subject,
  }
}

/**
 * A copy of a decision that a hook or a caller may write to, its rule copied as {@link detachedSubject} copies a subject.
 * SECURITY: a development decision names the rule the cached policies hold, and the table and the interpreter read that
 * rule on every check until `cacheTTL` ends. A condition a hook redacted for its log would apply to every later check.
 */
export function detachedDecision(decision: AccessControl.IDecision): AccessControl.IDecision {
  if (decision.rule === undefined) return { ...decision }
  return { ...decision, rule: copiesOfStored([[decision.rule, 'rule']])[0] as AccessControl.IRule }
}

/**
 * A copy of a condition group, as {@link detachedDecision} copies a rule's: what the evaluator reads of each group and
 * leaf, also when a class defines it as a getter, and every value a leaf holds that is a list or a plain object.
 * SECURITY: the policy made of the roles is frozen, and a permission's conditions are the adapter's own objects. A
 * custom adapter that answers with the rows it keeps found them frozen, so its next edit threw or was dropped.
 */
export function detachedConditions<T extends AccessControl.ICondition | AccessControl.IConditionGroup>(
  conditions: T,
): T {
  return copiesOfStored([[conditions, 'condition']])[0] as T
}

/**
 * A copy of an `explain()` trace that its caller may write to. SECURITY: see {@link detachedDecision}. Besides the rule
 * that decided, the trace names the deciding rule of each policy and the list each condition expected, all of them
 * what the cached policies hold.
 */
export function detachedTrace(trace: Explain.IResult): Explain.IResult {
  // The rules as rules, so that the trace's paths to them find these copies.
  const roots: [value: unknown, held: Held][] = [[trace.decision.rule, 'rule']]
  for (const policy of trace.policies) roots.push([policy.decidingRule, 'rule'])
  roots.push([trace, 'value'])
  return copiesOfStored(roots)[roots.length - 1] as Explain.IResult
}

/** What a stored object is to the engine: a rule, a condition (a group or a leaf), or a value it holds. */
type Held = 'rule' | 'condition' | 'value'

/** The fields the engine reads of a rule, and of a group or a leaf. */
const READ_OF: Readonly<Record<Exclude<Held, 'value'>, readonly string[]>> = {
  condition: ['all', 'any', 'none', 'field', 'operator', 'value'],
  rule: ['actions', 'conditions', 'effect', 'id', 'priority', 'resources'],
}

/** What the field `key` of something `held` is. A list is what its items are. */
function heldAt(held: Held, key: string): Held {
  if (held === 'rule') return key === 'conditions' ? 'condition' : 'value'
  if (held === 'condition') return key === 'all' || key === 'any' || key === 'none' ? 'condition' : 'value'
  return 'value'
}

/** Whether `key` is a field of `value`'s class, own or defined on a prototype below `Object.prototype`. */
function hasClassField(value: object, key: string): boolean {
  for (
    let from: object | null = value;
    from !== null && from !== Object.prototype;
    from = Object.getPrototypeOf(from)
  ) {
    if (Object.hasOwn(from, key)) return true
  }
  return false
}

/** Sets on `to` each mark `from` holds: a field of its own under a symbol, enumerable, and not a getter. */
function copyMarks(from: object, to: object): void {
  for (const mark of Object.getOwnPropertySymbols(from)) {
    const field = Object.getOwnPropertyDescriptor(from, mark)
    if (field?.enumerable === true && 'value' in field) Reflect.set(to, mark, field.value)
  }
}

/** Sets `key` of a copy. NOTE: as in copyPlain, an own `__proto__` key stays a key. */
function put(to: Record<string, unknown>, key: string, item: unknown): void {
  if (key === '__proto__' && Object.getPrototypeOf(to) !== null) {
    Object.defineProperty(to, key, { configurable: true, enumerable: true, value: item, writable: true })
  } else {
    to[key] = item
  }
}

/**
 * {@link copyPlain} of each of `roots`, what the stored policies hold, at any depth: a rule's `metadata` nests as deep
 * as its adapter read it, and copied by calls it would run out of stack, so the check would fail. Each object is copied
 * once, so one that two paths share stays shared, and a cycle stays a cycle, also across roots.
 * SECURITY: every own text key is copied, one that is not enumerable too, as the evaluator reads it. Left out, the copy
 * the interpreter reads decided otherwise than the stored condition. A rule, a group or a leaf made of a class, such as
 * an ORM's model, is copied into a plain object too: its own fields, and what the engine reads of it (see READ_OF), also
 * when its class defines that as getters. Kept, it would
 * be the cached rule. An object of a class is kept only where nothing but values hold it, such as the rule's `metadata`,
 * as the engine does not read it to decide. So every rule and condition is copied before any value is: kept when it was
 * first reached as a value, a leaf that a condition holds too was handed out, and a write to it changed later checks.
 * PERF: a map of what is copied, and lists of what is still to fill. Only development copies a rule.
 */
function copiesOfStored(roots: readonly (readonly [value: unknown, held: Held])[]): unknown[] {
  type Unfilled = [from: object, to: Record<string, unknown> | unknown[], held: Held]
  const copies = new Map<object, unknown>()
  const unfilledRead: Unfilled[] = []
  const unfilled: Unfilled[] = []
  // The value fields of the rules and conditions, set once every rule and condition is copied.
  const values: [to: Record<string, unknown>, key: string, item: unknown][] = []
  const copyOf = (item: unknown, held: Held): unknown => {
    if (item === null || typeof item !== 'object') return item
    const known = copies.get(item)
    if (known !== undefined) return known
    let copy: Record<string, unknown> | unknown[]
    if (Array.isArray(item)) {
      copy = []
    } else {
      const proto = Object.getPrototypeOf(item)
      const plain = proto === Object.prototype || proto === null
      if (!plain && held === 'value') return item
      copy = proto === null ? Object.create(null) : {}
    }
    copies.set(item, copy)
    ;(held === 'value' ? unfilled : unfilledRead).push([item, copy, held])
    return copy
  }
  // Read once, as the engine reads it. A value keeps its place among the fields, and is set later.
  const fill = (to: Record<string, unknown>, key: string, item: unknown, held: Held): void => {
    if (held !== 'value') {
      put(to, key, copyOf(item, held))
      return
    }
    put(to, key, undefined)
    values.push([to, key, item])
  }

  const copied = roots.map(([value, held]) => (held === 'value' ? undefined : copyOf(value, held)))
  // Every rule and condition first, reached through what the engine reads alone.
  for (let next = unfilledRead.pop(); next !== undefined; next = unfilledRead.pop()) {
    const [from, to, held] = next
    if (Array.isArray(to)) {
      const list = from as unknown[]
      for (let i = 0; i < list.length; i++) to.push(copyOf(list[i], held))
      continue
    }
    for (const key of Object.getOwnPropertyNames(from)) {
      fill(to, key, (from as Record<string, unknown>)[key], heldAt(held, key))
    }
    // The package marks a condition whose value is text and no reference under a symbol of its own, which no list of
    // its text keys holds. Lost, the copy would read such a value, a scope that starts with `$`, as a path.
    if (held === 'condition') copyMarks(from, to)
    if (held === 'value' || isPlain(from)) continue
    // A getter of the class, which its own keys do not hold.
    for (const key of READ_OF[held]) {
      if (Object.hasOwn(to, key) || !hasClassField(from, key)) continue
      fill(to, key, (from as Record<string, unknown>)[key], heldAt(held, key))
    }
  }
  // Then the values, now that every object a condition holds has its copy.
  for (let i = 0; i < roots.length; i++) {
    const [value, held] = roots[i] as readonly [unknown, Held]
    if (held === 'value') copied[i] = copyOf(value, held)
  }
  for (const [to, key, item] of values) put(to, key, copyOf(item, 'value'))
  for (let next = unfilled.pop(); next !== undefined; next = unfilled.pop()) {
    const [from, to] = next
    if (Array.isArray(to)) {
      const list = from as unknown[]
      for (let i = 0; i < list.length; i++) to.push(copyOf(list[i], 'value'))
      continue
    }
    for (const key of Object.getOwnPropertyNames(from)) {
      put(to, key, copyOf((from as Record<string, unknown>)[key], 'value'))
    }
  }
  return copied
}

/** The path and the copies of {@link copyRoot}'s copy, empty between copies. */
const COPY_PATH: object[] = []
const COPY_COPIES: unknown[] = []

/**
 * {@link copyPlain} of `value`, a value of a request.
 * PERF: on one path the engine holds, which each copy leaves empty, so a copy allocates none. A copy made while another
 * is being made, by a getter the other reads, gets one of its own, so it finds none of the other's objects on it.
 */
function copyRoot(value: unknown): unknown {
  if (value === null || typeof value !== 'object') return value
  if (COPY_PATH.length !== 0) return copyPlain(value, [], [])
  try {
    return copyPlain(value, COPY_PATH, COPY_COPIES)
  } catch (error) {
    // A copy that ends leaves it empty, as each level takes off what it put on. One that throws leaves it where it
    // stopped, so it is emptied here.
    // PERF: here alone, as setting the length of a list costs more than the copy of a small object.
    COPY_PATH.length = 0
    COPY_COPIES.length = 0
    throw error
  }
}

/** The deepest a value the hooks get a copy of may be nested; see {@link copyPlain}. */
const MAX_COPY_DEPTH = 1024

/**
 * {@link detachedSubject} of any value. `path` holds what is being copied, and `copies` its copies, so a cycle gets
 * the copy being made.
 * SECURITY: every own text key is copied, one that is not enumerable too, as a condition reads it, also a field of a list
 * other than its items. A deny on such a key missed in the copy. The copy holds it as a plain, enumerable field, so a
 * spread of the copy keeps it too. An object of a class is kept, as a condition reads its getters, which a copy lacks;
 * a list of one is copied, as {@link copyList} says. An object without a prototype is copied too. Rows of `node:sqlite` have none, and so does anything made with
 * `Object.create(null)`. A value nested more than {@link MAX_COPY_DEPTH} levels deep is refused with
 * `IAM_VALIDATION_FAILED`, before the calls run out of stack, which threw a `RangeError` wherever it was caught.
 * PERF: a path rather than a map of everything copied, which made a copy take twice as long. A subject is shallow, and
 * an object two paths share is copied twice, which no reader can tell. The bound keeps the search of the path short.
 */
function copyPlain(value: unknown, path: object[], copies: unknown[]): unknown {
  if (value === null || typeof value !== 'object') return value
  const at = path.indexOf(value)
  if (at !== -1) return copies[at]
  if (path.length >= MAX_COPY_DEPTH) {
    throwIamError('IAM_VALIDATION_FAILED', {
      kind: 'request',
      issues: [`a value the hooks are handed is nested more than ${MAX_COPY_DEPTH} levels deep`],
    })
  }
  const proto = Object.getPrototypeOf(value)
  if (Array.isArray(value)) return copyList(value, proto, path, copies)
  if (proto !== Object.prototype && proto !== null) return value
  const copy: Record<string, unknown> = proto === null ? Object.create(null) : {}
  path.push(value)
  copies.push(copy)
  const keys = Object.getOwnPropertyNames(value)
  for (let i = 0; i < keys.length; i++) {
    const key = keys[i] as string
    if (key === 'then') {
      copiedField(value, copy, key, (item) => copyPlain(item, path, copies))
      continue
    }
    const field = (value as Record<string, unknown>)[key]
    // PERF: a value that is no object is its own copy, without the call.
    const item = typeof field === 'object' && field !== null ? copyPlain(field, path, copies) : field
    // NOTE: an own `__proto__` key is defined, so it stays a key and does not set the copy's prototype.
    if (key === '__proto__' && proto !== null) {
      Object.defineProperty(copy, key, { configurable: true, enumerable: true, value: item, writable: true })
    } else {
      copy[key] = item
    }
  }
  path.pop()
  copies.pop()
  return copy
}

/**
 * {@link copyPlain} of a list: a new plain list, with every own field of `value`, its items and any other, as a
 * condition reads `tags.owner` on it too. A list of a class, as a subclass of `Array` makes, is copied so too, with what
 * a getter of its class answers, read once, as an own field. One from another realm, as `node:vm` makes, is copied as
 * any list is.
 * SECURITY: the copy is always new, so what a hook writes to it reaches neither the caller nor the cached subject. And a
 * condition reads on the copy what {@link readField} reads on `value`: a getter of the class reads what it answers, a
 * getter that throws denies the check, and a field of the class that is a value, which `readField` refuses, is refused
 * here with `IAM_VALIDATION_FAILED`, also when no condition reads it.
 * PERF: the indices come first among the own fields, in order, then `length`, then the others, so a list with no hole
 * and no other field is copied item by item. One with holes is copied by the fields it holds, so a list of length
 * `2 ** 32 - 1` with one item costs one.
 */
function copyList(value: unknown[], proto: object | null, path: object[], copies: unknown[]): unknown[] {
  const list: unknown[] = []
  const to = list as unknown as Record<string, unknown>
  path.push(value)
  copies.push(list)
  const keys = Object.getOwnPropertyNames(value)
  const length = value.length
  if (keys.length === length + 1 && keys[length] === 'length') {
    for (let i = 0; i < length; i++) {
      const item = value[i]
      list.push(typeof item === 'object' && item !== null ? copyPlain(item, path, copies) : item)
    }
  } else {
    for (let i = 0; i < keys.length; i++) {
      const key = keys[i] as string
      if (key !== 'length') copiedField(value, to, key, (item) => copyPlain(item, path, copies))
    }
    list.length = length
  }
  // Up to the `Array.prototype` of any realm, which is a list itself, as a class's prototype is not.
  for (let from = proto; from !== null && from !== Object.prototype && !Array.isArray(from); ) {
    for (const key of Object.getOwnPropertyNames(from)) {
      if (BLOCKED_SEGMENTS.has(key) || Object.hasOwn(to, key)) continue
      const field = Object.getOwnPropertyDescriptor(from, key)
      if (field?.get !== undefined && key === 'then') {
        // See copiedField: a `then` getter of the class is not read either.
        Object.defineProperty(to, key, { configurable: true, enumerable: false, get: refusedThen })
      } else if (field?.get !== undefined) {
        put(to, key, copyPlain(Reflect.get(value, key), path, copies))
      } else if (field !== undefined && field.value != null && typeof field.value !== 'function') {
        throwIamError('IAM_VALIDATION_FAILED', {
          issues: [`a list of a class inherits \`${key}\` as a value, which a condition cannot read`],
          kind: 'request',
        })
      }
    }
    from = Object.getPrototypeOf(from)
  }
  path.pop()
  copies.pop()
  return list
}

/**
 * Defaults `environment.now` to the current epoch ms so temporal operators and `$environment.now` see a real clock.
 * An explicit `now` is kept, so tests and `beforeEvaluate` can pin the clock. The engine and the public evaluators
 * both call it, so a request without one reads the same clock in both.
 * SECURITY: a `now` of `null` is none, as `null` is for every optional field of a request. Kept as a pinned clock, it
 * made a deny on `environment.now` read nothing, and skipped it.
 */
export function ensureEnvNow<TAction extends string, TResource extends string, TScope extends string>(
  req: IamRequest.IAccessRequest<TAction, TResource, TScope>,
): IamRequest.IAccessRequest<TAction, TResource, TScope> {
  const given = req.environment
  if (given?.now != null) return req
  const environment = environmentWithNow(given)
  // SECURITY: see plainWith. The caller's request, where `...` left out a key that is not enumerable, so a deny on the
  // scope saw none.
  return isPlain(req) ? plainWith(req, { environment }) : copyWith(req, { environment })
}

/**
 * `given`, an environment, with `now` set to the current epoch ms when it holds none, as {@link ensureEnvNow} sets it:
 * `given` itself when it holds one, else a copy, so the caller's own is never written to.
 * SECURITY: see plainWith. The caller's environment, where `...` left out a key that is not enumerable, so a deny on
 * such a key missed.
 */
export function environmentWithNow(given: IamRequest.IEnvironment | undefined): IamRequest.IEnvironment {
  if (given != null && given.now != null) return given
  const now = Date.now()
  return given == null ? { now } : isPlain(given) ? plainWith(given, { now }) : copyWith(given, { now }, 'environment.')
}

/**
 * The validators, loaded on the first admin write and memoized.
 * PERF: `../validate` is about 15 KB gzipped, and only admin writes need it.
 */
let _validateBindings: {
  validatePolicy: typeof import('../validate').validatePolicy
  validateRole: typeof import('../validate').validateRole
} | null = null
async function _getValidate() {
  if (!_validateBindings) {
    const v = await import('../validate')
    _validateBindings = { validatePolicy: v.validatePolicy, validateRole: v.validateRole }
  }
  return _validateBindings
}

/** When each load {@link runSingleFlight} runs began, on `iamSteadyNow()` and on the wall clock. */
const loadStarts = new WeakMap<Promise<unknown>, IamLoadStart>()

/**
 * Runs `produce` once for a single in-flight slot and stores the pending promise there until it settles.
 * NOTE: `onResolve` runs only if the slot still holds this promise, so a load an invalidation cleared caches nothing. It
 * is handed when the load began, on `iamSteadyNow()` and on the wall clock, so what it caches lapses one TTL after that,
 * however late the answer came, and also when the host slept meanwhile; see `IamLRUCache.setLoaded`.
 *
 * @template T - Resolved value type.
 */
export function runSingleFlight<T>(
  getSlot: () => Promise<T> | null,
  setSlot: (p: Promise<T> | null) => void,
  produce: () => Promise<T>,
  onResolve: (value: T, startedAt: IamLoadStart) => void,
): Promise<T> {
  const startedAt: IamLoadStart = { steady: iamSteadyNow(), wall: Date.now() }
  let pending!: Promise<T>
  pending = (async () => {
    try {
      const value = await produce()
      if (getSlot() === pending) onResolve(value, startedAt)
      return value
    } finally {
      if (getSlot() === pending) setSlot(null)
    }
  })()
  loadStarts.set(pending, startedAt)
  setSlot(pending)
  return pending
}

/**
 * The load in flight `p` for a caller that joins it, or `null` when `p` began `withinMs` ago or more and the caller has to
 * start the load again. The caller waits no longer than what is left of `withinMs`, and is then rejected. `withinMs` of
 * `0` waits as long as `p` takes.
 * SECURITY: only the call that starts a load arms its timeout. On Workers that timer goes with the request that set it,
 * so a load that request left behind never settled, and every check that joined it hung.
 * SECURITY: on both clocks, each able only to shorten what is left. A host that sleeps stops the steady clock on some
 * platforms while the wall clock goes on, and a load begun before the sleep was joined after it. A wall clock set back
 * lengthens nothing.
 * PERF: on the join path alone. A check that finds its value cached never comes here.
 */
export function joinInFlight<T>(p: Promise<T>, withinMs: number, label: string): Promise<T> | null {
  if (withinMs <= 0) return p
  const started = loadStarts.get(p)
  const left =
    started === undefined
      ? withinMs
      : Math.min(started.steady + withinMs - iamSteadyNow(), started.wall + withinMs - Date.now())
  if (left <= 0) return null
  let timer: ReturnType<typeof setTimeout> | undefined
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      reject(new Error(`[@gentleduck/iam:engine] ${label} timed out after ${withinMs}ms, joined while in flight`))
    }, left)
  })
  return Promise.race([p, timeout]).finally(() => clearTimeout(timer))
}

/**
 * Codes an adapter raises before it writes anything: an argument, scope, role or option it refuses, or a circuit that
 * sent nothing. A code alone proves nothing: the HTTP adapter's `IAM_HTTP_RESPONSE_TOO_LARGE` comes after a 2xx.
 */
const REFUSED_BEFORE_WRITING: ReadonlySet<string> = new Set([
  'IAM_ASSIGN_OPTIONS_UNSUPPORTED',
  'IAM_ASSIGN_WINDOW_EMPTY',
  'IAM_ASSIGN_WINDOW_INVALID_DATE',
  'IAM_ATTRIBUTES_INVALID',
  'IAM_ENGINE_PARAM_INVALID',
  'IAM_HTTP_CIRCUIT_OPEN',
  'IAM_HTTP_ID_INVALID',
  'IAM_REDIS_ASSIGNMENT_ENCODING_INVALID',
  'IAM_ROLE_NOT_FOUND',
  'IAM_SCOPE_INVALID',
  'IAM_VALIDATION_FAILED',
])

/**
 * Statuses with which a server says it did not apply a request. Not 408 or 499, which a proxy sends while the request
 * may already be in a handler, nor any status not named here.
 */
const REFUSING_STATUSES: ReadonlySet<number> = new Set([
  400, 401, 403, 404, 405, 409, 410, 412, 413, 415, 422, 428, 429,
])

/**
 * Whether a failed adapter call refused its write, so that none of it can land later: one of the codes raised before
 * writing, or an HTTP status that says the server applied nothing.
 * SECURITY: anything else, coded or not, may have written. A timeout, an abort or a lost connection refuses nothing.
 */
export function refusedWrite(error: unknown): boolean {
  try {
    if (hasIamErrorCode(error, 'IAM_HTTP_RESPONSE_ERROR')) return REFUSING_STATUSES.has(error.meta.status)
    const code: unknown = error instanceof Error ? Reflect.get(error, 'code') : undefined
    return typeof code === 'string' && REFUSED_BEFORE_WRITING.has(code)
  } catch {
    // SECURITY: a value that throws when it is read says nothing, so the write may have landed. Thrown from here, in the
    // handler of an admin write's late clear, it was a rejection nobody handled, which ends Node.
    return false
  }
}

/**
 * `error` as an `Error` the engine can report, for a check it denies or a hook it tells.
 * SECURITY: a rejection that throws when it is read, such as a proxy or an error whose `code` is a throwing getter,
 * threw again where the engine read it, and the check rejected instead of denying. Such a value is reported as
 * `IAM_ENGINE_REJECTION_UNREADABLE`, which every reader can read. The fields a reader reaches for are read once here,
 * where a throw is caught.
 */
export function readableRejection(error: unknown): Error {
  try {
    if (!(error instanceof Error)) return new Error(String(error))
    void error.name
    void error.message
    void Reflect.get(error, 'code')
    void Reflect.get(error, 'meta')
    return error
  } catch {
    return fail('IAM_ENGINE_REJECTION_UNREADABLE')
  }
}

/**
 * `p`, rejected once `withinMs` passes before it settles. `withinMs` of `0` waits as long as `p` takes.
 * NOTE: the timer is cleared when `p` settles, so a fast answer leaves nothing running.
 */
export function withinTimeout(p: Promise<unknown>, withinMs: number, label: string): Promise<void> {
  const done = p.then(() => undefined)
  if (withinMs <= 0) return done
  let timer: ReturnType<typeof setTimeout> | undefined
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(
      () => reject(new Error(`[@gentleduck/iam:engine] ${label} timed out after ${withinMs}ms`)),
      withinMs,
    )
  })
  return Promise.race([done, timeout]).finally(() => clearTimeout(timer))
}

/** {@link runSingleFlight} keyed on a map entry, compared by promise identity. */
export function runSingleFlightKeyed<K, T>(
  map: Map<K, Promise<T>>,
  key: K,
  produce: () => Promise<T>,
  onResolve: (value: T, startedAt: IamLoadStart) => void,
): Promise<T> {
  return runSingleFlight(
    () => map.get(key) ?? null,
    (p) => (p === null ? map.delete(key) : map.set(key, p)),
    produce,
    onResolve,
  )
}

/** `maxPolicies` and `maxRoles` when the config sets none. */
export const DEFAULT_MAX_ROWS = 10_000

/** The most policies and the most roles an engine with `config` loads. */
export function rowCapsOf(config: { readonly maxPolicies?: number; readonly maxRoles?: number }): IRowCaps {
  return { maxPolicies: config.maxPolicies ?? DEFAULT_MAX_ROWS, maxRoles: config.maxRoles ?? DEFAULT_MAX_ROWS }
}

/** See {@link rowCapsOf}. */
export interface IRowCaps {
  readonly maxPolicies: number
  readonly maxRoles: number
}

/** The rows of a list that was read, or `undefined` when the adapter could not read one of them. */
function readableOrUnknown<TRow>(result: PromiseSettledResult<TRow[]>): readonly TRow[] | undefined {
  if (result.status === 'fulfilled') return result.value
  const reason: unknown = result.reason
  if (hasIamErrorCode(reason, 'IAM_UNREADABLE_POLICY') || hasIamErrorCode(reason, 'IAM_UNREADABLE_ROLE'))
    return undefined
  throw reason
}

/** The rows of a list that was read, or none when the adapter could not read one of them. */
function readableOrNone<TRow>(result: PromiseSettledResult<TRow[]>): readonly TRow[] {
  return readableOrUnknown(result) ?? []
}

/**
 * The rows with each id once: the last row of the id, at the place of its first, as writing the rows in order leaves
 * a store that lists them in the order they were written.
 */
function lastOfEachId<TRow extends { readonly id: string }>(rows: readonly TRow[]): TRow[] {
  return [...new Map(rows.map((row) => [row.id, row])).values()]
}

/**
 * The ids of the stored policies an import keeps that are out of the snapshot's order. A save over a stored row
 * keeps its place, on every shipped adapter, and a new row goes last. So the longest start of the snapshot whose rows
 * are all stored, in the stored order, stays where it is, and every other stored row the snapshot keeps is deleted just
 * before it is saved again, which puts it after the rows saved before it. Only in a transaction; see `assertOrderKept`.
 * SECURITY: under `first-applicable` the first policy that applies decides. A promotion into a store that wrote the same
 * ids in another order left it allowing what the snapshot denies.
 * NOTE: only on a store that lists rows in the order they were written; one that lists them by id or at random keeps
 * no order an import can set.
 */
function outOfPlace(
  stored: readonly { readonly id: string }[],
  snapshot: readonly { readonly id: string }[],
): Set<string> {
  const place = new Map(stored.map((row, i) => [row.id, i]))
  const staying = new Set<string>()
  let last = -1
  for (const row of snapshot) {
    const at = place.get(row.id)
    if (at === undefined || at < last) break
    staying.add(row.id)
    last = at
  }
  const snapshotIds = new Set(snapshot.map((row) => row.id))
  return new Set(stored.filter((row) => snapshotIds.has(row.id) && !staying.has(row.id)).map((row) => row.id))
}

/**
 * Throws `IAM_ENGINE_IMPORT_ORDER_NEEDS_TRANSACTION`, before any write, when an import outside a transaction could set
 * the snapshot's policy order only by steps a failure could stop at with access wider than both sides allow.
 * SECURITY: a stored policy out of place is deleted and saved again, and between the two it is missing. Under
 * `first-applicable` the synthetic RBAC policy and every later allow then decide what it denied, and no order of
 * deletes and saves avoids that: with `[deny, other]` stored and `[other, deny]` brought, either one is deleted first.
 * Under the default combine `keepOrder` also gives up the safe order, so a new allow listed before a new deny would
 * land first; `appendStep` gives the safe step of each new policy, and they must come in the snapshot's order.
 * @param snapshot - The rows as the snapshot lists them, to name a refused one by its place.
 */
function assertOrderKept(
  snapshot: readonly { readonly id: string }[],
  policies: readonly AccessControl.IPolicy[],
  moved: ReadonlySet<string>,
  appendsInSafeOrder: boolean,
  appendStep: (p: AccessControl.IPolicy) => number | undefined,
): void {
  let highest = Number.NEGATIVE_INFINITY
  for (const p of policies) {
    let out = moved.has(p.id)
    if (!out && appendsInSafeOrder) {
      const step = appendStep(p)
      if (step !== undefined) {
        out = step < highest
        highest = Math.max(highest, step)
      }
    }
    if (out) {
      const place = `policies[${snapshot.findIndex((row) => row.id === p.id)}]`
      throwIamError('IAM_ENGINE_IMPORT_ORDER_NEEDS_TRANSACTION', { place, policyId: p.id })
    }
  }
}

/** The rows a store holds once `written` are saved over `stored`: the last row of each id. */
function rowsAfterWrite<TRow extends { readonly id: string }>(
  stored: readonly TRow[],
  written: readonly TRow[],
): TRow[] {
  return [...new Map([...stored, ...written].map((row) => [row?.id, row])).values()]
}

/** A `LIMIT_EXCEEDED` issue that says which limit a write would pass. */
function limitExceeded(message: string): IamValidate.IIssue {
  return { code: 'LIMIT_EXCEEDED', message, type: 'error' }
}

/** Throw if the validate result has any `error`-type issue. */
function assertValidOrThrow(kind: 'policy' | 'role', result: IamValidate.IResult): void {
  if (result.valid) return
  // SECURITY: this guards the live admin write API (every server adapter's savePolicy/saveRole reaches here),
  // and some validator messages echo the caller's own submitted value (e.g. an invalid enum choice) — strip
  // each issue's message so that value never round-trips into the 400 response's `issues` array. The builders'
  // equivalent guards keep the message: they validate developer-authored config, not live request bodies.
  throwIamValidationFailed(
    kind,
    result.issues.map((issue) => ({ ...issue, message: '' })),
  )
}

/** Refuses an admin write for `issue`, without its message, as {@link assertValidOrThrow} refuses one. */
function refuseRow(kind: 'policy' | 'role', issue: IamValidate.IIssue): never {
  return throwIamValidationFailed(kind, [{ ...issue, message: '' }])
}

/**
 * The copy of `row` an admin write hands the adapter: checked as given, then copied, then checked again as copied.
 * SECURITY: the adapter stores a copy or serializes the row, and either holds only its own enumerable data. Checked as
 * given, a condition written with getters passed and reached the store as `{}`, which reads as no condition.
 * SECURITY: a copy JSON cannot write is refused here as the adapter would refuse it, so that `import` in `replace` mode
 * refuses it before it deletes anything, not after.
 */
function savableCopy<TRow>(
  kind: 'policy' | 'role',
  row: TRow,
  validate: (input: unknown) => IamValidate.IResult,
): TRow {
  assertValidOrThrow(kind, validate(row))
  const copy = iamCopyRow(row, (issue) => refuseRow(kind, issue))
  const lost = iamCopyLossIssue(row, copy)
  if (lost !== null) refuseRow(kind, lost)
  assertValidOrThrow(kind, validate(copy))
  const unwritable = iamUnwritableAsJson(copy)
  if (unwritable !== null) refuseRow(kind, unwritable)
  // SECURITY: the bound `deletePolicy` and `deleteRole` hold an id to. A row saved with a longer one could never be
  // deleted through the engine. On the write paths only: what a store already holds still reads.
  assertNonEmptyStringParam('id', (copy as { id?: unknown }).id)
  return copy
}

export function assertNonEmptyStringParam(name: string, value: unknown): asserts value is string {
  if (typeof value !== 'string' || value.length === 0) {
    const got = value === null ? 'null' : typeof value
    throwIamError('IAM_ENGINE_PARAM_INVALID', { name, reason: 'empty', got })
  }
  // SECURITY: capped so a hostile caller cannot bloat a URL, Redis key or SQL column.
  if (value.length > 1024) {
    throwIamError('IAM_ENGINE_PARAM_INVALID', { name, reason: 'too-long', length: value.length })
  }
}

function assertOptionalNonEmptyStringParam(name: string, value: unknown): asserts value is string | undefined {
  if (value === undefined) return
  assertNonEmptyStringParam(name, value)
}

/**
 * Throws `IAM_ENGINE_ATTRIBUTES_PARAM_INVALID` for a bag the adapters' guard refuses, {@link iamAttributesProblem}, and
 * for one over 256 keys. For `setAttributes` and for a grant's `attributes`.
 * NOTE: a value is at most a flat record of scalars, so no walk of it can go deeper than two levels.
 */
/** Keys a subject's attribute bag, or a grant's, may hold. */
const MAX_ATTRIBUTE_KEYS = 256

function assertAttributesParam(value: unknown): asserts value is IamPrimitives.Attributes {
  const problem = iamAttributesProblem(value)
  if (problem !== undefined) throwIamError('IAM_ENGINE_ATTRIBUTES_PARAM_INVALID', problem)
  // SECURITY: capped so a hostile caller cannot store an unbounded bag that every resolve() then walks.
  const keyCount = Object.keys(value as object).length
  if (keyCount > MAX_ATTRIBUTE_KEYS) {
    throwIamError('IAM_ENGINE_ATTRIBUTES_PARAM_INVALID', { reason: 'too-many-keys', count: keyCount })
  }
}

/** {@link assertAttributesParam} for the `attributes` of a grant, where `null` and `undefined` are none. */
function assertGrantAttributes(opts: IamAdapter.IAssignOptions | undefined): void {
  const attributes: unknown = opts?.attributes
  if (attributes != null) assertAttributesParam(attributes)
}

/**
 * Whether two scopes may be one row to a store: they differ, but only in case, accents or trailing spaces, which MySQL's
 * default collations ignore.
 */
function scopesAlike(a: string, b: string | undefined): boolean {
  if (b === undefined || a === b) return false
  return iamFoldedId(a) === iamFoldedId(b)
}

/**
 * One grant the engine moves in two writes, planned before the first: what it writes, and how far it got, which says
 * what the events of a move stopped part-way are.
 */
interface IMovePlan<TRole extends string, TScope extends string> {
  readonly subjectId: string
  readonly roleId: TRole
  readonly fromScope: TScope
  readonly toScope: TScope | undefined
  readonly actor: string | undefined
  readonly grant: IamAdapter.IAssignOptions
  /** Whether the subject held the grant at `toScope` before the move, so taking the add back would take that too. */
  readonly heldAtTarget: boolean
  /** `'moved'` from the start when the scopes are one, as nothing is written. */
  state: 'planned' | 'added' | 'removed' | 'moved'
  /** Read after a failure as held at neither scope: removed from the old one and missing at the new one. */
  heldAtNeither?: true
}

const GRANT_OPTION_FIELDS: IamKnownOptions<IamAdapter.IAssignOptions> = {
  actor: true,
  attributes: true,
  expiresAt: true,
  signal: true,
  startsAt: true,
}
const GRANT_ROW_FIELDS: IamKnownOptions<IamEngineTypes.IAssignRow> = {
  opts: true,
  roleId: true,
  scope: true,
  subjectId: true,
}
const REVOKE_OPTION_FIELDS: IamKnownOptions<IamAdapter.IRevokeOptions> = { actor: true, signal: true }
const REVOKE_ROW_FIELDS: IamKnownOptions<IamEngineTypes.IRevokeRow> = {
  opts: true,
  roleId: true,
  scope: true,
  subjectId: true,
}
const MOVE_ROW_FIELDS: IamKnownOptions<IamEngineTypes.IMoveRow> = {
  actor: true,
  fromScope: true,
  roleId: true,
  subjectId: true,
  toScope: true,
}

/** What each kind of object {@link assertKnownFields} checks holds, for its refusal. */
const FIELDS_HELD = {
  grantOptions: 'a grant takes startsAt, expiresAt, attributes, actor and signal',
  grantRow: 'a grant row holds subjectId, roleId, scope and opts; a window, attributes and an actor go under opts',
  importOptions: 'an import takes mode and keepOrder',
  moveRow: 'a move row holds subjectId, roleId, fromScope, toScope and actor',
  revokeOptions: 'a revoke takes actor and signal',
  revokeRow: 'a revoke row holds subjectId, roleId, scope and opts; an actor goes under opts',
} as const

/**
 * Refuses `value`, a grant's options or a batch row at `place`, when it is no object or holds a field `known` does not
 * name, with `IAM_VALIDATION_FAILED` (`kind: 'request'`): `UNKNOWN_FIELD` at the field, with the one it was most likely
 * meant as, or `INVALID_TYPE` at `place`. A field is checked where {@link iamOptionsProblem} finds one, a getter of a
 * class too.
 * SECURITY: a field no adapter reads was dropped. A window misspelt, as `expireAt`, or written beside the triple, as a row
 * read from a grants table holds it, made the grant permanent, a misspelt `toScope` moved a scoped grant to no scope,
 * where it holds everywhere, and a misspelt `scope` on a revoke row took the role at every scope.
 * NOTE: the path names the field only when it is a plain name, so the refusal never echoes other text a request sent.
 */
function assertKnownFields(place: string, value: unknown, known: object, held: keyof typeof FIELDS_HELD): void {
  const problem = iamOptionsProblem(value, known)
  if (problem === undefined) return
  if (problem.reason === 'not-an-object') {
    throwIamValidationFailed('request', [
      { code: 'INVALID_TYPE', message: `not an object: ${FIELDS_HELD[held]}`, path: place, type: 'error' },
    ])
  }
  const named = /^[A-Za-z_$][\w$]{0,63}$/.test(problem.key) ? `${place}.${problem.key}` : place
  const nearest = problem.nearest === undefined ? '' : `; nearest: ${problem.nearest}`
  throwIamValidationFailed('request', [
    { code: 'UNKNOWN_FIELD', message: `${FIELDS_HELD[held]}${nearest}`, path: named, type: 'error' },
  ])
}

/** Refuses grant options at `place` with a field no grant takes; see {@link assertKnownFields}. */
function assertGrantOptions(place: string, opts: unknown): void {
  if (opts === undefined) return
  assertKnownFields(place, opts, GRANT_OPTION_FIELDS, 'grantOptions')
  assertSignalOption(place, opts)
}

/**
 * Refuses a write's `opts.signal` at `place` that is no `AbortSignal`, with `IAM_VALIDATION_FAILED` and `INVALID_TYPE`.
 * SECURITY: a signal the adapter cannot read never aborts, so the write it should hold back is sent all the same.
 */
function assertSignalOption(place: string, opts: unknown): void {
  const signal: unknown = typeof opts === 'object' && opts !== null ? Reflect.get(opts, 'signal') : undefined
  if (signal === undefined || isAbortSignal(signal)) return
  throwIamValidationFailed('request', [
    { code: 'INVALID_TYPE', message: 'signal is an AbortSignal', path: `${place}.signal`, type: 'error' },
  ])
}

/** Whether `value` reads as an `AbortSignal`: one from another realm or a polyfill too. */
function isAbortSignal(value: unknown): value is AbortSignal {
  return (
    typeof value === 'object' &&
    value !== null &&
    typeof Reflect.get(value, 'aborted') === 'boolean' &&
    typeof Reflect.get(value, 'addEventListener') === 'function' &&
    typeof Reflect.get(value, 'removeEventListener') === 'function'
  )
}

/**
 * A signal that aborts when `a` or `b` does, with the reason of the one that did; the one given when only one is.
 * `release` takes back the listeners it added, so a caller's long-lived signal does not hold one per write.
 */
function eitherSignal(
  a: AbortSignal | undefined,
  b: AbortSignal | undefined,
): { readonly signal: AbortSignal | undefined; release(): void } {
  if (a === undefined || b === undefined) return { release: () => undefined, signal: a ?? b }
  const ctrl = new AbortController()
  const onA = () => ctrl.abort(a.reason)
  const onB = () => ctrl.abort(b.reason)
  if (a.aborted) onA()
  else if (b.aborted) onB()
  else {
    a.addEventListener('abort', onA, { once: true })
    b.addEventListener('abort', onB, { once: true })
  }
  return {
    release: () => {
      a.removeEventListener('abort', onA)
      b.removeEventListener('abort', onB)
    },
    signal: ctrl.signal,
  }
}

/**
 * `opts` with `signal` in it, each field of `known` read by name; `opts` as given when there is no signal, so a write's
 * options stay as the caller made them.
 * SECURITY: a spread copies own fields only, so an `expiresAt` a class getter or a prototype gave was dropped, and the
 * grant was written with no end. Read as the validators read them, they all reach the adapter.
 */
function withSignal<TOpts extends IamAdapter.IWriteOptions>(
  opts: TOpts | undefined,
  signal: AbortSignal | undefined,
  known: IamKnownOptions<TOpts>,
): TOpts | undefined {
  if (signal === undefined || opts?.signal === signal) return opts
  const copy: Record<string, unknown> = {}
  if (opts !== undefined) {
    for (const key of Object.keys(known)) {
      const value: unknown = Reflect.get(opts, key)
      if (value !== undefined) copy[key] = value
    }
  }
  copy.signal = signal
  return copy as TOpts
}

/** The fields of an admin write's options that take only an actor and a signal. */
const ACTOR_OPTION_FIELDS: IamKnownOptions<IamEngineTypes.IActorOptions> = { actor: true, signal: true }

const IMPORT_OPTION_FIELDS: IamKnownOptions<IamEngineTypes.IImportOptions> = { keepOrder: true, mode: true }

/**
 * Refuses an import's options, before anything is read, when they hold a field an import does not take, a `mode` other
 * than `'merge'` or `'replace'`, or a `keepOrder` that is not a boolean, as {@link assertKnownFields} does.
 * SECURITY: a mode the engine did not know ran as a merge, so a replace typed `'Replace'` kept every row the snapshot
 * dropped, and a `keepOrder` misspelt or given as text left the order unkept.
 */
function assertImportOptions(options: unknown): void {
  assertKnownFields('options', options, IMPORT_OPTION_FIELDS, 'importOptions')
  const { keepOrder, mode } = options as { keepOrder?: unknown; mode?: unknown }
  const issues: IamValidate.IIssue[] = []
  if (mode !== undefined && mode !== 'merge' && mode !== 'replace') {
    issues.push({ code: 'INVALID_TYPE', message: "mode is 'merge' or 'replace'", path: 'options.mode', type: 'error' })
  }
  if (keepOrder !== undefined && typeof keepOrder !== 'boolean') {
    issues.push({ code: 'INVALID_TYPE', message: 'keepOrder is a boolean', path: 'options.keepOrder', type: 'error' })
  }
  if (issues.length > 0) throwIamValidationFailed('request', issues)
}

/**
 * The rows a store answered for `name`, refused with `IAM_VALIDATION_FAILED` unless they are a list.
 * SECURITY: a list answered as `null` read as an empty store, so a replace import deleted none of the rows the snapshot
 * dropped, and one answered as an object threw a `TypeError` with no code.
 */
function listAnswered<TRow>(name: 'listPolicies' | 'listRoles', rows: unknown): TRow[] {
  if (!Array.isArray(rows))
    throwIamError('IAM_VALIDATION_FAILED', { kind: 'request', issues: [`${name}: not an array`] })
  return rows as TRow[]
}

/** Refuses revoke options at `place` with a field no revoke takes; see {@link assertKnownFields}. */
function assertRevokeOptions(place: string, opts: unknown): void {
  if (opts === undefined) return
  assertKnownFields(place, opts, REVOKE_OPTION_FIELDS, 'revokeOptions')
  assertSignalOption(place, opts)
}

/**
 * Refuses `rows`, a batch, when it is no list, and a row of it that is no object, with `IAM_ENGINE_PARAM_INVALID`
 * naming it, as `rows[3]`, before any row is read.
 * SECURITY: a `null` row threw a `TypeError` with no code where its fields were read.
 */
function assertBatchRows(rows: unknown): asserts rows is readonly object[] {
  if (!Array.isArray(rows))
    throwIamError('IAM_ENGINE_PARAM_INVALID', { name: 'rows', reason: 'empty', got: kindOf(rows) })
  for (const [i, row] of rows.entries()) {
    if (row === null || typeof row !== 'object' || Array.isArray(row)) {
      throwIamError('IAM_ENGINE_PARAM_INVALID', { name: `rows[${i}]`, reason: 'empty', got: kindOf(row) })
    }
  }
}

/** `value`'s kind as a refusal names it, never its text: `'null'`, `'array'` or its `typeof`. */
function kindOf(value: unknown): string {
  if (value === null) return 'null'
  return Array.isArray(value) ? 'array' : typeof value
}

function formatErrInterp(value: unknown, maxLen = 64): string {
  if (value === null) return 'null'
  if (value === undefined) return 'undefined'
  // Narrow on the inline `typeof`: TypeScript does not narrow through the `t` alias below.
  if (typeof value === 'string') {
    if (value.length <= maxLen) return `string '${value}'`
    return `string '${value.slice(0, maxLen)}...' (length ${value.length})`
  }
  const t = typeof value
  if (t === 'number' || t === 'boolean' || t === 'bigint') return `${t} ${String(value)}`
  if (Array.isArray(value)) return `array (length ${value.length})`
  return t
}

/** Freezes a policy's rules, and the condition groups and leaves the evaluator reads. */
export function deepFreezePolicy<TPolicy extends AccessControl.IPolicy>(policy: TPolicy): TPolicy {
  for (const rule of policy.rules) {
    if (Array.isArray(rule.actions)) Object.freeze(rule.actions)
    if (Array.isArray(rule.resources)) Object.freeze(rule.resources)
    freezeConditions(rule.conditions)
    Object.freeze(rule)
  }
  Object.freeze(policy.rules)
  return Object.freeze(policy)
}

/**
 * Freezes a condition, or a group and what the evaluator reads of it: each group down to `MAX_CONDITION_DEPTH`, its
 * item lists and its leaves. The evaluator refuses a group at that depth before it reads anything in it.
 * NOTE: a stored row can hold anything here. The evaluator refuses what it cannot read, for that rule alone; an error
 * from here would fail every check. So it walks with a list of its own, not by recursion, which a deep row overflows.
 * PERF: an object shared by many parents is walked once for the shallowest depth it is reached at, not once for each
 * path to it. Runs when the policy is built, never per check.
 */
function freezeConditions(root: unknown): void {
  const walkedAt = new Map<object, number>()
  const pending: Array<readonly [unknown, number]> = [[root, 0]]
  for (let next = pending.pop(); next !== undefined; next = pending.pop()) {
    const [node, depth] = next
    if (typeof node !== 'object' || node === null) continue
    const walked = walkedAt.get(node)
    // Reached before at this depth or above it, so everything below it within the bound is done.
    if (walked !== undefined && walked <= depth) continue
    walkedAt.set(node, depth)
    Object.freeze(node)
    // A leaf is frozen as it is. A group at the bound is frozen too, but nothing reads what it holds.
    if (definesKey(node, 'field') || depth >= MAX_CONDITION_DEPTH) continue
    for (const value of Object.values(node)) {
      if (!Array.isArray(value)) {
        pending.push([value, depth + 1])
        continue
      }
      Object.freeze(value)
      for (const item of value) pending.push([item, depth + 1])
    }
  }
}

/** Accepted `IConfig.mode` values; the constructor refuses anything else, as it does for `policyCombine`. */
export const VALID_MODES = ['development', 'production'] as const

/** Accepted `IConfig.scopeMode` values; the constructor refuses anything else, as it does for `policyCombine`. */
export const VALID_SCOPE_MODES = ['flat', 'hierarchical'] as const

/** Accepted `IConfig.scopeCombine` values. */
export const VALID_SCOPE_COMBINES = ['union', 'override'] as const

/**
 * Visits every `field` in a condition tree, bounded as `evalConditionGroup` is. A `$`-prefixed *value* operand is
 * a path too, but `evalCondition` already reports that one and answers Indeterminate rather than false.
 */
function eachConditionPath(node: unknown, depth: number, visit: (path: string) => void): void {
  if (depth >= MAX_CONDITION_DEPTH || typeof node !== 'object' || node === null) return
  for (const key of ['all', 'any', 'none'] as const) {
    const branch = Reflect.get(node, key)
    if (!Array.isArray(branch)) continue
    for (const item of branch) eachConditionPath(item, depth + 1, visit)
  }
  const field = Reflect.get(node, 'field')
  if (typeof field === 'string') visit(field)
}

/** Narrows a condition item to the group arm; a flat condition is the one that carries `field`. */
function isConditionGroup(item: object): item is AccessControl.IConditionGroup {
  return !definesKey(item, 'field')
}

function isEmptyList(value: unknown): boolean {
  return Array.isArray(value) && value.length === 0
}

/** Why this item is false for every request, decided from the item alone; `undefined` when it is not. */
function neverMatchesReason(item: object): Reason | undefined {
  if (isEmptyList(Reflect.get(item, 'any'))) {
    return () => 'has an empty "any" condition group, which is false for every request'
  }
  if (leafNeverHolds(item)) {
    const field: unknown = Reflect.get(item, 'field')
    return () => `tests ${quoted(field)} with "in" against an empty list, and nothing is a member of the empty list`
  }
  return undefined
}

/** Whether this item is true for every request: `{}`, an empty `all`/`none`, or `nin` against an empty list. */
function alwaysMatches(item: unknown): boolean {
  if (typeof item !== 'object' || item === null) return false
  if (!isConditionGroup(item)) return leafAlwaysHolds(item)
  return matchesUnconditionally(item)
}

/**
 * Why the rule's conditions are false for every request. Recurses through `all` chains only: under `any` a false
 * item is a dead disjunct, and under `none` it helps the rule apply, so neither carries the rule's fate.
 */
function deadConditionReason(node: unknown, depth: number): Reason | undefined {
  if (depth >= MAX_CONDITION_DEPTH || typeof node !== 'object' || node === null) return undefined

  const direct = neverMatchesReason(node)
  if (direct !== undefined) return direct
  if (!isConditionGroup(node)) return undefined

  const all = Reflect.get(node, 'all')
  if (Array.isArray(all)) {
    for (const item of all) {
      const nested = deadConditionReason(item, depth + 1)
      if (nested !== undefined) return nested
    }
  }

  const none = Reflect.get(node, 'none')
  if (Array.isArray(none) && none.some(alwaysMatches)) {
    return () =>
      'has a "none" group holding an item that is true for every request, which makes the group false for every request'
  }
  return undefined
}

/** Why this rule can never match, decided from the rule alone; `undefined` when some request could reach it. */
function unmatchableReason(rule: AccessControl.IRule): Reason | undefined {
  if (isEmptyList(rule.actions)) return () => 'has an empty "actions" list, which matches no action'
  if (isEmptyList(rule.resources)) return () => 'has an empty "resources" list, which matches no resource'
  return deadConditionReason(rule.conditions, 0)
}

/** Why a rule is dead, worded only for a report that is written. */
type Reason = () => string

/**
 * Every rule of `policy` whose own value actually is an object.
 * NOTE: `policy.rules`/`rule` are typed as arrays/objects, but a stored row crossed an adapter this package does not
 * control - a hostile or buggy one can return anything, so both guards are runtime, not just for TypeScript.
 * Shared by {@link reportUnmatchableRules} and {@link reportDeadConditionPaths}, which differ only in what counts
 * as dead and how the report is worded; {@link reportDeadPolicyTargets} walks targets against all rules at once
 * instead of one rule at a time, so it does not fit this shape.
 */
function storedRulesOf(policy: AccessControl.IPolicy): AccessControl.IRule[] {
  if (!Array.isArray(policy.rules)) return []
  return policy.rules.filter((rule): rule is AccessControl.IRule => typeof rule === 'object' && rule !== null)
}

/** How many findings of one kind a policy gets in full per table build; one more line counts the rest. */
const FINDINGS_IN_FULL = 5
/** How many entries of a list a finding quotes, and how many characters of one text. */
const QUOTED_ENTRIES = 5
const QUOTED_CHARS = 200

/**
 * `value` as a short text: a text cut short past {@link QUOTED_CHARS}, and a list or an object named, not written out.
 * NOTE: a stored row crossed an adapter, so an id or an effect typed as text may be anything.
 */
function shortText(value: unknown): string {
  if (typeof value === 'string') return value.length > QUOTED_CHARS ? `${value.slice(0, QUOTED_CHARS)}...` : value
  if (Array.isArray(value)) return 'a list'
  if (typeof value === 'object' && value !== null) return 'an object'
  return String(value)
}

/** {@link shortText}, in JSON quotes when `value` is a text. Every text a report quotes goes through this. */
export function quoted(value: unknown): string {
  return typeof value === 'string' ? JSON.stringify(shortText(value)) : shortText(value)
}

/** `list` as JSON, its first {@link QUOTED_ENTRIES} entries and a count of the rest. */
function quotedList(list: unknown): string {
  if (!Array.isArray(list)) return quoted(list)
  const shown = list.slice(0, QUOTED_ENTRIES).map(quoted).join(', ')
  return list.length > QUOTED_ENTRIES ? `[${shown}, and ${list.length - QUOTED_ENTRIES} more]` : `[${shown}]`
}

/** One thing a report found, by the key it is reported once under. */
interface IFinding {
  readonly key: string
  readonly message: () => string
}

/**
 * Reports each of `findings` once across the lifetime of `seen`, all of one policy and one kind: the first
 * {@link FINDINGS_IN_FULL} new ones in full, and one line that counts the rest, which `more` words. Shared by every
 * `report*` function below, which differ only in what they find and how they word it.
 * SECURITY: one stored policy with many findings, each quoting a long list, wrote tens of MB for each engine that built
 * a table from it. A message is built only for a finding reported in full.
 */
function reportFew(
  seen: Set<string>,
  policyId: string,
  findings: readonly IFinding[],
  more: (count: number) => string,
  report: (err: Error, policyId: string) => void,
): void {
  let shown = 0
  let hidden = 0
  for (const finding of findings) {
    if (seen.has(finding.key)) continue
    seen.add(finding.key)
    if (shown < FINDINGS_IN_FULL) {
      shown++
      report(new Error(finding.message()), policyId)
    } else hidden++
  }
  if (hidden > 0) report(new Error(more(hidden)), policyId)
}

/**
 * Reports a rule that no request can reach, for reasons wholly inside the rule - an empty target list or a
 * condition that is false whatever the request holds.
 * SECURITY: `validatePolicy` rejects the empty lists, but nothing calls it on a row seeded into a memory adapter or
 * read by one of your own, so they arrive silently; the condition shapes are not rejected even at write time.
 */
export function reportUnmatchableRules(
  policies: readonly AccessControl.IPolicy[],
  seen: Set<string>,
  report: (err: Error, policyId: string) => void,
): void {
  for (const policy of policies) {
    const findings: IFinding[] = []
    for (const rule of storedRulesOf(policy)) {
      const reason = unmatchableReason(rule)
      if (reason === undefined) continue
      findings.push({
        key: `${policy.id}\u0000${rule.id}\u0000unmatchable`,
        message: () =>
          `[@gentleduck/iam:engine] policy ${quoted(policy.id)} rule ${quoted(rule.id)} ${reason()}. ` +
          'No request can reach the rule, so ' +
          `${rule.effect === 'deny' ? 'a deny' : 'an allow'} written this way never fires.`,
      })
    }
    reportFew(
      seen,
      policy.id,
      findings,
      (count) =>
        `[@gentleduck/iam:engine] policy ${quoted(policy.id)} has ${count} more rules no request can reach, not listed.`,
      report,
    )
  }
}

/**
 * Reports a condition naming a dot-path that can never resolve - a root outside `subject` / `resource` /
 * `environment`, or a segment the resolver refuses. `resolve` answers `null` for those on every request, so the
 * condition has one answer for any input. Unlike an absent attribute, this is decidable without seeing a request. A
 * path with an empty segment is reported as Indeterminate, as `evalCondition` throws for it on every request.
 */
export function reportDeadConditionPaths(
  policies: readonly AccessControl.IPolicy[],
  seen: Set<string>,
  report: (err: Error, policyId: string) => void,
): void {
  for (const policy of policies) {
    const findings: IFinding[] = []
    for (const rule of storedRulesOf(policy)) {
      eachConditionPath(rule.conditions, 0, (path) => {
        if (isResolvablePath(path)) return
        findings.push({
          key: `${policy.id}\u0000${rule.id}\u0000${path}`,
          message: () => deadPathMessage(policy, rule, path),
        })
      })
    }
    reportFew(
      seen,
      policy.id,
      findings,
      (count) =>
        `[@gentleduck/iam:engine] policy ${quoted(policy.id)} has ${count} more conditions that read a path no ` +
        'request resolves, not listed.',
      report,
    )
  }
}

/** The report of a condition in `rule` that reads `path`, which never resolves. */
function deadPathMessage(policy: AccessControl.IPolicy, rule: AccessControl.IRule, path: string): string {
  return (
    `[@gentleduck/iam:engine] policy ${quoted(policy.id)} rule ${quoted(rule.id)} ` +
    `(${shortText(rule.effect)}) reads ${quoted(path)}, ` +
    (hasEmptySegment(path)
      ? 'which has an empty segment, so it reads nothing and the condition is Indeterminate on every request: ' +
        'the policy votes deny if it carries any deny rule, and its default effect otherwise. Fix the path.'
      : 'which resolves to null on every request - the root must be "subject", "resource" or "environment", ' +
        'and no segment may be a prototype key. So the condition gives every request the same answer: never ' +
        'true with "eq" or "in", always true with "neq", "nin", "not_contains" or "not_exists" - unless the ' +
        'operand is null or a list that holds null, which turns each answer round, except for "not_exists", which ' +
        'reads no operand. So an allow lets everyone in. Fix the path.')
  )
}

/**
 * One dimension of a policy's targets, read once so that each pattern of a rule is tested in about the length of the
 * pattern rather than of the list. `prefixes` and `sorted` keep the text before a wildcard, its separator included.
 * PERF: the report runs on every table build. Testing each pattern against the whole list held the process for seconds
 * a rebuild for long lists.
 */
interface ITargetVocabulary {
  /** A target is `'*'`, which every pattern meets. */
  readonly star: boolean
  /** A target is text at all, which a rule's `'*'` meets. */
  readonly some: boolean
  readonly literals: ReadonlySet<string>
  /** `literals`, sorted, so the ones that start with a text are found by a binary search. */
  readonly sortedLiterals: readonly string[]
  readonly prefixes: ReadonlySet<string>
  readonly sortedPrefixes: readonly string[]
  /** The lengths `prefixes` have, each once, shortest first. */
  readonly prefixLengths: readonly number[]
}

/**
 * Whether `pattern` matches every name that starts with what is before its `*`.
 * NOTE: `dimension` decides what counts as a prefix, because the matchers differ: `matchesResource` honours both
 * `:*` and `.*`, `matchesAction` honours only `:*` and reads `.*` as a literal. Reading `post.*` as a prefix here
 * would call a dead `targets.actions` live and report nothing.
 */
function isPrefixPattern(pattern: string, dimension: 'actions' | 'resources'): boolean {
  return pattern.endsWith(':*') || (dimension === 'resources' && pattern.endsWith('.*'))
}

function vocabularyOf(targeted: readonly unknown[], dimension: 'actions' | 'resources'): ITargetVocabulary {
  let star = false
  const literals = new Set<string>()
  const prefixes = new Set<string>()
  for (const target of targeted) {
    if (typeof target !== 'string') continue
    if (target === '*') star = true
    else if (isPrefixPattern(target, dimension)) prefixes.add(target.slice(0, -1))
    else literals.add(target)
  }
  return {
    literals,
    some: star || literals.size > 0 || prefixes.size > 0,
    star,
    prefixes,
    sortedLiterals: [...literals].sort(),
    sortedPrefixes: [...prefixes].sort(),
    prefixLengths: [...new Set(Array.from(prefixes, (prefix) => prefix.length))].sort((a, b) => a - b),
  }
}

/** Whether one of `sorted` starts with `prefix`: they are next to each other, from where `prefix` would go. */
function holdsOneStartingWith(sorted: readonly string[], prefix: string): boolean {
  let low = 0
  let high = sorted.length
  while (low < high) {
    const mid = (low + high) >>> 1
    if ((sorted[mid] as string) < prefix) low = mid + 1
    else high = mid
  }
  return low < sorted.length && (sorted[low] as string).startsWith(prefix)
}

/**
 * Whether one of the vocabulary's prefixes is where `text` starts. Each ends with a separator, so only a length one of
 * them has, where `text` has a separator, is tried.
 * SECURITY: not each separator of `text`. A string made at each one costs, on Bun, which hashes each in full, the
 * square of the length of a rule name, and a stored policy with a long one held every load.
 */
function startsWithOneOf(text: string, targets: ITargetVocabulary): boolean {
  for (const length of targets.prefixLengths) {
    if (length > text.length) return false
    const c = text.charCodeAt(length - 1)
    // 58 is `:` and 46 is `.`.
    if ((c === 58 || c === 46) && targets.prefixes.has(text.slice(0, length))) return true
  }
  return false
}

/** Whether any concrete action/resource string could match both `pattern` and one of the targets. */
function meetsTargets(pattern: string, targets: ITargetVocabulary, dimension: 'actions' | 'resources'): boolean {
  if (targets.star) return true
  if (pattern === '*') return targets.some
  if (!isPrefixPattern(pattern, dimension)) {
    return targets.literals.has(pattern) || startsWithOneOf(pattern, targets)
  }
  const prefix = pattern.slice(0, -1)
  return (
    holdsOneStartingWith(targets.sortedLiterals, prefix) ||
    holdsOneStartingWith(targets.sortedPrefixes, prefix) ||
    startsWithOneOf(prefix, targets)
  )
}

/** True when a rule names a pattern that could match a request the targets admit. */
function ruleMatchesTargets(
  rule: AccessControl.IRule,
  targets: ITargetVocabulary,
  dimension: 'actions' | 'resources',
): boolean {
  const patterns = rule?.[dimension]
  if (!Array.isArray(patterns)) return true
  for (const pattern of patterns) {
    if (typeof pattern === 'string' && meetsTargets(pattern, targets, dimension)) return true
  }
  return false
}

/**
 * Reports a policy whose `targets.actions` or `targets.resources` admits no request any of its own rules could
 * match, once per policy and dimension. Like an unreachable role target it is a policy that never fires, but it
 * needs no catalogue to detect: the rules are the vocabulary.
 */
export function reportDeadPolicyTargets(
  policies: readonly AccessControl.IPolicy[],
  seen: Set<string>,
  report: (err: Error, policyId: string) => void,
): void {
  for (const policy of policies) {
    if (!Array.isArray(policy.rules) || policy.rules.length === 0) continue
    for (const dimension of ['actions', 'resources'] as const) {
      const targeted = policy.targets?.[dimension]
      if (!Array.isArray(targeted) || targeted.length === 0) continue
      // A rule with an empty list of its own is dead whatever the targets say; `reportUnmatchableRules` owns it,
      // and naming the targets here would misdiagnose it.
      const candidates = policy.rules.filter((rule) => !isEmptyList(rule?.[dimension]))
      if (candidates.length === 0) continue
      const vocabulary = vocabularyOf(targeted, dimension)
      const live = new Set(candidates.filter((rule) => ruleMatchesTargets(rule, vocabulary, dimension)))
      if (live.size === 0) {
        const finding: IFinding = {
          key: `${policy.id}\u0000targets.${dimension}`,
          message: () =>
            `[@gentleduck/iam:engine] policy ${quoted(policy.id)} has targets.${dimension} ` +
            `${quotedList(targeted)}, which no rule in the policy can match. ` +
            'The policy is NotApplicable for every request - a deny written this way never fires. ' +
            `Check for a typo, or widen targets.${dimension}.`,
        }
        reportFew(seen, policy.id, [finding], () => '', report)
        continue
      }
      // The policy is reachable, so the report above stays quiet - but a rule the targets exclude never fires
      // either, and nothing else would say so.
      const findings: IFinding[] = candidates
        .filter((rule) => !live.has(rule))
        .map((rule) => ({
          key: `${policy.id}\u0000${rule.id}\u0000rule.${dimension}`,
          message: () =>
            `[@gentleduck/iam:engine] policy ${quoted(policy.id)} rule ${quoted(rule.id)} has ` +
            `${dimension} ${quotedList(rule[dimension])}, which the policy's targets.${dimension} ` +
            `${quotedList(targeted)} never admits. The rule cannot fire, though other rules in the policy ` +
            `can - so ${rule.effect === 'deny' ? 'a deny' : 'an allow'} written this way is dead on its own.`,
        }))
      reportFew(
        seen,
        policy.id,
        findings,
        (count) =>
          `[@gentleduck/iam:engine] policy ${quoted(policy.id)} has ${count} more rules its targets.${dimension} ` +
          'never admits, not listed.',
        report,
      )
    }
  }
}

/** The operators of a condition on `subject.roles` that name roles, as `When.role()` and `When.roles()` build them. */
const ROLE_NAMING_OPERATORS: ReadonlySet<string> = new Set(['contains', 'not_contains', 'in', 'nin'])

/**
 * Each role a condition of `rule` names on `subject.roles` that `stored` does not define, with the operator that names
 * it. A `$` value is a reference to the request, which names no role here.
 * NOTE: a report: it reads what the row checks let through and never throws. A row it cannot read names nothing.
 */
function unknownRolesIn(
  rule: AccessControl.IRule,
  stored: ReadonlySet<string>,
): readonly (readonly [roleId: string, operator: string])[] {
  const found: (readonly [roleId: string, operator: string])[] = []
  try {
    const next: [node: unknown, depth: number][] = [[rule.conditions, 0]]
    for (let item = next.pop(); item !== undefined; item = next.pop()) {
      const [node, depth] = item
      if (node === null || typeof node !== 'object' || depth > MAX_CONDITION_DEPTH) continue
      const leaf = node as Partial<AccessControl.ICondition>
      if (leaf.field === 'subject.roles' && typeof leaf.operator === 'string') {
        if (!ROLE_NAMING_OPERATORS.has(leaf.operator)) continue
        const named: unknown[] = Array.isArray(leaf.value) ? leaf.value : [leaf.value]
        for (const roleId of named) {
          if (typeof roleId === 'string' && !roleId.startsWith('$') && !stored.has(roleId)) {
            found.push([roleId, leaf.operator])
          }
        }
        continue
      }
      const group = node as { all?: unknown; any?: unknown; none?: unknown }
      for (const children of [group.all, group.any, group.none]) {
        if (!Array.isArray(children)) continue
        for (let i = children.length - 1; i >= 0; i--) next.push([children[i], depth + 1])
      }
    }
  } catch {
    // A getter that throws belongs to a row the checks refuse; this report adds nothing to that.
  }
  return found
}

/**
 * Reports each `targets.roles` entry naming no stored role, once per pair. `policyApplies` matches that list by
 * equality, so the entry reaches only a subject assigned that very id: a deny written that way misses everyone it was
 * meant for, and nothing else reports it.
 * SECURITY: and each role a condition on `subject.roles` names that no stored role defines, as `When.role('banned ')`
 * builds one. Roles are compared by equality there too, so a ban written that way let every banned user through.
 * NOTE: a policy whose targets name no role applies to every subject, so the message says to fix the id, and not to
 * drop the entry unless it is from a deny or another entry names a stored role.
 */
export function reportUnreachableRoleTargets(
  policies: readonly AccessControl.IPolicy[],
  roles: readonly AccessControl.IRole[],
  seen: Set<string>,
  report: (err: Error, policyId: string) => void,
): void {
  const stored = new Set(roles.map((r) => r.id))
  for (const policy of policies) {
    // The roles policy is built from the stored roles, so each role it names is one.
    if (policy.id === IAM_RBAC_POLICY_ID) continue
    const findings: IFinding[] = []
    const targeted = policy.targets?.roles
    if (Array.isArray(targeted)) {
      for (const roleId of targeted) {
        if (typeof roleId !== 'string' || stored.has(roleId)) continue
        findings.push({
          key: `${policy.id}\u0000${roleId}`,
          message: () =>
            `[@gentleduck/iam:engine] policy ${quoted(policy.id)} targets role ${quoted(roleId)}, ` +
            'which no stored role defines. Targets are matched by equality, so the entry reaches only a subject ' +
            'assigned that very id, and a policy that targets nothing else is skipped for everyone else. ' +
            'Fix the id. Drop the entry only from a deny, or where another entry names a stored role: a policy ' +
            'whose targets name no role applies to every subject.',
        })
      }
    }
    // With no role stored, the roles come from elsewhere, as `authorize()` is handed them, so none is a typo of one.
    const rules = stored.size !== 0 && Array.isArray(policy.rules) ? policy.rules : []
    for (const rule of rules) {
      for (const [roleId, operator] of unknownRolesIn(rule, stored)) {
        findings.push({
          key: `${policy.id}\u0000${String(rule.id)}\u0000${operator}\u0000${roleId}`,
          message: () =>
            `[@gentleduck/iam:engine] policy ${quoted(policy.id)} rule ${quoted(String(rule.id))} reads ` +
            `\`subject.roles\` ${operator} role ${quoted(roleId)}, which no stored role defines. Roles are compared ` +
            'by equality, so the condition never holds for that role, or always does when it says the role is ' +
            'absent. Fix the id.',
        })
      }
    }
    reportFew(
      seen,
      policy.id,
      findings,
      (count) =>
        `[@gentleduck/iam:engine] policy ${quoted(policy.id)} names ${count} more roles no stored role defines, ` +
        'not listed.',
      report,
    )
  }
}

/**
 * Whether a scope a role or permission declares reaches a request at `requestScope`.
 * `'flat'` is exact match; `'hierarchical'` also covers descendants, as {@link scopeAncestors} does for assignments, so
 * `''` covers `''` alone. A declared `'*'` covers every scope.
 * NOTE: not how the engine reads a grant. A grant is held at its own scope, and under `'hierarchical'` below it too: one
 * stored at `'*'` is held at the scope `'*'` alone, and one at `''` nowhere. An app's own reach check for a grant must
 * not use this.
 * @throws `IAM_ENGINE_INVALID_CONFIG` for a `scopeMode` that is neither `'flat'` nor `'hierarchical'`, as the engine's
 * config does. A misspelt `'Hierarchical'` was read as flat.
 */
export function scopeCovers(
  declared: string,
  requestScope: string | undefined,
  scopeMode: 'flat' | 'hierarchical',
): boolean {
  if (scopeMode !== 'flat' && scopeMode !== 'hierarchical') {
    throwIamError('IAM_ENGINE_INVALID_CONFIG', { field: 'scopeMode', got: scopeMode, allowed: SCOPE_MODES })
  }
  // WARN: the exact-match arm must stay `matchesScope`, which owns the scope contract (including `'*'` as global).
  if (matchesScope(declared, requestScope)) return true
  // NOTE: not `=== undefined`: untyped callers pass `null` for "no scope", and a throw here denies the whole check.
  if (typeof requestScope !== 'string') return false
  // SECURITY: `''` has no descendants, as {@link scopeAncestors} stops before an empty level. Read as a parent, it
  // covered every scope whose first level is empty, such as `.x`.
  return scopeMode === 'hierarchical' && declared !== '' && requestScope.startsWith(`${declared}.`)
}

/** The modes {@link scopeCovers} reads. */
const SCOPE_MODES = ['flat', 'hierarchical'] as const

/**
 * The scope and each ancestor, most specific first. `''` is the ancestor of none.
 * NOTE: `scopeAncestors('')` is `['']`, but the engine holds no grant at `''`, and one stored at `'*'` only at `'*'`.
 *
 * @example
 * scopeAncestors('org-1.team-2.repo-3') // ['org-1.team-2.repo-3', 'org-1.team-2', 'org-1']
 */
export function scopeAncestors(scope: string): string[] {
  const out: string[] = [scope]
  let path = scope
  let dot = path.lastIndexOf('.')
  // SECURITY: stops before an empty level. A role assigned at `''` is held nowhere, so it is held below it neither.
  while (dot > 0) {
    path = path.slice(0, dot)
    out.push(path)
    dot = path.lastIndexOf('.')
  }
  return out
}

/**
 * Whether `at` is `scope` or one of the {@link scopeAncestors} of `scope`, without making them: an ancestor is the text
 * before a dot past the first character.
 */
function isScopeOrAncestor(at: string | null | undefined, scope: string): boolean {
  if (at == null) return false
  if (at === scope) return true
  return at !== '' && scope.charCodeAt(at.length) === 46 && scope.startsWith(at)
}

/** Throws for a request that cannot be read, when there is a `problem` with it. */
function refuseProblem(problem: string | undefined): void {
  if (problem !== undefined) throwIamError('IAM_VALIDATION_FAILED', { kind: 'request', issues: [problem] })
}

/** The first field of a batch entry that holds something else where text belongs, if any. */
function unreadableField(check: IamClient.IPermissionCheck<string, string, string>): string | undefined {
  if (typeof check.action !== 'string') return 'action'
  if (typeof check.resource !== 'string') return 'resource'
  if (check.resourceId != null && typeof check.resourceId !== 'string') return 'resourceId'
  if (check.scope != null && typeof check.scope !== 'string') return 'scope'
  return undefined
}

/** The first text field of a batch entry longer than {@link MAX_REQUEST_TEXT_LENGTH} characters, if any. */
function longField(check: IamClient.IPermissionCheck<string, string, string>): string | undefined {
  if (check.action.length > MAX_REQUEST_TEXT_LENGTH) return 'action'
  if (check.resource.length > MAX_REQUEST_TEXT_LENGTH) return 'resource'
  if (check.resourceId != null && check.resourceId.length > MAX_REQUEST_TEXT_LENGTH) return 'resourceId'
  if (check.scope != null && check.scope.length > MAX_REQUEST_TEXT_LENGTH) return 'scope'
  return undefined
}

/**
 * Throws for a batch entry that cannot be read: each answer is kept under the text of its check.
 * PERF: and for one whose text is longer than {@link MAX_REQUEST_TEXT_LENGTH} characters, as a request's scope and
 * resource id are. Past 16,383 characters Node files every key of the map in one hash bucket, so one batch of long
 * scopes cost seconds of CPU.
 */
export function assertReadableChecks(checks: readonly IamClient.IPermissionCheck<string, string, string>[]): void {
  for (const [i, check] of checks.entries()) {
    const field = unreadableField(check)
    if (field !== undefined) refuseProblem(`\`checks[${i}].${field}\` is not a string`)
    const long = longField(check)
    if (long !== undefined) {
      refuseProblem(`\`checks[${i}].${long}\` is longer than ${MAX_REQUEST_TEXT_LENGTH} characters`)
    }
  }
}

/** What stops a subject's scoped roles from being read, if anything. */
function scopedRolesProblem(scopedRoles: unknown): string | undefined {
  if (!Array.isArray(scopedRoles)) return '`subject.scopedRoles` is not an array'
  for (let i = 0; i < scopedRoles.length; i++) {
    const assigned = scopedRoles[i]
    if (typeof assigned?.role !== 'string') return `\`subject.scopedRoles[${i}].role\` is not a string`
    if (assigned.scope != null && typeof assigned.scope !== 'string') {
      return `\`subject.scopedRoles[${i}].scope\` is not a string`
    }
  }
  return undefined
}

/**
 * Merges scoped assignments matching `scope` into `subject.roles`, and sets `subject.grants` to them, returning the same
 * subject when none match. `'hierarchical'` also matches ancestor scopes, combined per `scopeCombine` (see
 * `IConfig.scopeMode`); see {@link grantsAt}.
 * SECURITY: throws for a scope, an assignment or a role list nobody can read. Passed over, a deny on a role would be
 * skipped. `subject.grants` lists only the grants matched, so a condition that reads a grant by its place reads one
 * held at the scope: in `subject.scopedRoles` the same place may hold a grant of another tenant.
 */
export function enrichSubjectWithScopedRoles<TScope extends string = string>(
  subject: IamRequest.ISubject,
  scope: TScope | undefined,
  scopeMode: 'flat' | 'hierarchical' = 'flat',
  scopeCombine: 'union' | 'override' = 'union',
): IamRequest.ISubject {
  const matched = grantsAt(subject.scopedRoles, scope, scopeMode, scopeCombine)
  if (matched === undefined) return subject
  return withGrants(subject, rolesWithGrants(subject.roles, matched), matched)
}

/**
 * `roles` and then the role of each of `grants` it does not hold, each once.
 * SECURITY: throws for a role list nobody can read, as {@link enrichSubjectWithScopedRoles} does.
 */
export function rolesWithGrants(roles: readonly string[], grants: readonly IamRequest.IScopedRole[]): string[] {
  refuseProblem(textListProblem('subject.roles', roles))
  const merged = new Set(roles)
  for (let i = 0; i < grants.length; i++) merged.add((grants[i] as IamRequest.IScopedRole).role)
  return [...merged]
}

/**
 * The grants of `scopedRoles` held at `scope`, in their order there, as {@link enrichSubjectWithScopedRoles} merges
 * their roles; `undefined` for none, and with no scope. `'flat'` reads those at `scope`. `'hierarchical'` reads those
 * at `scope` or an ancestor of it, every level under `'union'`, and the most specific level that holds one under
 * `'override'`.
 * SECURITY: throws for a scope or a grant nobody can read, as the merge does. Passed over, a ban would be skipped.
 */
export function grantsAt(
  scopedRoles: readonly IamRequest.IScopedRole[] | undefined,
  scope: string | undefined,
  scopeMode: 'flat' | 'hierarchical',
  scopeCombine: 'union' | 'override',
): IamRequest.IScopedRole[] | undefined {
  // SECURITY: no role is held at an empty scope, also when a row says so. Nobody may assign one there, so it is a scope
  // that went missing, and one in the request as well is no reason to grant what the role does.
  if (scope == null || scope === '') return undefined
  refuseProblem(typeof scope === 'string' ? undefined : '`scope` is not a string')
  // SECURITY: here, before `beforeEvaluate` runs. A hook that made `org\uD800` into `org\uFFFD` would pass the check
  // after it, with none of the roles held in `org\uFFFD` merged, a ban among them.
  if (!isKeepableText(scope)) refuseProblem(unkeptRequestText('scope', scope))
  if (scopedRoles == null || scopedRoles.length === 0) return undefined
  refuseProblem(scopedRolesProblem(scopedRoles))

  let matched: IamRequest.IScopedRole[]
  if (scopeMode === 'hierarchical') {
    // SECURITY: each grant is tested against the scope; a set of the ancestors made a string per level, which on Bun
    // costs the square of the scope's length, seconds for one request scope of many levels.
    matched = scopedRoles.filter((sr) => isScopeOrAncestor(sr.scope, scope))
    if (scopeCombine === 'override' && matched.length > 1) {
      // The most specific level that holds a grant wins: the longest of the scopes matched, as each is the request
      // scope or an ancestor of it.
      let nearest = ''
      for (let i = 0; i < matched.length; i++) {
        const at = (matched[i] as IamRequest.IScopedRole).scope as string
        if (at.length > nearest.length) nearest = at
      }
      matched = matched.filter((sr) => sr.scope === nearest)
    }
  } else {
    matched = scopedRoles.filter((sr) => sr.scope === scope)
  }
  return matched.length === 0 ? undefined : matched
}

/**
 * What a policy can vote: nothing, only deny, only allow, or both.
 * NOTE: an allow whose conditions can fail votes the default effect, deny, where its action and resource match. Under
 * the default combine every applicable policy must allow, so such an allow takes access away too.
 */
type Votes = 'none' | 'deny' | 'allow' | 'both'
function votesOf(policy: AccessControl.IPolicy): Votes {
  let deny = false
  let allow = false
  for (const rule of policy.rules) {
    if (rule.effect === 'deny') deny = true
    else if (rule.effect === 'allow' && matchesUnconditionally(rule.conditions)) allow = true
    else return 'both'
  }
  if (deny) return allow ? 'both' : 'deny'
  return allow ? 'allow' : 'none'
}

/**
 * The order of an import's writes. A write that can only take access away (saving a policy that only denies, deleting
 * one that only allows, or saving a row as it is stored) goes first, so a store that fails among them allows no more
 * than the old rows. A write that can only add access goes last, so a store that fails among them allows no more than
 * the snapshot. A write that can do both goes between: a policy save that drops nothing the stored policy denied, the
 * other policy saves, the roles, the stale roles' deletes, then the stale policies' deletes. A role grants its holders
 * and, under the default combine, takes its permissions away from everyone else, so it can do both.
 * SECURITY: when at most one write can do both, no failure leaves the store allowing what neither the old rows nor the
 * snapshot allow; `import-validates-before-write.test.ts` checks it at random. With two or more, a failure between them
 * can, as in 6.0.0: a role save or delete can carry the replacement of a deny that a policy save before it drops, a
 * permission can move from one role to another, and two policy saves can each drop a deny the other brings.
 * SECURITY: the policy steps need the stored policies, and without them no order holds. An allow-only save over a row
 * that only allowed can take access away and goes before the roles; over no row it only adds access and goes after
 * them. So an import that cannot read the stored policies stops before any write.
 */
const IMPORT_STEP = {
  narrows: 0,
  bothDroppingNothing: 1,
  both: 2,
  roleSave: 3,
  roleDelete: 4,
  policyDeleteBoth: 5,
  widens: 6,
  staleDenyDelete: 7,
} as const

/**
 * The {@link IMPORT_STEP} of a policy write that replaces what `removed` voted with what `added` votes.
 * @param keeps - Whether the policy saved keeps all the stored one denied; see {@link keepsWhatItDenied}.
 */
function policyWriteStep(removed: Votes, added: Votes, kind: 'save' | 'delete', keeps = false): number {
  const narrows = removed === 'allow' || added === 'deny' || removed === 'both' || added === 'both'
  const widens = removed === 'deny' || added === 'allow' || removed === 'both' || added === 'both'
  if (!widens) return IMPORT_STEP.narrows
  if (!narrows) return kind === 'delete' ? IMPORT_STEP.staleDenyDelete : IMPORT_STEP.widens
  if (kind === 'delete') return IMPORT_STEP.policyDeleteBoth
  return keeps || removed === 'none' || removed === 'allow' ? IMPORT_STEP.bothDroppingNothing : IMPORT_STEP.both
}

/** `value` as JSON with each object's keys sorted, since a store can keep them in another order. */
function canonicalJson(value: unknown): string {
  return JSON.stringify(value, (_key, v: unknown) =>
    v !== null && typeof v === 'object' && !Array.isArray(v)
      ? Object.fromEntries(
          Object.keys(v)
            .sort()
            .map((k) => [k, (v as Record<string, unknown>)[k]]),
        )
      : v,
  )
}

/** Whether two versions of a policy decide alike: the same algorithm, targets and rules, whatever their names say. */
function votesAlike(a: AccessControl.IPolicy, b: AccessControl.IPolicy): boolean {
  const decides = (p: AccessControl.IPolicy) => ({
    algorithm: p.algorithm,
    rules: p.rules.map((r) => [r.effect, r.actions, r.resources, r.conditions ?? null, r.priority]),
    targets: p.targets ?? null,
  })
  return canonicalJson(decides(a)) === canonicalJson(decides(b))
}

/** A rule as JSON of what decides it, without its id or description. */
function decidingRule(rule: AccessControl.IRule): string {
  return canonicalJson([rule.effect, rule.actions, rule.resources, rule.conditions ?? null, rule.priority])
}

/**
 * Whether `next` still denies all that `stored` denied: both `deny-overrides` with the same targets, every deny rule of
 * `stored` in `next` as it was, and no allow in `stored` with a condition, since an allow added beside it can take its
 * place where the condition fails. Under `deny-overrides` a deny that matches decides, whatever else the policy holds.
 */
function keepsWhatItDenied(stored: AccessControl.IPolicy, next: AccessControl.IPolicy): boolean {
  if (stored.algorithm !== 'deny-overrides' || next.algorithm !== 'deny-overrides') return false
  if (canonicalJson(stored.targets ?? null) !== canonicalJson(next.targets ?? null)) return false
  const kept = new Set(next.rules.map(decidingRule))
  return stored.rules.every((rule) =>
    rule.effect === 'allow' ? matchesUnconditionally(rule.conditions) : kept.has(decidingRule(rule)),
  )
}

/** Whether two versions of a role grant alike: the same permissions, parents and scope. */
function grantsAlike(a: AccessControl.IRole, b: AccessControl.IRole): boolean {
  const grants = (r: AccessControl.IRole) => [r.permissions, r.inherits ?? [], r.scope ?? null]
  return canonicalJson(grants(a)) === canonicalJson(grants(b))
}

/** `issue`, a formatted validation issue, with its path set under `place`: `name` at `policies[3]` is `policies[3].name`. */
function issueAt(place: string, issue: string): string {
  const parsed = /^(\w+)(?: at "([^"]*)")?(:[\s\S]*)?$/.exec(issue)
  if (parsed === null) return `${place}: ${issue}`
  const [, code, path, rest = ''] = parsed
  return `${code} at "${path === undefined || path === '' ? place : `${place}.${path}`}"${rest}`
}

/**
 * `err` with the field it names set under `place`, the row's place in the snapshot, such as `roles[3]`.
 * NOTE: by place, not id, so a refusal never echoes the snapshot's text.
 */
function namedAt(place: string, err: unknown): unknown {
  if (hasIamErrorCode(err, 'IAM_VALIDATION_FAILED')) {
    return fail('IAM_VALIDATION_FAILED', { ...err.meta, issues: err.meta.issues.map((i) => issueAt(place, i)) })
  }
  if (hasIamErrorCode(err, 'IAM_ENGINE_PARAM_INVALID')) {
    return fail('IAM_ENGINE_PARAM_INVALID', { ...err.meta, name: `${place}.${err.meta.name}` })
  }
  if (hasIamErrorCode(err, 'IAM_HTTP_ID_INVALID')) {
    return fail('IAM_HTTP_ID_INVALID', { ...err.meta, field: `${place}.${err.meta.field}` })
  }
  return err
}

/** Runs a check of the snapshot row at `place`, and names that row in what it throws. */
function checkedAt<T>(place: string, check: () => T): T {
  try {
    return check()
  } catch (err) {
    throw namedAt(place, err)
  }
}

/**
 * Runs one of the adapter's checks under `adapterTimeoutMs`, as each of its other calls runs; `label` names it in a
 * timeout. See `createAdmin`'s `run`.
 */
type AskAdapter = <T>(check: () => T | Promise<T>, label: string) => Promise<T>

/**
 * Asks the adapter, before the first write of an import, whether it can write each row: its id, by
 * {@link IamAdapter.IAdapter.assertWritableId}, and the row with the import's actor, by
 * {@link IamAdapter.IAdapter.assertWritableRow}. Both are awaited, each under `adapterTimeoutMs`. `list` names the rows
 * for a refusal; the stored rows an import deletes are asked about their ids only.
 * SECURITY: unawaited, an async refusal came after the writes it was to stop. Unbounded, a check that never answered
 * hung the import.
 */
async function assertWritableRows(
  adapter: IamAdapter.IAdapter,
  ask: AskAdapter,
  policies: readonly AccessControl.IPolicy[],
  roles: readonly AccessControl.IRole[],
  list: 'snapshot' | 'stored',
  opts?: IamAdapter.IActorOptions,
): Promise<void> {
  const writableId = adapter.assertWritableId
  const writableRow = adapter.assertWritableRow
  if (writableId === undefined && writableRow === undefined) return
  const rows = [
    ...policies.map((row, i) => ({ kind: 'policy' as const, place: `policies[${i}]`, row })),
    ...roles.map((row, i) => ({ kind: 'role' as const, place: `roles[${i}]`, row })),
  ]
  for (const { kind, place, row } of rows) {
    try {
      if (writableId) await ask(() => writableId.call(adapter, kind, row.id), 'admin.assertWritableId')
      if (list === 'snapshot' && writableRow) {
        await ask(() => writableRow.call(adapter, kind, row, opts), 'admin.assertWritableRow')
      }
    } catch (err) {
      throw list === 'snapshot' ? namedAt(place, err) : err
    }
  }
}

/**
 * Asks the adapter, before the first write of an import, whether its store keeps two of the ids it writes as one, or
 * one of them as one with a row of another spelling, by {@link IamAdapter.IAdapter.idsKeptAsOne}, and refuses the import
 * with `IAM_ENGINE_PARAM_INVALID` (`reason: 'collides'`) naming both rows. Each id is asked once, at its last row, the
 * one the import writes.
 * SECURITY: a save refuses an id while another spelling of it is stored, so such an import stopped at that save, with
 * the rows before it written, and in replace mode after its first deletes.
 */
async function assertIdsApart(
  adapter: IamAdapter.IAdapter,
  ask: AskAdapter,
  policies: readonly AccessControl.IPolicy[],
  roles: readonly AccessControl.IRole[],
): Promise<void> {
  const keptAsOne = adapter.idsKeptAsOne
  if (keptAsOne === undefined) return
  const lists = [
    ['policy', 'policies', policies],
    ['role', 'roles', roles],
  ] as const
  for (const [kind, list, rows] of lists) {
    const lastAt = new Map<string, number>()
    for (const [i, row] of rows.entries()) lastAt.set(row.id, i)
    if (lastAt.size === 0) continue
    const places = [...lastAt.values()]
    const ids = [...lastAt.keys()]
    const found = await ask(
      (): Promise<IamAdapter.IIdsKeptAsOne | undefined> => keptAsOne.call(adapter, kind, ids),
      'admin.idsKeptAsOne',
    )
    if (found === undefined) continue
    const place = (index: number): string => `${list}[${places[index] ?? index}].id`
    throwIamError('IAM_ENGINE_PARAM_INVALID', {
      name: place(found.index),
      reason: 'collides',
      with: found.with === 'stored' ? 'stored' : place(found.with),
    })
  }
}

/** The grant options that need a store which keeps a validity window. */
const WINDOW_FIELDS = ['startsAt', 'expiresAt'] as const

/** An actor as an event spread, so an unattributed event has no `actor` key rather than `undefined`. */
function actorOf(opts?: { readonly actor?: string }): { actor?: string } {
  return opts?.actor === undefined ? {} : { actor: opts.actor }
}

/** The shape both batch role writes share: a triple that may name its own actor. */
interface IActorRow<TRole extends string, TScope extends string> extends IamAdapter.ITripleRow<TRole, TScope> {
  readonly opts?: { readonly actor?: string }
}

/**
 * Emits one `role.assigned` or `role.revoked` per row, not de-duplicated.
 * `changed` comes from the outcomes, so each event agrees with the returned {@link Batch.Result}.
 */
async function emitRowEvents<TRole extends string, TScope extends string>(
  emit: ((event: IamEngineTypes.IMutationEvent<TRole, TScope>) => Promise<void>) | undefined,
  result: {
    readonly outcomes: readonly { readonly row: IActorRow<TRole, TScope>; readonly value: Batch.Change }[]
  },
  type: 'role.assigned' | 'role.revoked',
): Promise<void> {
  if (!emit) return
  const at = Date.now()
  for (const { row, value } of result.outcomes) {
    const common = {
      at,
      subjectId: row.subjectId,
      roleId: row.roleId,
      ...(row.scope !== undefined && { scope: row.scope }),
      ...(value.changed !== undefined && { changed: value.changed }),
      ...actorOf(row.opts),
    }
    await emit(type === 'role.assigned' ? { type: 'role.assigned', ...common } : { type: 'role.revoked', ...common })
  }
}

/**
 * Creates an {@link IamEngineTypes.IAdmin} that writes through `adapter`, then invalidates caches and emits events.
 *
 * @template TAction   - Union of valid action strings.
 * @template TResource - Union of valid resource strings.
 * @template TRole     - Union of valid role IDs.
 * @template TScope    - Union of valid scope strings.
 */
export function createAdmin<
  TAction extends string = string,
  TResource extends string = string,
  TRole extends string = string,
  TScope extends string = string,
>(
  adapter: IamAdapter.IAdapter<TAction, TResource, TRole, TScope>,
  engine: {
    cache: {
      invalidatePolicies(): void
      invalidateRoles(roleId?: TRole): void
      invalidateSubject(subjectId: string): void
    }
    /**
     * Drops every cached subject, here and on the peers, after a write to a subject's grants or attributes. Without it,
     * `invalidateRoles()` does, which drops the role caches too.
     */
    dropEverySubject?(): void
    /**
     * Bounds each adapter call with `adapterTimeoutMs`, as the decision path is bounded.
     * Omitted by the transaction-bound admin: aborting a call mid-transaction leaves the transaction for the
     * caller to roll back, and the transaction's own lifetime already bounds it.
     */
    withTimeout?<T>(fn: (opts: { signal: AbortSignal }) => Promise<T>, label: string): Promise<T>
    /** The engine's `adapterTimeoutMs`: above 0, the signal `withTimeout` hands a call aborts when it times out. */
    adapterTimeoutMs?: number
    /**
     * Where mutation events go; structural, so the bound admin can pass a buffering sink.
     * PERF: `listening` is asked before each event is built, so an unobserved install allocates no events.
     */
    mutations?: {
      emit(event: IamEngineTypes.IMutationEvent<TRole, TScope>): void | Promise<void>
      /** Whether anything hears an event now; absent, always. */
      listening?(): boolean
    }
    /** The engine's `maxPolicies` and `maxRoles`, which a write must not take the store past. */
    rowCaps: IRowCaps
    /**
     * `true` when the engine's `policyCombine` is `'first-applicable'`, where the order of the policy list decides. An
     * import then saves the policies in the snapshot's order, as an adapter that lists rows in the order they were
     * written keeps it, and moves a stored policy only when {@link transactional}; see `assertOrderKept`.
     */
    orderedPolicies?: boolean
    /**
     * `true` for the admin of `withTransaction`, whose writes the caller's transaction commits or rolls back together.
     * Only there does an import delete a stored policy to move it, or write the policies out of the safe order.
     */
    transactional?: boolean
  },
): IamEngineTypes.IAdmin<TAction, TResource, TRole, TScope> {
  /** Runs one adapter call under `adapterTimeoutMs`; unbounded when the caller wired no `withTimeout`. */
  const run = <T>(fn: (opts: { signal: AbortSignal }) => Promise<T>, label: string): Promise<T> =>
    engine.withTimeout ? engine.withTimeout(fn, label) : callAdapter(fn, neverAbortedSignal())
  /**
   * Runs one admin write as `run` does, handing `write` the signal the adapter is to honour: aborted when the engine
   * gives up on the call at `adapterTimeoutMs`, or when `given`, the caller's `opts.signal`, aborts. `undefined` when
   * neither can abort. A write whose `given` signal has already aborted is not started, and rejects with its reason.
   * SECURITY: the adapter had no signal, so a write the engine reported as timed out was still sent, by the HTTP adapter
   * once a `headers()` it waited on answered, and could land after the caller's later revoke of the same grant.
   */
  const runWrite = <T>(
    write: (signal: AbortSignal | undefined) => Promise<T>,
    label: string,
    given: AbortSignal | undefined,
  ): Promise<T> => {
    if (given !== undefined) assertSignalOption('opts', { signal: given })
    if (given?.aborted) return Promise.reject(given.reason)
    const bounded = engine.withTimeout !== undefined && (engine.adapterTimeoutMs ?? 0) > 0
    if (!bounded && given === undefined) return run(() => write(undefined), label)
    return run(async ({ signal }) => {
      const either = eitherSignal(bounded ? signal : undefined, given)
      try {
        return await write(either.signal)
      } finally {
        either.release()
      }
    }, label)
  }
  /** One of the adapter's checks, which may answer at once, under `adapterTimeoutMs` as `run` is. */
  const ask: AskAdapter = (check, label) => run(async () => check(), label)
  const listStored = () =>
    [
      run((o) => adapter.listPolicies(o), 'admin.listPolicies'),
      run((o) => adapter.listRoles(o), 'admin.listRoles'),
    ] as const
  const storedRows = () => Promise.all(listStored())
  /**
   * The stored rows, to count before a write. A list with a row the adapter cannot read counts as empty.
   * SECURITY: such a row denies every check until it is fixed, and a write is how an admin fixes it, so it must not stop
   * the write. The rows the write brings are still counted, and the table's own refusal holds after it.
   */
  const storedRowsToCount = async () => {
    const [policies, roles] = await Promise.allSettled(listStored())
    return [readableOrNone(policies), readableOrNone(roles)] as const
  }
  /**
   * The stored rows a merge plans against. Policies it cannot read stop it, with the adapter's error, which names the
   * row; see {@link IMPORT_STEP}. Roles it cannot read come back `undefined`, and the merge goes on: every role save
   * is planned as one that can both grant and take away, whatever was stored, and only a role saved as it was stored,
   * which changes nothing, would go earlier.
   */
  const storedRowsToMerge = async () => {
    const [policies, roles] = await Promise.allSettled(listStored())
    if (policies.status === 'rejected') throw policies.reason
    const rolesRead = readableOrUnknown(roles)
    return [
      listAnswered<AccessControl.IPolicy<TAction, TResource, TRole>>('listPolicies', policies.value),
      Array.isArray(rolesRead) ? rolesRead : undefined,
    ] as const
  }
  /** Every stored row, which a replace import must read whole; a list it cannot read stops it. */
  const storedRowsToReplace = async () => {
    const [policies, roles] = await storedRows()
    return [
      listAnswered<AccessControl.IPolicy<TAction, TResource, TRole>>('listPolicies', policies),
      listAnswered<AccessControl.IRole<TAction, TResource, TRole, TScope>>('listRoles', roles),
    ] as const
  }
  /**
   * Refuses a write after which the engine would not load the store: more policies than `maxPolicies`, more roles than
   * `maxRoles`, or a table and index of more than {@link IAM_MAX_TABLE_PAIRS} cells.
   * SECURITY: every check would then be denied, the admin's own with them. Refused here, only the write fails. Two
   * writes at once can pass it together, and then the engine's own refusal holds.
   */
  const assertStoreFits = async (
    kind: 'policy' | 'role',
    policies: readonly AccessControl.IPolicy[],
    roles: readonly AccessControl.IRole[],
  ): Promise<void> => {
    const { maxPolicies, maxRoles } = engine.rowCaps
    const over: IamValidate.IIssue[] = []
    if (policies.length > maxPolicies) {
      over.push(limitExceeded(`The store would hold ${policies.length} policies; maxPolicies is ${maxPolicies}`))
    }
    if (roles.length > maxRoles) {
      over.push(limitExceeded(`The store would hold ${roles.length} roles; maxRoles is ${maxRoles}`))
    }
    if (over.length > 0) throwIamValidationFailed(kind, over)
    const { tableSizeOf } = await import('./compiled/compiled.compile')
    const { actions, indexed, pairs, resources } = tableSizeOf(roles, policies)
    if (pairs <= IAM_MAX_TABLE_PAIRS) return
    const cells = `${actions} actions x ${resources} resources = ${actions * resources} pairs`
    const index =
      indexed === 0
        ? ''
        : `, and the index of the policies with a wildcard ${indexed} entries, which count ${IAM_INDEX_ENTRY_COST} pairs each: ${pairs} in all`
    throwIamValidationFailed(kind, [
      limitExceeded(`The table would hold ${cells}${index}; the limit is ${IAM_MAX_TABLE_PAIRS}`),
    ])
  }
  /**
   * The adapters' scope rule, checked before any write so one bad batch row fails the batch before anything lands.
   * The adapter's own guard stays as the backstop for direct callers.
   */
  const assertAssignableScope = (scope: unknown, intent: 'grant' | 'lookup'): void => {
    iamAssertAssignableScope('engine', scope, intent)
    // SECURITY: an adapter with no `getSubjectScopedRoles` never shows a check a scoped grant, so one written there, a
    // suspension among them, would never apply. Refused, as an option the adapter cannot honour is, before any write.
    if (intent === 'grant' && scope !== undefined && adapter.getSubjectScopedRoles === undefined) {
      throwIamError('IAM_ASSIGN_OPTIONS_UNSUPPORTED', { adapter: 'engine', fields: ['scope'] })
    }
  }
  const assertTriple = (
    subjectId: string,
    roleId: TRole,
    scope?: TScope,
    intent: 'grant' | 'lookup' = 'grant',
  ): void => {
    assertNonEmptyStringParam('subjectId', subjectId)
    assertNonEmptyStringParam('roleId', roleId)
    assertOptionalNonEmptyStringParam('scope', scope)
    assertAssignableScope(scope, intent)
    // SECURITY: the store keeps a grant as UTF-8, where half of a surrogate pair becomes U+FFFD, so it would be kept
    // for another subject, role or scope. A lookup is not refused, so what 6.0.0 stored that way can still be revoked.
    if (intent === 'grant') {
      assertWellFormedId('subjectId', subjectId)
      assertWellFormedId('roleId', roleId)
      assertWellFormedId('scope', scope)
    }
  }
  /** A move writes a grant at `toScope`, so it names well-formed text; `fromScope` is a lookup, as a revoke is. */
  const assertWellFormedMove = (subjectId: string, roleId: string, toScope: string | undefined): void => {
    assertWellFormedId('subjectId', subjectId)
    assertWellFormedId('roleId', roleId)
    assertWellFormedId('toScope', toScope)
  }
  const sink = engine.mutations
  const send =
    sink === undefined
      ? undefined
      : async (event: IamEngineTypes.IMutationEvent<TRole, TScope>): Promise<void> => {
          // Awaited (up to `hookTimeoutMs`) so a history write lands before the mutation resolves.
          // The sink swallows throws, so a hook bug cannot fail the write.
          await sink.emit(event)
        }
  /**
   * What sends one mutation event, when anything listens now, or `undefined`, so no event is built.
   * NOTE: call only after the write and invalidation, so a failed write emits nothing and no listener reads stale.
   * SECURITY: asked at each write, not once. Built once without an emitter, as when no hook was set at the first read
   * of `admin`, the admin never sent an event to a hook added later.
   */
  const emitter = (): typeof send => (send !== undefined && sink?.listening?.() !== false ? send : undefined)
  /**
   * Drops every cached subject, here and on the peers, after any write to a subject's grants or attributes.
   * SECURITY: a store whose id column ignores case applies a write typed `ALICE` to the subject stored as `alice`.
   * Clearing `ALICE` alone left `alice`'s cached answer until `cacheTTL` ended, on this engine and on every peer. That
   * is an allow a revoke took away, and an allow a grant took away too, of a role a deny targets, or attributes a
   * policy reads. The engine cannot tell how the store compares ids, so no narrower clear is complete.
   */
  const dropEverySubject = (): void => {
    if (engine.dropEverySubject) engine.dropEverySubject()
    else engine.cache.invalidateRoles()
  }
  /**
   * Runs one write and invalidates whether it resolves or throws.
   * SECURITY: a call that timed out or lost its connection may still have landed; a cache kept over an unknown
   * outcome is a revocation that never took effect. Same rule as `settlePartialBatch`, for a single row.
   */
  const writeThenInvalidate = async <T>(write: () => Promise<T>, invalidate: () => void): Promise<T> => {
    try {
      return await write()
    } finally {
      invalidate()
    }
  }
  /**
   * After a batch throws part-way, drops every cached subject but emits only rows known to have landed.
   * SECURITY: earlier rows are already stored, so skipping this leaves a revoked grant cached until the TTL expires.
   */
  const settlePartialBatch = async (
    landed: readonly IActorRow<TRole, TScope>[],
    type: 'role.assigned' | 'role.revoked',
  ): Promise<void> => {
    dropEverySubject()
    await emitRowEvents(emitter(), appliedRows(landed, null), type)
  }
  /** The scoped rows the adapter answers for the subject, refused unless they are a list. */
  const scopedRowsOf = async (subjectId: string): Promise<readonly IamRequest.IScopedRole<TRole, TScope>[] | null> => {
    const scoped = adapter.getSubjectScopedRoles
    if (!scoped) return null
    const rows: unknown = await run((o) => scoped.call(adapter, subjectId, o), 'admin.getSubjectScopedRoles')
    if (!Array.isArray(rows)) {
      throwIamError('IAM_VALIDATION_FAILED', { kind: 'request', issues: ['getSubjectScopedRoles: not an array'] })
    }
    return rows as readonly IamRequest.IScopedRole<TRole, TScope>[]
  }
  /**
   * The grant the subject holds, with the attributes the adapter answers for it, or `null`, so a move never invents
   * one.
   * SECURITY: a role list must be a list of ids, matched exactly. `'editor-in-chief'.includes('editor')` is a substring
   * test, so a role list answered as text moved, by granting it, a role the subject never held.
   */
  const heldGrant = async (
    subjectId: string,
    roleId: TRole,
    fromScope?: TScope,
  ): Promise<{ attributes?: IamPrimitives.Attributes } | null> => {
    if (fromScope === undefined) {
      const held: unknown = await run((o) => adapter.getSubjectRoles(subjectId, o), 'admin.getSubjectRoles')
      const problem = textListProblem('getSubjectRoles', held)
      if (problem !== undefined) throwIamError('IAM_VALIDATION_FAILED', { kind: 'request', issues: [problem] })
      return (held as readonly string[]).some((id) => id === roleId) ? {} : null
    }
    // Unknowable without the scoped rows; guess "not held", since "held" would write a grant.
    const row = (await scopedRowsOf(subjectId))?.find(
      (r: IamRequest.IScopedRole<TRole, TScope> | null | undefined) =>
        typeof r === 'object' && r !== null && r.role === roleId && r.scope === fromScope,
    )
    if (row === undefined) return null
    return row.attributes === undefined ? {} : { attributes: row.attributes }
  }
  /** A move failed in a way the caller has to hear, with what went wrong under it. */
  const moveFailed = (
    reason: 'time-boxed' | 'window-unknown' | 'unscoped' | 'not-atomic' | 'restored' | 'unsettled',
    cause?: unknown,
    extra: Omit<IamError.Meta<'IAM_ENGINE_SCOPE_MOVE_FAILED'>, 'reason'> = {},
  ): never => {
    const error = fail('IAM_ENGINE_SCOPE_MOVE_FAILED', { reason, ...extra })
    if (cause !== undefined) error.cause = cause
    throw error
  }
  /**
   * Moves a stored policy to the end of the list, for an import that keeps the snapshot's order: deletes it, then saves
   * `policy` in its place. When either fails, `stored`, the row as it was read, is saved back before the error goes on;
   * a rollback that holds drops that save with the rest, and over a delete that did not land it changes nothing.
   * SECURITY: where the driver's transaction does not hold, as on Prisma's D1 adapter or a sqlite-proxy with no
   * connection per transaction, the policy stayed deleted, and a deny with it. The engine cannot tell the two apart. A
   * delete that lands and then fails, as one that times out after the write, did the same.
   */
  const movePolicy = async (
    policy: AccessControl.IPolicy<TAction, TResource, TRole>,
    stored: AccessControl.IPolicy<TAction, TResource, TRole> | undefined,
    opts: IamEngineTypes.IActorOptions | undefined,
  ): Promise<void> => {
    try {
      await run(() => adapter.deletePolicy(policy.id), 'admin.deletePolicy')
      await run(() => adapter.savePolicy(policy, opts), 'admin.savePolicy')
    } catch (err) {
      if (stored !== undefined) {
        await run(() => adapter.savePolicy(stored, opts), 'admin.savePolicy').catch(() => {
          // The import's own error says it failed; the policy may be missing until it runs again.
        })
      }
      throw err
    }
  }
  /** One mutation event for a grant of `roleId` to `subjectId` at `scope`, by `actor`. */
  const grantEvent = (
    type: 'role.assigned' | 'role.revoked',
    subjectId: string,
    roleId: TRole,
    scope: TScope | undefined,
    actor: string | undefined,
  ): IamEngineTypes.IMutationEvent<TRole, TScope> => ({
    type,
    at: Date.now(),
    subjectId,
    roleId,
    ...(scope !== undefined && { scope }),
    ...(actor !== undefined && { actor }),
  })
  /** The one `role.scope-changed` of a grant that moved. */
  const movedEvent = (
    subjectId: string,
    roleId: TRole,
    fromScope: TScope | undefined,
    toScope: TScope | undefined,
    actor: string | undefined,
  ): IamEngineTypes.IMutationEvent<TRole, TScope> => ({
    type: 'role.scope-changed',
    at: Date.now(),
    subjectId,
    roleId,
    ...(fromScope !== undefined && { fromScope }),
    ...(toScope !== undefined && { toScope }),
    ...(actor !== undefined && { actor }),
  })
  /** The emulated move's two writes, each invalidating every subject: a check between them cached the subject. */
  const assignAt = (subjectId: string, roleId: TRole, scope: TScope | undefined, grant: IamAdapter.IAssignOptions) =>
    writeThenInvalidate(
      () => run(() => adapter.assignRole(subjectId, roleId, scope, grant), 'admin.assignRole'),
      dropEverySubject,
    )
  const revokeAt = (subjectId: string, roleId: TRole, scope: TScope | undefined, actor: string | undefined) =>
    writeThenInvalidate(
      () => run(() => adapter.revokeRole(subjectId, roleId, scope, { actor }), 'admin.revokeRole'),
      dropEverySubject,
    )
  /**
   * After a revoke at `fromScope` failed with no refusal: whether the grant now reads as gone, which only a revoke that
   * landed explains. A read that fails, or no scoped read, proves nothing.
   */
  const revokeLanded = async (subjectId: string, roleId: TRole, fromScope: TScope): Promise<boolean> => {
    if (!adapter.getSubjectScopedRoles) return false
    try {
      return (await heldGrant(subjectId, roleId, fromScope)) === null
    } catch {
      return false
    }
  }
  /**
   * Reads and checks one move the engine writes as two, before any write: `null` when the subject does not hold the
   * grant. Refuses what an in-place move would never write: an unscoped grant, a grant with a window it cannot keep,
   * and a grant the adapter's `assertWritableGrant` refuses at either end.
   */
  const prepareMove = async (
    subjectId: string,
    roleId: TRole,
    fromScope: TScope | undefined,
    toScope: TScope | undefined,
    actor: string | undefined,
  ): Promise<IMovePlan<TRole, TScope> | null> => {
    // SECURITY: the adapter answers no grant's time window, and a grant and a revoke would drop it, so a time-boxed
    // grant came back permanent. While the subject holds any grant with a window ahead, nothing is written. The
    // window is read first: a grant that ends between the two reads reads as held, and then as holding no window.
    const boundary = adapter.getSubjectGrantBoundary
    const windowAhead = boundary
      ? (await run((o) => boundary.call(adapter, subjectId, o), 'admin.getSubjectGrantBoundary')) !== null
      : undefined
    const held = await heldGrant(subjectId, roleId, fromScope)
    if (held === null) return null
    // SECURITY: a revoke with no scope takes the role at every scope, and only the unscoped grant is granted again,
    // so a ban held at a scope too would be gone. No read can rule that out: one from a replica that is behind
    // misses a ban granted a moment ago, and one granted after the read goes all the same.
    if (fromScope === undefined) return moveFailed('unscoped')
    if (windowAhead === true) moveFailed('time-boxed')
    // SECURITY: with no boundary to read, only an adapter that declares it keeps no windows says there is none.
    if (windowAhead === undefined && adapter.storesGrantWindows !== false) moveFailed('window-unknown')
    const grant = {
      ...(actor !== undefined && { actor }),
      ...(held.attributes !== undefined && { attributes: held.attributes }),
    }
    // SECURITY: both grants are asked about before the first write. Refused after it, the new grant left the subject
    // with neither, a ban lifted, and a refused old grant could not be put back.
    const writableGrant = adapter.assertWritableGrant
    if (writableGrant) {
      await ask(() => writableGrant.call(adapter, subjectId, roleId, toScope, grant), 'admin.assertWritableGrant')
      await ask(() => writableGrant.call(adapter, subjectId, roleId, fromScope, grant), 'admin.assertWritableGrant')
    }
    const plan = { actor, fromScope, grant, roleId, subjectId, toScope }
    if (fromScope === toScope) return { ...plan, heldAtTarget: true, state: 'moved' }
    // SECURITY: a store whose scope column ignores case, accents or trailing spaces takes the two scopes for one row.
    // The add is then no write, the removal takes the grant, and until it is written again the subject holds it at
    // neither scope, a ban with it. Inside a transaction no check sees that.
    if (engine.transactional !== true && scopesAlike(fromScope, toScope)) moveFailed('not-atomic')
    const heldAtTarget = (await heldGrant(subjectId, roleId, toScope)) !== null
    return { ...plan, heldAtTarget, state: 'planned' }
  }
  /**
   * Takes back the add of a move that will not go on: `true` when the subject holds at `toScope` only what it held
   * before. Not where the subject held the grant there already, nor where the take-back could reach the old grant: a
   * revoke with no scope takes the role at every scope, and one at a scope the store may take for the old one takes
   * the old one.
   */
  const undoAdd = async (plan: IMovePlan<TRole, TScope>): Promise<boolean> => {
    if (plan.heldAtTarget) {
      plan.state = 'planned'
      return true
    }
    if (plan.toScope === undefined || scopesAlike(plan.fromScope, plan.toScope)) return false
    try {
      await revokeAt(plan.subjectId, plan.roleId, plan.toScope, plan.actor)
    } catch {
      return false
    }
    plan.state = 'planned'
    return true
  }
  /**
   * Takes the grant away at its old scope.
   * SECURITY: a revoke that failed with no refusal may have landed. Thrown as it was, the error said nothing of it, and
   * a move that went on with it reported success. The grant is read again: gone, the move goes on; otherwise it is
   * unsettled.
   */
  const removeOld = async (plan: IMovePlan<TRole, TScope>): Promise<void> => {
    const { actor, fromScope, roleId, subjectId } = plan
    try {
      await revokeAt(subjectId, roleId, fromScope, actor)
    } catch (err) {
      if (refusedWrite(err) || !(await revokeLanded(subjectId, roleId, fromScope))) moveFailed('unsettled', err)
    }
    plan.state = 'removed'
  }
  /**
   * Reads the grant at its new scope again, and writes it again when it is missing.
   * SECURITY: a store whose scope column ignores case, accents or trailing spaces, as MySQL's default collations do,
   * took the grant added at `'ORG-1'` for the one held at `'org-1'`, so the add wrote nothing, the removal took both,
   * and a ban moved that way was gone while the move said it was done.
   */
  const confirmNew = async (plan: IMovePlan<TRole, TScope>): Promise<void> => {
    const { roleId, subjectId, toScope } = plan
    try {
      if ((await heldGrant(subjectId, roleId, toScope)) === null) await assignAt(subjectId, roleId, toScope, plan.grant)
    } catch (err) {
      moveFailed('unsettled', err)
    }
    plan.state = 'moved'
  }
  /**
   * The events a move's progress says: a move done, a grant added at its new scope, or one added and the old one
   * taken, in the order they were written. A grant the subject held at its new scope before is no new grant.
   * SECURITY: a move stopped after its removal said only that the old grant was revoked, though the grant written at
   * the new scope was live.
   */
  const emitProgress = async (plan: IMovePlan<TRole, TScope>): Promise<void> => {
    const { actor, fromScope, roleId, subjectId, toScope } = plan
    if (plan.state === 'moved') {
      await emitter()?.(movedEvent(subjectId, roleId, fromScope, toScope, actor))
      return
    }
    if ((plan.state === 'added' || plan.state === 'removed') && !plan.heldAtTarget) {
      await emitter()?.(grantEvent('role.assigned', subjectId, roleId, toScope, actor))
    }
    if (plan.state === 'removed') await emitter()?.(grantEvent('role.revoked', subjectId, roleId, fromScope, actor))
  }
  /**
   * Reads, and nothing more, whether a grant removed from its old scope is held at its new one, for a move stopped by
   * a failure: held, the move is done; missing, it is held at neither scope, and the error says so.
   * SECURITY: nothing is written after a failure. Writing a missing grant again could land it before the ban beside it,
   * and writing a ban again could shadow another at a parent scope under `scopeCombine: 'override'`; whether a role
   * only takes access away cannot be read soundly from the policies.
   */
  const settledAfterFailure = async (plan: IMovePlan<TRole, TScope>): Promise<void> => {
    try {
      if ((await heldGrant(plan.subjectId, plan.roleId, plan.toScope)) !== null) plan.state = 'moved'
      else plan.heldAtNeither = true
    } catch {
      /* unread: the move stays unsettled */
    }
  }
  /**
   * Writes moves the engine makes as two writes in two stages, rows as given: every grant added at its new scope, then
   * every grant removed from its old one. Then each grant removed is read again at its new scope and, while nothing has
   * failed, written again where missing; see {@link confirmNew}. After a failure nothing more is written: each grant is
   * only read, see {@link settledAfterFailure}, and the error lists every move not done as `unsettled`, one held at
   * neither scope with `heldAtNeither`. Events follow, for what was done, also when a write throws.
   * SECURITY: removed first, a ban held at neither scope for a moment, so a check at either allowed. Between the stages
   * the subject holds each role at both scopes, at each scope what it held before and after together; a batch reaches
   * here only with one role per subject, or inside a transaction. When an add fails, the adds before it are taken
   * back; see {@link undoAdd}. Writing again after a failure could put a grant back before the ban beside it.
   */
  const runMoves = async (plans: readonly IMovePlan<TRole, TScope>[]): Promise<void> => {
    const moving = plans.filter((p) => p.state === 'planned')
    const added: IMovePlan<TRole, TScope>[] = []
    try {
      for (const plan of moving) {
        try {
          await assignAt(plan.subjectId, plan.roleId, plan.toScope, plan.grant)
        } catch (err) {
          // Refused, this add wrote nothing; otherwise it may still land, and it is not taken back.
          const refused = refusedWrite(err)
          let undone = true
          for (const earlier of [...added].reverse()) if (!(await undoAdd(earlier))) undone = false
          moveFailed(refused && undone ? 'restored' : 'unsettled', err)
        }
        plan.state = 'added'
        added.push(plan)
      }
      let failure: { readonly error: unknown } | undefined
      for (const plan of moving) {
        try {
          await removeOld(plan)
        } catch (error) {
          failure = { error }
          break
        }
      }
      for (const plan of moving) {
        if (plan.state !== 'removed') continue
        if (failure !== undefined) {
          await settledAfterFailure(plan)
          continue
        }
        try {
          await confirmNew(plan)
        } catch (error) {
          failure = { error }
        }
      }
      if (failure !== undefined) {
        const { error } = failure
        const cause = hasIamErrorCode(error, 'IAM_ENGINE_SCOPE_MOVE_FAILED') ? (error.cause ?? error) : error
        moveFailed('unsettled', cause, {
          unsettled: moving
            .filter((p) => p.state !== 'moved')
            .map(({ fromScope, heldAtNeither, roleId, subjectId, toScope }) => ({
              fromScope,
              roleId,
              subjectId,
              ...(toScope !== undefined && { toScope }),
              ...(heldAtNeither && { heldAtNeither }),
            })),
        })
      }
    } finally {
      for (const plan of plans) await emitProgress(plan)
    }
  }
  /** The single-row scope move, hoisted so `moveRoleScopes` reuses it without `this`. */
  const moveOne = async (
    subjectId: string,
    roleId: TRole,
    fromScope?: TScope,
    toScope?: TScope,
    actor?: string,
  ): Promise<void> => {
    const update = adapter.updateAssignmentScope
    if (!update) {
      // Emulate the update for a grant that exists, with the actor on both halves.
      const plan = await prepareMove(subjectId, roleId, fromScope, toScope, actor)
      if (plan !== null) await runMoves([plan])
      return
    }
    // SECURITY: `false` means "no such grant"; falling through to the engine's own grant and revoke would create one.
    const moved = await writeThenInvalidate(
      () =>
        run(() => update.call(adapter, subjectId, roleId, fromScope, toScope, actor), 'admin.updateAssignmentScope'),
      dropEverySubject,
    )
    if (moved) await emitter()?.(movedEvent(subjectId, roleId, fromScope, toScope, actor))
  }
  /**
   * Shared shape of `assignRoles`/`revokeRoles`: validate every row first (so fixing a bad row and retrying
   * cannot double-apply the rows that already landed), prefer the adapter's set-based `*Many` form, fall back to
   * a per-row loop, then invalidate every requested row and emit per-row events. Only the adapter calls and the
   * event type differ between the two callers.
   */
  /**
   * Refuses, before the first write of a grant batch the engine writes row by row, what the adapter would refuse at a
   * later row: a role nothing defines, asked once per distinct id, on an adapter that says it keeps no window, a
   * `startsAt` or `expiresAt`, and any grant the adapter's `assertWritableGrant` refuses.
   * SECURITY: the rows before such a row landed, and the error said nothing of them. The same batch left bob an admin on
   * four adapters and not on drizzle, whose `assignRoleMany` checks every role first. A role deleted meanwhile is still
   * refused at its own row.
   */
  const assertLoopGrantsWritable = async (
    rows: readonly IActorRow<TRole, TScope>[],
  ): Promise<ReadonlyMap<string, unknown>> => {
    if (adapter.storesGrantWindows === false) {
      for (const r of rows) {
        const opts = (r as { opts?: IamAdapter.IAssignOptions }).opts
        const fields = WINDOW_FIELDS.filter((field) => opts?.[field] !== undefined)
        if (fields.length > 0) throwIamError('IAM_ASSIGN_OPTIONS_UNSUPPORTED', { adapter: 'engine', fields })
      }
    }
    const writableGrant = adapter.assertWritableGrant
    if (writableGrant) {
      for (const r of rows) {
        const opts = (r as { opts?: IamAdapter.IAssignOptions }).opts
        await ask(() => writableGrant.call(adapter, r.subjectId, r.roleId, r.scope, opts), 'admin.assertWritableGrant')
      }
    }
    return storedRolesOf(rows)
  }
  /** Each distinct role of `rows`, read once, refused with `IAM_ROLE_NOT_FOUND` where none is stored. */
  const storedRolesOf = async (rows: readonly { roleId: string }[]): Promise<ReadonlyMap<string, unknown>> => {
    const roles = new Map<string, unknown>()
    for (const r of rows) {
      if (roles.has(r.roleId)) continue
      const role = await run((o) => adapter.getRole(r.roleId, o), 'admin.getRole')
      if (role === null) throw iamUnknownRoleError('engine')
      roles.set(r.roleId, role)
    }
    return roles
  }
  const runRoleBatch = async <TRow extends IActorRow<TRole, TScope>>(
    rows: readonly TRow[],
    validateIntent: 'grant' | 'lookup',
    many: (() => Promise<readonly number[] | null>) | undefined,
    manyLabel: string,
    single: (row: TRow) => Promise<void>,
    singleLabel: string,
    eventType: 'role.assigned' | 'role.revoked',
  ): Promise<Batch.Result<TRow, Batch.Change>> => {
    assertBatchRows(rows)
    if (rows.length === 0) return batchResult([])
    for (const [i, r] of rows.entries()) {
      if (validateIntent === 'grant') {
        assertKnownFields(`rows[${i}]`, r, GRANT_ROW_FIELDS, 'grantRow')
        assertGrantOptions(`rows[${i}].opts`, r.opts)
      } else {
        assertKnownFields(`rows[${i}]`, r, REVOKE_ROW_FIELDS, 'revokeRow')
        assertRevokeOptions(`rows[${i}].opts`, r.opts)
      }
      assertTriple(r.subjectId, r.roleId, r.scope, validateIntent)
      assertOptionalNonEmptyStringParam('actor', r.opts?.actor)
      if (validateIntent === 'grant') assertGrantAttributes(r.opts)
    }
    // SECURITY: written one row after another outside a transaction, a check between two rows sees the batch half
    // done. For a subject given more than one role, a grant written before the ban beside it, or a ban revoked before
    // the grant beside it, allowed what neither end allows, and no order closes every such gap. Refused before any
    // write; one statement or one transaction makes the batch whole to a check.
    const shared = many || engine.transactional === true ? undefined : iamSubjectWithManyRoles(rows)
    if (shared !== undefined) {
      throwIamError('IAM_ENGINE_BATCH_NOT_ATOMIC', { constraint: IAM_NOT_ATOMIC_CONSTRAINT, subjectId: shared })
    }
    if (!many && validateIntent === 'grant') await assertLoopGrantsWritable(rows)
    // `null` means written, but which rows changed is unknown, as on the loop path (the single write returns void).
    let changed: readonly number[] | null = null
    const landed: TRow[] = []
    try {
      if (many) changed = await run(many, manyLabel)
      else
        for (const r of rows) {
          await run(() => single(r), singleLabel)
          landed.push(r)
        }
    } catch (err) {
      await settlePartialBatch(landed, eventType)
      throw err
    }
    dropEverySubject()
    const result = appliedRows(rows, changed)
    await emitRowEvents(emitter(), result, eventType)
    return result
  }

  return {
    async listPolicies() {
      return run((o) => adapter.listPolicies(o), 'admin.listPolicies')
    },
    async getPolicy(id: string) {
      assertNonEmptyStringParam('id', id)
      return run((o) => adapter.getPolicy(id, o), 'admin.getPolicy')
    },
    async savePolicy(policy: AccessControl.IPolicy<TAction, TResource, TRole>, opts?: IamEngineTypes.IActorOptions) {
      assertOptionalNonEmptyStringParam('actor', opts?.actor)
      const { validatePolicy } = await _getValidate()
      const row = savableCopy('policy', policy, validatePolicy)
      assertStorableRow('policy', row)
      const [policies, roles] = await storedRowsToCount()
      await assertStoreFits('policy', rowsAfterWrite(policies, [row]), roles)
      await writeThenInvalidate(
        () =>
          runWrite(
            (signal) => adapter.savePolicy(row, withSignal(opts, signal, ACTOR_OPTION_FIELDS)),
            'admin.savePolicy',
            opts?.signal,
          ),
        () => engine.cache.invalidatePolicies(),
      )
      await emitter()?.({ type: 'policy.saved', at: Date.now(), policyId: row.id, ...actorOf(opts) })
    },
    async deletePolicy(id: string, opts?: IamEngineTypes.IActorOptions) {
      assertNonEmptyStringParam('id', id)
      assertOptionalNonEmptyStringParam('actor', opts?.actor)
      await writeThenInvalidate(
        () =>
          runWrite(
            (signal) => (signal === undefined ? adapter.deletePolicy(id) : adapter.deletePolicy(id, { signal })),
            'admin.deletePolicy',
            opts?.signal,
          ),
        () => engine.cache.invalidatePolicies(),
      )
      await emitter()?.({ type: 'policy.deleted', at: Date.now(), policyId: id, ...actorOf(opts) })
    },
    async listRoles() {
      return run((o) => adapter.listRoles(o), 'admin.listRoles')
    },
    async getRole(id: string) {
      assertNonEmptyStringParam('id', id)
      return run((o) => adapter.getRole(id, o), 'admin.getRole')
    },
    async saveRole(role: AccessControl.IRole<TAction, TResource, TRole, TScope>, opts?: IamEngineTypes.IActorOptions) {
      assertOptionalNonEmptyStringParam('actor', opts?.actor)
      const { validateRole } = await _getValidate()
      const row = savableCopy('role', role, validateRole)
      assertStorableRow('role', row)
      const [policies, roles] = await storedRowsToCount()
      await assertStoreFits('role', policies, rowsAfterWrite(roles, [row]))
      // SECURITY: every subject, not only those holding `row.id`: a store whose id column ignores case rewrote the role
      // stored as `staff` for `STAFF`.
      await writeThenInvalidate(
        () =>
          runWrite(
            (signal) => adapter.saveRole(row, withSignal(opts, signal, ACTOR_OPTION_FIELDS)),
            'admin.saveRole',
            opts?.signal,
          ),
        () => engine.cache.invalidateRoles(),
      )
      await emitter()?.({ type: 'role.saved', at: Date.now(), roleId: row.id, ...actorOf(opts) })
    },
    async deleteRole(id: string, opts?: IamEngineTypes.IActorOptions) {
      assertNonEmptyStringParam('id', id)
      assertOptionalNonEmptyStringParam('actor', opts?.actor)
      // `TRole` is erased at runtime, so there is nothing to narrow; `iamAsRoleLiteral` keeps it greppable.
      const roleId = iamAsRoleLiteral<TRole>(id)
      await writeThenInvalidate(
        () =>
          runWrite(
            (signal) => (signal === undefined ? adapter.deleteRole(id) : adapter.deleteRole(id, { signal })),
            'admin.deleteRole',
            opts?.signal,
          ),
        () => engine.cache.invalidateRoles(),
      )
      await emitter()?.({ type: 'role.deleted', at: Date.now(), roleId, ...actorOf(opts) })
    },
    async assignRole(subjectId: string, roleId: TRole, scope?: TScope, opts?: IamAdapter.IAssignOptions) {
      assertTriple(subjectId, roleId, scope)
      assertGrantOptions('opts', opts)
      assertOptionalNonEmptyStringParam('actor', opts?.actor)
      assertGrantAttributes(opts)
      await writeThenInvalidate(
        () =>
          runWrite(
            (signal) => adapter.assignRole(subjectId, roleId, scope, withSignal(opts, signal, GRANT_OPTION_FIELDS)),
            'admin.assignRole',
            opts?.signal,
          ),
        dropEverySubject,
      )
      await emitter()?.({
        type: 'role.assigned',
        at: Date.now(),
        subjectId,
        roleId,
        ...(scope !== undefined && { scope }),
        ...actorOf(opts),
      })
    },
    async revokeRole(subjectId: string, roleId: TRole, scope?: TScope, opts?: IamAdapter.IRevokeOptions) {
      // `'lookup'`: a revoke addresses an existing row, so legacy `'*'` rows stay deletable.
      assertTriple(subjectId, roleId, scope, 'lookup')
      assertRevokeOptions('opts', opts)
      assertOptionalNonEmptyStringParam('actor', opts?.actor)
      // SECURITY: a revoke that removed nothing sent `role.revoked` as if it had, so an audit log recorded a revocation
      // while the subject kept the access. Through `revokeRoleMany`, where the adapter has it, the event says whether a
      // grant went; `revokeRole` resolves with nothing, so there the event leaves `changed` out.
      const many = adapter.revokeRoleMany
      const row = { roleId, subjectId, ...(scope !== undefined && { scope }), ...(opts !== undefined && { opts }) }
      const removed = await writeThenInvalidate(
        () =>
          runWrite(
            async (signal): Promise<readonly number[] | null | undefined> => {
              if (many) return await many.call(adapter, [row])
              await adapter.revokeRole(subjectId, roleId, scope, withSignal(opts, signal, REVOKE_OPTION_FIELDS))
              return undefined
            },
            'admin.revokeRole',
            opts?.signal,
          ),
        dropEverySubject,
      )
      await emitter()?.({
        type: 'role.revoked',
        at: Date.now(),
        subjectId,
        roleId,
        ...(scope !== undefined && { scope }),
        ...(Array.isArray(removed) && { changed: removed.includes(0) }),
        ...actorOf(opts),
      })
    },
    async updateAssignmentScope(
      subjectId: string,
      roleId: TRole,
      fromScope?: TScope,
      toScope?: TScope,
      actor?: string,
    ) {
      assertNonEmptyStringParam('subjectId', subjectId)
      assertNonEmptyStringParam('roleId', roleId)
      assertOptionalNonEmptyStringParam('fromScope', fromScope)
      assertOptionalNonEmptyStringParam('toScope', toScope)
      assertOptionalNonEmptyStringParam('actor', actor)
      // `'*'` may be moved off, never to.
      assertAssignableScope(fromScope, 'lookup')
      assertAssignableScope(toScope, 'grant')
      assertWellFormedMove(subjectId, roleId, toScope)
      await moveOne(subjectId, roleId, fromScope, toScope, actor)
    },
    async assignRoles(rows: readonly IamEngineTypes.IAssignRow<TRole, TScope>[]) {
      // Bound: a class-instance adapter needs its `this`.
      const assignRoleMany = adapter.assignRoleMany?.bind(adapter)
      return runRoleBatch(
        rows,
        'grant',
        assignRoleMany && (() => assignRoleMany(rows)),
        'admin.assignRoleMany',
        (r) =>
          runWrite(
            (signal) =>
              adapter.assignRole(r.subjectId, r.roleId, r.scope, withSignal(r.opts, signal, GRANT_OPTION_FIELDS)),
            'admin.assignRole',
            r.opts?.signal,
          ),
        'admin.assignRole',
        'role.assigned',
      )
    },
    async revokeRoles(rows: readonly IamEngineTypes.IRevokeRow<TRole, TScope>[]) {
      const revokeRoleMany = adapter.revokeRoleMany?.bind(adapter)
      return runRoleBatch(
        rows,
        'lookup',
        revokeRoleMany && (() => revokeRoleMany(rows)),
        'admin.revokeRoleMany',
        (r) =>
          runWrite(
            (signal) =>
              adapter.revokeRole(r.subjectId, r.roleId, r.scope, withSignal(r.opts, signal, REVOKE_OPTION_FIELDS)),
            'admin.revokeRole',
            r.opts?.signal,
          ),
        'admin.revokeRole',
        'role.revoked',
      )
    },
    async moveRoleScopes(rows: readonly IamEngineTypes.IMoveRow<TRole, TScope>[]) {
      assertBatchRows(rows)
      if (rows.length === 0) return batchResult([])
      for (const [i, r] of rows.entries()) {
        assertKnownFields(`rows[${i}]`, r, MOVE_ROW_FIELDS, 'moveRow')
        assertNonEmptyStringParam('subjectId', r.subjectId)
        assertNonEmptyStringParam('roleId', r.roleId)
        assertOptionalNonEmptyStringParam('fromScope', r.fromScope)
        assertOptionalNonEmptyStringParam('toScope', r.toScope)
        assertOptionalNonEmptyStringParam('actor', r.actor)
        assertAssignableScope(r.fromScope, 'lookup')
        assertAssignableScope(r.toScope, 'grant')
        assertWellFormedMove(r.subjectId, r.roleId, r.toScope)
      }
      // SECURITY: moved one row after another outside a transaction, a check between two moves of one subject sees the
      // batch half done: with a ban and a grant, one scope holds the grant without the ban, in either order. There is
      // no one-statement form of a move batch, so a batch that moves more than one role of a subject is refused there.
      const shared = engine.transactional === true ? undefined : iamSubjectWithManyRoles(rows)
      if (shared !== undefined) {
        moveFailed('not-atomic', undefined, { constraint: IAM_NOT_ATOMIC_CONSTRAINT, subjectId: shared })
      }
      // SECURITY: a role no store defines stops the batch before any row moves. An adapter that checks it at each
      // move, as Redis does, threw at that row with the rows before it moved.
      await storedRolesOf(rows)
      const grants = new Set(rows.map((r) => `${r.subjectId}\u0000${r.roleId}`))
      // An adapter's own move, or a grant moved twice in one batch, goes one row after another, as given.
      if (adapter.updateAssignmentScope || grants.size < rows.length) {
        return loopFallback(rows, (r) => moveOne(r.subjectId, r.roleId, r.fromScope, r.toScope, r.actor))
      }
      // Planned whole before the first write, so a refusal leaves every row where it was.
      const plans: IMovePlan<TRole, TScope>[] = []
      for (const r of rows) {
        const plan = await prepareMove(r.subjectId, r.roleId, r.fromScope, r.toScope, r.actor)
        if (plan !== null) plans.push(plan)
      }
      await runMoves(plans)
      return batchResult(rows.map((row) => ({ ok: true as const, row, value: undefined })))
    },
    invalidateSubjects(subjectIds: readonly string[]) {
      // SECURITY: every id is checked before any is cleared. A bare string was walked as its characters, so `'alice'`
      // cleared the subjects a, l, i, c and e, and alice's cached grants stayed.
      if (!Array.isArray(subjectIds)) {
        throwIamError('IAM_ENGINE_PARAM_INVALID', { name: 'subjectIds', reason: 'empty', got: kindOf(subjectIds) })
      }
      for (const [i, id] of subjectIds.entries()) assertNonEmptyStringParam(`subjectIds[${i}]`, id)
      for (const id of new Set(subjectIds)) engine.cache.invalidateSubject(id)
    },
    async setAttributes(subjectId: string, attrs: IamPrimitives.Attributes, opts?: IamEngineTypes.IActorOptions) {
      assertNonEmptyStringParam('subjectId', subjectId)
      assertWellFormedId('subjectId', subjectId)
      assertAttributesParam(attrs)
      assertOptionalNonEmptyStringParam('actor', opts?.actor)
      // SECURITY: the cap counted one call's keys, and the write merges, so calls of new keys grew one subject's bag
      // without bound, and every check of the subject walks it. The keys the bag holds after the merge are counted,
      // a key cleared with `null` among them, as some stores keep it, and only a call that adds keys past the cap is
      // refused: a bag already past it still takes writes to its keys and clears, as a `suspended: true`. A bag the
      // store reads as corrupt counts as empty, so a write can repair it; the call's own keys are capped above. Two
      // writers at once, or a read from a replica that lags, can still pass it together.
      const stored = await run((o) => adapter.getSubjectAttributes(subjectId, o), 'admin.getSubjectAttributes').catch(
        (err: unknown) => {
          if (hasIamErrorCode(err, 'IAM_ATTRIBUTES_CORRUPT')) return {}
          throw err
        },
      )
      const held = Object.keys(stored ?? {}).length
      const count = new Set([...Object.keys(stored ?? {}), ...Object.keys(attrs)]).size
      if (count > MAX_ATTRIBUTE_KEYS && count > held) {
        throwIamError('IAM_ENGINE_ATTRIBUTES_PARAM_INVALID', { reason: 'too-many-keys', count })
      }
      await writeThenInvalidate(
        () =>
          runWrite(
            (signal) => adapter.setSubjectAttributes(subjectId, attrs, withSignal(opts, signal, ACTOR_OPTION_FIELDS)),
            'admin.setSubjectAttributes',
            opts?.signal,
          ),
        dropEverySubject,
      )
      // SECURITY: key names only, so the event cannot carry personal data into a durable log.
      await emitter()?.({
        type: 'attributes.set',
        at: Date.now(),
        subjectId,
        keys: Object.keys(attrs),
        ...actorOf(opts),
      })
    },
    async getAttributes(subjectId: string) {
      assertNonEmptyStringParam('subjectId', subjectId)
      // SECURITY: the store would answer with the attributes it keeps for another subject, as the engine's own read would.
      assertWellFormedId('subjectId', subjectId)
      return run((o) => adapter.getSubjectAttributes(subjectId, o), 'admin.getSubjectAttributes')
    },
    async export(): Promise<IamEngineTypes.ISnapshot<TAction, TResource, TRole, TScope>> {
      const [policies, roles] = await Promise.all([
        run((o) => adapter.listPolicies(o), 'admin.listPolicies'),
        run((o) => adapter.listRoles(o), 'admin.listRoles'),
      ])
      return {
        schemaVersion: 1 as const,
        exportedAt: new Date().toISOString(),
        policies,
        roles,
      }
    },
    async import(
      snapshot: IamEngineTypes.ISnapshot<TAction, TResource, TRole, TScope>,
      options: IamEngineTypes.IImportOptions = {},
      opts?: IamEngineTypes.IActorOptions,
    ): Promise<IamEngineTypes.IImportResult> {
      assertOptionalNonEmptyStringParam('actor', opts?.actor)
      assertImportOptions(options)
      if (snapshot?.schemaVersion !== 1) {
        const incoming =
          snapshot !== null && typeof snapshot === 'object' ? Reflect.get(snapshot, 'schemaVersion') : snapshot
        throwIamError('IAM_ENGINE_SNAPSHOT_VERSION_UNSUPPORTED', { got: formatErrInterp(incoming) })
      }
      for (const field of ['policies', 'roles'] as const) {
        if (!Array.isArray(snapshot[field])) {
          throwIamError('IAM_ENGINE_SNAPSHOT_FIELD_INVALID', { field })
        }
      }
      // SECURITY: validate all before writing; in `replace` mode a late bad row would leave deny policies deleted. The
      // copies are what is checked and what is written, as in `savePolicy` and `saveRole`.
      // A refusal names the row by its place, as `policies[37]`, since a snapshot can hold hundreds.
      const { validatePolicy, validateRole } = await _getValidate()
      const incomingPolicies = snapshot.policies.map((p, i) =>
        checkedAt(`policies[${i}]`, () => savableCopy('policy', p, validatePolicy)),
      )
      const incomingRoles = snapshot.roles.map((r, i) =>
        checkedAt(`roles[${i}]`, () => savableCopy('role', r, validateRole)),
      )
      // SECURITY: and every value a store would refuse, which would stop the import at that row.
      for (const [i, p] of incomingPolicies.entries()) checkedAt(`policies[${i}]`, () => assertStorableRow('policy', p))
      for (const [i, r] of incomingRoles.entries()) checkedAt(`roles[${i}]`, () => assertStorableRow('role', r))
      // SECURITY: and every id and row the adapter cannot write, such as `team/a` in a URL or a name longer than its
      // MySQL column. In replace mode the import had deleted a deny by the time it reached such a row.
      await assertWritableRows(adapter, ask, incomingPolicies, incomingRoles, 'snapshot', opts)
      // SECURITY: and ids the store keeps as one, which a save refuses as another spelling of a stored id.
      await assertIdsApart(adapter, ask, incomingPolicies, incomingRoles)
      // SECURITY: 6.0.0 wrote the rows in the snapshot's order, so of two rows with one id the last one stayed. The
      // writes below are reordered, so each id is written once, as its last row; a deny after an allow is not lost.
      const policies = lastOfEachId(incomingPolicies)
      const roles = lastOfEachId(incomingRoles)

      const mode = options.mode ?? 'merge'
      // `replace` deletes the stored rows it does not bring, so it must read every one, and one it cannot read stops it.
      // `merge` must read the policies too, to order its writes; 6.0.0 merged on over a policy it could not read.
      const [existingPolicies, rolesRead] = mode === 'replace' ? await storedRowsToReplace() : await storedRowsToMerge()
      const existingRoles = rolesRead ?? []
      // Before any write, so a refused import leaves the store as it was. In merge mode the stored rows stay.
      await assertStoreFits(
        'policy',
        rowsAfterWrite(mode === 'replace' ? [] : existingPolicies, policies),
        rowsAfterWrite(mode === 'replace' ? [] : existingRoles, roles),
      )
      const incomingPolicyIds = new Set(policies.map((p) => p.id))
      const incomingRoleIds = new Set(roles.map((r) => r.id))
      const stalePolicies = mode === 'replace' ? existingPolicies.filter((p) => !incomingPolicyIds.has(p.id)) : []
      const staleRoles = mode === 'replace' ? existingRoles.filter((r) => !incomingRoleIds.has(r.id)) : []
      await assertWritableRows(adapter, ask, stalePolicies, staleRoles, 'stored')
      let policiesDeleted = 0
      let rolesDeleted = 0
      // Emitted only after every write lands, so a failed import records no partial history.
      const imported: IamEngineTypes.IMutationEvent<TRole, TScope>[] = []
      // SECURITY: a store can fail partway, on a lost connection or a timeout, and what landed before stays. So the
      // writes go in the order of `IMPORT_STEP`: what can only take access away first, what can only add it last.
      // Planned before the first write, so a plan that throws leaves the store as it was.
      const storedPolicies = new Map(existingPolicies.map((p) => [p.id, p]))
      const storedRoles = new Map(existingRoles.map((r) => [r.id, r]))
      // Under `first-applicable`, or when asked, the policies go in the snapshot's order; see `assertOrderKept`.
      const firstApplicable = engine.orderedPolicies === true
      const keepOrder = options.keepOrder === true
      // SECURITY: keepOrder in merge mode too. Found only in replace mode, a stored policy out of place was neither moved
      // nor refused, and a first-applicable reader decided in an order the snapshot did not give.
      const moved =
        keepOrder || (firstApplicable && mode === 'replace')
          ? outOfPlace(existingPolicies, policies)
          : new Set<string>()
      const safeStep = (p: AccessControl.IPolicy): number => {
        const stored = storedPolicies.get(p.id)
        if (stored === undefined) return policyWriteStep('none', votesOf(p), 'save')
        if (votesAlike(stored, p)) return IMPORT_STEP.narrows
        return policyWriteStep(votesOf(stored), votesOf(p), 'save', keepsWhatItDenied(stored, p))
      }
      const ordered = firstApplicable || (keepOrder && engine.transactional === true)
      if (engine.transactional !== true) {
        assertOrderKept(incomingPolicies, policies, moved, keepOrder && !firstApplicable, (p) =>
          storedPolicies.has(p.id) ? undefined : safeStep(p),
        )
      }
      const steps: { readonly step: number; readonly write: () => Promise<void> }[] = []
      for (const p of stalePolicies) {
        steps.push({
          step: policyWriteStep(votesOf(p), 'none', 'delete'),
          write: async () => {
            await run(() => adapter.deletePolicy(p.id), 'admin.deletePolicy')
            policiesDeleted++
            if (emitter()) imported.push({ type: 'policy.deleted', at: Date.now(), policyId: p.id, ...actorOf(opts) })
          },
        })
      }
      for (const p of policies) {
        steps.push({
          step: ordered ? IMPORT_STEP.both : safeStep(p),
          write: async () => {
            // SECURITY: only in a transaction, since until the save lands the policy is missing; see `assertOrderKept`.
            if (moved.has(p.id)) await movePolicy(p, storedPolicies.get(p.id), opts)
            else await run(() => adapter.savePolicy(p, opts), 'admin.savePolicy')
            if (emitter()) imported.push({ type: 'policy.saved', at: Date.now(), policyId: p.id, ...actorOf(opts) })
          },
        })
      }
      for (const r of roles) {
        const stored = storedRoles.get(r.id)
        steps.push({
          step: stored !== undefined && grantsAlike(stored, r) ? IMPORT_STEP.narrows : IMPORT_STEP.roleSave,
          write: async () => {
            await run(() => adapter.saveRole(r, opts), 'admin.saveRole')
            if (emitter()) imported.push({ type: 'role.saved', at: Date.now(), roleId: r.id, ...actorOf(opts) })
          },
        })
      }
      for (const r of staleRoles) {
        steps.push({
          step: IMPORT_STEP.roleDelete,
          write: async () => {
            await run(() => adapter.deleteRole(r.id), 'admin.deleteRole')
            rolesDeleted++
            if (emitter()) imported.push({ type: 'role.deleted', at: Date.now(), roleId: r.id, ...actorOf(opts) })
          },
        })
      }
      // Stable, so writes of one step keep the snapshot's order.
      steps.sort((a, b) => a.step - b.step)
      try {
        for (const { write } of steps) await write()
      } finally {
        // Bulk write touched every cache; invalidate once instead of per-row.
        // SECURITY: in the `finally`, because rows that landed before a failure (or before a timeout that still
        // landed) are in the store, and a cache kept over them serves the pre-import model. `replace` mode has
        // already run its deletes by then, so the caches can disagree in both directions.
        engine.cache.invalidatePolicies()
        engine.cache.invalidateRoles()
      }
      const sendImported = emitter()
      if (sendImported) for (const event of imported) await sendImported(event)
      return {
        policiesAdded: policies.length,
        policiesDeleted,
        rolesAdded: roles.length,
        rolesDeleted,
      }
    },
  }
}
