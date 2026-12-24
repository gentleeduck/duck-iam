// Cache-fronted loaders, kept out of the engine class so single-flight, timeouts and row caps test in isolation.

import type { IamLRUCache } from '../../shared/cache'
import { textListProblem } from '../../shared/text-list'
import { assertWellFormedId, illFormedGrantProblem } from '../../shared/well-formed'
import { hasIamErrorCode, throwIamError } from '../errors'
import { toErrorMessage } from '../errors/normalize'
import { assertReadableRows, bagProblem } from '../evaluate/evaluate.libs'
import { resolveEffectiveRoles, rolesToPolicy } from '../rbac'
import { namedScope } from '../rbac/rbac.libs'
import type { AccessControl, IamAdapter, IamPrimitives, IamRequest } from '../types'
import type { IEngineInFlightBag, ISingleFlightSlot } from './engine.invalidation'
import {
  deepFreezePolicy,
  detachedConditions,
  runSingleFlight,
  runSingleFlightKeyed,
  withHeldRoles,
  withRoles,
} from './engine.libs'
import type { IIamCachesForStats } from './engine.stats'

/** Everything a loader needs. The engine builds one bag per instance and shares it across every loader. */
export interface IIamLoaderDeps<
  TAction extends string,
  TResource extends string,
  TRole extends string,
  TScope extends string,
> extends IIamCachesForStats {
  adapter: IamAdapter.IAdapter<TAction, TResource, TRole, TScope>
  inFlight: IEngineInFlightBag
  maxPolicies: number
  maxRoles: number
  /**
   * Cap on concurrent new subject loads; `0` is unbounded. Cache hits and joins onto an in-flight load do not count.
   * NOTE: stops a cold-cache burst of new subjects from issuing one adapter call each with no back-pressure.
   */
  maxConcurrentSubjectLoads: number
  /** `IConfig.scopeMode`; decides how `rolesToPolicy` gates a role-declared scope. */
  scopeMode: 'flat' | 'hierarchical'
  /**
   * Reports a role a subject holds that no stored role defines. The id stays an effective role, but its
   * `inherits` edges are gone, so a deny targeting a role it conferred stops applying with nothing to show it.
   */
  reportUndefinedAssignedRole: (subjectId: string, roleId: string) => void

  /** Throws when a stored row cannot be read, and reports it, as building the compiled table does. */
  refuseBrokenRows: (policies: readonly AccessControl.IPolicy[], roles: readonly AccessControl.IRole[]) => void

  /**
   * Throws for rows the compiled table refuses, one that cannot be read or more than it holds, and reports it, as
   * building the table does.
   */
  refuseUnusableRows: (
    policies: readonly AccessControl.IPolicy[],
    roles: readonly AccessControl.IRole[],
  ) => Promise<void>

  /**
   * Reports a policy whose targets make it unreachable - a `targets.roles` naming no stored role, or an
   * action/resource target no rule can match. Called from here and from the compiled-table build, since either
   * path can be the only one that runs.
   */
  reportPolicyTargetProblems: (
    policies: readonly AccessControl.IPolicy[],
    roles: readonly AccessControl.IRole[],
  ) => void
  withTimeout: <T>(fn: (opts: { signal: AbortSignal }) => Promise<T>, label: string) => Promise<T>
}

/** When each cached value lapses. See {@link expiryOf}. */
const expiries = new WeakMap<object, number>()

/**
 * Epoch ms at which the first of `sources` lapses; `0` when one was never cached. What is built from them lapses then.
 * SECURITY: asked of the value, not of the cache. While one list is read another can lapse or be replaced, and the
 * cache then knows no expiry or a later one, so what was built from the old list would last a second full `cacheTTL`.
 */
export function expiryOf(...sources: readonly object[]): number {
  return Math.min(...sources.map((source) => expiries.get(source) ?? 0))
}

/**
 * Cache-or-load-once for a single key: a cache hit returns immediately, an in-flight load is joined, and
 * everything else runs exactly once through {@link runSingleFlight}. Shared by {@link loadAllCapped} and
 * {@link loadAllPolicies}, which differ only in which cache/key/slot they read and what `build` does. What is built
 * from other cached values names their {@link expiryOf} as `notAfter`.
 */
async function cacheOrBuild<T extends object>(opts: {
  cache: IamLRUCache<T>
  key: string
  slot: ISingleFlightSlot<T>
  /** `keep: false` hands the value to the callers waiting for it and caches nothing. */
  build: () => Promise<{ value: T; notAfter?: number; keep?: boolean }>
}): Promise<T> {
  const cached = opts.cache.get(opts.key)
  if (cached) return cached
  if (opts.slot.value) return opts.slot.value
  let notAfter: number | undefined
  let keep = true
  return runSingleFlight(
    () => opts.slot.value,
    (p) => {
      opts.slot.value = p
    },
    async () => {
      const built = await opts.build()
      notAfter = built.notAfter
      keep = built.keep !== false
      return built.value
    },
    (value) => {
      if (!keep) return
      opts.cache.set(opts.key, value, notAfter)
      expiries.set(value, opts.cache.expiresAt(opts.key) ?? 0)
    },
  )
}

/**
 * Cache-or-load-once for a whole-adapter list: single-flighted under the fixed key `'all'`, capped, and cached
 * only on success. Shared by {@link loadPolicies} and {@link loadRoles}, which differ only in which cache/slot/
 * adapter call/cap they use.
 * NOTE: throws above `cap` instead of caching, so e.g. a lost tenant filter is not pinned in memory for a TTL.
 * The list is a copy: an adapter may return one array every time and edit it in place, and {@link rolesById} and
 * {@link expiryOf} know a list by its identity.
 */
async function loadAllCapped<T>(opts: {
  cache: IamLRUCache<T[]>
  slot: ISingleFlightSlot<T[]>
  fetch: () => Promise<T[]>
  cap: number
  capField: string
  noun: 'policies' | 'roles'
  /** Throws for rows the checks refuse, and reports nothing. */
  refuse: (items: T[]) => void
  /** Throws for rows the checks refuse, and reports them, as the table build does. */
  refuseAndReport: (items: T[]) => void
  /** Hands on a list the checks refuse, for `preload()` to name every row it cannot read. */
  raw: boolean
}): Promise<T[]> {
  const items = await cacheOrBuild({
    cache: opts.cache,
    key: 'all',
    slot: opts.slot,
    build: async () => {
      const answer: unknown = await opts.fetch()
      // SECURITY: text spread into its characters, and `''` read as an empty store.
      if (!Array.isArray(answer)) {
        const method = opts.noun === 'policies' ? 'listPolicies' : 'listRoles'
        throwIamError('IAM_VALIDATION_FAILED', {
          issues: [`\`${method}()\` answered ${answer === null ? 'null' : typeof answer}, not a list`],
          kind: opts.noun === 'policies' ? 'policy' : 'role',
        })
      }
      const items = [...(answer as T[])]
      if (items.length > opts.cap) {
        throwIamError('IAM_ENGINE_ROW_CAP_EXCEEDED', {
          noun: opts.noun,
          count: items.length,
          cap: opts.cap,
          capField: opts.capField,
        })
      }
      // Rows the checks refuse are not cached. Cached, every check denied for a full `cacheTTL` after the store answered
      // right again, as the table build refused them each time.
      if (rowsReadable(opts.refuse, items)) return { value: items }
      refusedLists.set(items, false)
      return { keep: false, value: items }
    },
  })
  // SECURITY: refused for every caller that joined the load, not only the one that built the table. Not cached, the
  // next read may answer another list, so a subject closed over this one and evaluated against that one missed the deny
  // on a role an `inherits` edge of the refused list no longer led to.
  const reported = opts.raw ? undefined : refusedLists.get(items)
  if (reported !== undefined) {
    // Reported once for the load, as the table build reports it, however many callers joined it.
    refusedLists.set(items, true)
    ;(reported ? opts.refuse : opts.refuseAndReport)(items)
  }
  return items
}

/**
 * The lists {@link loadAllCapped} loaded and the checks refuse, with whether one caller has reported it yet. Never
 * cached, and handed only to `preload()`.
 */
const refusedLists = new WeakMap<object, boolean>()

/**
 * Every explicit policy.
 * @param raw - Hands on a list the checks refuse, rather than throw, so `preload()` can name every row it cannot read.
 */
export async function loadPolicies<
  TAction extends string,
  TResource extends string,
  TRole extends string,
  TScope extends string,
>(deps: IIamLoaderDeps<TAction, TResource, TRole, TScope>, raw = false): Promise<AccessControl.IPolicy[]> {
  return loadAllCapped({
    cache: deps.policyCache,
    slot: deps.inFlight.policies,
    fetch: () => deps.withTimeout((opts) => deps.adapter.listPolicies(opts), 'listPolicies'),
    cap: deps.maxPolicies,
    capField: 'maxPolicies',
    noun: 'policies',
    refuse: (policies) => assertReadableRows(policies, []),
    refuseAndReport: (policies) => deps.refuseBrokenRows(policies, []),
    raw,
  })
}

/** The roles of each loaded list by id, so that loading a subject does not walk the whole catalog. */
const roleMaps = new WeakMap<readonly AccessControl.IRole[], ReadonlyMap<string, AccessControl.IRole>>()

/**
 * `roles` by id. Of two with one id the map keeps the last, but nothing answers from it: the row checks refuse the pair
 * (`refuseSharedIds`) before a check, `explain()` or `getEffectiveRoles()` answers.
 * WARN: built once per list, so never edit a list it was given.
 */
function rolesById(roles: readonly AccessControl.IRole[]): ReadonlyMap<string, AccessControl.IRole> {
  const known = roleMaps.get(roles)
  if (known) return known
  // PERF: a loop, as an uncached `authorize()` builds this for every role list it reads, and the pairs a `Map` is made
  // from cost one array each.
  const byId = new Map<string, AccessControl.IRole>()
  for (let i = 0; i < roles.length; i++) {
    const role = roles[i]
    // Nobody holds a row that is `null`. The table refuses it by its place in the list.
    if (role) byId.set(role.id, role)
  }
  roleMaps.set(roles, byId)
  return byId
}

/**
 * Every role definition, loaded like {@link loadPolicies} and capped by `maxRoles`.
 * Loaded whole, not per subject, because expanding `inherits` needs the full graph.
 * @param raw - As for {@link loadPolicies}.
 */
export async function loadRoles<
  TAction extends string,
  TResource extends string,
  TRole extends string,
  TScope extends string,
>(deps: IIamLoaderDeps<TAction, TResource, TRole, TScope>, raw = false): Promise<AccessControl.IRole[]> {
  return loadAllCapped({
    cache: deps.roleCache,
    slot: deps.inFlight.roles,
    fetch: () => deps.withTimeout((opts) => deps.adapter.listRoles(opts), 'listRoles'),
    cap: deps.maxRoles,
    capField: 'maxRoles',
    noun: 'roles',
    refuse: (roles) => assertReadableRows([], roles),
    refuseAndReport: (roles) => deps.refuseBrokenRows([], roles),
    raw,
  })
}

/**
 * `held` closed over `inherits`; see {@link resolveEffectiveRoles}.
 * SECURITY: a held role whose parents cannot be read is reported as building the table reports it. Taken without them,
 * the subject would pass every deny that targets one, and a loaded subject would keep doing so for as long as it is
 * cached, also once the row is repaired.
 */
function closureOf(
  deps: Pick<IIamLoaderDeps<string, string, string, string>, 'refuseBrokenRows'>,
  allRoles: readonly AccessControl.IRole[],
  held: string[],
  reportUndefined?: (roleId: string) => void,
): string[] {
  try {
    return resolveEffectiveRoles(held, rolesById(allRoles), reportUndefined)
  } catch (err) {
    if (hasIamErrorCode(err, 'IAM_POLICY_COMPILE_FAILED')) deps.refuseBrokenRows([], allRoles)
    throw err
  }
}

/**
 * The closure of each role over `inherits`, per role list, for {@link closedSubject}.
 * PERF: `authorize()` closes the subject it is given on every call, where `can()` closes one per load. Only a role the
 * list defines and that inherits another gets an entry, so the list bounds them, and a role whose closure throws gets
 * none, so it throws every time. A list is known by its identity, as in {@link rolesById}.
 */
const closures = new WeakMap<readonly AccessControl.IRole[], Map<string, readonly string[]>>()

/** {@link closureOf} of one role, the role first, kept per role list; see {@link closures}. Never hand it out. */
function closureOfOne(
  deps: Pick<IIamLoaderDeps<string, string, string, string>, 'refuseBrokenRows'>,
  allRoles: readonly AccessControl.IRole[],
  byId: ReadonlyMap<string, AccessControl.IRole>,
  role: string,
): readonly string[] {
  let byRole = closures.get(allRoles)
  if (byRole === undefined) {
    byRole = new Map()
    closures.set(allRoles, byRole)
  }
  let closure = byRole.get(role)
  if (closure === undefined) {
    closure = Object.freeze(closureOf(deps, allRoles, [role]))
    // Checked here, not left to the callers, so no id a caller makes up gets an entry.
    if (inheritsAny(byId, role)) byRole.set(role, closure)
  }
  return closure
}

/**
 * `held` closed over `inherits`: the roles given in their places, then the ones they inherit, in the order
 * {@link resolveEffectiveRoles} walks them. `held` itself when they inherit nothing, else a new list, as a hook may
 * write to the one it is handed.
 * PERF: made from the closure of each role, kept in {@link closures}, where closing them together would walk the whole
 * graph on every call. A list is searched while it is short, as a session's is, and a set keeps a long one linear.
 */
function heldThenInherited(
  deps: Pick<IIamLoaderDeps<string, string, string, string>, 'refuseBrokenRows'>,
  allRoles: readonly AccessControl.IRole[],
  byId: ReadonlyMap<string, AccessControl.IRole>,
  held: readonly string[],
): readonly string[] {
  // One role comes first in its closure, so the closure is the list.
  if (held.length === 1) {
    const closure = closureOfOne(deps, allRoles, byId, held[0] as string)
    return closure.length === 1 ? held : [...closure]
  }
  let roles: string[] | undefined
  let seen = held.length > 32 ? new Set(held) : undefined
  try {
    for (let i = 0; i < held.length; i++) {
      const role = held[i] as string
      if (!inheritsAny(byId, role)) continue
      const closure = closureOfOne(deps, allRoles, byId, role)
      for (let j = 1; j < closure.length; j++) {
        const inherited = closure[j] as string
        if (seen === undefined ? (roles ?? held).includes(inherited) : seen.has(inherited)) continue
        roles ??= [...held]
        roles.push(inherited)
        if (seen !== undefined) seen.add(inherited)
        else if (roles.length > 32) seen = new Set(roles)
      }
    }
  } catch (err) {
    // SECURITY: the depth limit counts the shortest way to a role from any role held, as in `resolveSubject`, and one
    // role's own way can be longer. Closed together, the roles are refused only where `can()` refuses them.
    if (!hasIamErrorCode(err, 'IAM_INHERITANCE_TOO_DEEP')) throw err
    const given = new Set(held)
    const inherited = closureOf(deps, allRoles, [...held]).filter((role) => !given.has(role))
    return inherited.length === 0 ? held : [...held, ...inherited]
  }
  return roles ?? held
}

/** The scope a role held through `inherits` is held at: its own, as `rolesToPolicy` gates it, else the assignment's. */
function inheritedScope(
  byId: ReadonlyMap<string, AccessControl.IRole>,
  role: string,
  assigned: string | undefined,
): string | undefined {
  return namedScope(byId.get(role)?.scope) ?? assigned
}

/** Whether the role `id` names has an `inherits` to walk, or one that cannot be read. */
function inheritsAny(byId: ReadonlyMap<string, AccessControl.IRole>, id: unknown): boolean {
  const inherits: unknown = typeof id === 'string' ? byId.get(id)?.inherits : undefined
  return inherits != null && !(Array.isArray(inherits) && inherits.length === 0)
}

/**
 * Whether one of `held`, role ids or scoped assignments, inherits a role.
 * PERF: a loop, so a subject whose roles inherit nothing costs no allocation.
 */
function holdsAnHeir(
  byId: ReadonlyMap<string, AccessControl.IRole>,
  held: readonly string[] | readonly IamRequest.IScopedRole[],
): boolean {
  for (let i = 0; i < held.length; i++) {
    const item: unknown = held[i]
    if (inheritsAny(byId, typeof item === 'object' && item !== null ? Reflect.get(item, 'role') : item)) return true
  }
  return false
}

/**
 * A subject the caller built, as `authorize()` gets it, with its roles closed over `inherits` as {@link resolveSubject}
 * closes a loaded one, and its scoped roles too when `scoped`, as the request names a scope. The same subject when none
 * of the roles it holds inherits another.
 * SECURITY: a policy's `targets.roles` and a condition on `subject.roles` read the role ids the subject holds. Without
 * the inherited ones, a deny that targets one of them is skipped.
 * NOTE: roles that are not a list of text are passed on as they are. `beforeEvaluate` may repair them, and
 * `authorize()` closes what it returns, or refuses them. A role nothing defines is not reported, unlike in
 * {@link resolveSubject}: the ids come from the caller, and a report remembers each one.
 */
export function closedSubject(
  deps: Pick<IIamLoaderDeps<string, string, string, string>, 'refuseBrokenRows'>,
  subject: IamRequest.ISubject,
  allRoles: readonly AccessControl.IRole[],
  scoped: boolean,
): IamRequest.ISubject {
  const held = subject.roles
  const byId = rolesById(allRoles)
  // What was given stays where it was, and what it inherits comes after it, so a condition that reads a role or an
  // assignment by its place still finds it there.
  let roles = held
  if (textListProblem('subject.roles', held) === undefined && holdsAnHeir(byId, held)) {
    roles = heldThenInherited(deps, allRoles, byId, held)
  }
  const assigned = subject.scopedRoles
  // What cannot be read is passed on as it is: `enrichSubjectWithScopedRoles` refuses it.
  if (!scoped || !Array.isArray(assigned) || !holdsAnHeir(byId, assigned)) {
    return roles === held ? subject : withRoles(subject, roles)
  }
  // PERF: this runs on every authorize() of such a subject, so the roles inherited go straight onto one copy of the
  // list, and no loop takes an iterator. A list made at its size with `new Array(n)` has holes, and the merge of scoped
  // roles, meeting two kinds of list, would allocate more on every check.
  let scopedRoles: IamRequest.IScopedRole[] | undefined
  for (let i = 0; i < assigned.length; i++) {
    const sr: unknown = assigned[i]
    if (typeof sr !== 'object' || sr === null) continue
    // Read once, through the assignment, as a copy would lose the getters of a class.
    const { attributes, role: assignedRole, scope } = sr as IamRequest.IScopedRole
    if (typeof assignedRole !== 'string' || !inheritsAny(byId, assignedRole)) continue
    // The role first, then what it inherits, each once.
    const closure = closureOfOne(deps, allRoles, byId, assignedRole)
    for (let j = 1; j < closure.length; j++) {
      const role = closure[j] as string
      const at = inheritedScope(byId, role, scope)
      scopedRoles ??= [...assigned]
      scopedRoles.push(attributes === undefined ? { role, scope: at } : { attributes, role, scope: at })
    }
  }
  return withHeldRoles(subject, roles, scopedRoles ?? [...assigned])
}

/** Whether `refuse` takes `items`. PERF: once per load, not per check, and cheap next to a table build. */
function rowsReadable<T>(refuse: (items: T[]) => void, items: T[]): boolean {
  try {
    refuse(items)
    return true
  } catch {
    return false
  }
}

/**
 * What stops the attributes an adapter answered for a subject from being read, if anything.
 * SECURITY: read as "none", a deny that reads what is missing stopped applying, and the subject was cached so. Text, a
 * list, a `Map` or nothing holds no attribute a condition reads; an object of a class is read through its getters.
 * PERF: asked once per load, and the subject cache keeps the answer.
 */
function storedAttributesProblem(attributes: unknown): string | undefined {
  return attributes == null ? '`subject.attributes` is not an object' : bagProblem('subject.attributes', attributes)
}

/**
 * The scoped grants an adapter answered, each read once into a plain grant, or what stops them from being read.
 * SECURITY: read as "none", a ban that is a scoped grant stopped applying. A grant with no scope is held nowhere, so a
 * ban written as one was lost: a global grant belongs in `getSubjectRoles`. A grant an older store kept at `''` is
 * read, and held nowhere, as before. A grant of a class is read through its getters, once: a copy of its own fields
 * lost a scope its prototype gave, and a second read could answer another than the one checked.
 * PERF: asked once per load, and the subject cache keeps the answer.
 */
function storedScopedGrants(scopedRoles: unknown): IamRequest.IScopedRole[] | string {
  if (!Array.isArray(scopedRoles)) return '`subject.scopedRoles` is not an array'
  const grants: IamRequest.IScopedRole[] = []
  for (let i = 0; i < scopedRoles.length; i++) {
    const grant: unknown = scopedRoles[i]
    const at = `\`subject.scopedRoles[${i}]`
    if (typeof grant !== 'object' || grant === null) return `${at}\` is not an object`
    const { attributes, role, scope } = grant as { attributes?: unknown; role?: unknown; scope?: unknown }
    if (typeof role !== 'string') return `${at}.role\` is not a string`
    if (scope == null) return `${at}.scope\` is missing: a grant with no scope belongs in \`getSubjectRoles()\``
    if (typeof scope !== 'string') return `${at}.scope\` is not a string`
    // Its other fields as 6.0.0 kept them, and the three it was checked by as they were read.
    const plain: { role: string; scope: string; attributes?: IamPrimitives.Attributes } = { ...grant, role, scope }
    if (attributes !== undefined) plain.attributes = attributes as IamPrimitives.Attributes
    grants.push(plain)
  }
  return grants
}

/** The cached role list, or `undefined` when it has to be loaded. PERF: read without a promise. */
export function cachedRoles(
  deps: Pick<IIamLoaderDeps<string, string, string, string>, 'roleCache'>,
): AccessControl.IRole[] | undefined {
  return deps.roleCache.peek('all')
}

/**
 * One subject's effective roles, scoped roles and attributes, single-flighted per id.
 * Throws past `maxConcurrentSubjectLoads`, and caches only until the role list it was resolved against lapses or, when
 * the adapter reports one, the subject's next grant boundary - whichever comes first.
 */
export async function resolveSubject<
  TAction extends string,
  TResource extends string,
  TRole extends string,
  TScope extends string,
>(deps: IIamLoaderDeps<TAction, TResource, TRole, TScope>, subjectId: string): Promise<IamRequest.ISubject> {
  const cached = deps.subjectCache.get(subjectId)
  if (cached) return cached
  const inFlight = deps.inFlight.subjects.get(subjectId)
  if (inFlight) return inFlight
  // SECURITY: the store keeps the id as UTF-8, where `x\uD800`, `x\uDBFF` and `x\uFFFD` are one text, so each read
  // the grants and attributes of the others. Refused before the adapter is asked, so the check denies and says why.
  // PERF: only on a miss; such an id is never cached, so a cached check does not test it.
  assertWellFormedId('subjectId', subjectId)
  if (deps.maxConcurrentSubjectLoads > 0 && deps.inFlight.subjects.size >= deps.maxConcurrentSubjectLoads) {
    throwIamError('IAM_ENGINE_SUBJECT_LOAD_SHED', {
      subjectId,
      inFlight: deps.inFlight.subjects.size,
      cap: deps.maxConcurrentSubjectLoads,
    })
  }
  // Set by the load and read by the cache write below, not returned, so waiters still get a plain `Promise<ISubject>`.
  let notAfter = 0
  return runSingleFlightKeyed(
    deps.inFlight.subjects,
    subjectId,
    async () => {
      // PERF: the boundary joins the same `Promise.all` as the reads it describes, adding no round trip.
      const boundaryFn = deps.adapter.getSubjectGrantBoundary
      const [assignedRoles, attributes, allRoles, grantBoundary] = await Promise.all([
        deps.withTimeout((opts) => deps.adapter.getSubjectRoles(subjectId, opts), 'getSubjectRoles'),
        deps.withTimeout((opts) => deps.adapter.getSubjectAttributes(subjectId, opts), 'getSubjectAttributes'),
        loadRoles(deps),
        boundaryFn
          ? deps
              .withTimeout((opts) => boundaryFn.call(deps.adapter, subjectId, opts), 'getSubjectGrantBoundary')
              .catch((err: unknown) => {
                // Advisory: the failure decides nothing, but the answer must not outlive a bound nobody can name.
                console.warn(
                  `[@gentleduck/iam:engine] getSubjectGrantBoundary failed for "${subjectId}"; ` +
                    `not caching this subject: ${toErrorMessage(err)}`,
                )
                // SECURITY: not `null`, which is "no boundary" and buys a full TTL. One long past is never cached.
                return 0
              })
          : Promise.resolve(null),
      ])
      const byId = rolesById(allRoles)
      const report = (roleId: string) => deps.reportUndefinedAssignedRole(subjectId, roleId)
      const roles = closureOf(deps, allRoles, assignedRoles, report)
      const scopedRolesFn = deps.adapter.getSubjectScopedRoles
      const assignedScopedRoles = scopedRolesFn
        ? await deps.withTimeout((opts) => scopedRolesFn.call(deps.adapter, subjectId, opts), 'getSubjectScopedRoles')
        : undefined
      const grants = scopedRolesFn === undefined ? undefined : storedScopedGrants(assignedScopedRoles)
      // SECURITY: a grant 6.0.0 stored in text that is not well-formed refuses its holder on every path alike.
      const grantProblem =
        storedAttributesProblem(attributes) ??
        (typeof grants === 'string' ? grants : illFormedGrantProblem(assignedRoles, grants))
      if (grantProblem !== undefined || typeof grants === 'string')
        throwIamError('IAM_VALIDATION_FAILED', { kind: 'request', issues: [grantProblem ?? String(grants)] })
      // Scoped assignments close over `inherits` too; the directly assigned role keeps `sr.scope`.
      const scopedRoles = grants?.flatMap((sr) =>
        closureOf(deps, allRoles, [sr.role], report).map((role) =>
          role === sr.role ? { ...sr, role } : { ...sr, role, scope: inheritedScope(byId, role, sr.scope) },
        ),
      )
      const rolesLapse = expiryOf(allRoles)
      const nextChange = Math.min(grantBoundary ?? Number.POSITIVE_INFINITY, rolesLapse)
      // A boundary that is no moment, such as `NaN`, is ignored; the role list still lapses when it does.
      notAfter = Number.isFinite(nextChange) ? nextChange : rolesLapse
      const subject: IamRequest.ISubject = { id: subjectId, roles, scopedRoles, attributes }
      return subject
    },
    (subject) => deps.subjectCache.set(subjectId, subject, notAfter),
  )
}

/**
 * The synthetic policy role definitions compile to, so RBAC and ABAC share one evaluation path.
 * SECURITY: deep-frozen; every evaluation shares it, so an in-place mutation would rewrite the model. Each rule holds a
 * copy of its permission's conditions, so the freeze reaches no object of the adapter's: a custom adapter that answers
 * with the rows it keeps may still edit them.
 */
export function rbacPolicyOf(roles: AccessControl.IRole[], scopeMode: 'flat' | 'hierarchical'): AccessControl.IPolicy {
  const policy = rolesToPolicy(roles, scopeMode)
  // In place, as the rule keeps the role it came from under a mark no spread copies.
  for (const rule of policy.rules) Object.assign(rule, { conditions: detachedConditions(rule.conditions) })
  return deepFreezePolicy(policy)
}

/**
 * What the interpreter reads: the roles' policy, then the explicit ones.
 * PERF: the first is left out when it has no rules, so a deployment without roles skips an empty policy.
 */
export function mergePolicies(
  rbacPolicy: AccessControl.IPolicy,
  policies: readonly AccessControl.IPolicy[],
): AccessControl.IPolicy[] {
  return rbacPolicy.rules.length === 0 ? [...policies] : [rbacPolicy, ...policies]
}

/**
 * {@link rbacPolicyOf} the `roles`, memoized for as long as they are the cached list.
 * SECURITY: a role can change after they were read. What they give is then good for this load alone; kept, it would go
 * on granting what the role has lost.
 */
export function loadRbacPolicy<
  TAction extends string,
  TResource extends string,
  TRole extends string,
  TScope extends string,
>(deps: IIamLoaderDeps<TAction, TResource, TRole, TScope>, roles: AccessControl.IRole[]): AccessControl.IPolicy {
  if (deps.roleCache.peek('all') !== roles) return rbacPolicyOf(roles, deps.scopeMode)
  const cached = deps.rbacPolicyCache.get('rbac')
  if (cached) return cached
  const policy = rbacPolicyOf(roles, deps.scopeMode)
  deps.rbacPolicyCache.set('rbac', policy, expiryOf(roles))
  return policy
}

/** The role list each list {@link loadAllPolicies} merged was made from. */
const mergedFrom = new WeakMap<readonly AccessControl.IPolicy[], AccessControl.IRole[]>()

/** The role list {@link loadAllPolicies} made `merged` from, so a check can close a subject over that same list. */
export function rolesMergedInto(merged: readonly AccessControl.IPolicy[]): AccessControl.IRole[] | undefined {
  return mergedFrom.get(merged)
}

/**
 * {@link mergePolicies} for the cached roles and policies, memoized.
 * SECURITY: what reads this reads nothing else, so it refuses the rows that building the table refuses: one that cannot
 * be read, and more than the table holds.
 */
export async function loadAllPolicies<
  TAction extends string,
  TResource extends string,
  TRole extends string,
  TScope extends string,
>(deps: IIamLoaderDeps<TAction, TResource, TRole, TScope>): Promise<AccessControl.IPolicy[]> {
  return cacheOrBuild({
    cache: deps.mergedPolicyCache,
    key: 'merged',
    slot: deps.inFlight.merged,
    build: async () => {
      const [policies, roles] = await Promise.all([loadPolicies(deps), loadRoles(deps)])
      await deps.refuseUnusableRows(policies, roles)
      deps.reportPolicyTargetProblems(policies, roles)
      const value = mergePolicies(loadRbacPolicy(deps, roles), policies)
      mergedFrom.set(value, roles)
      return { notAfter: expiryOf(policies, roles), value }
    },
  })
}
