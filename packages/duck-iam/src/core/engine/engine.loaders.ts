// Cache-fronted loaders, kept out of the engine class so single-flight, timeouts and row caps test in isolation.

import { type IamLRUCache, iamSteadyNow } from '../../shared/cache'
import { textListProblem } from '../../shared/text-list'
import { assertWellFormedId, illFormedGrantProblem } from '../../shared/well-formed'
import { hasIamErrorCode, throwIamError } from '../errors'
import { toErrorMessage } from '../errors/normalize'
import { assertReadableRows, bagProblem, markHeldGrantKey } from '../evaluate/evaluate.libs'
import { resolveEffectiveRoles, rolesToPolicy } from '../rbac'
import { MAX_INHERITANCE_DEPTH, namedScope, roleOutOfReach } from '../rbac/rbac.libs'
import type { AccessControl, IamAdapter, IamPrimitives, IamRequest } from '../types'
import type { IEngineInFlightBag, ISingleFlightSlot } from './engine.invalidation'
import {
  deepFreezePolicy,
  detachedConditions,
  grantsAt,
  joinInFlight,
  NO_GRANTS,
  plainCopy,
  quoted,
  rolesWithGrants,
  runSingleFlight,
  runSingleFlightKeyed,
  withGrants,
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
  /**
   * The subject loads of this engine that count against `maxConcurrentSubjectLoads`, the engine's own set; see
   * {@link ISubjectLoad}. Kept apart from `inFlight.subjects`, which an invalidation clears while its loads still run.
   */
  subjectLoads: Set<ISubjectLoad>
  /** `IConfig.scopeMode`; decides how `rolesToPolicy` gates a role-declared scope. */
  scopeMode: 'flat' | 'hierarchical'
  /** `IConfig.scopeCombine`; decides at which scope a role held through `inherits` is held, see `inheritedPlaces`. */
  scopeCombine: 'union' | 'override'
  /**
   * Reports a role a subject holds that no stored role defines. The id stays an effective role, but its
   * `inherits` edges are gone, so a deny targeting a role it conferred stops applying with nothing to show it.
   */
  /** `given` when the subject is one a caller handed to `authorize()`. */
  reportUndefinedAssignedRole: (subjectId: string, roleId: string, given?: boolean) => void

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
  /** One adapter call under `adapterTimeoutMs`, told to `reads` when it starts and when its time runs out. */
  withTimeout: <T>(
    fn: (opts: { signal: AbortSignal }) => Promise<T>,
    label: string,
    reads?: IAdapterReads,
  ) => Promise<T>
  /**
   * `IConfig.adapterTimeoutMs`: how long a caller that joins a load in flight waits for it, from when the load began.
   * A load older than that is started again. `0` or absent waits as long as the load takes.
   */
  joinWithinMs?: number
}

/** When each cached value lapses, in epoch ms and on {@link iamSteadyNow}. See {@link expiryOf}. */
const expiries = new WeakMap<object, number>()
const lapses = new WeakMap<object, number>()

/**
 * Epoch ms at which the first of the two lapses; `0` when one was never cached. What is built from them lapses then.
 * SECURITY: asked of the value, not of the cache. While one list is read another can lapse or be replaced, and the
 * cache then knows no expiry or a later one, so what was built from the old list would last a second full `cacheTTL`.
 */
export function expiryOf(source: object, other: object = source): number {
  // PERF: two arguments, not a list, so a build allocates nothing to ask.
  return Math.min(expiries.get(source) ?? 0, expiries.get(other) ?? 0)
}

/**
 * {@link expiryOf} on {@link iamSteadyNow}, which a wall clock set back does not move; `-Infinity` when one of
 * the two was never cached. What is built from them lapses at the first of the two.
 */
export function lapseOf(source: object, other: object = source): number {
  return Math.min(lapses.get(source) ?? Number.NEGATIVE_INFINITY, lapses.get(other) ?? Number.NEGATIVE_INFINITY)
}

/**
 * Records when `value`, just cached under `key`, lapses, for {@link expiryOf} and {@link lapseOf}.
 * PERF: nothing for a value the cache did not keep, as at `cacheTTL: 0`, which both read as lapsed already.
 */
function noteLapse(cache: IamLRUCache<object>, key: string, value: object): void {
  const lapsesAt = cache.lapsesAt(key)
  if (lapsesAt === undefined) return
  expiries.set(value, cache.expiresAt(key) ?? 0)
  lapses.set(value, lapsesAt)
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
  /** See {@link IIamLoaderDeps.joinWithinMs}, and what a joiner that runs out of it is told. */
  joinWithinMs: number | undefined
  label: string
  /** `keep: false` hands the value to the callers waiting for it and caches nothing. */
  build: () => Promise<{ value: T; notAfter?: number; lapsesBy?: number; keep?: boolean }>
}): Promise<T> {
  const cached = opts.cache.get(opts.key)
  if (cached) return cached
  if (opts.slot.value) {
    const joined = joinInFlight(opts.slot.value, opts.joinWithinMs ?? 0, opts.label)
    if (joined) return joined
  }
  let notAfter: number | undefined
  let lapsesBy: number | undefined
  let keep = true
  return runSingleFlight(
    () => opts.slot.value,
    (p) => {
      opts.slot.value = p
    },
    async () => {
      const built = await opts.build()
      notAfter = built.notAfter
      lapsesBy = built.lapsesBy
      keep = built.keep !== false
      return built.value
    },
    (value, startedAt) => {
      if (!keep) return
      opts.cache.setLoaded(opts.key, value, notAfter, lapsesBy, startedAt)
      noteLapse(opts.cache, opts.key, value)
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
  joinWithinMs: number | undefined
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
  const method = opts.noun === 'policies' ? 'listPolicies' : 'listRoles'
  const items = await cacheOrBuild({
    cache: opts.cache,
    key: 'all',
    slot: opts.slot,
    joinWithinMs: opts.joinWithinMs,
    label: method,
    build: async () => {
      const answer: unknown = await opts.fetch()
      // SECURITY: text spread into its characters, and `''` read as an empty store.
      if (!Array.isArray(answer)) {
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
      // NOTE: these are the rows `assertReadableRows` refuses. A row only the evaluation refuses, for an algorithm,
      // effect, operator, group key or pattern it does not know, is cached with the list, and each check that meets it
      // denies until `cacheTTL` ends, or `engine.cache.invalidate()`, also once the store answers right.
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

/** {@link loadAllCapped}'s `refuse` for each list. PERF: made once, where nothing cached loads the lists on every check. */
const refusePolicyRows = (policies: AccessControl.IPolicy[]): void => assertReadableRows(policies, [])
const refuseRoleRows = (roles: AccessControl.IRole[]): void => assertReadableRows([], roles)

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
    joinWithinMs: deps.joinWithinMs,
    fetch: () => deps.withTimeout((opts) => deps.adapter.listPolicies(opts), 'listPolicies'),
    cap: deps.maxPolicies,
    capField: 'maxPolicies',
    noun: 'policies',
    refuse: refusePolicyRows,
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
    joinWithinMs: deps.joinWithinMs,
    fetch: () => deps.withTimeout((opts) => deps.adapter.listRoles(opts), 'listRoles'),
    cap: deps.maxRoles,
    capField: 'maxRoles',
    noun: 'roles',
    refuse: refuseRoleRows,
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

/** The scope a role held through `inherits` is held at first: its own, as `rolesToPolicy` gates it, else the grant's. */
function inheritedScope(
  byId: ReadonlyMap<string, AccessControl.IRole>,
  role: string,
  assigned: string | undefined,
): string | undefined {
  return namedScope(byId.get(role)?.scope) ?? assigned
}

/** The deps that close a subject's roles. */
type IClosingDeps = Pick<
  IIamLoaderDeps<string, string, string, string>,
  'refuseBrokenRows' | 'scopeCombine' | 'scopeMode'
>

/** A role held through `inherits`, and the scope it is held at. */
type InheritedPlace = readonly [role: string, scope: string | undefined]

/**
 * {@link placesOf}, per role list, per mode, role and scope of the grant.
 * PERF: `authorize()` closes the subject it is given on every call. Only a role that inherits another gets an entry, so
 * the list bounds the roles, and {@link MAX_PLACES_PER_ROLE} the scopes, which come from the grants.
 */
const placesByList = new WeakMap<
  readonly AccessControl.IRole[],
  Map<string, Map<string | undefined, readonly InheritedPlace[]>>
>()

/** The most scopes {@link placesByList} keeps for one role: past it, they start again. */
const MAX_PLACES_PER_ROLE = 256

/** {@link placesOf}, kept in {@link placesByList}. Never hand it out. */
function inheritedPlaces(
  deps: IClosingDeps,
  allRoles: readonly AccessControl.IRole[],
  byId: ReadonlyMap<string, AccessControl.IRole>,
  role: string,
  scope: string | undefined,
): readonly InheritedPlace[] {
  let byRole = placesByList.get(allRoles)
  if (byRole === undefined) {
    byRole = new Map()
    placesByList.set(allRoles, byRole)
  }
  const mode = deps.scopeMode !== 'hierarchical' ? 'f' : deps.scopeCombine === 'override' ? 'o' : 'u'
  let byScope = byRole.get(mode + role)
  const known = byScope?.get(scope)
  if (known !== undefined) return known
  const places = Object.freeze(placesOf(deps, allRoles, byId, role, scope))
  if (byScope === undefined || byScope.size >= MAX_PLACES_PER_ROLE) {
    byScope = new Map()
    byRole.set(mode + role, byScope)
  }
  byScope.set(scope, places)
  return places
}

/**
 * Where a grant of `assigned` at `scope` holds each role it inherits: at the role's own declared scope, else at the
 * grant's, and also wherever a permission it passes on reaches through a role above it: its own, or one of a role below
 * it. Each place once, in the order of {@link closureOfOne}, the first ones first. A grant at `''`, or at no scope, is
 * held nowhere, so it holds nothing.
 * SECURITY: `rolesToPolicy` gives a role every permission of the roles below it, each gated at the scope its own role
 * declares. So a permission reaches every scope a role above it is held at, where the roles it passes through were not
 * held, and a deny on one of them missed there: a middle role that declares a scope, a permission scoped `'*'`, or one
 * granted at a scope of its own. Through a role held at `at`, a permission gated at `gate` reaches `at` whole when `gate`
 * is none or covers `at`, and in hierarchical mode the part of `at` that `gate` lies in, where the role is held at `gate`.
 * Under `scopeCombine: 'override'` it is held at `at` instead, since a narrower grant would take the roles held at `at`
 * from every request below it, and the roles held at `at` take the ones held above it. In a cycle of `inherits` the
 * assigned role is one of the roles below too: its own permissions come back to it through the roles between, so they
 * and it are held where those answer.
 * Holding a role there grants nothing more: every role a role above reaches is within {@link MAX_INHERITANCE_DEPTH} of
 * it, see {@link belowsOf}, so each permission of the role below is one of the role above already, gated alike.
 * NOTE: the assigned role keeps the scope it was assigned at, as in 6.0.0, and is held elsewhere only where its own
 * permissions come back to it. A role that declares its own scope is held there, and the roles above it, the assigned
 * one among them, are not, as holding one there would fire its own permissions. A deny aimed at one of them still
 * counts there: see {@link deniedAlong}.
 */
function placesOf(
  deps: IClosingDeps,
  allRoles: readonly AccessControl.IRole[],
  byId: ReadonlyMap<string, AccessControl.IRole>,
  assigned: string,
  scope: string | undefined,
): InheritedPlace[] {
  const closure = closureOfOne(deps, allRoles, byId, assigned)
  // SECURITY: a row the merge never holds, at `''` or at no scope, passed the scope each role it inherits declares on,
  // and that role was held there, where it lifted a ban under `scopeCombine: 'override'`.
  if (typeof scope !== 'string' || scope === '') return []
  // PERF: see namesAScope. What the walk below finds then, each role at the grant's scope, in the same order.
  if (!namesAScope(byId, closure)) {
    const atGrant: InheritedPlace[] = []
    for (const role of closure) if (role !== assigned) atGrant.push([role, scope])
    return atGrant
  }
  const mode = deps.scopeMode
  const override = mode === 'hierarchical' && deps.scopeCombine === 'override'
  const tags = new Map<string, string | undefined>()
  for (const role of closure) tags.set(role, role === assigned ? scope : inheritedScope(byId, role, scope))
  const places: InheritedPlace[] = []
  // The assigned role is held at the grant's scope already, by its own row.
  const held = new Map<string, Set<string | undefined>>([[assigned, new Set([scope])]])
  const hold = (role: string, at: string | undefined): void => {
    let scopes = held.get(role)
    if (scopes === undefined) {
      scopes = new Set()
      held.set(role, scopes)
    }
    if (scopes.has(at)) return
    scopes.add(at)
    places.push([role, at])
  }
  for (const role of closure) if (role !== assigned) hold(role, tags.get(role))
  for (const above of closure) {
    const at = tags.get(above)
    // A role held at `''` or at none is held nowhere, so nothing reaches anything through it.
    if (typeof at !== 'string' || at === '') continue
    const belows = belowsOf(allRoles, byId, above)
    for (let i = 0; i < belows.length; i++) {
      const [below, passed] = belows[i] as IReached
      const own = tags.get(below)
      for (const gate of passed) {
        if (gate === undefined || grantReaches(gate, at, mode)) hold(below, at)
        else if (mode === 'hierarchical' && grantReaches(at, gate, mode)) {
          // Held at `own` already when it covers `gate`, unless override lets the roles held at `at` shadow it.
          const ownHolds =
            typeof own === 'string' && grantReaches(own, gate, mode) && (!override || grantReaches(at, own, mode))
          if (!ownHolds) hold(below, override ? at : gate)
        }
      }
    }
  }
  return places
}

/** A role, a role below it that declares a scope, and that scope; see {@link aboveDeclared}. */
type IAbove = readonly [above: string, below: string, declared: string]

/** {@link aboveDeclared}, per role list and role. */
const aboves = new WeakMap<readonly AccessControl.IRole[], Map<string, readonly IAbove[]>>()

/** Whether a role of each role list inherits one that declares a scope; see {@link deniedAlong}. */
const declaredBelow = new WeakMap<readonly AccessControl.IRole[], boolean>()

/** Whether a role of `allRoles` lists one that declares a scope among those it inherits. Kept in {@link declaredBelow}. */
function inheritsADeclared(
  allRoles: readonly AccessControl.IRole[],
  byId: ReadonlyMap<string, AccessControl.IRole>,
): boolean {
  let known = declaredBelow.get(allRoles)
  if (known !== undefined) return known
  known = false
  for (let i = 0; i < allRoles.length && !known; i++) {
    const inherits: unknown = allRoles[i]?.inherits
    if (!Array.isArray(inherits)) continue
    for (const id of inherits as unknown[]) {
      if (typeof id === 'string' && namedScope(byId.get(id)?.scope) !== undefined) known = true
    }
  }
  declaredBelow.set(allRoles, known)
  return known
}

/**
 * For a grant of `assigned`: each role from `assigned` down that inherits a role declaring its own scope, with that role
 * and its scope. `assigned` and the roles between it and the one that declares are all listed. Kept in {@link aboves}.
 * PERF: walks what {@link placesOf} walks for the grant, so it throws nothing the grant's closing did not.
 */
function aboveDeclared(
  deps: IClosingDeps,
  allRoles: readonly AccessControl.IRole[],
  byId: ReadonlyMap<string, AccessControl.IRole>,
  assigned: string,
): readonly IAbove[] {
  let byRole = aboves.get(allRoles)
  if (byRole === undefined) {
    byRole = new Map()
    aboves.set(allRoles, byRole)
  }
  const known = byRole.get(assigned)
  if (known !== undefined) return known
  const found: IAbove[] = []
  for (const above of closureOfOne(deps, allRoles, byId, assigned)) {
    const belows = belowsOf(allRoles, byId, above)
    for (let i = 0; i < belows.length; i++) {
      const below = (belows[i] as IReached)[0]
      const declared = namedScope(byId.get(below)?.scope)
      if (declared !== undefined) found.push([above, below, declared])
    }
  }
  const frozen = Object.freeze(found)
  // Checked here, as for closureOfOne, so no id a caller makes up gets an entry.
  if (byId.has(assigned)) byRole.set(assigned, frozen)
  return frozen
}

/**
 * The roles a deny aimed at counts against at `scope`, beyond `subject.roles`, those it holds there; `undefined` for
 * none. For each of its scoped grants: the role granted and each role between it and a role below that declares its
 * own scope, where that role is held, at `scope`, through a scope it declares that reaches `scope`.
 * SECURITY: such a role is held at the scope it declares, and the roles above it are not, as holding one there would
 * fire its own permissions. So a deny aimed at the assigned role, or at one between, missed there, and the permission
 * of the role below was granted. The check is evaluated again with these roles too, and a deny it then answers stands;
 * an allow it answers grants nothing.
 * PERF: run on an allow alone, after a lookup that a role list with no such role answers.
 */
export function deniedAlong(
  deps: IClosingDeps,
  allRoles: readonly AccessControl.IRole[],
  subject: IamRequest.ISubject,
  scope: string | undefined,
): string[] | undefined {
  if (typeof scope !== 'string' || scope === '') return undefined
  const rows: unknown = subject.scopedRoles
  const held: unknown = subject.roles
  if (!Array.isArray(rows) || rows.length === 0 || !Array.isArray(held)) return undefined
  const byId = rolesById(allRoles)
  if (!inheritsADeclared(allRoles, byId)) return undefined
  let along: string[] | undefined
  for (let i = 0; i < rows.length; i++) {
    const row: unknown = rows[i]
    if (typeof row !== 'object' || row === null) continue
    // As closedScopedRows reads it: a row at `''` or at no scope is held nowhere, so it holds nothing it inherits.
    const { role, scope: at } = row as IamRequest.IScopedRole
    if (typeof role !== 'string' || typeof at !== 'string' || at === '' || !inheritsAny(byId, role)) continue
    const found = aboveDeclared(deps, allRoles, byId, role)
    for (let j = 0; j < found.length; j++) {
      const [above, below, declared] = found[j] as IAbove
      if (!grantReaches(declared, scope, deps.scopeMode) || !held.includes(below) || held.includes(above)) continue
      if (along === undefined) along = [above]
      else if (!along.includes(above)) along.push(above)
    }
  }
  return along
}

/** A role below another, and the scopes the permissions it passes on are gated at; see {@link belowsOf}. */
type IReached = readonly [below: string, gates: ReadonlySet<string | undefined>]

/**
 * {@link belowsOf} and {@link gatesBelow}, per role list and role.
 * PERF: neither depends on the grant, its role or its scope, so a role met in the closures of many grants is walked
 * once for all of them.
 */
const reaches = new WeakMap<
  readonly AccessControl.IRole[],
  {
    readonly belows: Map<string, readonly IReached[]>
    readonly gates: Map<string, ReadonlySet<string | undefined>>
  }
>()

/**
 * The roles below `above`, in the order a walk down from it meets them, each with the scopes the permissions it
 * passes on are gated at, as {@link gatesBelow} reads them.
 * SECURITY: `rolesToPolicy` gives a role the permissions of the roles at most {@link MAX_INHERITANCE_DEPTH} levels
 * below it alone. A role the walk met further down than that was held where a permission it does not pass on reached,
 * and granted there by its own rules. So a role that reaches another only past the limit is refused with
 * `IAM_INHERITANCE_TOO_DEEP`, as `resolveEffectiveRoles` refuses one too deep below the assigned role. Every role
 * `above` reaches is then within the limit, and its permissions are among those of `above`.
 */
function belowsOf(
  allRoles: readonly AccessControl.IRole[],
  byId: ReadonlyMap<string, AccessControl.IRole>,
  above: string,
): readonly IReached[] {
  let memo = reaches.get(allRoles)
  if (memo === undefined) {
    memo = { belows: new Map(), gates: new Map() }
    reaches.set(allRoles, memo)
  }
  const known = memo.belows.get(above)
  if (known !== undefined) return known
  const tooFar = roleOutOfReach([above], byId)
  if (tooFar !== undefined) throwIamError('IAM_INHERITANCE_TOO_DEEP', { ...tooFar, limit: MAX_INHERITANCE_DEPTH })
  const belows: IReached[] = []
  const visited = new Set([above])
  const next = [...inheritsOf(byId, above)]
  for (let below = next.pop(); below !== undefined; below = next.pop()) {
    if (visited.has(below) || !byId.has(below)) continue
    visited.add(below)
    next.push(...inheritsOf(byId, below))
    belows.push([below, gatesBelow(byId, memo.gates, below)])
  }
  // Checked here, as for closureOfOne, so no id a caller makes up gets an entry.
  if (byId.has(above)) memo.belows.set(above, belows)
  return belows
}

/**
 * Whether a role of `closure`, or a permission of one, names a scope, as {@link inheritedScope} and {@link gatesBelow}
 * read them. With none, every role a grant holds through `inherits` is held at the grant's scope, and every permission
 * is gated nowhere, so it reaches only where it is held already.
 * PERF: so {@link placesOf} walks nothing for a role set with no scopes, which matters where nothing is cached, as at
 * `cacheTTL: 0`, when every check has a new role list.
 */
function namesAScope(byId: ReadonlyMap<string, AccessControl.IRole>, closure: readonly string[]): boolean {
  for (const id of closure) {
    const role = byId.get(id)
    if (role === undefined) continue
    if (namedScope(role.scope) !== undefined) return true
    if (!Array.isArray(role.permissions)) continue
    for (const permission of role.permissions as readonly (AccessControl.IPermission | null)[]) {
      if (namedScope(permission?.scope ?? role.scope) !== undefined) return true
    }
  }
  return false
}

/**
 * The scope each permission `id`'s role passes on is gated at, as `rolesToPolicy` gates it: its own and those of every
 * role below it. `undefined` for one gated nowhere. Kept in `gates`, per role list.
 * NOTE: in a cycle these are the permissions of the role a walk started from too. They come back to it through the
 * roles between, which carry them by their own rules.
 */
function gatesBelow(
  byId: ReadonlyMap<string, AccessControl.IRole>,
  gates: Map<string, ReadonlySet<string | undefined>>,
  id: string,
): ReadonlySet<string | undefined> {
  const known = gates.get(id)
  if (known !== undefined) return known
  const found = new Set<string | undefined>()
  const visited = new Set([id])
  const next = [id]
  for (let owner = next.pop(); owner !== undefined; owner = next.pop()) {
    const role = byId.get(owner)
    if (role !== undefined && Array.isArray(role.permissions)) {
      for (const permission of role.permissions as readonly (AccessControl.IPermission | null)[]) {
        found.add(namedScope(permission?.scope ?? role.scope))
      }
    }
    for (const below of inheritsOf(byId, owner)) {
      if (visited.has(below) || !byId.has(below)) continue
      visited.add(below)
      next.push(below)
    }
  }
  gates.set(id, found)
  return found
}

/**
 * Whether what is held or gated at `outer` reaches a request at `inner`: the same scope, or in hierarchical mode one
 * below it.
 * SECURITY: not `scopeCovers`, which reads a declared `'*'` as every scope. A role or a permission that declares
 * `'*'` comes here as none, but a grant stored at `'*'` is the scope `'*'` alone, as `enrichSubjectWithScopedRoles`
 * holds it. Read as every scope, it held the roles it inherits at the scope of each permission they pass on.
 */
function grantReaches(outer: string, inner: string, mode: 'flat' | 'hierarchical'): boolean {
  return outer === inner || (mode === 'hierarchical' && outer !== '' && inner.startsWith(`${outer}.`))
}

/** The ids `id`'s role inherits, or none when it has no list of them. */
function inheritsOf(byId: ReadonlyMap<string, AccessControl.IRole>, id: string): readonly string[] {
  const inherits: unknown = byId.get(id)?.inherits
  return Array.isArray(inherits) ? (inherits as string[]) : []
}

/**
 * `rows` closed over `inherits`, as {@link resolveSubject} and {@link closedSubject} both lay them out: each row in its
 * place, then, row by row, each role a row inherits at each of its {@link placesOf}, with the row's `attributes`.
 * `undefined` when no row inherits a role.
 * SECURITY: one layout for both, so a condition that reads a grant by its place, as `subject.scopedRoles.1.role`,
 * answers in `can()` as it does in `authorize()`.
 * PERF: this runs on every `authorize()` of such a subject, so the roles inherited go straight onto one copy of the list,
 * and no loop takes an iterator. A list made at its size with `new Array(n)` has holes, and the merge of scoped roles,
 * meeting two kinds of list, would allocate more on every check.
 */
function closedScopedRows(
  deps: IClosingDeps,
  allRoles: readonly AccessControl.IRole[],
  byId: ReadonlyMap<string, AccessControl.IRole>,
  rows: readonly IamRequest.IScopedRole[],
): IamRequest.IScopedRole[] | undefined {
  let closed: IamRequest.IScopedRole[] | undefined
  for (let i = 0; i < rows.length; i++) {
    const row: unknown = rows[i]
    if (typeof row !== 'object' || row === null) continue
    // Read once, through the row, as a copy would lose the getters of a class.
    const { attributes, role, scope } = row as IamRequest.IScopedRole
    if (typeof role !== 'string' || !inheritsAny(byId, role)) continue
    const places = inheritedPlaces(deps, allRoles, byId, role, scope)
    for (let j = 0; j < places.length; j++) {
      const place = places[j] as InheritedPlace
      closed ??= [...rows]
      closed.push(
        attributes === undefined
          ? { role: place[0], scope: place[1] }
          : { attributes, role: place[0], scope: place[1] },
      )
    }
  }
  return closed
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
 * A subject the caller built, as `authorize()` gets it, with its roles and its scoped roles closed over `inherits` as
 * {@link resolveSubject} closes a loaded one. The same subject when none of the roles it holds inherits another.
 * SECURITY: a policy's `targets.roles` and a condition on `subject.roles` read the role ids the subject holds. Without
 * the inherited ones, a deny that targets one of them is skipped. The scoped roles are closed whether or not the request
 * names a scope, as a loaded subject's are: closed only with a scope, a condition that read a grant by its place, as
 * `subject.scopedRoles.1.role`, answered one way in `can()` and another in `authorize()`.
 * NOTE: roles that are not a list of text are passed on as they are. `beforeEvaluate` may repair them, and
 * `authorize()` closes what it returns, or refuses them. A role nothing defines is reported by
 * {@link reportUndefinedGiven}.
 */
export function closedSubject(
  deps: IClosingDeps,
  subject: IamRequest.ISubject,
  allRoles: readonly AccessControl.IRole[],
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
  if (!Array.isArray(assigned) || !holdsAnHeir(byId, assigned)) {
    return roles === held ? subject : withRoles(subject, roles)
  }
  return withHeldRoles(subject, roles, closedScopedRows(deps, allRoles, byId, assigned) ?? [...assigned])
}

/**
 * Reports each of `roles`, and each role of the grants in `scoped`, that no role in `allRoles` defines, as
 * {@link resolveSubject} reports one a subject it loads holds. For a subject its caller built, as `authorize()` gets it.
 * Ids that are not text are left to the check, which refuses them.
 * PERF: a lookup per role, and no allocation while each is defined.
 */
export function reportUndefinedGiven(
  deps: Pick<IIamLoaderDeps<string, string, string, string>, 'reportUndefinedAssignedRole'>,
  subjectId: string,
  allRoles: readonly AccessControl.IRole[],
  roles: readonly unknown[],
  scoped: unknown,
): void {
  const byId = rolesById(allRoles)
  for (let i = 0; i < roles.length; i++) {
    const role = roles[i]
    if (typeof role === 'string' && !byId.has(role)) deps.reportUndefinedAssignedRole(subjectId, role, true)
  }
  if (!Array.isArray(scoped)) return
  for (let i = 0; i < scoped.length; i++) {
    const role: unknown = scoped[i]?.role
    if (typeof role === 'string' && !byId.has(role)) deps.reportUndefinedAssignedRole(subjectId, role, true)
  }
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
    if (scope == null) {
      return (
        `${at}.scope\` is missing: a global grant belongs in \`getSubjectRoles()\`, and a scoped grant needs its ` +
        'scope, so check where the adapter reads it'
      )
    }
    if (typeof scope !== 'string') return `${at}.scope\` is not a string`
    // SECURITY: a Map or a list holds no key a condition reads, so a per-grant deny on one stopped applying. Refused as
    // the subject's own bag is.
    const bag = bagProblem(`subject.scopedRoles[${i}].attributes`, attributes)
    if (bag !== undefined) return bag
    // Its other fields as 6.0.0 kept them, and the three it was checked by as they were read.
    const plain: { role: string; scope: string; attributes?: IamPrimitives.Attributes } = { ...grant, role, scope }
    if (attributes !== undefined) plain.attributes = attributes as IamPrimitives.Attributes
    grants.push(plain)
  }
  return grants
}

/**
 * The roles a store grants a subject, laid out as {@link closedSubject} lays out the roles of a subject it is given:
 * each in its place, once, then what they inherit. `closed` is {@link closureOf} of them, which refused what cannot be
 * held and reported what nothing defines.
 */
function heldThenClosed(
  deps: IClosingDeps,
  allRoles: readonly AccessControl.IRole[],
  byId: ReadonlyMap<string, AccessControl.IRole>,
  closed: string[],
  assigned: readonly string[],
): string[] {
  if (!holdsAnHeir(byId, assigned)) return closed
  const held = new Set(assigned).size === assigned.length ? assigned : [...new Set(assigned)]
  const roles = heldThenInherited(deps, allRoles, byId, held)
  // Not `closed` when nothing was added: it holds a role assigned after one that inherits it at its inherited place, so
  // a condition on `subject.roles.1` answered otherwise than in `authorize()`.
  return [...roles]
}

/** What a subject held before the engine closed it over `inherits`, and the role list it was closed over. */
export interface IClosureInputs {
  readonly over: readonly AccessControl.IRole[]
  readonly roles: readonly string[]
  readonly scopedRoles: readonly IamRequest.IScopedRole[] | undefined
}

/**
 * {@link IClosureInputs} of each subject {@link resolveSubject} made, so a check can close its roles again.
 * PERF: one entry a load, gone with the subject.
 */
const closureInputs = new WeakMap<IamRequest.ISubject, IClosureInputs>()

/** What `subject`, one {@link resolveSubject} made, held before it was closed over `inherits`, if it is one. */
export function closureInputsOf(subject: IamRequest.ISubject): IClosureInputs | undefined {
  return closureInputs.get(subject)
}

/** What a check closes a subject's roles from, again, once `beforeEvaluate` has run. */
export interface IHandedRoles {
  /** The id of the subject the hook was handed. */
  readonly id: unknown
  /** The roles the subject held before the engine closed them: what its caller gave, or what the store grants. */
  readonly given: readonly unknown[]
  /** The scoped roles likewise. */
  readonly givenScoped: unknown
  /** The roles the hook was handed, closed and merged, as they were before it ran. */
  readonly handed: readonly unknown[]
  /** The very list of roles the hook was handed, which it may return as it is or written to. */
  readonly list: unknown
  /** The scope the request held when the hook was handed it, which the scoped roles were merged at. */
  readonly scope: unknown
}

/**
 * `subject` with its roles closed over `inherits` against `allRoles`, the rows the check evaluates, and the scoped
 * roles merged at `scope`: from `given` and `givenScoped`, as the engine closes them before `beforeEvaluate`.
 * With `hooked`, what the hook returned is read against what it was handed, and what it leaves out is not taken away:
 * - The roles in `subject.roles` are its own, a role it added included, each with the roles it inherits. A role it
 *   took away stays away, unless a role still held inherits it. One it took away that a scoped grant it left out of
 *   its result holds at the scope is refused, as it says two things: see refuseTakenGrantRole.
 * - The scoped roles given are merged unless it returns a `subject.scopedRoles` list without them. One that list
 *   leaves out is merged still while its role is in `subject.roles` and the scope is the one it was merged at. A
 *   `subject.scopedRoles` that is neither a list nor left out is refused. Left out, the conditions read the grants
 *   given, as the merge does.
 * - For a subject with another id, nothing the engine added for the one handed over stays, unless the hook made a
 *   new list of roles, and the scoped roles merged are the ones it returns.
 * - `subject.grants` is set again, to the grants whose roles are merged at `scope`, as {@link grantsAt} reads them;
 *   what the hook left there is not read. Each has the attributes of the grant the `subject.scopedRoles` it returned
 *   pairs it with. A grant it added there of a role and scope not held merges no role and is not among them. One more
 *   or one fewer of a role and scope held there is refused, and none keeps them as given; see heldAsReturned.
 * The scoped roles are closed whether or not there is a scope, as {@link resolveSubject} and {@link closedSubject} close
 * them.
 * SECURITY: closed before the hook, against the rows read then, the roles kept an `inherits` edge a write removed
 * while the hook ran or the table loaded, a role the hook pushed missed the denies aimed at the roles it inherits, and
 * a scope the hook set was evaluated with the scoped roles of the one the call named. A role held without one it
 * inherits only skips the denies aimed at that one, as its rules carry the permissions of both. And a scoped ban a
 * hook leaves out of a subject it builds again must still apply.
 */
export function rederivedSubject(
  deps: IClosingDeps,
  subject: IamRequest.ISubject,
  allRoles: readonly AccessControl.IRole[],
  inputs: IHandedRoles,
  hooked: boolean,
  scope: string | undefined,
): IamRequest.ISubject {
  const byId = rolesById(allRoles)
  const held = subject.roles
  let base: readonly string[] = inputs.given as readonly string[]
  let grants = inputs.givenScoped as readonly IamRequest.IScopedRole[] | undefined
  let removed: Set<unknown> | undefined
  if (hooked) {
    const returned = subject.scopedRoles
    if (returned !== undefined && !Array.isArray(returned)) {
      throwIamError('IAM_VALIDATION_FAILED', {
        kind: 'request',
        issues: ['`beforeEvaluate` returned a `subject.scopedRoles` that is not an array'],
      })
    }
    const handed = new Set(inputs.handed)
    const given = new Set(inputs.given)
    const engineAdded = (role: string) => handed.has(role) && !given.has(role)
    if (subject.id !== inputs.id) {
      // Another subject: none of what the engine added to the one handed over is its own, unless the hook said so.
      base = held === inputs.list ? held.filter((role) => !engineAdded(role)) : held
      grants = returned
    } else {
      base = held.filter((role) => !engineAdded(role))
      const kept = new Set<unknown>(held)
      for (const role of handed) {
        if (kept.has(role)) continue
        removed ??= new Set()
        removed.add(role)
      }
      if (returned !== undefined) grants = grantsStillHeld(grants, returned, scope === inputs.scope ? kept : undefined)
    }
  }
  const roles =
    textListProblem('subject.roles', base) === undefined && holdsAnHeir(byId, base)
      ? heldThenInherited(deps, allRoles, byId, base)
      : base
  const scoped =
    Array.isArray(grants) && holdsAnHeir(byId, grants)
      ? (closedScopedRows(deps, allRoles, byId, grants) ?? grants)
      : grants
  // The grants held at the scope, whose roles are merged, as enrichSubjectWithScopedRoles merges them.
  let atScope = grantsAt(scoped, scope, deps.scopeMode, deps.scopeCombine)
  const merged = atScope === undefined ? roles : rolesWithGrants(roles, atScope)
  // SECURITY: a hook that sets `subject.roles` from elsewhere, as from a session, took out a role a scoped grant merges
  // here, a ban included, while the grant it left in place still holds it. Read as written, the ban was lifted. The
  // hook says it two ways, so the check is refused: it must keep the role, or return `subject.scopedRoles` without the
  // grant.
  if (hooked && removed !== undefined && subject.scopedRoles === undefined && scope === inputs.scope) {
    if (merged !== roles) refuseTakenGrantRole(roles, merged, removed)
  }
  const final = removed === undefined ? merged : withoutRemoved(deps, allRoles, byId, merged, removed)
  // SECURITY: a list the hook left out is the grants it was handed, as for the roles merged above. Read as none, a deny
  // on a field of a grant, as `subject.scopedRoles.0.attributes.suspended`, no longer applied. A copy of them, as the
  // hooks after it are handed this request as it is, and the grants of a subject this engine loaded are those it
  // holds for its next check: what `afterEvaluate` wrote to one applied to every later check.
  let scopedRoles = hooked && subject.scopedRoles !== undefined ? subject.scopedRoles : scoped
  // SECURITY: `subject.grants` is the grants whose roles are merged above, whatever the hook left there, each with the
  // attributes it returned in `subject.scopedRoles`, so the two lists never tell one check two things about one grant;
  // see heldAsReturned. For a subject of another id the grants held are the ones it returned.
  let atScopeHeld: readonly IamRequest.IScopedRole[] = atScope ?? NO_GRANTS
  if (hooked) {
    if (scopedRoles === scoped && scoped !== undefined) scopedRoles = plainCopy(scoped)
    else if (atScope !== undefined && Array.isArray(scopedRoles) && subject.id === inputs.id) {
      atScope = heldAsReturned(atScope, scopedRoles)
    }
    atScopeHeld = atScope === undefined ? [] : plainCopy(atScope)
  }
  if (scopedRoles === undefined || scopedRoles === subject.scopedRoles) return withGrants(subject, final, atScopeHeld)
  return withGrants(subject, final, atScopeHeld, scopedRoles)
}

/**
 * Of `grants`, the scoped roles given, those `returned`, the list `beforeEvaluate` left in `subject.scopedRoles`, still
 * holds by role and scope, and with `held`, those whose role it is.
 */
/** A grant of the `subject.scopedRoles` a hook returned, its fields read once. */
interface IReturnedGrant {
  readonly attributes: unknown
  readonly role: unknown
  readonly scope: unknown
}

/**
 * `held`, the grants merged at the scope, each with the attributes of the grant `returned`, the `subject.scopedRoles` a
 * hook returned, pairs it with, in the order of `held`. A grant of `returned` of a role and scope none of `held` has is
 * one the hook added, and is left out. See {@link rederivedSubject}.
 * For each role and scope `held` has, `returned` must hold as many grants, or none: one more, which the hook added, or
 * one fewer, cannot be paired, so the check is refused. With as many, a grant pairs first with one whose attributes are
 * the same, then with the others in order, so a hook that only reorders them changes nothing. With none, the hook left
 * them out while it kept the role, which keeps them, so they stay as given, as the merge reads them.
 * SECURITY: read as given, a grant the hook marked suspended was read as active here while `subject.scopedRoles` read
 * it suspended. Paired by occurrence alone, a copy the hook added of a held grant took its place. The attributes it
 * returned are refused as the store's are, when nobody can read them.
 * @throws `IAM_VALIDATION_FAILED` for a role and scope held whose grants cannot be paired, or attributes it returned
 * that nobody can read.
 */
function heldAsReturned(
  held: readonly IamRequest.IScopedRole[],
  returned: readonly unknown[],
): IamRequest.IScopedRole[] {
  const byKey = new Map<unknown, Map<unknown, { held: number[]; returned: IReturnedGrant[] }>>()
  for (let i = 0; i < held.length; i++) {
    const grant = held[i] as IamRequest.IScopedRole
    let byScope = byKey.get(grant.role)
    if (byScope === undefined) {
      byScope = new Map()
      byKey.set(grant.role, byScope)
    }
    const pairs = byScope.get(grant.scope)
    if (pairs === undefined) byScope.set(grant.scope, { held: [i], returned: [] })
    else pairs.held.push(i)
  }
  for (let i = 0; i < returned.length; i++) {
    const grant = returned[i]
    if (typeof grant !== 'object' || grant === null) continue
    const { attributes, role, scope } = grant as Partial<IReturnedGrant>
    const pairs = byKey.get(role)?.get(scope)
    if (pairs === undefined) continue
    const bag = bagProblem(`subject.scopedRoles[${i}].attributes`, attributes)
    if (bag !== undefined) refuseHookGrants(`\`beforeEvaluate\` returned a grant held at the scope whose ${bag}`)
    pairs.returned.push({ attributes, role, scope })
  }
  const out: IamRequest.IScopedRole[] = held.slice()
  for (const [role, byScope] of byKey) {
    for (const [scope, pairs] of byScope) {
      // None returned: the hook left them out while it kept the role, which keeps them, as given.
      if (pairs.returned.length === 0) continue
      if (pairs.returned.length !== pairs.held.length) {
        refuseHookGrants(
          `\`beforeEvaluate\` returned ${pairs.returned.length} of the ${pairs.held.length} grant(s) of ${quoted(role)} at ` +
            `${quoted(scope)} the subject holds there in \`subject.scopedRoles\`; return each once, changed or not`,
        )
      }
      const free = pairs.returned.slice()
      const open: number[] = []
      // Those whose attributes it left as they were first, so a hook that only reorders them changes nothing.
      for (const at of pairs.held) {
        const same = free.findIndex((grant) =>
          sameValue(grant.attributes, (held[at] as IamRequest.IScopedRole).attributes, 0),
        )
        if (same === -1) open.push(at)
        else out[at] = rowOf(free.splice(same, 1)[0] as IReturnedGrant)
      }
      for (let k = 0; k < open.length; k++) out[open[k] as number] = rowOf(free[k] as IReturnedGrant)
    }
  }
  return out
}

/** A grant of the field read as `grant`, one a hook returned, holds it. */
function rowOf(grant: IReturnedGrant): IamRequest.IScopedRole {
  const { attributes, role, scope } = grant as IamRequest.IScopedRole
  return attributes === undefined ? { role, scope } : { attributes, role, scope }
}

/** Throws `IAM_VALIDATION_FAILED` for the grants a hook returned, for `issue`. */
function refuseHookGrants(issue: string): never {
  return throwIamError('IAM_VALIDATION_FAILED', { issues: [issue], kind: 'request' })
}

/** The deepest {@link sameValue} compares two values before it calls them different. */
const MAX_SAME_DEPTH = 64

/**
 * Whether `a` and `b`, attributes of two grants, hold the same: the same value, or lists or plain objects of the same
 * keys whose values are the same, `depth` levels down. An object of a class is the same only as itself.
 */
function sameValue(a: unknown, b: unknown, depth: number): boolean {
  if (Object.is(a, b)) return true
  if (typeof a !== 'object' || typeof b !== 'object' || a === null || b === null || depth > MAX_SAME_DEPTH) return false
  if (Array.isArray(a)) {
    if (!Array.isArray(b) || a.length !== b.length) return false
    for (let i = 0; i < a.length; i++) if (!sameValue(a[i], b[i], depth + 1)) return false
    return true
  }
  if (Array.isArray(b) || !isPlainBag(a) || !isPlainBag(b)) return false
  const keys = Object.keys(a)
  if (keys.length !== Object.keys(b).length) return false
  for (const key of keys) {
    if (!Object.hasOwn(b, key)) return false
    if (!sameValue((a as Record<string, unknown>)[key], (b as Record<string, unknown>)[key], depth + 1)) return false
  }
  return true
}

/** Whether `value` is a plain object, of this realm's `Object.prototype` or none. */
function isPlainBag(value: object): boolean {
  const proto = Object.getPrototypeOf(value)
  return proto === Object.prototype || proto === null
}

function grantsStillHeld(
  grants: readonly IamRequest.IScopedRole[] | undefined,
  returned: readonly unknown[],
  held: ReadonlySet<unknown> | undefined,
): readonly IamRequest.IScopedRole[] | undefined {
  if (!Array.isArray(grants) || grants.length === 0) return grants
  const scopesOf = new Map<unknown, Set<unknown>>()
  for (let i = 0; i < returned.length; i++) {
    const grant = returned[i] as { role?: unknown; scope?: unknown } | null | undefined
    const role: unknown = grant?.role
    let scopes = scopesOf.get(role)
    if (scopes === undefined) {
      scopes = new Set()
      scopesOf.set(role, scopes)
    }
    scopes.add(grant?.scope)
  }
  return grants.filter((grant) => scopesOf.get(grant.role)?.has(grant.scope) === true || held?.has(grant.role) === true)
}

/** `roles` without those in `removed`, but for each that a role kept inherits; see {@link rederivedSubject}. */
/**
 * Throws `IAM_VALIDATION_FAILED` when `merged`, the roles `held` with what a scoped grant merges, holds a role the hook
 * took out of `subject.roles`, in `removed`, that only a grant holds; see rederivedSubject.
 */
function refuseTakenGrantRole(held: readonly string[], merged: readonly string[], removed: ReadonlySet<unknown>): void {
  const own = new Set(held)
  for (const role of merged) {
    if (!removed.has(role) || own.has(role)) continue
    throwIamError('IAM_VALIDATION_FAILED', {
      kind: 'request',
      issues: [
        `\`beforeEvaluate\` took ${quoted(role)} out of \`subject.roles\`, but left the scoped grant that holds it; keep the role, or return \`subject.scopedRoles\` without the grant`,
      ],
    })
  }
}

function withoutRemoved(
  deps: IClosingDeps,
  allRoles: readonly AccessControl.IRole[],
  byId: ReadonlyMap<string, AccessControl.IRole>,
  roles: readonly string[],
  removed: ReadonlySet<unknown>,
): readonly string[] {
  const kept = roles.filter((role) => !removed.has(role))
  if (kept.length === roles.length) return roles
  const inherited = holdsAnHeir(byId, kept) ? new Set(heldThenInherited(deps, allRoles, byId, kept)) : undefined
  return inherited === undefined ? kept : roles.filter((role) => !removed.has(role) || inherited.has(role))
}

/** The cached role list, or `undefined` when it has to be loaded. PERF: read without a promise. */
export function cachedRoles(
  deps: Pick<IIamLoaderDeps<string, string, string, string>, 'roleCache'>,
): AccessControl.IRole[] | undefined {
  return deps.roleCache.peek('all')
}

/** What an adapter call is told about the call it makes; see `IIamLoaderDeps.withTimeout`. */
export interface IAdapterReads {
  /** The adapter's answer as the engine reads it, a promise that settles when the store answers, however late. */
  started(call: Promise<unknown>): void
  /** The call's time ran out before the store answered: the engine gave up on it and aborted its signal. */
  gaveUp(): void
}

/**
 * A subject load that counts against `maxConcurrentSubjectLoads`: from when it starts until it has settled and the
 * store has answered every read it made. One the engine gave up on, as the store did not answer within
 * `adapterTimeoutMs`, counts until the store answers. One past its time whose timeout never ran, as on Workers, where a
 * timer goes with the request that set it, will never settle, and stops counting.
 * SECURITY: a store that stops answering leaves every read the engine gave up on pending, as an adapter that does not
 * heed the abort signal holds a socket or a place in a queue. Such loads stopped counting once past their time, so each
 * window of `adapterTimeoutMs` started `maxConcurrentSubjectLoads` more, and the reads held grew until the process ran
 * out of memory. They no longer stop: once as many are held, a new load is shed until the store answers.
 */
export interface ISubjectLoad {
  readonly startedAt: number
  /** The load itself, while it runs, and each of its reads the store has not answered. */
  pending: number
  /** Whether the engine gave up on one of its reads, which then holds its place until the store answers. */
  gaveUp: boolean
}

/** Drops from `loads` each load past `withinMs` that the engine never gave up on, which will never settle. */
function dropDroppedLoads(loads: Set<ISubjectLoad>, withinMs: number): void {
  if (withinMs <= 0) return
  const now = iamSteadyNow()
  for (const load of loads) if (!load.gaveUp && now - load.startedAt >= withinMs) loads.delete(load)
}

/** A new {@link ISubjectLoad} in `loads`, and what its adapter calls tell it, as `IIamLoaderDeps.withTimeout` tells. */
function countedLoad(loads: Set<ISubjectLoad>): { load: ISubjectLoad; reads: IAdapterReads; end: () => void } {
  const load: ISubjectLoad = { gaveUp: false, pending: 1, startedAt: iamSteadyNow() }
  loads.add(load)
  const end = (): void => {
    if (--load.pending === 0) loads.delete(load)
  }
  const reads: IAdapterReads = {
    started(call) {
      load.pending++
      call.then(end, end)
    },
    gaveUp() {
      load.gaveUp = true
    },
  }
  return { end, load, reads }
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
  // A load reads twice in a row, the grants and then the scoped grants, each under `adapterTimeoutMs`.
  const withinMs = 2 * (deps.joinWithinMs ?? 0)
  const inFlight = deps.inFlight.subjects.get(subjectId)
  if (inFlight) {
    const joined = joinInFlight(inFlight, withinMs, `the load of subject "${subjectId}"`)
    if (joined) return answerOrReload(deps, subjectId, joined, Date.now())
  }
  // SECURITY: the store keeps the id as UTF-8, where `x\uD800`, `x\uDBFF` and `x\uFFFD` are one text, so each read
  // the grants and attributes of the others. Refused before the adapter is asked, so the check denies and says why.
  // PERF: only on a miss; such an id is never cached, so a cached check does not test it.
  assertWellFormedId('subjectId', subjectId)
  const loads = deps.subjectLoads
  const cap = deps.maxConcurrentSubjectLoads
  if (cap > 0 && loads.size >= cap) {
    // PERF: only at the cap. See ISubjectLoad: a load that will never settle stops counting once it is past its time.
    dropDroppedLoads(loads, withinMs)
  }
  if (cap > 0 && loads.size >= cap) {
    throwIamError('IAM_ENGINE_SUBJECT_LOAD_SHED', { subjectId, inFlight: loads.size, cap })
  }
  // Counted only under a cap, so an engine with none keeps nothing per load.
  const counted = cap > 0 ? countedLoad(loads) : undefined
  const reads = counted?.reads
  // Set by the load and read by the cache write below, not returned, so waiters still get a plain `Promise<ISubject>`.
  let notAfter = 0
  let lapsesBy = Number.NEGATIVE_INFINITY
  const loaded = runSingleFlightKeyed(
    deps.inFlight.subjects,
    subjectId,
    async () => {
      // Before any read: see answerOrReload.
      const startedAt = Date.now()
      // PERF: the boundary joins the same `Promise.all` as the reads it describes, adding no round trip.
      const boundaryFn = deps.adapter.getSubjectGrantBoundary
      const [assignedRoles, attributes, allRoles, grantBoundary] = await Promise.all([
        deps.withTimeout((opts) => deps.adapter.getSubjectRoles(subjectId, opts), 'getSubjectRoles', reads),
        deps.withTimeout((opts) => deps.adapter.getSubjectAttributes(subjectId, opts), 'getSubjectAttributes', reads),
        loadRoles(deps),
        boundaryFn
          ? deps
              .withTimeout((opts) => boundaryFn.call(deps.adapter, subjectId, opts), 'getSubjectGrantBoundary', reads)
              .then(
                (answer: unknown) => grantBoundaryOf(answer, subjectId),
                (err: unknown) =>
                  unboundedBy(subjectId, `failed (${JSON.stringify(toErrorMessage(err).slice(0, 200))})`),
              )
          : Promise.resolve(null),
      ])
      const byId = rolesById(allRoles)
      const report = (roleId: string) => deps.reportUndefinedAssignedRole(subjectId, roleId)
      const roles = heldThenClosed(
        deps,
        allRoles,
        byId,
        closureOf(deps, allRoles, assignedRoles, report),
        assignedRoles,
      )
      const scopedRolesFn = deps.adapter.getSubjectScopedRoles
      const assignedScopedRoles = scopedRolesFn
        ? await deps.withTimeout(
            (opts) => scopedRolesFn.call(deps.adapter, subjectId, opts),
            'getSubjectScopedRoles',
            reads,
          )
        : undefined
      const grants = scopedRolesFn === undefined ? undefined : storedScopedGrants(assignedScopedRoles)
      // SECURITY: a grant 6.0.0 stored in text that is not well-formed refuses its holder on every path alike.
      const grantProblem =
        storedAttributesProblem(attributes) ??
        (typeof grants === 'string' ? grants : illFormedGrantProblem(assignedRoles, grants))
      if (grantProblem !== undefined || typeof grants === 'string')
        throwIamError('IAM_VALIDATION_FAILED', { kind: 'request', issues: [grantProblem ?? String(grants)] })
      // Scoped assignments close over `inherits` too, laid out as `authorize()` lays them out.
      if (grants !== undefined) for (const { role } of grants) if (!byId.has(role)) report(role)
      const scopedRoles = grants && (closedScopedRows(deps, allRoles, byId, grants) ?? grants)
      const rolesLapse = expiryOf(allRoles)
      const nextChange = Math.min(grantBoundary ?? Number.POSITIVE_INFINITY, rolesLapse)
      // Each is a moment or `Infinity` by now; the role list still lapses when it does.
      notAfter = Number.isFinite(nextChange) ? nextChange : rolesLapse
      lapsesBy = lapseOf(allRoles)
      // NOTE: no grant is held at no scope. A check at a scope sets the grants held there on a subject of its own.
      const subject: IamRequest.ISubject = { id: subjectId, roles, scopedRoles, attributes, grants: NO_GRANTS }
      const given = new Set(assignedRoles).size === assignedRoles.length ? assignedRoles : [...new Set(assignedRoles)]
      closureInputs.set(subject, { over: allRoles, roles: given, scopedRoles: grants })
      loadMoments.set(subject, { changesAt: changeOf(grantBoundary), startedAt })
      return subject
    },
    (subject, startedAt) => deps.subjectCache.setLoaded(subjectId, subject, notAfter, lapsesBy, startedAt),
  )
  // Handled both ways, so it rejects nothing nobody holds.
  if (counted !== undefined) loaded.then(counted.end, counted.end)
  return loaded
}

/**
 * When a load {@link resolveSubject} made began, before its first read, and the moment the store said a grant of it
 * changes: `undefined` for none, `'unknown'` when the store could not say. Epoch ms, the clock the store names it on.
 */
interface ILoadMoments {
  readonly startedAt: number
  readonly changesAt: number | 'unknown' | undefined
}

/** {@link ILoadMoments} of each subject {@link resolveSubject} made, by the subject. */
const loadMoments = new WeakMap<IamRequest.ISubject, ILoadMoments>()

/** What a boundary the load read says of {@link ILoadMoments.changesAt}. `0` is the one `unboundedBy` answers. */
function changeOf(boundary: number | null): ILoadMoments['changesAt'] {
  if (boundary === null || boundary === Number.POSITIVE_INFINITY) return undefined
  return boundary > 0 ? boundary : 'unknown'
}

/**
 * Whether the grants a load read may be older than a check that came in at `arrivedAt`: the store named a change after
 * the load began and at or before `arrivedAt`, or could not name one and the check came in after the load began.
 * NOTE: a load that began at or after the change read the grants as they are, a boundary up to a second old included,
 * as Drizzle names one.
 */
function readBefore(moments: ILoadMoments | undefined, arrivedAt: number): boolean {
  if (moments === undefined) return false
  const { changesAt, startedAt } = moments
  if (changesAt === 'unknown') return startedAt < arrivedAt
  return changesAt !== undefined && startedAt < changesAt && changesAt <= arrivedAt
}

/**
 * What a check that came in at `arrivedAt` and joined a load in flight is answered: the load's subject, or, when that
 * load may have read the grants before they changed, a subject loaded again.
 * SECURITY: a load begun before a change reads the grants as they were. A check that came in after a grant ended took
 * the grant, for as long as the load took. Loaded again once: that answer is taken when its load began at or after
 * `arrivedAt`, or read nothing older than it. Else the check is refused, and denied.
 */
async function answerOrReload<
  TAction extends string,
  TResource extends string,
  TRole extends string,
  TScope extends string,
>(
  deps: IIamLoaderDeps<TAction, TResource, TRole, TScope>,
  subjectId: string,
  joined: Promise<IamRequest.ISubject>,
  arrivedAt: number,
): Promise<IamRequest.ISubject> {
  const subject = await joined
  if (!readBefore(loadMoments.get(subject), arrivedAt)) return subject
  const again = await resolveSubject(deps, subjectId)
  const moments = loadMoments.get(again)
  const current = moments !== undefined && (moments.startedAt >= arrivedAt || !readBefore(moments, arrivedAt))
  if (again === subject || !current) {
    throw new Error(`[@gentleduck/iam:engine] the load of subject ${quoted(subjectId)} read grants that had changed`)
  }
  return again
}

/**
 * The moment `getSubjectGrantBoundary` answered, epoch ms, or `null` for none. A `Date` names its own.
 * SECURITY: an answer that names no moment, as `NaN`, an ISO string or `-Infinity`, was read as none, so the subject was
 * cached for the full `cacheTTL`, and an ended grant kept granting or a started ban stayed off. It is read as a failed
 * answer: `Infinity` alone means never.
 */
function grantBoundaryOf(answer: unknown, subjectId: string): number | null {
  if (answer === null) return null
  const at = typeof answer === 'number' ? answer : answer instanceof Date ? answer.getTime() : Number.NaN
  return at > Number.NEGATIVE_INFINITY ? at : unboundedBy(subjectId, `answered ${answerKind(answer)}, no moment`)
}

/** What a boundary answer is, for the warning: its type, or the number it holds, never text of the adapter's. */
function answerKind(answer: unknown): string {
  return typeof answer === 'number' || answer === undefined ? String(answer) : typeof answer
}

/**
 * Warns that the boundary of `subjectId` could not be read, and answers one long past, so the subject is not cached.
 * Advisory: the failure decides nothing, but the answer must not outlive a bound nobody can name.
 * SECURITY: not `null`, which is "no boundary" and buys a full TTL. The id and an error's message are quoted and cut,
 * so a line break in either cannot forge a log line.
 */
function unboundedBy(subjectId: string, why: string): number {
  try {
    console.warn(
      `[@gentleduck/iam:engine] getSubjectGrantBoundary ${why} for ${quoted(subjectId)}; not caching this subject`,
    )
  } catch {}
  return 0
}

/**
 * The synthetic policy role definitions compile to, so RBAC and ABAC share one evaluation path.
 * SECURITY: deep-frozen; every evaluation shares it, so an in-place mutation would rewrite the model. Each rule holds a
 * copy of its permission's conditions, so the freeze reaches no object of the adapter's: a custom adapter that answers
 * with the rows it keeps may still edit them.
 */
export function rbacPolicyOf(roles: AccessControl.IRole[], scopeMode: 'flat' | 'hierarchical'): AccessControl.IPolicy {
  const policy = rolesToPolicy(roles, scopeMode)
  for (const rule of policy.rules) {
    // The permission's conditions as the role holds them, before they are copied: the compiled table keys the grant's
    // share of the pattern budget by them, so each grant a check holds counts once on both paths.
    const own = (rule.conditions as { all?: unknown[] }).all
    if (own?.length === 2 && typeof own[1] === 'object' && own[1] !== null) markHeldGrantKey(rule, own[1])
    // In place, as the rule keeps the role it came from under a mark no spread copies.
    Object.assign(rule, { conditions: detachedConditions(rule.conditions) })
  }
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
  deps.rbacPolicyCache.setLoaded('rbac', policy, expiryOf(roles), lapseOf(roles))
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
    joinWithinMs: deps.joinWithinMs,
    label: 'the merged policies',
    build: async () => {
      const [policies, roles] = await Promise.all([loadPolicies(deps), loadRoles(deps)])
      await deps.refuseUnusableRows(policies, roles)
      deps.reportPolicyTargetProblems(policies, roles)
      const value = mergePolicies(loadRbacPolicy(deps, roles), policies)
      mergedFrom.set(value, roles)
      return { lapsesBy: lapseOf(policies, roles), notAfter: expiryOf(policies, roles), value }
    },
  })
}
