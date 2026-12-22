// Cache-fronted loaders, kept out of the engine class so single-flight, timeouts and row caps test in isolation.

import type { IamLRUCache } from '../../shared/cache'
import { assertWellFormedId } from '../../shared/well-formed'
import { hasIamErrorCode, throwIamError } from '../errors'
import { toErrorMessage } from '../errors/normalize'
import { resolveEffectiveRoles, rolesToPolicy } from '../rbac'
import { namedScope } from '../rbac/rbac.libs'
import type { AccessControl, IamAdapter, IamRequest } from '../types'
import type { IEngineInFlightBag, ISingleFlightSlot } from './engine.invalidation'
import { deepFreezePolicy, runSingleFlight, runSingleFlightKeyed } from './engine.libs'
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
  build: () => Promise<{ value: T; notAfter?: number }>
}): Promise<T> {
  const cached = opts.cache.get(opts.key)
  if (cached) return cached
  if (opts.slot.value) return opts.slot.value
  let notAfter: number | undefined
  return runSingleFlight(
    () => opts.slot.value,
    (p) => {
      opts.slot.value = p
    },
    async () => {
      const built = await opts.build()
      notAfter = built.notAfter
      return built.value
    },
    (value) => {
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
  noun: string
}): Promise<T[]> {
  return cacheOrBuild({
    cache: opts.cache,
    key: 'all',
    slot: opts.slot,
    build: async () => {
      const items = [...(await opts.fetch())]
      if (items.length > opts.cap) {
        throwIamError('IAM_ENGINE_ROW_CAP_EXCEEDED', {
          noun: opts.noun,
          count: items.length,
          cap: opts.cap,
          capField: opts.capField,
        })
      }
      return { value: items }
    },
  })
}

/** Every explicit policy. */
export async function loadPolicies<
  TAction extends string,
  TResource extends string,
  TRole extends string,
  TScope extends string,
>(deps: IIamLoaderDeps<TAction, TResource, TRole, TScope>): Promise<AccessControl.IPolicy[]> {
  return loadAllCapped({
    cache: deps.policyCache,
    slot: deps.inFlight.policies,
    fetch: () => deps.withTimeout((opts) => deps.adapter.listPolicies(opts), 'listPolicies'),
    cap: deps.maxPolicies,
    capField: 'maxPolicies',
    noun: 'policies',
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
  // Nobody holds a row that is `null`. The table refuses it by its place in the list.
  const byId = new Map(roles.filter(Boolean).map((role) => [role.id, role]))
  roleMaps.set(roles, byId)
  return byId
}

/**
 * Every role definition, loaded like {@link loadPolicies} and capped by `maxRoles`.
 * Loaded whole, not per subject, because expanding `inherits` needs the full graph.
 */
export async function loadRoles<
  TAction extends string,
  TResource extends string,
  TRole extends string,
  TScope extends string,
>(deps: IIamLoaderDeps<TAction, TResource, TRole, TScope>): Promise<AccessControl.IRole[]> {
  return loadAllCapped({
    cache: deps.roleCache,
    slot: deps.inFlight.roles,
    fetch: () => deps.withTimeout((opts) => deps.adapter.listRoles(opts), 'listRoles'),
    cap: deps.maxRoles,
    capField: 'maxRoles',
    noun: 'roles',
  })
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
      const closureOf = (held: string[]): string[] => {
        try {
          return resolveEffectiveRoles(held, byId, (roleId) => deps.reportUndefinedAssignedRole(subjectId, roleId))
        } catch (err) {
          // SECURITY: a held role whose parents cannot be read. Loaded without them, the subject would pass every deny
          // that targets one, for as long as it is cached and also once the row is repaired.
          if (hasIamErrorCode(err, 'IAM_POLICY_COMPILE_FAILED')) deps.refuseBrokenRows([], allRoles)
          throw err
        }
      }
      const roles = closureOf(assignedRoles)
      const scopedRolesFn = deps.adapter.getSubjectScopedRoles
      const assignedScopedRoles = scopedRolesFn
        ? await deps.withTimeout((opts) => scopedRolesFn.call(deps.adapter, subjectId, opts), 'getSubjectScopedRoles')
        : undefined
      // Scoped assignments close over `inherits` too. Inherited roles take their own `IRole.scope` (as
      // `rolesToPolicy` gates them), else the row's; the directly assigned role keeps `sr.scope`.
      const scopedRoles = assignedScopedRoles?.flatMap((sr) =>
        closureOf([sr.role]).map((role) =>
          role === sr.role ? { ...sr, role } : { ...sr, role, scope: namedScope(byId.get(role)?.scope) ?? sr.scope },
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
 * SECURITY: deep-frozen; every evaluation shares it, so an in-place mutation would rewrite the model.
 */
export function rbacPolicyOf(roles: AccessControl.IRole[], scopeMode: 'flat' | 'hierarchical'): AccessControl.IPolicy {
  return deepFreezePolicy(rolesToPolicy(roles, scopeMode))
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

/**
 * {@link mergePolicies} for the cached roles and policies, memoized.
 * SECURITY: what reads this reads nothing else, so it refuses the rows that building the table refuses.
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
      deps.refuseBrokenRows(policies, roles)
      deps.reportPolicyTargetProblems(policies, roles)
      return { notAfter: expiryOf(policies, roles), value: mergePolicies(loadRbacPolicy(deps, roles), policies) }
    },
  })
}
