/** biome-ignore-all lint/style/noNonNullAssertion: hot-path index iteration is guarded by `i < arr.length`. */

import { matchesUnconditionally } from '../../conditions/conditions'
import { throwIamError } from '../../errors'
import {
  addToBucket,
  assertReadableRows,
  type IHeldGrantSteps,
  indexEntriesOf,
  isAlgorithm,
  isRuleEffect,
  ranksByPriority,
  storedPolicyProblem,
  targetsProblem,
} from '../../evaluate/evaluate.libs'
import { MAX_INHERITANCE_DEPTH } from '../../rbac'
import { conditionsOf, effectiveScopeOf, roleProblem } from '../../rbac/rbac.libs'
import type { AccessControl } from '../../types'
import { rulesPatternSteps } from '../../validate/validate.libs'
import { PatternMap } from './compiled.patterns'
import {
  CellKind,
  type CompiledTable,
  type DynamicPolicyGroup,
  IAM_INDEX_ENTRY_COST,
  IAM_MAX_TABLE_PAIRS,
  type RbacGrant,
} from './compiled.types'

/** Not a literal string: `'*'`, or an action/resource prefix pattern (`'foo:*'`, `'foo.*'`). */
function isWildcard(v: string): boolean {
  return v === '*' || v.endsWith(':*') || v.endsWith('.*')
}

/** A `targets` list as a set, or `undefined` when it is left out or empty and so admits every name. */
function targetSetOf(list: readonly string[] | undefined): ReadonlySet<string> | undefined {
  return list?.length ? new Set(list) : undefined
}

/** `targets.roles`, or `undefined` when the policy applies regardless of role. */
function targetRolesOf(policy: AccessControl.IPolicy): readonly string[] | undefined {
  return policy.targets?.roles?.length ? policy.targets.roles : undefined
}

/**
 * True when a policy must stay out of the flat model: an unknown algorithm, or a wildcard/prefix action or resource
 * in a rule or in `targets`, which matches unindexed requests. Literal and role-only `targets` still compile.
 */
function isResidualPolicy(policy: AccessControl.IPolicy): boolean {
  // SECURITY: cell kind comes from `rule.effect` alone, so an unknown algorithm could compile a deny-carrying
  // policy to CONST_ALLOW. `evaluatePolicyFast` rejects it the way the interpreter does.
  if (!isAlgorithm(policy.algorithm)) return true
  // SECURITY: the flat model would read targets it cannot read as none, and apply the policy to everyone.
  if (targetsProblem(policy) !== undefined) return true
  // SECURITY: the flat model reads `rule.effect` as allow-or-else, the combiners read it as two positive tests.
  // Rather than pick one for an unvalidated row, hand it to `evaluatePolicyFast`, which refuses it.
  if (policy.rules.some((rule) => !isRuleEffect(rule.effect))) return true
  // SECURITY: the flat model never reads `rule.priority`, so a CONST_ALLOW cell answers where the ranked
  // algorithms refuse a non-finite one.
  if (ranksByPriority(policy.algorithm) && policy.rules.some((rule) => !Number.isFinite(rule.priority))) return true
  // SECURITY: the literal `matches` patterns of the policies one check reads share one budget, which the interpreter
  // charges in the order of the policies; see `chargePatternSteps`. A cell answers with no order, and ran a stored
  // policy the budget refuses. The residual policies keep their order, and the fast path hands such a one over. Counted
  // afresh, as a caller may have changed the rules in place since the last build.
  if (rulesPatternSteps(policy.rules) > 0) return true
  if (policy.targets?.actions?.some(isWildcard) || policy.targets?.resources?.some(isWildcard)) return true
  for (const rule of policy.rules) {
    for (const a of rule.actions) if (isWildcard(a)) return true
    for (const r of rule.resources) if (isWildcard(r)) return true
  }
  return false
}

/** A wildcarded action or resource has no one cell, so the permission is filed by its patterns in `rbacWildcard`. */
function isWildcardPermission(perm: AccessControl.IPermission): boolean {
  return isWildcard(perm.action) || isWildcard(perm.resource)
}

/**
 * For each role, the indexes of every role that holds its permissions: itself, and whatever reaches it through
 * `inherits` within `MAX_INHERITANCE_DEPTH`.
 */
function holdersOf(roles: readonly AccessControl.IRole[], roleId: ReadonlyMap<string, number>): number[][] {
  const holders: number[][] = roles.map(() => [])
  for (const [id, holder] of roleId) {
    // NOTE: breadth first, so a role is reached at its shallowest depth first and this walk cuts where the
    // interpreter's does, whatever the order of `inherits`.
    const seen = new Set([id])
    let level = [holder]
    for (let depth = 0; level.length > 0 && depth <= MAX_INHERITANCE_DEPTH; depth++) {
      const next: number[] = []
      for (const i of level) {
        holders[i]!.push(holder)
        for (const parent of roles[i]!.inherits ?? []) {
          const p = roleId.get(parent)
          if (p === undefined || seen.has(parent)) continue
          seen.add(parent)
          next.push(p)
        }
      }
      level = next
    }
  }
  return holders
}

/**
 * One role per id, the last of two. `compileTable` has refused two roles with one id by then, so there it keeps every
 * role. `tableSizeOf`, which sizes the rows before a write, counts such a pair once.
 */
function lastOfEachId(roles: readonly AccessControl.IRole[]): AccessControl.IRole[] {
  return [...new Map(roles.map((role) => [role.id, role])).values()]
}

/** The actions and the resources the table gives cells to: a cell for each pair of them. */
function namesOf(
  flatPolicies: readonly AccessControl.IPolicy[],
  roles: readonly AccessControl.IRole[],
): { actions: Set<string>; resources: Set<string> } {
  const actions = new Set<string>()
  const resources = new Set<string>()
  for (const role of roles) {
    for (const perm of role.permissions) {
      if (isWildcardPermission(perm)) continue
      actions.add(perm.action)
      resources.add(perm.resource)
    }
  }
  for (const policy of flatPolicies) {
    for (const rule of policy.rules) {
      for (const a of rule.actions) actions.add(a)
      for (const r of rule.resources) resources.add(r)
    }
  }
  return { actions, resources }
}

/** What a table builds from rows: the actions and resources it gives cells to, and the entries it indexes besides. */
export interface ITableSize {
  readonly actions: number
  readonly resources: number
  /** The entries that the index of the policies the table leaves out files; see {@link IAM_INDEX_ENTRY_COST}. */
  readonly indexed: number
  /** What counts against {@link IAM_MAX_TABLE_PAIRS}: the cells, and each entry `IAM_INDEX_ENTRY_COST` times. */
  readonly pairs: number
}

function sizeOf(actions: number, resources: number, indexed: number): ITableSize {
  return { actions, indexed, pairs: actions * resources + IAM_INDEX_ENTRY_COST * indexed, resources }
}

/**
 * {@link ITableSize} of a table built from these rows, for a check before a write. A row the compiler cannot read is
 * left out, since it stops the table from being built at all and is named there.
 */
export function tableSizeOf(
  roleRows: readonly AccessControl.IRole[],
  policies: readonly AccessControl.IPolicy[],
): ITableSize {
  const readable = policies.filter(
    (policy) => policy !== null && typeof policy === 'object' && storedPolicyProblem(policy) === undefined,
  )
  const roles = lastOfEachId(roleRows.filter((role) => roleProblem(role) === undefined))
  const residual = readable.filter(isResidualPolicy)
  const { actions, resources } = namesOf(
    readable.filter((policy) => !isResidualPolicy(policy)),
    roles,
  )
  return sizeOf(actions.size, resources.size, sumOf(residual, indexEntriesOf))
}

function sumOf<T>(items: readonly T[], count: (item: T) => number): number {
  let sum = 0
  for (const item of items) sum += count(item)
  return sum
}

/** Throws `IAM_TABLE_TOO_LARGE` for a table of `size` past {@link IAM_MAX_TABLE_PAIRS}. */
function refuseOversized(size: ITableSize): void {
  if (size.pairs <= IAM_MAX_TABLE_PAIRS) return
  throwIamError('IAM_TABLE_TOO_LARGE', {
    actions: size.actions,
    resources: size.resources,
    indexed: size.indexed,
    limit: IAM_MAX_TABLE_PAIRS,
  })
}

/**
 * Throws `IAM_TABLE_TOO_LARGE` where {@link compileTable} would, for a path that reads these rows without a table.
 * SECURITY: past the limit every check is denied. The interpreter has no limit of its own, so without this `explain()`
 * and `first-applicable` would answer for rows the table refuses.
 */
export function assertTableFits(
  roleRows: readonly AccessControl.IRole[],
  policies: readonly AccessControl.IPolicy[],
): void {
  refuseOversized(tableSizeOf(roleRows, policies))
}

/**
 * `policy` for the residual pass, with a list of its rules of its own. Every field the interpreter reads of a policy is
 * read by name, through the row, as the interpreter reads it.
 * SECURITY: a spread keeps a row's own enumerable fields alone. An ORM's model holds its fields as getters of its class,
 * and a row may hold one that is not enumerable, so the copy had no `targets`, and an allow meant for one role applied
 * to every subject, or no `algorithm`, and the policy was refused, where the interpreter read both.
 */
function residualCopy(policy: AccessControl.IPolicy): AccessControl.IPolicy {
  const { algorithm, description, id, name, rules, targets, version } = policy
  return { ...policy, algorithm, description, id, name, rules: [...rules], targets, version }
}

/**
 * Compiles roles and policies into a flat lookup table. ABAC and RBAC stay separate votes, combined in `lookup()`.
 * Throws `IAM_POLICY_COMPILE_FAILED` on a malformed policy or role, and `IAM_TABLE_TOO_LARGE` past
 * {@link IAM_MAX_TABLE_PAIRS} cells, the index of the policies it leaves out counted with them.
 */
export function compileTable(
  roleRows: readonly AccessControl.IRole[],
  policies: readonly AccessControl.IPolicy[],
  policyCombine: AccessControl.PolicyCombine,
  scopeMode: 'flat' | 'hierarchical' = 'flat',
): CompiledTable {
  assertReadableRows(policies, roleRows)
  const flatPolicies: AccessControl.IPolicy[] = []
  const residualPolicies: AccessControl.IPolicy[] = []
  for (const policy of policies) {
    if (!isResidualPolicy(policy)) flatPolicies.push(policy)
    // A list of its own, since `indexPolicy` knows a policy's rules by their list. An adapter may hand out one it edits
    // in place, and this table would go on reading the index an earlier one made.
    else residualPolicies.push(residualCopy(policy))
  }
  // SECURITY: `assertReadableRows` above refused two roles with one id, since nobody could tell which one a holder
  // holds. A role nobody holds must not count as "some role grants this", or a default allow fails open.
  const roles = lastOfEachId(roleRows)

  const names = namesOf(flatPolicies, roles)
  // SECURITY: before any cell is made or any policy indexed, as each costs every process that checks. See
  // IAM_MAX_TABLE_PAIRS.
  refuseOversized(sizeOf(names.actions.size, names.resources.size, sumOf(residualPolicies, indexEntriesOf)))
  const actions = [...names.actions]
  const resources = [...names.resources]
  const nR = resources.length
  const actionId = new Map(actions.map((a, i) => [a, i]))
  const resourceId = new Map(resources.map((r, i) => [r, i]))
  const roleId = new Map(roles.map((r, i) => [r.id, i]))

  const n = actions.length * nR
  const kind = new Uint8Array(n)
  const dynamic: (readonly DynamicPolicyGroup[] | undefined)[] = new Array(n)

  // Fills only the RBAC sources; `kind` stays ABAC-only, and RBAC votes separately in `lookup()`.
  const holders = holdersOf(roles, roleId)
  const words = Math.ceil(roles.length / 32)
  const allowRow = new Int32Array(n).fill(-1)
  const plainGrants: { row: number; holders: readonly number[] }[] = []
  let rows = 0
  const rbacDynamic: (Map<string, RbacGrant[]> | undefined)[] = new Array(n)
  const rbacWildcard = new PatternMap<Map<string, Map<string, RbacGrant[]>>>(':')
  const rbacWildcardResources = new PatternMap<string>(':.')
  // One share of the pattern budget for each permission's conditions, keyed as the roles' policy keys it.
  const shares = new Map<object, IHeldGrantSteps>()
  for (let i = 0; i < roles.length; i++) {
    const role = roles[i]!
    for (const perm of role.permissions) {
      const scope = effectiveScopeOf(perm, role)
      const group = conditionsOf(perm)
      const conditions = group === undefined || matchesUnconditionally(group) ? undefined : group

      let byRole: Map<string, RbacGrant[]>
      if (isWildcardPermission(perm)) {
        rbacWildcardResources.getOrAdd(perm.resource, () => perm.resource)
        const byResource = rbacWildcard.getOrAdd(perm.action, () => new Map())
        byRole = byResource.get(perm.resource) ?? new Map<string, RbacGrant[]>()
        byResource.set(perm.resource, byRole)
      } else {
        const idx = actionId.get(perm.action)! * nR + resourceId.get(perm.resource)!
        if (scope === undefined && conditions === undefined) {
          if (allowRow[idx] === -1) allowRow[idx] = rows++
          plainGrants.push({ row: allowRow[idx]!, holders: holders[i]! })
          continue
        }
        byRole = rbacDynamic[idx] ??= new Map<string, RbacGrant[]>()
      }

      const origin = { permission: { action: perm.action, resource: perm.resource }, roleId: role.id }
      const steps = conditions === undefined ? undefined : shareOf(shares, perm.conditions)
      // PERF: one shape for every grant, so the lookup reads each field at one place.
      const grant: RbacGrant = { conditions, origin, scope, steps, triedBy: 0 }
      for (const holder of holders[i]!) addToBucket(byRole, roles[holder]!.id, grant)
    }
  }
  const allow = new Uint32Array(rows * words)
  for (const grant of plainGrants) {
    for (const holder of grant.holders) allow[grant.row * words + (holder >> 5)]! |= 1 << (holder & 31)
  }

  // Every rule touching a cell, conditional or not, grouped per policy, so conflicted cells have groups too.
  const groupsByIdx = new Map<number, DynamicPolicyGroup[]>()

  for (const policy of flatPolicies) {
    // Role-targeted: answer depends on the subject's roles, so it can never be a CONST cell.
    const targetRoles = targetRolesOf(policy)
    // Literal targets.actions/resources, resolved once here instead of per request as in policyApplies(). A flat
    // policy's targets hold no wildcard, so `matchesAction` and `matchesResource` are equality there.
    // PERF: sets, built once a policy. Testing each pair against the lists took seconds for long ones.
    const targetActions = targetSetOf(policy.targets?.actions)
    const targetResources = targetSetOf(policy.targets?.resources)
    const policyRules = new Map<number, AccessControl.IRule[]>()
    for (const rule of policy.rules) {
      // SECURITY: wider than "has a condition": a group that never matches, or with unknown keys, is not always true.
      const conditional = !matchesUnconditionally(rule.conditions) || targetRoles !== undefined
      const ruleKind = conditional
        ? CellKind.DYNAMIC
        : rule.effect === 'allow'
          ? CellKind.CONST_ALLOW
          : CellKind.CONST_DENY
      // PERF: each name once. A repeat filed the rule again in its cell, and its conditions ran once per repeat.
      const resources = new Set(rule.resources)
      for (const act of new Set(rule.actions)) {
        if (targetActions !== undefined && !targetActions.has(act)) continue
        for (const res of resources) {
          if (targetResources !== undefined && !targetResources.has(res)) continue
          const idx = actionId.get(act)! * nR + resourceId.get(res)!
          // Allow and deny on one cell: DYNAMIC, so each policy's combiner and then the cross-policy combine decide.
          kind[idx] = kind[idx] === CellKind.NONE || kind[idx] === ruleKind ? ruleKind : CellKind.DYNAMIC
          addToBucket(policyRules, idx, rule)
        }
      }
    }
    for (const [idx, rules] of policyRules) {
      addToBucket(groupsByIdx, idx, { rules, policy, targetRoles })
    }
  }

  for (const [idx, groups] of groupsByIdx) {
    if (kind[idx] === CellKind.DYNAMIC) dynamic[idx] = groups
  }

  return {
    nResources: nR,
    actionId,
    resourceId,
    roleId,
    policyCombine,
    scopeMode,
    kind,
    allowRow,
    allow,
    words,
    dynamic,
    rbacDynamic,
    rbacWildcard,
    rbacWildcardResources,
    residualPolicies,
    rbacPatterns: shares.size > 0,
  }
}

/**
 * The share of the pattern budget of the permission whose conditions are `own`, as the role holds them, or `undefined`
 * when they hold no literal `matches` pattern. Its steps are counted as the interpreter counts the rule `rolesToPolicy`
 * makes of the permission: its conditions one level below the role and scope tests, which hold none.
 */
function shareOf(shares: Map<object, IHeldGrantSteps>, own: unknown): IHeldGrantSteps | undefined {
  if (typeof own !== 'object' || own === null) return undefined
  const held = shares.get(own)
  if (held !== undefined) return held
  const steps = rulesPatternSteps([{ conditions: { all: [{ all: [] }, own] } }])
  if (steps === 0) return undefined
  const share: IHeldGrantSteps = { countedBy: 0, steps }
  shares.set(own, share)
  return share
}

export { CellKind }
