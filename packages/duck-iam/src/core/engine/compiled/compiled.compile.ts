/** biome-ignore-all lint/style/noNonNullAssertion: hot-path index iteration is guarded by `i < arr.length`. */

import { matchesUnconditionally } from '../../conditions/conditions'
import { throwIamError } from '../../errors'
import {
  addToBucket,
  isAlgorithm,
  isRuleEffect,
  policyTargetsActionResource,
  ranksByPriority,
} from '../../evaluate/evaluate.libs'
import { IAM_RBAC_POLICY_ID, MAX_INHERITANCE_DEPTH } from '../../rbac'
import { conditionsOf, effectiveScopeOf } from '../../rbac/rbac.libs'
import type { AccessControl } from '../../types'
import { PatternMap } from './compiled.patterns'
import { CellKind, type CompiledTable, type DynamicPolicyGroup, type RbacGrant } from './compiled.types'

/** Not a literal string: `'*'`, or an action/resource prefix pattern (`'foo:*'`, `'foo.*'`). */
function isWildcard(v: string): boolean {
  return v === '*' || v.endsWith(':*') || v.endsWith('.*')
}

/** `targets.roles`, or `undefined` when the policy applies regardless of role. */
function targetRolesOf(policy: AccessControl.IPolicy): readonly string[] | undefined {
  return policy.targets?.roles?.length ? policy.targets.roles : undefined
}

/** What stops `list` from being read as a list of text, if anything. */
function textListProblem(name: string, list: unknown): string | undefined {
  if (!Array.isArray(list)) return `\`${name}\` is not an array`
  // SECURITY: anything else matches no request, so a deny on it would never apply. `entries()` also sees a hole.
  for (const [i, item] of list.entries()) if (typeof item !== 'string') return `\`${name}[${i}]\` is not a string`
  return undefined
}

/** What stops the compiler from reading a policy, if anything. */
function policyProblem(policy: AccessControl.IPolicy): string | undefined {
  if (!Array.isArray(policy.rules)) return '`rules` is missing or not an array'
  if (policy.targets != null) {
    // SECURITY: read as "no targets", the policy would apply to everyone.
    if (typeof policy.targets !== 'object' || Array.isArray(policy.targets)) return '`targets` is not an object'
    for (const key of ['actions', 'resources', 'roles'] as const) {
      const list = policy.targets[key]
      const problem = list == null ? undefined : textListProblem(`targets.${key}`, list)
      if (problem !== undefined) return problem
    }
  }
  for (const [index, rule] of policy.rules.entries()) {
    const at = typeof rule?.id === 'string' ? `rule ${JSON.stringify(rule.id)}` : `rule at index ${index}`
    if (rule === null || typeof rule !== 'object') return `${at} is not an object`
    const problem = textListProblem('actions', rule.actions) ?? textListProblem('resources', rule.resources)
    if (problem !== undefined) return `${at}: ${problem}`
  }
  return undefined
}

/** Refuses, by its id or its place, a policy the compiler cannot read. See `IAM_POLICY_COMPILE_FAILED`. */
function assertReadablePolicy(policy: AccessControl.IPolicy, index: number): void {
  const at = `policy at index ${index}`
  if (policy === null || typeof policy !== 'object') {
    throwIamError('IAM_POLICY_COMPILE_FAILED', { policyId: '<unnamed>', detail: `${at} is not an object` })
  }
  const detail = policyProblem(policy)
  if (detail === undefined) return
  if (typeof policy.id === 'string') throwIamError('IAM_POLICY_COMPILE_FAILED', { policyId: policy.id, detail })
  throwIamError('IAM_POLICY_COMPILE_FAILED', { policyId: '<unnamed>', detail: `${at}: ${detail}` })
}

/** What stops the compiler from walking a role, if anything. */
function roleProblem(role: AccessControl.IRole): string | undefined {
  if (role === null || typeof role !== 'object') return ' is not an object'
  // SECURITY: without one it would be held by whoever has `undefined` among their roles.
  if (typeof role.id !== 'string') return ': `id` is not a string'
  if (!Array.isArray(role.permissions)) return ': `permissions` is not an array'
  // SECURITY: text can be walked too, one parent per letter, and a role with that id would lend its permissions. A parent
  // that is not text is inherited by nobody, so a deny on the role it was meant to name is missed.
  const inherits = role.inherits == null ? undefined : textListProblem('inherits', role.inherits)
  if (inherits !== undefined) return `: ${inherits}`
  for (let i = 0; i < role.permissions.length; i++) {
    const perm = role.permissions[i]
    if (perm === null || typeof perm !== 'object') return `: permission at index ${i} is not an object`
    if (typeof perm.action !== 'string') return `: permission at index ${i}: \`action\` is not a string`
    if (typeof perm.resource !== 'string') return `: permission at index ${i}: \`resource\` is not a string`
  }
  return undefined
}

/** As {@link assertReadablePolicy}, for a role. It is reported under the policy the interpreter turns roles into. */
function assertReadableRole(role: AccessControl.IRole, index: number): void {
  const problem = roleProblem(role)
  if (problem === undefined) return
  const at = typeof role?.id === 'string' ? `role ${JSON.stringify(role.id)}` : `role at index ${index}`
  throwIamError('IAM_POLICY_COMPILE_FAILED', { policyId: IAM_RBAC_POLICY_ID, detail: `${at}${problem}` })
}

/**
 * Throws for the first stored row that cannot be read, since adapter rows and hand-written configs do not honour the
 * types.
 * SECURITY: the interpreter needs this as much as the table. It passes over a deny whose action is not text.
 */
export function assertReadableRows(
  policies: readonly AccessControl.IPolicy[],
  roles: readonly AccessControl.IRole[],
): void {
  policies.forEach(assertReadablePolicy)
  roles.forEach(assertReadableRole)
}

/**
 * True when a policy must stay out of the flat model: an unknown algorithm, or a wildcard/prefix action or resource
 * in a rule or in `targets`, which matches unindexed requests. Literal and role-only `targets` still compile.
 */
function isResidualPolicy(policy: AccessControl.IPolicy): boolean {
  // SECURITY: cell kind comes from `rule.effect` alone, so an unknown algorithm could compile a deny-carrying
  // policy to CONST_ALLOW. `evaluatePolicyFast` rejects it the way the interpreter does.
  if (!isAlgorithm(policy.algorithm)) return true
  // SECURITY: the flat model reads `rule.effect` as allow-or-else, the combiners read it as two positive tests.
  // Rather than pick one for an unvalidated row, hand it to `evaluatePolicyFast`, which refuses it.
  if (policy.rules.some((rule) => !isRuleEffect(rule.effect))) return true
  // SECURITY: the flat model never reads `rule.priority`, so a CONST_ALLOW cell answers where the ranked
  // algorithms refuse a non-finite one.
  if (ranksByPriority(policy.algorithm) && policy.rules.some((rule) => !Number.isFinite(rule.priority))) return true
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
 * Compiles roles and policies into a flat lookup table. ABAC and RBAC stay separate votes, combined in `lookup()`.
 * Throws `IAM_POLICY_COMPILE_FAILED` on a malformed policy or role.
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
    else residualPolicies.push({ ...policy, rules: [...policy.rules] })
  }
  // SECURITY: of two roles with one id the last counts, as in the interpreter. Nobody holds the other, so it must not
  // count as "some role grants this", or a default allow fails open.
  const roles = [...new Map(roleRows.map((role) => [role.id, role])).values()]

  const actionSet = new Set<string>()
  const resourceSet = new Set<string>()
  for (const role of roles) {
    for (const perm of role.permissions) {
      if (isWildcardPermission(perm)) continue
      actionSet.add(perm.action)
      resourceSet.add(perm.resource)
    }
  }
  for (const policy of flatPolicies) {
    for (const rule of policy.rules) {
      for (const a of rule.actions) actionSet.add(a)
      for (const r of rule.resources) resourceSet.add(r)
    }
  }

  const actions = [...actionSet]
  const resources = [...resourceSet]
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

      const grant: RbacGrant = { scope, conditions, triedBy: 0 }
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
    const policyRules = new Map<number, AccessControl.IRule[]>()
    for (const rule of policy.rules) {
      // SECURITY: wider than "has a condition": a group that never matches, or with unknown keys, is not always true.
      const conditional = !matchesUnconditionally(rule.conditions) || targetRoles !== undefined
      const ruleKind = conditional
        ? CellKind.DYNAMIC
        : rule.effect === 'allow'
          ? CellKind.CONST_ALLOW
          : CellKind.CONST_DENY
      for (const act of rule.actions) {
        for (const res of rule.resources) {
          // Literal targets.actions/resources, resolved once here instead of per request as in policyApplies().
          if (!policyTargetsActionResource(policy, act, res)) continue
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
  }
}

export { CellKind }
