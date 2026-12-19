/** biome-ignore-all lint/style/noNonNullAssertion: hot-path index iteration is guarded by `i < arr.length`. */

import { matchesUnconditionally } from '../../conditions/conditions'
import { throwIamError } from '../../errors'
import { combiners, isRuleEffect, policyTargetsActionResource, ranksByPriority } from '../../evaluate/evaluate.libs'
import { IAM_RBAC_POLICY_ID, MAX_INHERITANCE_DEPTH, rolesToPolicy } from '../../rbac'
import type { AccessControl } from '../../types'
import { CellKind, type CompiledTable, type DynamicPolicyGroup, type RbacGrant } from './compiled.types'

/** Not a literal string: `'*'`, or an action/resource prefix pattern (`'foo:*'`, `'foo.*'`). */
function isWildcard(v: string): boolean {
  return v === '*' || v.endsWith(':*') || v.endsWith('.*')
}

/**
 * True unless the group matches every request unconditionally, so the rule cannot become a static cell.
 * SECURITY: wider than "has a clause": a never-matching group (`{ any: [] }`, unknown keys) is not static-true either.
 */
function hasConditions(group: AccessControl.IConditionGroup): boolean {
  return !matchesUnconditionally(group)
}

/** `targets.roles`, or `undefined` when the policy applies regardless of role. */
function targetRolesOf(policy: AccessControl.IPolicy): readonly string[] | undefined {
  return policy.targets?.roles?.length ? policy.targets.roles : undefined
}

/**
 * Rejects, by policy id, a shape the compiler cannot walk: `rules`, `actions` or `resources` not an array.
 * Runs first, since adapter rows and hand-written configs do not honour the types. See `IAM_POLICY_COMPILE_FAILED`.
 */
function assertCompilablePolicy(policy: AccessControl.IPolicy): void {
  const policyId = typeof policy.id === 'string' ? policy.id : '<unnamed>'
  if (!Array.isArray(policy.rules)) {
    throwIamError('IAM_POLICY_COMPILE_FAILED', { policyId, detail: '`rules` is missing or not an array' })
  }
  let index = 0
  for (const rule of policy.rules) {
    const at = typeof rule?.id === 'string' ? `rule ${JSON.stringify(rule.id)}` : `rule at index ${index}`
    index++
    if (rule === null || typeof rule !== 'object') {
      throwIamError('IAM_POLICY_COMPILE_FAILED', { policyId, detail: `${at} is not an object` })
    }
    if (!Array.isArray(rule.actions)) {
      throwIamError('IAM_POLICY_COMPILE_FAILED', { policyId, detail: `${at}: \`actions\` is not an array` })
    }
    if (!Array.isArray(rule.resources)) {
      throwIamError('IAM_POLICY_COMPILE_FAILED', { policyId, detail: `${at}: \`resources\` is not an array` })
    }
  }
}

/** What stops the compiler from walking a role, if anything. */
function roleProblem(role: AccessControl.IRole): string | undefined {
  if (role === null || typeof role !== 'object') return ' is not an object'
  if (!Array.isArray(role.permissions)) return ': `permissions` is not an array'
  // SECURITY: text can be walked too, one parent per letter, and a role with that id would lend its permissions.
  if (role.inherits != null && !Array.isArray(role.inherits)) return ': `inherits` is not an array'
  for (let i = 0; i < role.permissions.length; i++) {
    const perm = role.permissions[i]
    if (perm === null || typeof perm !== 'object') return `: permission at index ${i} is not an object`
    if (typeof perm.action !== 'string') return `: permission at index ${i}: \`action\` is not a string`
    if (typeof perm.resource !== 'string') return `: permission at index ${i}: \`resource\` is not a string`
  }
  return undefined
}

/** As {@link assertCompilablePolicy}, for a role. It is reported under the policy the interpreter turns roles into. */
function assertCompilableRole(role: AccessControl.IRole, index: number): void {
  const problem = roleProblem(role)
  if (problem === undefined) return
  const at = typeof role?.id === 'string' ? `role ${JSON.stringify(role.id)}` : `role at index ${index}`
  throwIamError('IAM_POLICY_COMPILE_FAILED', { policyId: IAM_RBAC_POLICY_ID, detail: `${at}${problem}` })
}

/**
 * True when a policy must stay out of the flat model: an unknown algorithm, or a wildcard/prefix action or resource
 * in a rule or in `targets`, which matches unindexed requests. Literal and role-only `targets` still compile.
 */
function isResidualPolicy(policy: AccessControl.IPolicy): boolean {
  // SECURITY: cell kind comes from `rule.effect` alone, so an unknown algorithm could compile a deny-carrying
  // policy to CONST_ALLOW. `evaluatePolicyFast` rejects it the way the interpreter does.
  if (!Object.hasOwn(combiners, policy.algorithm)) return true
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

/** A wildcarded action or resource cannot become fixed cells, so the permission stays in `rbacResidual`. */
function isWildcardPermission(perm: AccessControl.IPermission): boolean {
  return isWildcard(perm.action) || isWildcard(perm.resource)
}

/** `perm.scope ?? role.scope`, with `'*'` read as unscoped, matching `rolesToPolicy`. */
function effectiveScopeOf(perm: AccessControl.IPermission, role: AccessControl.IRole): string | undefined {
  const effectiveScope = perm.scope ?? role.scope
  return effectiveScope === undefined || effectiveScope === '*' ? undefined : effectiveScope
}

/** Eligible for the `allow` mask bit: literal action and resource, no conditions, no effective scope. */
function isSimplePermission(perm: AccessControl.IPermission, role: AccessControl.IRole): boolean {
  if (isWildcardPermission(perm)) return false
  if (perm.conditions && hasConditions(perm.conditions)) return false
  return effectiveScopeOf(perm, role) === undefined
}

/**
 * For each role, the indexes of every role that holds its permissions: itself, and whatever reaches it through
 * `inherits` within `MAX_INHERITANCE_DEPTH`. A role shadowed by a later one with its id is held by nobody.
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
  roles: readonly AccessControl.IRole[],
  policies: readonly AccessControl.IPolicy[],
  policyCombine: AccessControl.PolicyCombine,
  scopeMode: 'flat' | 'hierarchical' = 'flat',
): CompiledTable {
  const flatPolicies: AccessControl.IPolicy[] = []
  const residualPolicies: AccessControl.IPolicy[] = []
  for (const policy of policies) {
    assertCompilablePolicy(policy)
    if (isResidualPolicy(policy)) residualPolicies.push(policy)
    else flatPolicies.push(policy)
  }
  for (let i = 0; i < roles.length; i++) assertCompilableRole(roles[i]!, i)

  // RBAC's residual source: only wildcarded permissions, with ids/inherits/scope kept so inheritance resolves.
  // Not in `residualPolicies`: it is one of three sources of the single RBAC vote (see compiled.types.ts).
  const filteredRoles: AccessControl.IRole[] = roles.map((role) => ({
    ...role,
    permissions: role.permissions.filter((perm) => isWildcardPermission(perm)),
  }))
  const rbacResidualPolicy = rolesToPolicy(filteredRoles, scopeMode)
  const rbacResidual = rbacResidualPolicy.rules.length > 0 ? rbacResidualPolicy : null

  const hasRbacSource = roles.some((role) => role.permissions.length > 0)

  const hasFlatSource = flatPolicies.length > 0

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
  const touched = new Uint8Array(n)
  const dynamic: (readonly DynamicPolicyGroup[] | undefined)[] = new Array(n)

  // Fills only `allow` and `rbacDynamic`; `kind`/`touched` stay ABAC-only, and RBAC votes separately in `lookup()`.
  const holders = holdersOf(roles, roleId)
  const words = Math.ceil(roles.length / 32)
  const allowRow = new Int32Array(n).fill(-1)
  const plainGrants: { row: number; holders: readonly number[] }[] = []
  let rows = 0
  const rbacDynamic: (Map<string, RbacGrant[]> | undefined)[] = new Array(n)
  for (let i = 0; i < roles.length; i++) {
    // SECURITY: a grant nobody holds must not count as "some role grants this", or a default allow fails open.
    if (holders[i]!.length === 0) continue
    const role = roles[i]!
    for (const perm of role.permissions) {
      if (isWildcardPermission(perm)) continue // stays fully in rbacResidual, no cell
      const idx = actionId.get(perm.action)! * nR + resourceId.get(perm.resource)!

      if (isSimplePermission(perm, role)) {
        if (allowRow[idx] === -1) allowRow[idx] = rows++
        plainGrants.push({ row: allowRow[idx]!, holders: holders[i]! })
        continue
      }

      const grant: RbacGrant = {
        scope: effectiveScopeOf(perm, role),
        conditions: perm.conditions,
        triedBy: 0,
      }
      const byRole = rbacDynamic[idx] ?? new Map<string, RbacGrant[]>()
      rbacDynamic[idx] = byRole
      for (const holder of holders[i]!) {
        const { id } = roles[holder]!
        const grants = byRole.get(id)
        if (grants) grants.push(grant)
        else byRole.set(id, [grant])
      }
    }
  }
  const allow = new Uint32Array(rows * words)
  for (const grant of plainGrants) {
    for (const holder of grant.holders) allow[grant.row * words + (holder >> 5)]! |= 1 << (holder & 31)
  }

  const allowIndices = new Set<number>()
  const denyIndices = new Set<number>()
  // Every rule touching a cell, conditional or not, grouped per policy, so conflicted cells have groups too.
  const groupsByIdx = new Map<number, DynamicPolicyGroup[]>()

  for (const policy of flatPolicies) {
    // Role-targeted: answer depends on the subject's roles, so it can never be a CONST cell.
    const targetRoles = targetRolesOf(policy)
    const policyRules = new Map<number, AccessControl.IRule[]>()
    for (const rule of policy.rules) {
      const conditional = hasConditions(rule.conditions) || targetRoles !== undefined
      for (const act of rule.actions) {
        for (const res of rule.resources) {
          // Literal targets.actions/resources, resolved once here instead of per request as in policyApplies().
          if (!policyTargetsActionResource(policy, act, res)) continue
          const a = actionId.get(act)
          const r = resourceId.get(res)
          if (a === undefined || r === undefined) continue
          const idx = a * nR + r
          touched[idx] = 1
          if (conditional) {
            kind[idx] = CellKind.DYNAMIC
          } else if (rule.effect === 'allow') {
            allowIndices.add(idx)
            if (kind[idx] !== CellKind.DYNAMIC) kind[idx] = CellKind.CONST_ALLOW
          } else {
            denyIndices.add(idx)
          }
          const bucket = policyRules.get(idx)
          if (bucket) bucket.push(rule)
          else policyRules.set(idx, [rule])
        }
      }
    }
    for (const [idx, rules] of policyRules) {
      const group: DynamicPolicyGroup = { policyId: policy.id, algorithm: policy.algorithm, rules, policy, targetRoles }
      const existing = groupsByIdx.get(idx)
      if (existing) existing.push(group)
      else groupsByIdx.set(idx, [group])
    }
  }

  // Allow and deny on one cell: DYNAMIC, so each policy's combiner and then the cross-policy combine decide.
  for (const idx of allowIndices) {
    if (denyIndices.has(idx)) kind[idx] = CellKind.DYNAMIC
  }

  // Only policies with a rule at this cell vote here (see abacFlatVote's `touched === 0` -> null).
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
    touched,
    allowRow,
    allow,
    words,
    dynamic,
    rbacDynamic,
    hasFlatSource,
    hasRbacSource,
    rbacResidual,
    residualPolicies,
  }
}

export { CellKind }
