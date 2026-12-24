import { textListProblem } from '../../shared/text-list'
import { throwIamError } from '../errors'
import type { AccessControl } from '../types'
import {
  effectiveScopeOf,
  IAM_RBAC_POLICY_ID,
  MAX_INHERITANCE_DEPTH,
  markGrantOrigin,
  roleOutOfReach,
  textCondition,
} from './rbac.libs'

export { IAM_RBAC_POLICY_ID, MAX_INHERITANCE_DEPTH }

/** A permission paired with the role that declared it. */
interface OwnedPermission {
  readonly owner: AccessControl.IRole
  readonly perm: AccessControl.IRole['permissions'][number]
}

/**
 * Flatten role inheritance into parent-first permissions, bounded by {@link MAX_INHERITANCE_DEPTH}.
 * NOTE: `seen` keeps each role's shallowest depth so `inherits` order can't change the result; it also cuts cycles.
 */
function collectPermissions(
  roleId: string,
  rolesMap: Map<string, AccessControl.IRole>,
  seen = new Map<string, number>(),
  depth = 0,
): OwnedPermission[] {
  if (depth > MAX_INHERITANCE_DEPTH) return []
  const best = seen.get(roleId)
  if (best !== undefined && best <= depth) return []
  seen.set(roleId, depth)

  const role = rolesMap.get(roleId)
  if (!role) return []

  const inherited = (role.inherits ?? []).flatMap((parent) => collectPermissions(parent, rolesMap, seen, depth + 1))

  // Re-reached shallower: re-expand its ancestors, but its own permissions were already emitted.
  if (best !== undefined) return inherited

  // NOTE: a permission keeps its declaring role, whose scope applies. `compileTable` never flattens inheritance.
  return [...inherited, ...role.permissions.map((perm) => ({ owner: role, perm }))]
}

/**
 * Depth of a role permission's own condition group: `rolesToPolicy` nests it one `all` below the base conditions.
 * WARN: anything checking permission conditions outside the generated policy must start here, not `0`, or the
 * engines disagree at `MAX_CONDITION_DEPTH`.
 */
export const IAM_RBAC_CONDITION_DEPTH = 1

/**
 * Convert RBAC roles into an ABAC policy: each permission becomes a rule gated on `subject.roles` containing the role.
 *
 * @param roles     - Every role definition.
 * @param scopeMode - `IConfig.scopeMode`: `'hierarchical'` lets a role-declared scope cover its descendants, as it
 *                    does for assignments; `'flat'` (default) needs an exact match.
 * @returns A synthetic {@link AccessControl.IPolicy} with one allow rule per permission.
 */
export function rolesToPolicy(
  roles: AccessControl.IRole[],
  scopeMode: 'flat' | 'hierarchical' = 'flat',
): AccessControl.IPolicy {
  const rolesMap = new Map(roles.map((r) => [r.id, r]))
  const rules: AccessControl.IRule[] = []
  // Sequential rule ids stay unique even when role, action, or resource names contain `.`.
  let ruleSeq = 0

  for (const role of roles) {
    const allPerms = collectPermissions(role.id, rolesMap)

    for (const { owner, perm } of allPerms) {
      const baseConditions: (AccessControl.ICondition | AccessControl.IConditionGroup)[] = [
        textCondition('subject.roles', 'contains', role.id),
      ]

      const scope = effectiveScopeOf(perm, owner)
      if (scope !== undefined) {
        const exact = textCondition('scope', 'eq', scope)
        // Hierarchical: the exact scope or anything under `scope + '.'`, as `scopeAncestors` does for assignments. So
        // `''` is exact here too: it has no descendants, and `scopeCovers` gives the table the same answer.
        baseConditions.push(
          scopeMode === 'hierarchical' && scope !== ''
            ? { any: [exact, textCondition('scope', 'starts_with', `${scope}.`)] }
            : exact,
        )
      }

      // SECURITY: pass the author's group whole; `evalConditionGroup` refuses an unknown group key rather than
      // guessing, and flattening it here would change which key it sees.
      // Base conditions get their own `all` so the author's group sits at the same depth whatever its key.
      // Only an absent one is no conditions, as in `conditionsOf`.
      const conditions =
        perm.conditions == null ? { all: baseConditions } : { all: [{ all: baseConditions }, perm.conditions] }

      const rule: AccessControl.IRule = {
        id: `__rbac__#${ruleSeq++}`,
        effect: 'allow',
        // The `${role.name}: ` prefix identifies the holder and is filtered on;
        // the inherited-from note goes after it so that prefix stays intact.
        description:
          owner.id === role.id
            ? `${role.name}: ${perm.action} on ${perm.resource}`
            : `${role.name}: ${perm.action} on ${perm.resource} (via ${owner.name})`,
        priority: 10,
        actions: [perm.action],
        resources: [perm.resource],
        conditions,
      }
      markGrantOrigin(rule, { permission: { action: perm.action, resource: perm.resource }, roleId: owner.id })
      rules.push(rule)
    }
  }

  return {
    id: IAM_RBAC_POLICY_ID,
    name: 'RBAC Policies',
    description: 'Auto-generated from role definitions',
    algorithm: 'allow-overrides',
    rules,
  }
}

/**
 * Walk `inherits` from each assigned role into the closed set of effective role IDs. Inherited IDs with no definition
 * are dropped; assigned IDs are kept.
 *
 * @param assignedRoles Role IDs directly assigned to the subject.
 * @param allRoles      Every role definition, used to resolve `inherits`: a list, or a map by id, which spares
 *   indexing the list again when many subjects are resolved against one.
 * @param reportUndefinedAssigned Called with an assigned ID no role defines. Kept as an effective role, but its
 *   `inherits` cannot be walked, so every role it would have conferred is absent with nothing else to show it.
 * @returns Closed set of effective role IDs (assigned + defined inherited), depth first.
 * @throws `IAM_INHERITANCE_TOO_DEEP` when an inherited role is more than {@link MAX_INHERITANCE_DEPTH} levels up,
 *   `IAM_POLICY_COMPILE_FAILED` when one of the roles has an `inherits` that cannot be read, and `IAM_VALIDATION_FAILED`
 *   when `assignedRoles` is not a list of text.
 */
export function resolveEffectiveRoles(
  assignedRoles: string[],
  allRoles: AccessControl.IRole[] | ReadonlyMap<string, AccessControl.IRole>,
  reportUndefinedAssigned?: (roleId: string) => void,
): string[] {
  const problem = textListProblem('assignedRoles', assignedRoles)
  if (problem !== undefined) throwIamError('IAM_VALIDATION_FAILED', { kind: 'request', issues: [problem] })

  const rolesMap = Array.isArray(allRoles) ? new Map(allRoles.map((r) => [r.id, r])) : allRoles
  if (reportUndefinedAssigned) {
    for (const roleId of assignedRoles) if (!rolesMap.has(roleId)) reportUndefinedAssigned(roleId)
  }
  // SECURITY: refused, not cut short. The roles below still grant, so only the denies on the missing role would be lost.
  const tooFar = roleOutOfReach(assignedRoles, rolesMap)
  if (tooFar) throwIamError('IAM_INHERITANCE_TOO_DEEP', { ...tooFar, limit: MAX_INHERITANCE_DEPTH })

  // Depth first: a role, then what it inherits, in the order it names them.
  const held = new Set<string>()
  const next = [...assignedRoles].reverse()
  for (let id = next.pop(); id !== undefined; id = next.pop()) {
    if (held.has(id)) continue
    held.add(id)
    // SECURITY: drop an inherited id with no definition (a `DANGLING_INHERIT`, e.g. a deleted role still inherited), or
    // it matches ABAC `subject.roles contains` rules as a phantom. An assigned one is operator-written: keep it.
    const inherits = rolesMap.get(id)?.inherits ?? []
    for (let i = inherits.length - 1; i >= 0; i--) {
      const parent = inherits[i]
      if (parent !== undefined && rolesMap.has(parent)) next.push(parent)
    }
  }
  return [...held]
}
