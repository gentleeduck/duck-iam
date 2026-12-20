import { isCondition, isUserSourcedValue } from '../conditions/conditions.libs'
import type { AccessControl } from '../types'

/**
 * How many levels up `inherits` is followed. `resolveEffectiveRoles` refuses a chain that leads further.
 * Not configurable, so every adapter and validator agrees on one limit.
 */
export const MAX_INHERITANCE_DEPTH = 32

/** What {@link closeOverInherits} finds. */
interface IClosedRoles {
  readonly held: readonly string[]
  /** An inherited role that is too far up to be in `held`, if there is one, and the assigned role it was met from. */
  readonly outOfReach?: { readonly roleId: string; readonly inherited: string }
}

/**
 * The `assigned` roles and every role they inherit, up to {@link MAX_INHERITANCE_DEPTH} levels up. An inherited id with
 * no definition is dropped, an assigned one is kept.
 * SECURITY: never use `held` without looking at `outOfReach`. A list that misses a role looks complete, and a deny on
 * that role then does not apply.
 */
export function closeOverInherits(
  assigned: readonly string[],
  rolesMap: ReadonlyMap<string, AccessControl.IRole>,
): IClosedRoles {
  // NOTE: each role with the shallowest depth it was met at, as in `collectPermissions`. Without the depth, a role first
  // met near the limit would not be walked again from a shorter way in.
  const depths = new Map<string, number>()
  const pastLimit = new Map<string, string>()

  function walk(id: string, depth: number, roleId: string): void {
    const role = rolesMap.get(id)
    // SECURITY: drop an inherited id with no definition (a `DANGLING_INHERIT`, e.g. a deleted role still inherited), or
    // it matches ABAC `subject.roles contains` rules as a phantom. Depth 0 is an operator-written assignment: keep it.
    if (role === undefined && depth > 0) return
    if (depth > MAX_INHERITANCE_DEPTH) {
      pastLimit.set(id, roleId)
      return
    }
    const best = depths.get(id)
    if (best !== undefined && best <= depth) return
    depths.set(id, depth)
    for (const parent of role?.inherits ?? []) walk(parent, depth + 1, roleId)
  }
  for (const roleId of assigned) walk(roleId, 0, roleId)

  const held = [...depths.keys()]
  // Asked last, since a role that is too far up one way may have been met another way.
  for (const [inherited, roleId] of pastLimit) {
    if (!depths.has(inherited)) return { held, outOfReach: { inherited, roleId } }
  }
  return { held }
}

/**
 * The scope a stored role or permission names. `undefined` when it counts in every scope.
 * SECURITY: only no scope and `'*'` do that. `''` is a real scope, so a truthiness test would make it grant everywhere.
 * NOTE: `null` is no scope: a nullable column, passed on by an adapter that does not validate its rows.
 */
export function namedScope(scope: string | null | undefined): string | undefined {
  return scope === '*' ? undefined : (scope ?? undefined)
}

/** The scope a permission needs: its own, or its declaring role's. */
export function effectiveScopeOf(perm: AccessControl.IPermission, owner: AccessControl.IRole): string | undefined {
  return namedScope(perm.scope ?? owner.scope)
}

/**
 * A permission's conditions as a group. The types ask for one, but a stored row can hold a single condition, and the
 * interpreter reads that as it reads any item of a group.
 * SECURITY: read as a group it would be judged by its other keys, so a stray `all: []` would grant without asking.
 * Only an absent one is no conditions: `''`, `0` and `false` cannot be read, so they must not grant either.
 */
export function conditionsOf({ conditions }: AccessControl.IPermission): AccessControl.IConditionGroup | undefined {
  if (conditions == null) return undefined
  return typeof conditions === 'object' && isCondition(conditions) ? { all: [conditions] } : conditions
}

/**
 * A condition that compares `field` with `text` as it is written, the way the compiled table does.
 * SECURITY: a condition value that starts with `$` is looked up in the request. A list item or a pattern never is.
 */
export function textCondition(
  field: string,
  operator: 'contains' | 'eq' | 'starts_with',
  text: string,
): AccessControl.ICondition {
  if (!isUserSourcedValue(text)) return { field, operator, value: text }
  if (operator !== 'starts_with') return { field, operator: 'in', value: [text] }
  return { field, operator: 'matches', value: `^${text.replace(/\W/g, '\\$&')}` }
}
