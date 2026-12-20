import { isCondition, isUserSourcedValue } from '../conditions/conditions.libs'
import type { AccessControl } from '../types'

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
