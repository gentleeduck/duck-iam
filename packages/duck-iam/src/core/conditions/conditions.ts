import { throwIamError } from '../errors'
import { toErrorText } from '../errors/normalize'
import type { AccessControl, IamPrimitives, IamRequest } from '../types'
import {
  definesKey,
  evalCondition,
  groupKeyOf,
  holdsNothing,
  isCondition,
  isOperator,
  MAX_CONDITION_DEPTH,
  ops,
  refuseConditionItem,
  refuseGroupKeys,
  resolveValue,
} from './conditions.libs'

/**
 * Applies one raw operator to two already-resolved operands, for linters and condition previews.
 * SECURITY: has none of `evalCondition`'s guards (`$`-pattern refusal, operand types); never use it to decide access.
 * @param op - The operator to apply.
 * @param fieldValue - Left-hand side, already resolved from the request.
 * @param condValue - Right-hand side, already resolved.
 * @throws When `op` is not an operator, so a linter cannot report an inherited name as satisfied.
 */
export function evaluateOperator(
  op: AccessControl.Operator,
  fieldValue: IamPrimitives.AttributeValue,
  condValue: IamPrimitives.AttributeValue,
): boolean {
  if (!isOperator(op)) {
    throwIamError('IAM_CONDITION_OPERATOR_UNKNOWN', { operator: toErrorText(op) })
  }
  return ops[op](fieldValue, condValue)
}

/** Resolves a `$`-reference in a condition value against the request; other values pass through unchanged. */
export function resolveConditionValue(
  req: IamRequest.IAccessRequest,
  value: IamPrimitives.AttributeValue,
): IamPrimitives.AttributeValue {
  return resolveValue(req, value)
}

/**
 * Evaluate a single condition or condition group item, dispatching to the appropriate handler.
 * SECURITY: an item that is not an object, a hole read as `undefined` included, is refused by
 * {@link refuseConditionItem}; `isCondition` would throw a bare `TypeError` on it.
 */
function evalItem(
  req: IamRequest.IAccessRequest,
  item: AccessControl.ICondition | AccessControl.IConditionGroup | undefined,
  depth: number,
  caches?: { regex?: Map<string, RegExp>; path?: Map<string, string[] | null> },
): boolean {
  if (item === null || typeof item !== 'object') refuseConditionItem(item)
  return isCondition(item) ? evalCondition(req, item, caches) : evalConditionGroup(req, item, depth, caches)
}

/**
 * Returns a group's items, throwing when the key holds a non-array.
 * SECURITY: throwing makes it Indeterminate; reading a broken `none` as empty would satisfy the group.
 */
function assertItems(
  items: unknown,
  key: 'all' | 'any' | 'none',
): ReadonlyArray<AccessControl.ICondition | AccessControl.IConditionGroup> {
  if (!Array.isArray(items)) {
    throwIamError('IAM_CONDITION_ITEMS_NOT_ARRAY', { key })
  }
  return items
}

/**
 * Evaluates an `all` (AND) / `any` (OR) / `none` (NOR) condition tree against the request.
 * SECURITY: too deep, a non-object, more than one of the three keys, or unknown keys throw
 * `IAM_CONDITION_GROUP_INVALID`; `false` would retire a deny rule.
 * @param req - The access request providing field values.
 * @param group - The condition group to evaluate.
 * @param depth - Current recursion depth (internal, do not set).
 * @param caches - Optional per-Engine regex / path caches; falls back to the module-global ones.
 */
export function evalConditionGroup(
  req: IamRequest.IAccessRequest,
  group: AccessControl.IConditionGroup,
  depth = 0,
  caches?: { regex?: Map<string, RegExp>; path?: Map<string, string[] | null> },
): boolean {
  if (depth >= MAX_CONDITION_DEPTH) {
    throwIamError('IAM_CONDITION_GROUP_INVALID', {
      reason: 'depth',
      detail: `condition nesting exceeds ${MAX_CONDITION_DEPTH}`,
    })
  }

  // SECURITY: `in` throws a bare TypeError on a non-object, so the key tests below cannot report one. Indeterminate.
  if (group === null || typeof group !== 'object') {
    throwIamError('IAM_CONDITION_GROUP_INVALID', {
      reason: 'unknown-keys',
      detail: `condition group is not an object (saw ${typeof group})`,
    })
  }

  // SECURITY: refused as the validators refuse it. Read by one of its keys, it would pass over the others.
  const key = groupKeyOf(group)
  if (key === null) refuseGroupKeys(group)

  // SECURITY: by index, so a hole is read as `undefined` and refused; `every` and `some` pass over one. Each stops at
  // the item that settles the group, as they do.
  if (key === 'all') {
    const items = assertItems(group.all, 'all')
    for (let i = 0; i < items.length; i++) if (!evalItem(req, items[i], depth + 1, caches)) return false
    return true
  }

  if (key === 'any') {
    const items = assertItems(group.any, 'any')
    for (let i = 0; i < items.length; i++) if (evalItem(req, items[i], depth + 1, caches)) return true
    return false
  }

  if (key === 'none') {
    const items = assertItems(group.none, 'none')
    for (let i = 0; i < items.length; i++) if (evalItem(req, items[i], depth + 1, caches)) return false
    return true
  }

  // `{}` means no conditions, which is unconditionally true.
  if (holdsNothing(group)) return true

  // Unknown keys (a typo, a hand-edited row), or a leaf: "no conditions" would grant and `false` would retire a deny,
  // so throw. A leaf whose keys sit behind getters has none of its own, so they are named by what it answers to.
  const keys = Object.keys(group)
  const named = keys.length > 0 ? keys : ['field', 'operator', 'value'].filter((key) => key in group)
  throwIamError('IAM_CONDITION_GROUP_INVALID', {
    reason: 'unknown-keys',
    detail: `condition group has no recognised key (saw ${named.join(', ')})`,
  })
}

/**
 * Whether {@link evalConditionGroup} returns `true` for this group on any request: `{}`, empty `all`, empty `none`.
 * WARN: an empty `any` is always `false`, not unconditional, and a group whose keys it refuses is neither; the keys
 * must be read as `evalConditionGroup` reads them, or the compiled table makes a constant cell of a refused group.
 */
export function matchesUnconditionally(group: AccessControl.IConditionGroup | undefined): boolean {
  if (group === null || typeof group !== 'object') return false
  // PERF: a group with `any`, or with a list that has items, is not unconditional whatever else it holds, so its other
  // keys are read only for an empty list or no list. Indexing a policy and compiling the table ask this of every rule.
  if (definesKey(group, 'any')) return false
  const items: unknown = definesKey(group, 'all') ? group.all : definesKey(group, 'none') ? group.none : undefined
  if (items !== undefined && !(Array.isArray(items) && items.length === 0)) return false
  const key = groupKeyOf(group)
  if (key === 'all') return Array.isArray(group.all) && group.all.length === 0
  if (key === 'none') return Array.isArray(group.none) && group.none.length === 0
  return key === '' && holdsNothing(group)
}

/**
 * Whether a condition is true for every request it can answer, read from the condition alone: `nin` against an empty
 * list, since nothing is a member of it. A field it cannot compare still makes it Indeterminate.
 * NOTE: the builders' refusal of a rule that configured nothing and the engine's report of a rule no request can reach
 * read a condition by this pair, so they cannot disagree on one.
 */
export function leafAlwaysHolds(leaf: object): boolean {
  return Reflect.get(leaf, 'operator') === 'nin' && isEmptyListValue(Reflect.get(leaf, 'value'))
}

/** Whether a condition is false for every request: `in` against an empty list. See {@link leafAlwaysHolds}. */
export function leafNeverHolds(leaf: object): boolean {
  return Reflect.get(leaf, 'operator') === 'in' && isEmptyListValue(Reflect.get(leaf, 'value'))
}

function isEmptyListValue(value: unknown): boolean {
  return Array.isArray(value) && value.length === 0
}
