import { textListProblem } from '../../shared/text-list'
import { isCondition, isUserSourcedValue, literalCondition } from '../conditions/conditions.libs'
import { throwIamError } from '../errors'
import type { AccessControl } from '../types'

/**
 * Id of the single policy `rolesToPolicy` folds every role permission into.
 * NOTE: the evaluator uses it to tell these independent allow-only grants from an authored policy when a rule throws,
 * and `first-applicable` to put them last. So `validatePolicy` refuses it, and so does the engine for a stored policy.
 */
export const IAM_RBAC_POLICY_ID = '__rbac__'

/**
 * How many levels up `inherits` is followed. `resolveEffectiveRoles` refuses a chain that leads further.
 * Not configurable, so every adapter and validator agrees on one limit.
 */
export const MAX_INHERITANCE_DEPTH = 32

/** What stops the list of parents of a role from being read, if anything. */
export function inheritsProblem({ inherits }: AccessControl.IRole): string | undefined {
  return inherits == null ? undefined : textListProblem('inherits', inherits)
}

/**
 * What stops a stored role from being read, if anything. Worded to follow the name of the role.
 * SECURITY: a role or permission scope that is no text, such as a number, split the two engines. The compiled table
 * read it as a scope and in hierarchical mode allowed below it, while the interpreter denied. Left out or `null`, a
 * scope is none.
 */
export function roleProblem(role: AccessControl.IRole): string | undefined {
  if (role === null || typeof role !== 'object') return ' is not an object'
  // SECURITY: without one it would be held by whoever has `undefined` among their roles.
  if (typeof role.id !== 'string') return ': `id` is not a string'
  if (!Array.isArray(role.permissions)) return ': `permissions` is not an array'
  if (!isScopeOrNone(role.scope)) return ': `scope` is not a string'
  const inherits = inheritsProblem(role)
  if (inherits !== undefined) return `: ${inherits}`
  for (let i = 0; i < role.permissions.length; i++) {
    const perm = role.permissions[i]
    if (perm === null || typeof perm !== 'object') return `: permission at index ${i} is not an object`
    if (typeof perm.action !== 'string') return `: permission at index ${i}: \`action\` is not a string`
    if (typeof perm.resource !== 'string') return `: permission at index ${i}: \`resource\` is not a string`
    if (!isScopeOrNone(perm.scope)) return `: permission at index ${i}: \`scope\` is not a string`
  }
  return undefined
}

/** Whether `scope` is text, or none: left out or `null`. */
function isScopeOrNone(scope: unknown): boolean {
  return scope == null || typeof scope === 'string'
}

/** Refuses the stored role `name`. It is reported under the policy the interpreter turns roles into. */
export function refuseRole(name: string, problem: string): never {
  throwIamError('IAM_POLICY_COMPILE_FAILED', { detail: `${name}${problem}`, policyId: IAM_RBAC_POLICY_ID })
}

/**
 * The ids `role` inherits.
 * SECURITY: throws for a list that cannot be read. Passed over, a parent would be missing from a deny that targets it.
 */
function parentsOf(role: AccessControl.IRole | undefined): readonly string[] {
  if (!role) return []
  const problem = inheritsProblem(role)
  if (problem !== undefined) refuseRole(`role ${JSON.stringify(role.id)}`, `: ${problem}`)
  return role.inherits ?? []
}

/**
 * A role that is inherited from more than {@link MAX_INHERITANCE_DEPTH} levels up, and the `assigned` one it is met
 * from, or `undefined` when every inherited role is within reach. The shortest way up counts, and an id that nothing
 * defines is no role. Throws for a role on the way that cannot be read.
 */
export function roleOutOfReach(
  assigned: readonly string[],
  rolesMap: ReadonlyMap<string, AccessControl.IRole>,
): { readonly roleId: string; readonly inherited: string } | undefined {
  const met = new Map(assigned.map((roleId) => [roleId, { depth: 0, roleId }]))
  // A map also hands out what is added while it is read, so this goes level by level, and meets each role by its
  // shortest way first.
  for (const [id, { depth, roleId }] of met) {
    for (const inherited of parentsOf(rolesMap.get(id))) {
      if (met.has(inherited) || !rolesMap.has(inherited)) continue
      if (depth === MAX_INHERITANCE_DEPTH) return { inherited, roleId }
      met.set(inherited, { depth: depth + 1, roleId })
    }
  }
  return undefined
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
 * SECURITY: a condition value that starts with `$` is looked up in the request. A list item never is, and neither is
 * the value of a condition `literalCondition` made. A pattern would be read as text too, but it stops at
 * `MAX_REGEX_LENGTH` and its input at `MAX_REGEX_INPUT_LENGTH`, where the table compares a scope of any length.
 */
export function textCondition(
  field: string,
  operator: 'contains' | 'eq' | 'starts_with',
  text: string,
): AccessControl.ICondition {
  if (!isUserSourcedValue(text)) return { field, operator, value: text }
  if (operator !== 'starts_with') return { field, operator: 'in', value: [text] }
  return literalCondition(field, operator, text)
}

/** The role that lists a permission, and the permission's action and resource. */
export interface IGrantOrigin {
  readonly roleId: string
  readonly permission: { readonly action: string; readonly resource: string }
}

/**
 * Where each rule `rolesToPolicy` makes keeps its {@link IGrantOrigin}, so a throw of its conditions can name the
 * role to fix.
 * NOTE: `Symbol.for`, so a policy made by another copy of the package is read too. Not enumerable, so no spread, JSON
 * or comparison sees it: a rule copied or written by hand carries none, and names no role.
 */
const GRANT_ORIGIN: unique symbol = Symbol.for('@gentleduck/iam:rbac-grant-origin')

/** Keeps `origin` on `rule`, a rule `rolesToPolicy` is making, under {@link GRANT_ORIGIN}. */
export function markGrantOrigin(rule: AccessControl.IRule, origin: IGrantOrigin): void {
  Object.defineProperty(rule, GRANT_ORIGIN, { value: origin })
}

/**
 * The {@link IGrantOrigin} `rolesToPolicy` kept on `rule`, or `undefined` when it kept none.
 * NOTE: it runs while a throw of the rule is reported. So the mark is read from its descriptor, and a getter under its
 * key never runs; what throws while it is read names no role; and the answer is a copy, so nothing else the rule holds
 * reaches the report.
 */
export function grantOriginOf(rule: AccessControl.IRule): IGrantOrigin | undefined {
  try {
    const origin: unknown = Object.getOwnPropertyDescriptor(rule, GRANT_ORIGIN)?.value
    if (typeof origin !== 'object' || origin === null) return undefined
    const { roleId, permission } = origin as { roleId?: unknown; permission?: unknown }
    if (typeof roleId !== 'string' || typeof permission !== 'object' || permission === null) return undefined
    const { action, resource } = permission as { action?: unknown; resource?: unknown }
    if (typeof action !== 'string' || typeof resource !== 'string') return undefined
    return { permission: { action, resource }, roleId }
  } catch {
    return undefined
  }
}
