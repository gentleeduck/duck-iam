import { textListProblem } from '../../shared/text-list'
import { MAX_CONDITION_DEPTH } from '../conditions/conditions.libs'
import { toErrorText } from '../errors/normalize'
import { IAM_RBAC_CONDITION_DEPTH, MAX_INHERITANCE_DEPTH } from '../rbac'
import { IAM_RBAC_POLICY_ID, roleProblem } from '../rbac/rbac.libs'
import { matchesAction, matchesResource, matchesScope } from '../resolve'
import type { AccessControl } from '../types'
import {
  checkKnownKeys,
  hasControlChar,
  isPlainObjectLike as isPlainObject,
  isReadableWhenStored,
  POLICY_KEYS,
  POLICY_LIMITS,
  readableWhenStored,
  TARGET_KEYS,
  VALID_ALGORITHMS,
  validateConditionGroup,
  validateRuleShape,
  withPatternBudget,
} from './validate.libs'
import type { IamValidate } from './validate.types'

/** A name the saves refuse as blank, as `assertStorableRow` reads one. */
const BLANK_NAME = /^[\s\u0085]*$/u

function isStringArray(v: unknown): v is string[] {
  return textListProblem('', v) === undefined
}

/**
 * Validate role defs: shape, duplicate ids, dangling/circular/too-deep inherits, empty roles, undeclared targets.
 *
 * @param roles    - Untrusted role definitions; a malformed entry is reported, never thrown on.
 * @param declared - Config vocabulary to check grants against; omit it to skip that pass.
 * @returns A {@link IamValidate.IResult} listing any issues found.
 */
export function validateRoles(
  roles: readonly AccessControl.IRole[],
  declared?: IamValidate.IDeclaredSurface,
): IamValidate.IResult {
  const issues: IamValidate.IIssue[] = []
  const roleIds = new Set<string>()

  // Input is untrusted (adapter row, config entry, form body), so a malformed entry is an issue, never a `TypeError`.
  // So is a list that is none: `roles.entries()` threw on text, `null` or `{ roles: [...] }`.
  if (!Array.isArray(roles)) {
    issues.push({ type: 'error', code: 'INVALID_TYPE', message: 'Roles must be an array', path: '' })
    return { valid: false, issues }
  }
  const wellFormed: AccessControl.IRole[] = []
  for (const [index, role] of roles.entries()) {
    // The question the engine asks of each stored role. Whoever holds one that it cannot read is denied everything.
    const problem = roleProblem(role) ?? (role.id === '' ? ': `id` is empty' : undefined)
    if (problem === undefined) {
      wellFormed.push(role)
      continue
    }
    issues.push({
      type: 'error',
      // WARN: reuse `INVALID_TYPE`; consumers switch on the published `ValidationCode` union.
      code: 'INVALID_TYPE',
      message: `Role at index ${index}${problem}`,
      ...(typeof role?.id === 'string' && { roleId: role.id }),
    })
  }

  for (const role of wellFormed) {
    if (roleIds.has(role.id)) {
      issues.push({
        type: 'error',
        code: 'DUPLICATE_ROLE_ID',
        message: `Duplicate role ID "${role.id}"`,
        roleId: role.id,
      })
    }
    roleIds.add(role.id)
  }

  for (const role of wellFormed) {
    for (const parentId of role.inherits ?? []) {
      if (!roleIds.has(parentId)) {
        issues.push({
          type: 'error',
          code: 'DANGLING_INHERIT',
          message: `Role "${role.id}" inherits from "${parentId}" which does not exist`,
          roleId: role.id,
        })
      }
    }
  }

  // Cycles are runtime-safe, since the engine lists each role once, so they are warnings.
  const rolesMap = new Map(wellFormed.map((r) => [r.id, r]))

  const circles = findCircles(rolesMap)

  for (const id of rolesMap.keys()) {
    const cycleAt = circles.get(id)
    if (cycleAt === undefined) continue
    issues.push({
      type: 'warning',
      code: 'CIRCULAR_INHERIT',
      message: `Circular inheritance detected involving role "${id}" (cycle includes "${cycleAt}")`,
      roleId: id,
    })
  }

  for (const role of wellFormed) {
    if (role.permissions.length === 0 && (!role.inherits || role.inherits.length === 0)) {
      issues.push({
        type: 'warning',
        code: 'EMPTY_ROLE',
        message: `Role "${role.id}" has no permissions and no inheritance`,
        roleId: role.id,
      })
    }
  }

  // The engine asks the same of a person's roles and refuses whoever holds such a role, so catch it before deploy.
  const outOfReach = findOutOfReach(rolesMap)

  for (const id of rolesMap.keys()) {
    const inherited = outOfReach.get(id)
    if (inherited === undefined) continue
    issues.push({
      type: 'error',
      code: 'INHERITANCE_TOO_DEEP',
      message: `Role "${id}" inherits "${inherited}" from more than ${MAX_INHERITANCE_DEPTH} levels up, so every check is denied for whoever holds it`,
      roleId: id,
    })
  }

  // `createIam` constrains `engine.check` to the declared unions, so an undeclared grant reads as granted but never
  // matches. `createIam(...).validateRoles` passes `declared`; the bare export skips this pass.
  if (declared !== undefined) {
    for (const role of wellFormed) {
      for (const [i, perm] of role.permissions.entries()) {
        const path = `permissions[${i}]`
        undeclared(issues, declared.actions, perm.action, 'action', role.id, path)
        undeclared(issues, declared.resources, perm.resource, 'resource', role.id, path)
        undeclared(issues, declared.scopes, perm.scope, 'scope', role.id, path)
      }
      undeclared(issues, declared.scopes, role.scope, 'scope', role.id, 'scope')
    }
  }

  return {
    valid: issues.every((i) => i.type !== 'error'),
    issues,
  }
}

/**
 * Push an `UNREACHABLE_TARGET` error when `value` is outside the declared vocabulary.
 * Never reported: an empty axis, a `'*'` grant, or an absent value (an unscoped permission is global).
 * Matched with the engine's own matchers, so a prefix grant is cleared on exactly what it would reach.
 */
function undeclared(
  issues: IamValidate.IIssue[],
  allowed: readonly string[] | undefined,
  value: string | undefined,
  axis: 'action' | 'resource' | 'scope',
  roleId: string,
  path: string,
): void {
  if (allowed === undefined || allowed.length === 0) return
  if (value === undefined || value === '*') return
  const match = axis === 'action' ? matchesAction : axis === 'resource' ? matchesResource : matchesScope
  if (allowed.some((declaredValue) => match(value, declaredValue))) return
  issues.push({
    type: 'error',
    code: 'UNREACHABLE_TARGET',
    message: `Role "${roleId}" grants ${axis} "${toErrorText(value)}", which the config never declared; no request can reach it. Declared ${axis}s: ${allowed.map((a) => `"${a}"`).join(', ')}.`,
    path,
    roleId,
  })
}

/**
 * Every role whose way up leads into a circle, with the first role that way comes back to. Of several parents the first
 * that leads into a circle counts. A role reached twice by two different parents is no circle.
 * SECURITY: the roles are untrusted, so this takes away the roles that lead nowhere and never tries every way up. The
 * ways double with each level of roles that share their parents.
 */
function findCircles(rolesMap: ReadonlyMap<string, AccessControl.IRole>): Map<string, string> {
  const parentsOf = new Map<string, string[]>()
  const childrenOf = new Map<string, string[]>()
  for (const { id, inherits } of rolesMap.values()) {
    const parents = (inherits ?? []).filter((parent) => rolesMap.has(parent))
    parentsOf.set(id, parents)
    for (const parent of parents) {
      const children = childrenOf.get(parent)
      if (children === undefined) childrenOf.set(parent, [id])
      else children.push(id)
    }
  }

  // Take away each role with no parent left, and so on down. A role that stays always has a parent that stays.
  const left = new Map([...parentsOf].map(([id, parents]) => [id, parents.length]))
  const gone = [...left.keys()].filter((id) => left.get(id) === 0)
  for (const id of gone) {
    left.delete(id)
    for (const child of childrenOf.get(id) ?? []) {
      const parents = (left.get(child) ?? 0) - 1
      left.set(child, parents)
      if (parents === 0) gone.push(child)
    }
  }

  const backAt = new Map<string, string>()
  for (const start of left.keys()) {
    const way = new Set<string>()
    let id: string | undefined = start
    while (id !== undefined && !way.has(id) && !backAt.has(id)) {
      way.add(id)
      id = parentsOf.get(id)?.find((parent) => left.has(parent))
    }
    if (id === undefined) continue
    // Below `id` the way comes back to it. From `id` on it is the circle itself, where each role comes back to itself.
    const known = backAt.get(id)
    let inCircle = false
    for (const met of way) {
      inCircle ||= met === id
      backAt.set(met, inCircle ? met : (known ?? id))
    }
  }
  return backAt
}

/** How many roles {@link findOutOfReach} looks for at once, a bit for each. */
const ROLES_AT_ONCE = 4_096

/**
 * Every role that inherits another from more than {@link MAX_INHERITANCE_DEPTH} levels up, with one such other.
 * SECURITY: the roles are untrusted and each may lead to all the others, so this does not walk up from each of them, as
 * `roleOutOfReach` does for one person. Level by level, every role takes over what its parents have met so far.
 */
function findOutOfReach(rolesMap: ReadonlyMap<string, AccessControl.IRole>): Map<string, string> {
  const ids = [...rolesMap.keys()]
  const outOfReach = new Map<string, string>()
  for (let first = 0; first < ids.length; first += ROLES_AT_ONCE) {
    const sought = ids.slice(first, first + ROLES_AT_ONCE)
    // Which of the sought roles each role has met, a bit for each. To begin with that is itself.
    let met = new Map(sought.map((id, bit) => [id, 1n << BigInt(bit)]))
    for (let level = 1, grew = true; grew && level <= MAX_INHERITANCE_DEPTH + 1; level++) {
      grew = false
      const next = new Map<string, bigint>()
      for (const [id, { inherits }] of rolesMap) {
        const before = met.get(id) ?? 0n
        let after = before
        for (const parent of inherits ?? []) after |= met.get(parent) ?? 0n
        next.set(id, after)
        if (after === before) continue
        grew = true
        // The last bit of the new ones will do: any of them is out of reach.
        const other = level > MAX_INHERITANCE_DEPTH ? sought[(after ^ before).toString(2).length - 1] : undefined
        if (other !== undefined) outOfReach.set(id, other)
      }
      met = next
    }
  }
  return outOfReach
}

/**
 * Flag target pairs no allow rule covers: the policy names them and can never allow them.
 * Only runs once the policy has an allow rule, so a purely restrictive policy is left alone.
 */
function checkTargetIsReachable(p: Record<string, unknown>, issues: IamValidate.IIssue[]): void {
  const targets = p.targets
  if (!isPlainObject(targets)) return

  // Only well-formed rules count; a malformed one already has its `INVALID_RULE` and must not throw here.
  const allows = (Array.isArray(p.rules) ? p.rules : []).filter(
    (rule): rule is Record<string, unknown> => isPlainObject(rule) && rule.effect === 'allow',
  )
  if (allows.length === 0) return

  // An absent, empty, or non-string list covers everything, so an already-reported row adds no second issue. A rule's
  // pattern covers what the engine's own matchers say it does, so `posts:*` covers a target of `posts:comments`.
  const covers = (list: unknown, value: string, match: (pattern: string, value: string) => boolean) =>
    !isStringArray(list) || list.length === 0 || list.some((pattern) => match(pattern, value))

  // An omitted dimension is left to the rules, not expanded to `'*'`. A non-array list already errored as
  // `INVALID_TYPE`; treat it as unconstrained, or the string `'read'` yields one issue per character.
  const targetList = (key: 'actions' | 'resources'): string[] | null => {
    const value = Reflect.get(targets, key)
    return isStringArray(value) && value.length > 0 ? value : null
  }
  const actions = targetList('actions')
  const resources = targetList('resources')
  if (!actions && !resources) return

  // PERF: same cartesian budget as rules, so an oversized target can't push one issue per pair.
  const pairCount = (actions?.length ?? 1) * (resources?.length ?? 1)
  if (pairCount > POLICY_LIMITS.cartesianPerRule) {
    issues.push({
      type: 'warning',
      code: 'UNREACHABLE_TARGET',
      // SECURITY: no hint to narrow the target itself. A pair dropped from it is one the policy no longer applies to, so
      // a change freeze narrowed that way stopped holding for it.
      message: `Target has ${pairCount} (action, resource) pairs, over the ${POLICY_LIMITS.cartesianPerRule} checked for unreachable coverage, so the check was skipped. To run it, validate a copy with fewer pairs; the policy's own target is what it applies to.`,
      path: 'targets',
    })
    return
  }

  for (const action of actions ?? [null]) {
    for (const resource of resources ?? [null]) {
      const reachable = allows.some(
        (r) =>
          (action === null || covers(r.actions, action, matchesAction)) &&
          (resource === null || covers(r.resources, resource, matchesResource)),
      )
      if (reachable) continue

      const pair = resource === null ? `"${action}"` : `"${action ?? '*'}" on "${resource}"`
      issues.push({
        // NOTE: an error, so `PolicyBuilder.build()` throws where the policy is written; a denial looks like success.
        type: 'error',
        code: 'UNREACHABLE_TARGET',
        message:
          `Target admits ${pair} but no allow rule covers it, so this policy can never allow it. ` +
          'Add an allow for it only if a role grants it: where no role grants a pair, the allow of this policy is ' +
          'the only vote, and it admits everyone its conditions hold for, a subject with no roles included. ' +
          'Otherwise narrow the target to drop it.',
        path: 'targets',
      })
    }
  }
}

/**
 * Flag a rule pattern or target entry outside the config's vocabulary, which no request can reach.
 * Uses the engine's own matchers, so a prefix pattern is cleared on exactly the values it would match at runtime.
 */
function checkDeclaredVocabulary(
  p: Record<string, unknown>,
  declared: IamValidate.IDeclaredSurface,
  issues: IamValidate.IIssue[],
): void {
  const unreachable = (value: string, axis: 'action' | 'resource' | 'role', allowed: readonly string[], path: string) =>
    issues.push({
      type: 'error',
      code: 'UNREACHABLE_TARGET',
      message: `${axis === 'role' ? 'Targets' : 'Rule'} ${axis} "${value}" is outside the config vocabulary; no request can reach it. Declared ${axis}s: ${allowed.map((a) => `"${a}"`).join(', ')}.`,
      path,
    })

  const check = (
    list: unknown,
    axis: 'action' | 'resource',
    allowed: readonly string[] | undefined,
    path: string,
  ): void => {
    if (allowed === undefined || allowed.length === 0 || !isStringArray(list)) return
    const match = axis === 'action' ? matchesAction : matchesResource
    for (const [i, pattern] of list.entries()) {
      if (allowed.some((value) => match(pattern, value))) continue
      unreachable(pattern, axis, allowed, `${path}.${axis}s[${i}]`)
    }
  }

  for (const [i, rule] of (Array.isArray(p.rules) ? p.rules : []).entries()) {
    if (!isPlainObject(rule)) continue
    check(rule.actions, 'action', declared.actions, `rules[${i}]`)
    check(rule.resources, 'resource', declared.resources, `rules[${i}]`)
  }

  // Roles are matched by equality, never by pattern: `policyApplies` tests `targets.roles.includes`, and a condition
  // compares text. A condition on a role nothing declares, as `w.role('banned ')` writes, never holds, so a deny
  // written with it never fires.
  const roles = declared.roles
  if (roles !== undefined && roles.length > 0) {
    for (const [i, rule] of (Array.isArray(p.rules) ? p.rules : []).entries()) {
      if (!isPlainObject(rule)) continue
      checkConditionRoles(rule.conditions, `rules[${i}].conditions`, roles, issues, 0)
    }
  }

  const targets = p.targets
  if (!isPlainObject(targets)) return
  check(targets.actions, 'action', declared.actions, 'targets')
  check(targets.resources, 'resource', declared.resources, 'targets')
  if (roles === undefined || roles.length === 0 || !isStringArray(targets.roles)) return
  for (const [i, role] of targets.roles.entries()) {
    if (roles.includes(role)) continue
    unreachable(role, 'role', roles, `targets.roles[${i}]`)
  }
}

/**
 * Flags a `subject.roles` `contains` or `in` condition, as `When.role` and `When.roles` write them, on a role outside
 * the config vocabulary. A `$` value of `contains` is read from the request, so it is left alone.
 */
function checkConditionRoles(
  item: unknown,
  path: string,
  roles: readonly string[],
  issues: IamValidate.IIssue[],
  depth: number,
): void {
  // A group past the depth limit is refused by the shape check already.
  if (!isPlainObject(item) || depth >= MAX_CONDITION_DEPTH) return
  if (item.field === 'subject.roles') {
    const named =
      item.operator === 'contains' && typeof item.value === 'string' && !item.value.startsWith('$')
        ? [item.value]
        : item.operator === 'in' && isStringArray(item.value)
          ? item.value
          : []
    const outside = named.find((role) => !roles.includes(role))
    if (outside === undefined) return
    issues.push({
      type: 'error',
      code: 'UNREACHABLE_TARGET',
      message: `Condition role "${outside}" is outside the config vocabulary, so the condition never holds for it. Declared roles: ${roles.map((r) => `"${r}"`).join(', ')}.`,
      path: `${path}.value`,
    })
    return
  }
  for (const key of ['all', 'any', 'none'] as const) {
    const list = item[key]
    if (!Array.isArray(list)) continue
    for (const [i, child] of list.entries())
      checkConditionRoles(child, `${path}.${key}[${i}]`, roles, issues, depth + 1)
  }
}

/**
 * Deep-validate an untrusted policy (id, name, algorithm, rules, conditions).
 *
 * @param input - The candidate policy object (typically parsed JSON or an admin form payload).
 * @returns A {@link IamValidate.IResult} with `valid: false` when any error issue was emitted.
 */
export function validatePolicy(input: unknown, declared?: IamValidate.IDeclaredSurface): IamValidate.IResult {
  return withPatternBudget(() => checkPolicy(input, declared))
}

/** {@link validatePolicy}, inside the pattern budget of one policy. */
function checkPolicy(input: unknown, declared: IamValidate.IDeclaredSurface | undefined): IamValidate.IResult {
  const issues: IamValidate.IIssue[] = []

  if (!isPlainObject(input)) {
    issues.push({ type: 'error', code: 'INVALID_TYPE', message: 'Policy must be a non-null object', path: '' })
    return { valid: false, issues }
  }

  const p = input
  checkKnownKeys(p, POLICY_KEYS, '', issues)

  if (typeof p.id !== 'string' || !p.id) {
    issues.push({
      type: 'error',
      code: 'MISSING_FIELD',
      message: 'Policy must have a non-empty string "id"',
      path: 'id',
    })
  } else if (p.id === IAM_RBAC_POLICY_ID) {
    // SECURITY: the interpreter knows the policy it builds from the roles by this id. One saved under it was read as
    // that policy by `explain()` and `first-applicable`, which put it last and skipped a rule that threw.
    issues.push({
      type: 'error',
      code: 'RESERVED_ID',
      message: `The id "${IAM_RBAC_POLICY_ID}" is kept for the policy the engine builds from the roles`,
      path: 'id',
    })
  }

  if (typeof p.name !== 'string' || !p.name) {
    issues.push({
      type: 'error',
      code: 'MISSING_FIELD',
      message: 'Policy must have a non-empty string "name"',
      path: 'name',
    })
  }

  if (typeof p.algorithm !== 'string' || !VALID_ALGORITHMS.has(p.algorithm)) {
    issues.push({
      type: 'error',
      code: 'INVALID_ALGORITHM',
      message: `Invalid algorithm "${toErrorText(p.algorithm)}". Must be one of: ${[...VALID_ALGORITHMS].join(', ')}`,
      path: 'algorithm',
    })
  }

  if (p.description !== undefined && typeof p.description !== 'string') {
    issues.push({
      type: 'error',
      code: 'INVALID_TYPE',
      message: '"description" must be a string if provided',
      path: 'description',
    })
  }

  if (p.version !== undefined && typeof p.version !== 'number') {
    issues.push({
      type: 'error',
      code: 'INVALID_TYPE',
      message: '"version" must be a number if provided',
      path: 'version',
    })
  }

  if (!Array.isArray(p.rules)) {
    issues.push({ type: 'error', code: 'MISSING_FIELD', message: 'Policy must have a "rules" array', path: 'rules' })
  } else {
    if (p.rules.length > POLICY_LIMITS.rulesPerPolicy) {
      issues.push({
        type: 'error',
        code: 'LIMIT_EXCEEDED',
        message: `Policy has ${p.rules.length} rules; limit is ${POLICY_LIMITS.rulesPerPolicy}`,
        path: 'rules',
      })
    }
    for (const [i, rule] of p.rules.entries()) {
      validateRuleShape(rule, `rules[${i}]`, issues)
    }

    const ruleIds = new Set<string>()
    for (const rule of p.rules) {
      if (typeof rule !== 'object' || rule === null) continue
      const ruleId = Reflect.get(rule, 'id')
      if (typeof ruleId === 'string') {
        if (ruleIds.has(ruleId)) {
          issues.push({
            type: 'warning',
            code: 'DUPLICATE_RULE_ID',
            message: `Duplicate rule ID "${ruleId}"`,
            path: 'rules',
          })
        }
        ruleIds.add(ruleId)
      }
    }
  }

  if (p.targets !== undefined) {
    // `null` included: `IPolicy` does not allow it, and every adapter drops a null column rather than passing it on.
    if (!isPlainObject(p.targets)) {
      issues.push({
        type: 'error',
        code: 'INVALID_TYPE',
        message: '"targets" must be an object if provided',
        path: 'targets',
      })
    } else {
      const targets = p.targets
      checkKnownKeys(targets, TARGET_KEYS, 'targets', issues)
      for (const key of ['actions', 'resources', 'roles'] as const) {
        const value = Reflect.get(targets, key)
        if (value === undefined) continue
        if (!Array.isArray(value)) {
          issues.push({
            type: 'error',
            code: 'INVALID_TYPE',
            message: `targets.${key} must be an array`,
            path: `targets.${key}`,
          })
          continue
        }
        // Same entry checks `validateRuleShape` applies to `rule.actions`; a target is matched by the same matchers.
        for (const [i, entry] of value.entries()) {
          if (typeof entry !== 'string') {
            issues.push({
              type: 'error',
              code: 'INVALID_TYPE',
              message: `targets.${key}[${i}] must be a string`,
              path: `targets.${key}[${i}]`,
            })
          } else if (hasControlChar(entry)) {
            issues.push({
              type: 'error',
              code: 'INVALID_TYPE',
              message: `targets.${key}[${i}] must not contain control characters`,
              path: `targets.${key}[${i}]`,
            })
          }
        }
      }
    }
  }

  checkTargetIsReachable(p, issues)

  // `createIam` constrains `engine.check` to the declared unions, so an undeclared action or resource reads as a
  // rule and matches nothing. `createIam(...).validatePolicy` passes `declared`; the bare export skips this pass.
  if (declared !== undefined) checkDeclaredVocabulary(p, declared, issues)

  return { valid: issues.every((i) => i.type !== 'error'), issues }
}

/**
 * Shape guard for a single Role: `id` non-empty, `permissions` array, optional `inherits: string[]`.
 *
 * @param input - The candidate role object (typically parsed JSON).
 * @returns A {@link IamValidate.IResult} with `valid: false` when any error issue was emitted.
 */
export function validateRole(input: unknown): IamValidate.IResult {
  return withPatternBudget(() => checkRole(input))
}

/** Keys an {@link AccessControl.IRole} holds. */
const ROLE_KEYS: ReadonlySet<string> = new Set([
  'id',
  'name',
  'description',
  'permissions',
  'inherits',
  'scope',
  'metadata',
])

/** Keys an {@link AccessControl.IPermission} holds. */
const PERMISSION_KEYS: ReadonlySet<string> = new Set(['action', 'resource', 'scope', 'conditions'])

/** {@link validateRole}, inside the pattern budget of one role. */
function checkRole(input: unknown): IamValidate.IResult {
  const issues: IamValidate.IIssue[] = []

  if (!isPlainObject(input)) {
    issues.push({ type: 'error', code: 'INVALID_TYPE', message: 'Role must be a non-null object', path: '' })
    return { valid: false, issues }
  }

  const r = input
  // SECURITY: a key the engine does not read is a restriction never applied. `scopes` or `inherit` misspelt made a
  // scoped role global, and `effect: 'deny'` on a permission granted it.
  checkKnownKeys(r, ROLE_KEYS, '', issues)

  if (typeof r.id !== 'string' || !r.id) {
    issues.push({
      type: 'error',
      code: 'MISSING_FIELD',
      message: 'Role must have a non-empty string "id"',
      path: 'id',
    })
  } else if (hasControlChar(r.id)) {
    // SECURITY: refused as the JSON Schema does. NUL is redis's assignment member separator, so `assignRole` would
    // throw on a saved role, and the character is invisible in any UI.
    issues.push({
      type: 'error',
      code: 'INVALID_TYPE',
      message: `Role "id" must not contain control characters`,
      path: 'id',
    })
  }

  // Every save refuses a blank name, and so do the SQL stores' checks. The evaluator never reads it, so a stored row
  // without one is still read.
  if (typeof r.name !== 'string' || BLANK_NAME.test(r.name)) {
    issues.push(
      readableWhenStored({
        type: 'error',
        code: 'MISSING_FIELD',
        message: '"name" must be text with a character other than white space, which the SQL stores refuse',
        path: 'name',
      }),
    )
  }

  // Same contract as `permissions[i].scope` below: `''` would be an unreachable real scope, so omit the field instead.
  if (r.scope !== undefined && (typeof r.scope !== 'string' || r.scope === '')) {
    issues.push({
      type: 'error',
      code: 'INVALID_TYPE',
      message: '"scope" must be a non-empty string if provided (omit it for an unscoped role)',
      path: 'scope',
    })
  }

  if (!Array.isArray(r.permissions)) {
    issues.push({
      type: 'error',
      code: 'MISSING_FIELD',
      message: 'Role must have a "permissions" array',
      path: 'permissions',
    })
  } else {
    // Check each entry, so `[null]` or `[{}]` can't reach key building as `undefined:undefined`.
    for (const [i, perm] of r.permissions.entries()) {
      if (!isPlainObject(perm)) {
        issues.push({
          type: 'error',
          code: 'INVALID_TYPE',
          message: `"permissions[${i}]" must be a non-null object`,
          path: `permissions[${i}]`,
        })
        continue
      }
      checkKnownKeys(perm, PERMISSION_KEYS, `permissions[${i}]`, issues)
      for (const field of ['action', 'resource'] as const) {
        const value = perm[field]
        if (typeof value !== 'string' || value === '') {
          issues.push({
            type: 'error',
            code: 'MISSING_FIELD',
            message: `"permissions[${i}].${field}" must be a non-empty string`,
            path: `permissions[${i}].${field}`,
          })
        } else if (hasControlChar(value)) {
          // SECURITY: `rolesToPolicy` turns these into rule `actions` / `resources`, so they get the same refusal.
          issues.push({
            type: 'error',
            code: 'INVALID_TYPE',
            message: `"permissions[${i}].${field}" must not contain control characters`,
            path: `permissions[${i}].${field}`,
          })
        }
      }
      // SECURITY: `''` is refused, not normalised: redis spells "no scope" as `''`. Omit the field for global.
      if (perm.scope !== undefined && (typeof perm.scope !== 'string' || perm.scope === '')) {
        issues.push({
          type: 'error',
          code: 'INVALID_TYPE',
          message: `"permissions[${i}].scope" must be a non-empty string if provided (omit it for a global permission)`,
          path: `permissions[${i}].scope`,
        })
      }
      if (perm.conditions !== undefined) {
        if (!isPlainObject(perm.conditions)) {
          issues.push({
            type: 'error',
            code: 'INVALID_TYPE',
            message: `"permissions[${i}].conditions" must be an object if provided`,
            path: `permissions[${i}].conditions`,
          })
        } else {
          // SECURITY: an unchecked unknown operator throws at evaluation, where the two engines catch it differently.
          // Start at `IAM_RBAC_CONDITION_DEPTH`, where `rolesToPolicy` nests the group; `0` accepts one level too deep.
          validateConditionGroup(perm.conditions, `permissions[${i}].conditions`, issues, IAM_RBAC_CONDITION_DEPTH)
        }
      }
    }
  }

  if (r.inherits !== undefined && r.inherits !== null) {
    if (!Array.isArray(r.inherits)) {
      issues.push({
        type: 'error',
        code: 'INVALID_TYPE',
        message: '"inherits" must be an array of strings if provided',
        path: 'inherits',
      })
    } else {
      for (const [i, v] of r.inherits.entries()) {
        if (typeof v !== 'string') {
          issues.push({
            type: 'error',
            code: 'INVALID_TYPE',
            message: `"inherits[${i}]" must be a string`,
            path: `inherits[${i}]`,
          })
        }
      }
    }
  }

  return { valid: issues.every((i) => i.type !== 'error'), issues }
}

/**
 * Parse a single policy row from `unknown`; returns the typed row or `null` on validation failure.
 * A row whose only errors name what 6.0.0 accepted and this release refuses on a write is read: the evaluator refuses
 * that part on its own, so the policy denies where it would have used it (see `isReadableWhenStored`).
 * NOTE: the unions are TS-only and trusted at the adapter boundary, not checked at runtime.
 *
 * @template TAction   - Action string union.
 * @template TResource - Resource string union.
 * @template TRole     - Role string union.
 */
export function parsePolicyRow<
  TAction extends string = string,
  TResource extends string = string,
  TRole extends string = string,
>(raw: unknown): AccessControl.IPolicy<TAction, TResource, TRole> | null {
  if (!withPatternBudget(() => checkPolicy(raw, undefined), true).issues.every(isReadableWhenStored)) return null
  return raw as AccessControl.IPolicy<TAction, TResource, TRole>
}

/** Parse a single role row. Mirror of {@link parsePolicyRow}. */
export function parseRoleRow<
  TAction extends string = string,
  TResource extends string = string,
  TRole extends string = string,
  TScope extends string = string,
>(raw: unknown): AccessControl.IRole<TAction, TResource, TRole, TScope> | null {
  if (!withPatternBudget(() => checkRole(raw), true).issues.every(isReadableWhenStored)) return null
  return raw as AccessControl.IRole<TAction, TResource, TRole, TScope>
}
