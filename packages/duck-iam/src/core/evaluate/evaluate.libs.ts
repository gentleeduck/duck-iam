/** biome-ignore-all lint/style/noNonNullAssertion: hot-path index iteration is guarded by `i < arr.length`. */

import { iamIsObjectPrototype } from '../../shared/plain-object'
import { textListProblem } from '../../shared/text-list'
import {
  illFormedComparedTextProblem,
  illFormedRequestText,
  isKeepableText,
  isWellFormedText,
  unkeptRequestText,
} from '../../shared/well-formed'
import { evalConditionGroup, matchesUnconditionally } from '../conditions/conditions'
import {
  definesKey,
  groupKeyOf,
  isCondition,
  isOperator,
  leafHasForeignKey,
  MAX_CONDITION_DEPTH,
  MAX_REGEX_INPUT_LENGTH,
  MAX_REGEX_STEPS,
  OPERAND_TYPES,
  operandHasType,
  VALUELESS_OPERATORS,
} from '../conditions/conditions.libs'
import { fail, throwIamError } from '../errors'
import { toError } from '../errors/normalize'
import { IAM_RBAC_POLICY_ID, refuseRole, roleProblem } from '../rbac/rbac.libs'
import { matchesAction, matchesResource } from '../resolve'
import { isPlain, keptInside, readField } from '../resolve/resolve'
import type { AccessControl, IamRequest } from '../types'
import { rulesPatternSteps } from '../validate/validate.libs'
import type { Evaluate } from './evaluate.types'
/**
 * `first-applicable` order: the operator's own policies, then the synthetic RBAC policy, as
 * {@link isRbacPolicyToOrderLast} tells it.
 * SECURITY: first-applicable short-circuits, so whatever is first decides. Left in load order the auto-generated
 * `__rbac__` policy pre-empts every policy the operator wrote, including an explicit deny.
 */
export function firstApplicableOrder<T>(items: readonly T[], isRbac: (item: T) => boolean): readonly T[] {
  const rbac = items.filter(isRbac)
  if (rbac.length === 0) return items
  return [...items.filter((item) => !isRbac(item)), ...rbac]
}

/**
 * Whether a policy with this id and these rules is the one `rolesToPolicy` builds, which `first-applicable` puts last:
 * the id `__rbac__`, and allow rules only, as that policy holds.
 * SECURITY: a policy of the public evaluators' caller may carry the id, which only the engine's load refuses. Put last
 * with a deny in it, it was passed over for an allow-all ahead of it.
 */
export function isRbacPolicyToOrderLast(id: unknown, rules: unknown): boolean {
  return id === IAM_RBAC_POLICY_ID && Array.isArray(rules) && rules.every((rule) => rule?.effect === 'allow')
}

/** What the engine reads of a request itself, without `resolve()`. */
const REQUEST_FIELDS = ['action', 'environment', 'resource', 'scope', 'subject'] as const
const RESOURCE_FIELDS = ['attributes', 'id', 'type'] as const
const SUBJECT_FIELDS = ['attributes', 'id', 'roles', 'scopedRoles'] as const

/** Throws `IAM_VALIDATION_FAILED` when one of the `fields` of `value` is inherited. See {@link readField}. */
function assertOwnFields(value: object | undefined, fields: readonly string[], path: string): void {
  // One that is missing is left to whoever reads it, whose error names the field.
  if (value == null || isPlain(value)) return
  for (const field of fields) readField(value, field, `${path}${field}`)
}

/**
 * Throws `IAM_VALIDATION_FAILED` when the request, or its subject, inherits a part of what it is.
 * SECURITY: `resolve()` refuses such a value too, but only where a policy asks for it. The roles and the scope decide
 * what is granted, and no policy has to name them.
 */
export function assertOwnRequest(request: IamRequest.IAccessRequest): void {
  refuseUnreadableSubject(request.subject)
  assertOwnFields(request, REQUEST_FIELDS, '')
  assertOwnFields(request.subject, SUBJECT_FIELDS, 'subject.')
}

/**
 * What is wrong with a bag of attributes a request hands over, if anything. Left out, or `null`, it is none. An
 * instance of a class is read as an object.
 * SECURITY: a condition reads an attribute by its key. A promise, a `Map`, a `Set`, a list, text or a function holds
 * no such key, so a deny on one was skipped while an allow on the type still applied. A bag is told by its brand, not
 * by its realm: a `Map` from a worker or `node:vm`, a `Date`, a boxed `Boolean`, `URLSearchParams` and a typed array
 * hold no such key either, and `instanceof` knows none of them.
 * NOTE: a built-in that keeps what it holds inside is named by `keptInside`, as a path that reads below one is, so
 * the two refusals say the same of a value and how to pass it instead.
 */
export function bagProblem(name: string, bag: unknown): string | undefined {
  if (bag == null) return undefined
  if (typeof bag !== 'object') return `\`${name}\` is not an object`
  if (Array.isArray(bag)) return `\`${name}\` is a list, not an object`
  // PERF: `in` first, which runs no getter either. It runs for each bag of every check, and on Node it costs about 2 ns
  // where a prototype read costs 7.
  if ('then' in bag && isPromiseLike(bag)) return `\`${name}\` is a promise: await it first`
  // PERF: a bag of this realm's `Object.prototype` is plain, so only another one has its brand read.
  if (isPlain(bag)) return undefined
  const brand = brandOf(bag)
  // An instance of a class is answered here, so only a bag that is refused is looked up by its tag.
  if (brand === undefined) return undefined
  return `\`${name}\` is ${keptInside(bag) ?? `a ${brand}, not an object`}`
}

/**
 * The brand of an object that holds no attributes, as `Map` or `Date`, or `undefined` for one read as an object: a
 * plain object of any realm, one with no prototype, or an instance of a class.
 * NOTE: the brand `Object.prototype.toString` reads, which a class's own `Symbol.toStringTag` changes too.
 */
function brandOf(bag: object): string | undefined {
  const tag: string = Object.prototype.toString.call(bag)
  return tag === '[object Object]' ? undefined : tag.slice(8, -1)
}

/**
 * Whether `bag` is a promise, or holds a `then` method, of its own or on its prototype chain, as a class that defines
 * `then()` does.
 * NOTE: reads no getter. A server gate already read the `then` of an answer once, to tell a promise from a value, and a
 * getter there runs once a check.
 * PERF: a plain object costs one own-property test.
 */
function isPromiseLike(bag: object): boolean {
  if (bag instanceof Promise) return true
  for (let at: object | null = bag; at !== null && at !== Object.prototype; at = Object.getPrototypeOf(at)) {
    if (!Object.hasOwn(at, 'then')) continue
    return typeof Object.getOwnPropertyDescriptor(at, 'then')?.value === 'function'
  }
  return false
}

/**
 * Throws `IAM_VALIDATION_FAILED` for a subject that is missing, or that {@link bagProblem} refuses.
 * SECURITY: text, a list, a promise or a `Map` has no roles and no attributes a condition reads, so it read as a
 * subject that no deny names, while an allow for everyone still applied. `authorize()` asks it before it gives a
 * subject with no roles an empty list, which made such a value an object.
 */
function refuseUnreadableSubject(subject: unknown): void {
  const problem = subject == null ? '`subject` is missing' : bagProblem('subject', subject)
  if (problem !== undefined) throwIamError('IAM_VALIDATION_FAILED', { kind: 'request', issues: [problem] })
}

/**
 * The most characters a request's scope or resource id may hold, as a check's id and scope may.
 * PERF: a key the engine builds from them is kept under 16,384 characters even fully escaped. Past that, Node files
 * every such key of a `permissions()` map in one hash bucket, and one request of long ids cost seconds of CPU.
 */
export const MAX_REQUEST_TEXT_LENGTH = 1_024

/**
 * Throws `IAM_VALIDATION_FAILED` for a resource that is missing or no object.
 * SECURITY: read as one, it threw a bare `TypeError`, which no hook could tell from a fault of the engine.
 */
function refuseUnreadableResource(resource: unknown): void {
  if (typeof resource === 'object' && resource !== null) return
  const problem = resource == null ? '`resource` is missing' : '`resource` is not an object'
  throwIamError('IAM_VALIDATION_FAILED', { kind: 'request', issues: [problem] })
}

/** What is wrong with a request that cannot be read. Left out, or `null`, an optional field is none. */
function requestProblem(
  { action, environment, resource, scope, subject }: IamRequest.IAccessRequest,
  loaded: boolean,
): string | undefined {
  if (typeof action !== 'string') return '`action` is not a string'
  if (typeof resource.type !== 'string') return '`resource.type` is not a string'
  const bag = bagProblem('resource.attributes', resource.attributes) ?? bagProblem('environment', environment)
  if (bag !== undefined) return bag
  if (resource.id != null && typeof resource.id !== 'string') return '`resource.id` is not a string'
  if (scope != null && typeof scope !== 'string') return '`scope` is not a string'
  if (subject.id != null && typeof subject.id !== 'string') return '`subject.id` is not a string'
  if (resource.id != null && resource.id.length > MAX_REQUEST_TEXT_LENGTH) return tooLong('resource.id')
  if (scope != null && scope.length > MAX_REQUEST_TEXT_LENGTH) return tooLong('scope')
  // SECURITY: a store keeps `org\uD800` as `org\uFFFD`, node:sqlite reads `org\u0000x` back as `org`, and bun:sqlite
  // looks `\uFEFForg` up as `org`. A scope or a resource id from the client that the app looks up in its own SQL names
  // the second, while a ban or a deny held there misses the first, so such text is refused.
  // PERF: one call each, about 16 ns on Node, so only these two, which an app looks up in its store.
  if (resource.id != null && !isKeepableText(resource.id)) return unkeptRequestText('resource.id', resource.id)
  if (scope != null && !isKeepableText(scope)) return unkeptRequestText('scope', scope)
  // PERF: the engine checked the id of a subject it loaded before the load, and kept the fast path for its roles.
  if (loaded) return undefined
  if (subject.id != null && !isKeepableText(subject.id)) return unkeptRequestText('subject.id', subject.id)
  const attributes = bagProblem('subject.attributes', subject.attributes)
  if (attributes !== undefined) return attributes
  // NOTE: the roles are asked only to be well-formed, as the load asks of the grants it reads, so a check with a hook
  // answers as one without. They are compared with nothing a store keeps, and no request scope that holds U+0000, or
  // starts with U+FEFF or U+FFFE, gets this far.
  if (subject.roles != null) {
    const problem = textListProblem('subject.roles', subject.roles)
    if (problem !== undefined) return problem
    const roles = subject.roles as readonly string[]
    for (let i = 0; i < roles.length; i++) {
      if (!isWellFormedText(roles[i] as string)) return illFormedRequestText(`subject.roles[${i}]`)
    }
  }
  return illFormedScopedRole(subject.scopedRoles)
}

function tooLong(field: 'resource.id' | 'scope'): string {
  return `\`${field}\` is longer than ${MAX_REQUEST_TEXT_LENGTH} characters`
}

/**
 * The first role or scope of a subject's scoped roles that is text that is not well-formed. What is no text is left to
 * the merge, which refuses it when the request names a scope.
 */
function illFormedScopedRole(scopedRoles: unknown): string | undefined {
  if (!Array.isArray(scopedRoles)) return undefined
  for (let i = 0; i < scopedRoles.length; i++) {
    const { role, scope } = (scopedRoles[i] ?? {}) as { role?: unknown; scope?: unknown }
    if (typeof role === 'string' && !isWellFormedText(role))
      return illFormedRequestText(`subject.scopedRoles[${i}].role`)
    if (typeof scope === 'string' && !isWellFormedText(scope)) {
      return illFormedRequestText(`subject.scopedRoles[${i}].scope`)
    }
  }
  return undefined
}

/**
 * Throws `IAM_VALIDATION_FAILED` for a request that holds something else where text, or the list of roles, belongs.
 * SECURITY: a catch-all route hands over its parameter as a list, and `['post-1']` equals no text. A deny that names the
 * value would be skipped, while an allow on the type still applies.
 * PERF: `loaded` when the engine made the request, around a subject it has loaded. That spares it going through the
 * roles on every check: only the resource was handed over.
 */
export function assertReadableRequest(request: IamRequest.IAccessRequest, loaded = false): void {
  if (loaded) refuseUnreadableSubject(request.subject)
  else assertOwnRequest(request)
  refuseUnreadableResource(request.resource)
  assertOwnFields(request.resource, RESOURCE_FIELDS, 'resource.')
  const problem = requestProblem(request, loaded)
  if (problem !== undefined) throwIamError('IAM_VALIDATION_FAILED', { kind: 'request', issues: [problem] })
}

const DEFAULT_EFFECTS: readonly AccessControl.Effect[] = ['allow', 'deny']

/**
 * Throws `IAM_ENGINE_INVALID_CONFIG` for an `allowFailOpen` that is no boolean or a `defaultEffect` that is neither
 * `'allow'` nor `'deny'`, and `IAM_ENGINE_FAIL_OPEN_NOT_CONFIRMED` for `'allow'` without `allowFailOpen: true`. Left
 * out, or `null`, `allowFailOpen` is `false`.
 * SECURITY: the engine, the public evaluators and `explainEvaluation` all ask this one gate. It took any truthy value,
 * so the text `'false'` from an env var or a form field turned on the widest allow.
 */
export function assertFailOpenOptIn(defaultEffect: unknown, allowFailOpen: unknown): void {
  if (allowFailOpen != null && typeof allowFailOpen !== 'boolean') {
    const got = typeof allowFailOpen === 'string' ? JSON.stringify(allowFailOpen) : typeof allowFailOpen
    throwIamError('IAM_ENGINE_INVALID_CONFIG', { allowed: ['true', 'false'], field: 'allowFailOpen', got })
  }
  if (defaultEffect !== 'allow' && defaultEffect !== 'deny') {
    const got = typeof defaultEffect === 'string' ? defaultEffect : typeof defaultEffect
    throwIamError('IAM_ENGINE_INVALID_CONFIG', { allowed: DEFAULT_EFFECTS, field: 'defaultEffect', got })
  }
  if (defaultEffect === 'allow' && allowFailOpen !== true) throwIamError('IAM_ENGINE_FAIL_OPEN_NOT_CONFIRMED')
}

/** How a refusal of an option names what it was given: text as it is, anything else by its type. */
function optionText(value: unknown): string {
  if (typeof value === 'string') return value
  return value === null ? 'null' : typeof value
}

/**
 * Throws `IAM_ENGINE_INVALID_CONFIG` for a `combine` that is not one of {@link VALID_POLICY_COMBINES}, `null` included,
 * as the engine's constructor throws for its `policyCombine`.
 * SECURITY: `evaluate` reads any other value as `first-applicable` and `explainEvaluation` as `allow-overrides`, where
 * an allow that comes first, or any allow, beats a deny.
 */
export function assertPolicyCombine(combine: unknown): void {
  if (VALID_POLICY_COMBINES.includes(combine as AccessControl.PolicyCombine)) return
  throwIamError('IAM_ENGINE_INVALID_CONFIG', {
    allowed: VALID_POLICY_COMBINES,
    field: 'combine',
    got: optionText(combine),
  })
}

/**
 * Throws `IAM_ENGINE_INVALID_CONFIG` for an error-reporting hook that is neither a function nor left out. `null` is
 * none, as the engine reads it.
 * SECURITY: such a hook was called when a policy threw, inside the catch that turns the throw into the policy's deny, so
 * the `TypeError` it raised escaped instead.
 */
export function assertErrorHook(field: 'onPolicyError' | 'onRuleError', hook: unknown): void {
  if (hook == null || typeof hook === 'function') return
  throwIamError('IAM_ENGINE_INVALID_CONFIG', { allowed: ['a function'], field, got: optionText(hook) })
}

/** What stops a stored rule from being read, if anything. Worded to follow the name of the rule. */
function ruleProblem(rule: AccessControl.IRule | undefined): string | undefined {
  if (rule == null || typeof rule !== 'object') return ' is not an object'
  const problem = textListProblem('actions', rule.actions) ?? textListProblem('resources', rule.resources)
  return problem && `: ${problem}`
}

/** What stops a stored policy from being read, if anything. */
function policyProblem(policy: AccessControl.IPolicy): string | undefined {
  const problem = policyShapeProblem(policy) ?? readRules(policy.rules, undefined)
  return typeof problem === 'string' ? problem : undefined
}

/** What stops a policy from being read before its rules are, if anything: its `rules` list and its `targets`. */
function policyShapeProblem(policy: AccessControl.IPolicy): string | undefined {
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
  return undefined
}

/**
 * What stops one of `rules` from being read, or else whether `rules` holds the rules of `checked`, one for one.
 * PERF: one loop does both, which costs a public evaluator less than a second loop over the rules.
 */
function readRules(
  rules: readonly AccessControl.IRule[],
  checked: readonly AccessControl.IRule[] | undefined,
): string | boolean {
  let same = checked !== undefined && checked.length === rules.length
  // By index, which also sees a hole.
  for (let i = 0; i < rules.length; i++) {
    const rule = rules[i]
    const problem = ruleProblem(rule)
    if (problem !== undefined) {
      return `${typeof rule?.id === 'string' ? `rule ${JSON.stringify(rule.id)}` : `rule at index ${i}`}${problem}`
    }
    if (same && checked?.[i] !== rule) same = false
  }
  return same
}

/**
 * {@link policyProblem} for a policy from the store, which may not take the id of the policy built from the roles.
 * SECURITY: the interpreter knows that policy by its id. One stored under it was read as that policy by `explain()` and
 * `first-applicable`, which put it after the roles' allow and skipped a rule that threw, and as any other by the table.
 */
export function storedPolicyProblem(policy: AccessControl.IPolicy): string | undefined {
  const problem = policyProblem(policy)
  if (problem !== undefined || policy.id !== IAM_RBAC_POLICY_ID) return problem
  return `the id ${JSON.stringify(IAM_RBAC_POLICY_ID)} is kept for the policy the engine builds from the roles`
}

/** Refuses, by its id or its place, a policy that cannot be read. See `IAM_POLICY_COMPILE_FAILED`. */
export function assertReadablePolicy(policy: AccessControl.IPolicy, index = 0): void {
  refuseUnreadablePolicy(policy, index, policyProblem)
}

/** As {@link assertReadablePolicy}, for a policy from the store. See {@link storedPolicyProblem}. */
function assertStoredPolicy(policy: AccessControl.IPolicy, index: number): void {
  refuseUnreadablePolicy(policy, index, storedPolicyProblem)
}

function refuseUnreadablePolicy(
  policy: AccessControl.IPolicy,
  index: number,
  problemOf: (policy: AccessControl.IPolicy) => string | undefined,
): void {
  refuseNonObjectPolicy(policy, index)
  refuseUnreadable(policy, index, problemOf(policy))
}

function refuseNonObjectPolicy(policy: AccessControl.IPolicy, index: number): void {
  if (policy !== null && typeof policy === 'object') return
  const detail = `policy at index ${index} is not an object`
  throwIamError('IAM_POLICY_COMPILE_FAILED', { policyId: '<unnamed>', detail })
}

function refuseUnreadable(policy: AccessControl.IPolicy, index: number, detail: string | undefined): void {
  if (detail === undefined) return
  if (typeof policy.id === 'string') throwIamError('IAM_POLICY_COMPILE_FAILED', { policyId: policy.id, detail })
  throwIamError('IAM_POLICY_COMPILE_FAILED', {
    policyId: '<unnamed>',
    detail: `policy at index ${index}: ${detail}`,
  })
}

/** As {@link assertReadablePolicy}, for a role. */
function assertReadableRole(role: AccessControl.IRole, index: number): void {
  const problem = roleProblem(role)
  if (problem === undefined) return
  refuseRole(typeof role?.id === 'string' ? `role ${JSON.stringify(role.id)}` : `role at index ${index}`, problem)
}

/**
 * Throws for the first stored row that cannot be read, since adapter rows and hand-written configs do not honour the
 * types.
 * SECURITY: the interpreter needs this as much as the table. Without it, a role whose `inherits` holds a list loses
 * that parent, and a deny on the parent with it, and a policy whose `targets` is text applies to everybody.
 */
export function assertReadableRows(
  policies: readonly AccessControl.IPolicy[],
  roles: readonly AccessControl.IRole[],
): void {
  policies.forEach(assertStoredPolicy)
  roles.forEach(assertReadableRole)
  refuseIllFormedText(policies, roles)
  refuseSharedIds(policies, roles)
}

/**
 * Throws for the first stored policy or role that holds text that is not well-formed where a store compares it: an id,
 * a target, a scope, an `inherits` edge or a condition ({@link illFormedComparedTextProblem}).
 * SECURITY: a store keeps a text column, a key or a hash field as UTF-8, where half of a surrogate pair becomes U+FFFD,
 * while a JSON column may keep it. A role saved as `r\uD800` was then held as `r\uFFFD`, and a deny that targets
 * `r\uD800` reached none of its holders. Only whoever saves the row again can say which text was meant.
 * PERF: once per load, not per check.
 */
function refuseIllFormedText(policies: readonly AccessControl.IPolicy[], roles: readonly AccessControl.IRole[]): void {
  policies.forEach(assertWellFormedPolicyText)
  for (const role of roles) {
    const problem = illFormedComparedTextProblem('role', role)
    if (problem !== undefined) refuseRole(`role ${JSON.stringify(role.id)}`, `: ${problem}`)
  }
}

/**
 * Throws `IAM_POLICY_COMPILE_FAILED` for a policy that holds text that is not well-formed where a store compares it.
 * The engine asks it of every stored policy at load; see {@link refuseIllFormedText}.
 */
function assertWellFormedPolicyText(policy: AccessControl.IPolicy): void {
  refuseIllFormedPolicy(policy, illFormedComparedTextProblem('policy', policy))
}

function refuseIllFormedPolicy(policy: AccessControl.IPolicy, detail: string | undefined): void {
  if (detail === undefined) return
  throwIamError('IAM_POLICY_COMPILE_FAILED', {
    detail,
    policyId: typeof policy.id === 'string' ? policy.id : '<unnamed>',
  })
}

/**
 * Each `rules` array the public evaluators have checked, as they checked it: one reference per rule.
 * PERF: weak, and keyed on the array, as the rule index is, so a policy object built anew around the same rules is not
 * walked again.
 */
const checkedRules = new WeakMap<readonly AccessControl.IRule[], readonly AccessControl.IRule[]>()

/**
 * Refuses a policy the engine's load refuses: one that cannot be read ({@link assertReadablePolicy}), or that holds
 * text that is not well-formed where a store compares it ({@link refuseIllFormedText}). For the public evaluators,
 * which take a policy on every call.
 * SECURITY: they accepted half a surrogate pair, which the engine refuses, so a deny that targets `r\uD800` answered
 * one way through them and another through the engine.
 * SECURITY: the rule index is cached on the `rules` array, and read again only when its length or the algorithm
 * changed. A rule swapped for another in place, a splice that kept the length or a reorder left the fast path answering
 * from the old rules, so the index is dropped here whenever the array holds other rules than at the last call.
 * PERF: the rules are walked again only when the array holds other rules than when it was last walked, so a call costs
 * one comparison per rule, in the loop that reads them anyway. The `id` and the `targets` are read every call. A rule
 * whose own fields change in place is not seen, by this or by the index; see `evaluation.mdx`. The engine copies the
 * rules it indexes, so it does not pay for this.
 */
export function assertPolicyAsTheEngine(policy: AccessControl.IPolicy, index = 0): void {
  refuseNonObjectPolicy(policy, index)
  const shape = policyShapeProblem(policy)
  refuseUnreadable(policy, index, shape)
  const rules = policy.rules
  const read = readRules(rules, checkedRules.get(rules))
  if (typeof read === 'string') refuseUnreadable(policy, index, read)
  if (read === true) {
    refuseIllFormedPolicy(policy, illFormedComparedTextProblem('policy', { id: policy.id, targets: policy.targets }))
    return
  }
  assertWellFormedPolicyText(policy)
  indexCache.delete(rules)
  patternStepsCache.delete(rules)
  checkedRules.set(rules, rules.slice())
}

/**
 * Throws for the second of two stored policies, or of two stored roles, with one id.
 * SECURITY: the engine holds one role per id, the last. A role block copied under a new key or hash field that kept
 * the id of the row it came from stood in for that role, and its holders got the copy's permissions; a copy of a
 * policy went on deciding after the policy was deleted by its id. Only the store can say which row was meant.
 */
function refuseSharedIds(policies: readonly AccessControl.IPolicy[], roles: readonly AccessControl.IRole[]): void {
  const policyIds = new Set<string>()
  for (const { id } of policies) {
    if (policyIds.has(id))
      throwIamError('IAM_POLICY_COMPILE_FAILED', { detail: 'two stored policies have this id', policyId: id })
    policyIds.add(id)
  }
  const roleIds = new Set<string>()
  for (const { id } of roles) {
    if (roleIds.has(id)) refuseRole(`role ${JSON.stringify(id)}`, ': two stored roles have this id')
    roleIds.add(id)
  }
}

/**
 * Action+resource shape only, no conditions: separates "nothing to do with this request" from "shape matches,
 * condition decides", which the cross-policy combine needs to spot a genuinely silent policy.
 */
export function ruleTargetsMatch(rule: AccessControl.IRule, req: IamRequest.IAccessRequest): boolean {
  const actionMatch = rule.actions.some((a) => matchesAction(a, req.action))
  if (!actionMatch) return false

  // The separator comes from the pattern, as `policy.targets` does: `a:*` is a colon prefix, `a.*` a dot subtree.
  return rule.resources.some((r) => matchesResource(r, req.resource.type))
}

/** `ruleTargetsMatch` plus conditions: `true` only when the shape matches AND every condition holds. */
export function ruleApplies(
  rule: AccessControl.IRule,
  req: IamRequest.IAccessRequest,
  caches?: { regex?: Map<string, RegExp>; path?: Map<string, string[] | null> },
): boolean {
  if (!ruleTargetsMatch(rule, req)) return false
  return evalConditionGroup(req, rule.conditions, 0, caches)
}

/**
 * `targets.actions` / `targets.resources` only. Both depend on the (action, resource) pair rather than on who is
 * asking, so `compileTable` can call this with two literals; {@link policyApplies} adds the role check.
 */
export function policyTargetsActionResource(policy: AccessControl.IPolicy, action: string, resource: string): boolean {
  const targets = policy.targets
  if (!targets) return true
  if (targets.actions?.length && !targets.actions.some((a) => matchesAction(a, action))) return false
  if (targets.resources?.length && !targets.resources.some((r) => matchesResource(r, resource))) return false
  return true
}

/** The keys a policy's `targets` may hold, as `validatePolicy` reads them (`TARGET_KEYS` in `validate.libs.ts`). */
const TARGET_KEYS: ReadonlySet<string> = new Set(['actions', 'resources', 'roles'])

/**
 * Why the evaluators cannot read a policy's `targets`, or `undefined` when they can: a key they do not know, or a list
 * of `null`. A key whose value is `undefined` is left out.
 * SECURITY: either was read as "no targets", so `{ role: ['admin'] }` or `{ roles: null }` applied the policy to
 * everyone. Refused at load, it would deny every check, so the evaluators read such a policy as Indeterminate, after
 * the tests that make it NotApplicable: `validatePolicy` refuses it on the write path. So is `targets` whose
 * prototype holds anything but a constructor: a `Map`, an instance of a class with a getter or a method, or
 * `Object.create` of an object. It may hold no key of its own to be refused for, while its lists are read through
 * its prototype, or kept in a private field behind a method, where no check sees them. A plain object of any realm is
 * read, as a test runner's `structuredClone` makes one, and so is an instance of a class whose prototypes hold only
 * their constructors, as an ORM or a DTO gives.
 * NOTE: a key made not enumerable with `Object.defineProperty` is not seen; no store, JSON or builder makes one.
 * PERF: no allocation; a policy with no `targets` costs one test.
 */
export function targetsProblem(policy: AccessControl.IPolicy): string | undefined {
  const targets: unknown = policy.targets
  if (typeof targets !== 'object' || targets === null) return undefined
  if (Array.isArray(targets)) return '`targets` is a list, not an object'
  if (!holdsOnlyConstructors(Object.getPrototypeOf(targets))) return '`targets` is not a plain object'
  for (const key in targets) {
    if (!Object.hasOwn(targets, key)) continue
    const value: unknown = (targets as Record<string, unknown>)[key]
    if (value === undefined) continue
    if (!TARGET_KEYS.has(key)) return `\`targets\` holds the unknown key ${JSON.stringify(key)}`
    if (value === null) return `\`targets.${key}\` is null`
  }
  return undefined
}

/** How many prototypes a class's `targets` may stand on below `Object.prototype`; a class rarely extends more. */
const MAX_TARGETS_PROTOTYPES = 8

/**
 * Whether every prototype from `proto` up to `null` or an `Object.prototype` of any realm holds its constructor and
 * nothing else, as a class with fields alone does.
 * SECURITY: a getter, a field of a prototype or a method can hand `targets` a list the own-key check never sees, as
 * `getRoles()` over a private `#roles` does, and `targets.roles` would then read as no list.
 */
function holdsOnlyConstructors(proto: unknown): boolean {
  let level = proto
  for (let depth = 0; level !== null && !iamIsObjectPrototype(level); depth++) {
    if (depth === MAX_TARGETS_PROTOTYPES || typeof level !== 'object') return false
    const keys = Reflect.ownKeys(level)
    if (keys.length !== 1 || keys[0] !== 'constructor') return false
    if (typeof Reflect.getOwnPropertyDescriptor(level, 'constructor')?.value !== 'function') return false
    level = Reflect.getPrototypeOf(level)
  }
  return true
}

/** Throws `IAM_EVALUATE_POLICY_TARGETS_UNREADABLE` for a policy whose `targets` cannot be read; see {@link targetsProblem}. */
export function refuseUnreadableTargets(policy: AccessControl.IPolicy): void {
  const detail = targetsProblem(policy)
  if (detail !== undefined) throwIamError('IAM_EVALUATE_POLICY_TARGETS_UNREADABLE', { detail, policyId: policy.id })
}

/**
 * Whether a policy's targets match the request, so it should be evaluated at all.
 * A policy with no targets applies to every request; otherwise every specified dimension must match.
 */
export function policyApplies(policy: AccessControl.IPolicy, req: IamRequest.IAccessRequest): boolean {
  if (!policyTargetsActionResource(policy, req.action, req.resource.type)) return false

  const roles = policy.targets?.roles
  if (roles?.length) {
    const subjectRoles = Array.isArray(req.subject.roles) ? req.subject.roles : []
    if (!roles.some((role) => subjectRoles.includes(role))) {
      return false
    }
  }

  return true
}

/**
 * The cross-policy combine strategies both engines implement.
 * SECURITY: refuse anything else at construction - `evaluate` falls through to `first-applicable` and the compiled
 * table to `'and'`, and TypeScript cannot stop a config-driven or plain-JS caller.
 */
export const VALID_POLICY_COMBINES: readonly AccessControl.PolicyCombine[] = [
  'and',
  'allow-overrides',
  'first-applicable',
]

/**
 * Highest priority wins; the strict `>` keeps a tie on the earliest match, which is source order.
 * `first-match` and `highest-priority` differ only in their `reason`, so they rank through this one function.
 */
function topByPriority<T extends { rule: { readonly priority: number } }>(matched: readonly T[]): T | undefined {
  let best = matched[0]
  if (best === undefined) return undefined
  // Reading the first rule's priority up front also validates it; the fast path ranks every candidate, so leaving
  // a lone rule unchecked here made the two disagree.
  let bestPriority = rulePriority(best.rule)
  for (let i = 1; i < matched.length; i++) {
    const cur = matched[i]
    if (cur === undefined) continue
    const priority = rulePriority(cur.rule)
    if (priority > bestPriority) {
      best = cur
      bestPriority = priority
    }
  }
  return best
}

/**
 * `deny-overrides`/`allow-overrides` share one shape: prefer a match with `primary`'s effect, else `secondary`'s,
 * else the algorithm's default. Only which effect is preferred first differs between the two.
 */
function overrideVote(
  matched: Array<{ rule: AccessControl.IRule; effect: AccessControl.Effect }>,
  primary: AccessControl.Effect,
  secondary: AccessControl.Effect,
  defaultEffect: AccessControl.Effect,
): { rule?: AccessControl.IRule; effect: AccessControl.Effect; reason: string } {
  const found = matched.find((m) => m.effect === primary) ?? matched.find((m) => m.effect === secondary)
  if (found === undefined) {
    return { effect: defaultEffect, reason: `No matching rules. Defaulted to ${defaultEffect}` }
  }
  const verb = found.effect === 'deny' ? 'Denied' : 'Allowed'
  return { rule: found.rule, effect: found.effect, reason: `${verb} by rule "${found.rule.id}"` }
}

/**
 * Combining-algorithm implementations. Each picks one matched rule's effect:
 *
 * - `deny-overrides`   - any deny wins; otherwise first allow wins.
 * - `allow-overrides`  - any allow wins; otherwise first deny wins.
 * - `first-match`      - highest-priority match wins; ties resolved by source order.
 * - `highest-priority` - identical to `first-match`: same ranking, same source-order tie-break.
 *
 * NOTE: source order is `policy.rules` order, and two equal-priority rules of opposing effect make the verdict depend
 * on it.
 */
export const combiners: Record<AccessControl.CombiningAlgorithm, Evaluate.Combiner> = {
  'deny-overrides': (matched, defaultEffect) => overrideVote(matched, 'deny', 'allow', defaultEffect),

  'allow-overrides': (matched, defaultEffect) => overrideVote(matched, 'allow', 'deny', defaultEffect),

  'first-match': (matched, defaultEffect) => {
    const first = topByPriority(matched)
    if (!first) return { effect: defaultEffect, reason: `No matching rules. Defaulted to ${defaultEffect}` }
    return {
      rule: first.rule,
      effect: first.effect,
      reason: `First match: rule "${first.rule.id}" (${first.effect})`,
    }
  },

  'highest-priority': (matched, defaultEffect) => {
    const top = topByPriority(matched)
    if (!top) return { effect: defaultEffect, reason: `No matching rules. Defaulted to ${defaultEffect}` }
    return {
      rule: top.rule,
      effect: top.effect,
      reason: `Highest priority: rule "${top.rule.id}" (p=${top.rule.priority})`,
    }
  },
}

/**
 * Whether `value` names one of {@link combiners}.
 * SECURITY: own keys only: an inherited `constructor` is a function too, and answered a decision with no `effect` at all.
 * Text only, since as a property name the list `['deny-overrides']` reads as `deny-overrides`, while each comparison
 * with a name says it is another algorithm: a deny then lost to an allow of higher priority.
 */
export function isAlgorithm(value: unknown): value is AccessControl.CombiningAlgorithm {
  return typeof value === 'string' && Object.hasOwn(combiners, value)
}

/**
 * Whether a pattern matches more than its own literal value (`'*'`, `'foo:*'`, `'foo.*'`).
 * Such a pattern cannot use the literal-keyed `byActionResource` map and goes to a wildcard bucket instead.
 */
function isExpansivePattern(p: string): boolean {
  return p.includes('*')
}

/** A cached rule index, with what it was built for and the steps of the rules' patterns. */
export interface IIndexedPolicy {
  readonly algorithm: AccessControl.CombiningAlgorithm
  readonly id: string
  readonly index: Evaluate.IPolicyRuleIndex
  readonly length: number
  /** {@link policyPatternSteps} of the rules, read with the index so the fast path pays no second lookup. */
  readonly patternSteps: number
}

/**
 * Cached rule indexes, keyed on the `rules` array so a replaced array cannot serve a stale index, and weak so an
 * index dies with its rules. `length` and `algorithm` are stored alongside, so an append invalidates too, and so is the
 * policy `id`, on which whether a rule that throws abstains depends.
 */
const indexCache = new WeakMap<readonly AccessControl.IRule[], IIndexedPolicy>()

/** Push `entry` onto `map.get(key)`, creating the bucket on first use. */
export function addToBucket<TKey, TEntry>(map: Map<TKey, TEntry[]>, key: TKey, entry: TEntry): void {
  const bucket = map.get(key)
  if (bucket) bucket.push(entry)
  else map.set(key, [entry])
}

/**
 * Pushes `entry` into the two-level action -> resource bucket map.
 * SECURITY: nested maps, not a joined `` `${a}\0${r}` `` key - literal buckets skip the shape check, so a
 * non-injective key lets a rule fire for an unrelated request.
 */
function addToPairBucket(
  map: Map<string, Map<string, Evaluate.IIndexedRule[]>>,
  action: string,
  resource: string,
  entry: Evaluate.IIndexedRule,
): void {
  let byResource = map.get(action)
  if (!byResource) {
    byResource = new Map()
    map.set(action, byResource)
  }
  addToBucket(byResource, resource, entry)
}

/** The two algorithms that rank by `rule.priority`; the other two never read it, so a bad one cannot reach them. */
export function ranksByPriority(algorithm: AccessControl.CombiningAlgorithm): boolean {
  return algorithm === 'first-match' || algorithm === 'highest-priority'
}

/** Whether `value` is an `IRule.effect` the evaluators can act on; an unvalidated row may carry anything. */
export function isRuleEffect(value: unknown): value is AccessControl.Effect {
  return value === 'allow' || value === 'deny'
}

/** The steps of each rule list's literal `matches` patterns, judged once while its length holds. */
const patternStepsCache = new WeakMap<object, { readonly length: number; readonly steps: number }>()

/** The steps the literal `matches` patterns of `policy` take together on one value; see `rulesPatternSteps`. */
export function policyPatternSteps(policy: AccessControl.IPolicy): number {
  const rules: unknown = policy.rules
  if (!Array.isArray(rules)) return 0
  const held = patternStepsCache.get(rules)
  if (held !== undefined && held.length === rules.length) return held.steps
  const steps = rulesPatternSteps(rules)
  patternStepsCache.set(rules, { length: rules.length, steps })
  return steps
}

/**
 * The steps the patterns of the policies the check under way has read take together; `undefined` outside a check of
 * many policies, as for one policy evaluated alone.
 * NOTE: evaluation is synchronous, so a check sets this and puts back the one it found; see {@link openPatternBudget}.
 */
let checkPatternSteps: number | undefined

/** Starts the pattern budget of one check over many policies; returns the one it replaces, for {@link closePatternBudget}. */
export function openPatternBudget(): number | undefined {
  const outer = checkPatternSteps
  checkPatternSteps = 0
  return outer
}

/** Ends the pattern budget {@link openPatternBudget} started, putting back the one it replaced. */
export function closePatternBudget(outer: number | undefined): void {
  checkPatternSteps = outer
}

/**
 * Charges an applicable policy's literal `matches` patterns to the check under way, and throws when they would take it
 * past {@link MAX_REGEX_STEPS}, the most one pattern may take.
 * SECURITY: each pattern is held under that limit alone, so ten near copies of `foo.*bar.*baz`, in one policy or
 * spread over many, cost a second of CPU on every check. A save refuses a policy past it, and a stored one is still
 * read, so here such a policy is Indeterminate before any of its patterns runs: the deny it holds, or the default
 * effect. The policy built from the roles is charged for the grants the check holds instead, as the table reads
 * them; see {@link heldGrantsRefusal}.
 * @throws `IAM_POLICY_COMPILE_FAILED`, naming the policy.
 */
export function chargePatternSteps(policy: AccessControl.IPolicy): void {
  const refused = patternStepsRefusal(policy)
  if (refused === undefined) return
  throwIamError('IAM_POLICY_COMPILE_FAILED', {
    policyId: typeof policy.id === 'string' ? policy.id : '<unnamed>',
    detail: refused,
  })
}

/** {@link chargePatternSteps}, answering why it refuses `policy` instead of throwing; it charges the check when not. */
export function patternStepsRefusal(policy: AccessControl.IPolicy): string | undefined {
  const steps = policyPatternSteps(policy)
  if (steps === 0 || isRbacPolicyToOrderLast(policy.id, policy.rules)) return undefined
  const spent = checkPatternSteps ?? 0
  if (spent + steps > MAX_REGEX_STEPS) {
    const together =
      spent === 0 ? 'its "matches" patterns take' : 'with the policies this check read before it, they take'
    return `${together} more than ${MAX_REGEX_STEPS} steps together on a ${MAX_REGEX_INPUT_LENGTH}-character value, the most one check may spend on them`
  }
  if (checkPatternSteps !== undefined) checkPatternSteps = spent + steps
  return undefined
}

/**
 * The share of the pattern budget of one role permission: the steps the literal `matches` patterns of its conditions
 * take, counted once a check however many of the roles held pass the permission on. The compiled table and the roles'
 * policy each keep one for each permission's conditions; see {@link heldGrantsRefusal}. What the conditions answered
 * is kept too, so they run once a check as they are charged once; see {@link sharedConditionsHold}.
 */
export interface IHeldGrantSteps {
  readonly steps: number
  /** The last count of {@link nextHeldGrantCount} that counted it. */
  countedBy: number
  /** The last count of {@link nextHeldGrantCount} whose check ran the conditions; `held` and `error` are its answer. */
  ranBy: number
  /** Whether the conditions held, when they answered. */
  held: boolean
  /** Whether the conditions threw `error` rather than answer. */
  failed: boolean
  error: unknown
}

/** A new {@link IHeldGrantSteps} of `steps`, of one shape for all. */
export function heldGrantShare(steps: number): IHeldGrantSteps {
  return { countedBy: 0, error: undefined, failed: false, held: false, ranBy: 0, steps }
}

/**
 * What `group`, the conditions of a role permission whose share is `share`, answer for the check counted `count`, at
 * `depth`: run once that check, and the answer, or the error, kept for every other grant or rule that shares them.
 * SECURITY: the share is charged once a check, however many held roles pass the permission on, so it must run once.
 * Unshared, an inherited role ran its patterns once for each role held that passes it on, and a conditions object two
 * permissions share once for each. A kept `false` or a kept error can only lose access, as role permissions are
 * allow-only, and a kept `true` allowed already.
 * PERF: no allocation; a share is made when the roles are compiled.
 */
export function sharedConditionsHold(
  share: IHeldGrantSteps,
  count: number,
  request: IamRequest.IAccessRequest,
  group: AccessControl.IConditionGroup,
  depth: number,
  caches: { regex?: Map<string, RegExp>; path?: Map<string, string[] | null> } | undefined,
): boolean {
  if (count !== 0 && share.ranBy === count) {
    if (share.failed) throw share.error
    return share.held
  }
  let held: boolean
  try {
    held = evalConditionGroup(request, group, depth, caches)
  } catch (err) {
    share.ranBy = count
    share.failed = true
    share.error = err
    throw err
  }
  share.ranBy = count
  share.failed = false
  share.error = undefined
  share.held = held
  return held
}

/** Numbers the counts of the grants a check holds, for {@link IHeldGrantSteps.countedBy}. */
let heldGrantCounts = 0

/** A number for one count of the grants a check holds, which no count before it had. */
export function nextHeldGrantCount(): number {
  return ++heldGrantCounts
}

/**
 * What each rule of the roles' policy was made from: the conditions of the role permission, as the role holds them,
 * which every role that passes the permission on shares. See {@link markHeldGrantKey}.
 */
const heldGrantKeys = new WeakMap<AccessControl.IRule, object>()

/**
 * Notes that `rule`, a rule of the roles' policy, was made from the permission whose conditions are `key`, as the
 * role holds them. The engine notes it before it copies the rule's conditions, as the compiled table keys a grant's
 * share by the same object; see {@link IHeldGrantSteps}.
 */
export function markHeldGrantKey(rule: AccessControl.IRule, key: object): void {
  heldGrantKeys.set(rule, key)
}

/** The conditions of the permission `rule` was made from, where `rolesToPolicy` puts them, if they are an object. */
function permissionConditionsOf(rule: AccessControl.IRule): object | undefined {
  try {
    const all: unknown = (rule.conditions as { all?: unknown } | undefined)?.all
    const own: unknown = Array.isArray(all) && all.length === 2 ? all[1] : undefined
    return typeof own === 'object' && own !== null ? own : undefined
  } catch {
    return undefined
  }
}

/** The {@link IHeldGrantSteps} of each rule of a roles' policy, `undefined` for one without a pattern, by rule list. */
const heldGrantShares = new WeakMap<object, { length: number; shares: readonly (IHeldGrantSteps | undefined)[] }>()

/** {@link heldGrantShares} of `rules`, made the first time it is asked for. */
function sharesOf(rules: readonly AccessControl.IRule[]): readonly (IHeldGrantSteps | undefined)[] {
  const held = heldGrantShares.get(rules)
  if (held !== undefined && held.length === rules.length) return held.shares
  const byKey = new Map<object, IHeldGrantSteps>()
  const shares: (IHeldGrantSteps | undefined)[] = []
  for (let i = 0; i < rules.length; i++) {
    const rule = rules[i] as AccessControl.IRule
    const steps = rulesPatternSteps([rule])
    if (steps === 0) {
      shares.push(undefined)
      continue
    }
    const key = heldGrantKeys.get(rule) ?? permissionConditionsOf(rule) ?? rule
    let share = byKey.get(key)
    if (share === undefined) {
      share = heldGrantShare(steps)
      byKey.set(key, share)
    }
    shares.push(share)
  }
  heldGrantShares.set(rules, { length: rules.length, shares })
  return shares
}

/**
 * Whether the check holds the grant `rule` makes, as far as its roles and its scope say: the base group
 * `rolesToPolicy` puts first. A rule of another shape is counted.
 */
function baseHolds(
  rule: AccessControl.IRule,
  request: IamRequest.IAccessRequest,
  caches: { regex?: Map<string, RegExp>; path?: Map<string, string[] | null> } | undefined,
): boolean {
  let base: unknown
  try {
    const all: unknown = (rule.conditions as { all?: unknown } | undefined)?.all
    if (!Array.isArray(all) || all.length !== 2) return true
    base = all[0]
  } catch {
    return true
  }
  try {
    return evalConditionGroup(request, base as AccessControl.IConditionGroup, 1, caches)
  } catch {
    // The rule abstains on the same throw, before any pattern of it runs.
    return false
  }
}

/**
 * A count of {@link nextHeldGrantCount} for one read of `policy` when it is the roles' policy and holds a pattern,
 * which {@link heldGrantsGate} and {@link heldRuleApplies} are handed; `0` for any other policy.
 * PERF: another policy costs a comparison; the roles' policy without a pattern, a cached lookup.
 */
export function heldGrantsCount(policy: AccessControl.IPolicy): number {
  if (policy.id !== IAM_RBAC_POLICY_ID || policyPatternSteps(policy) === 0) return 0
  return isRbacPolicyToOrderLast(policy.id, policy.rules) ? nextHeldGrantCount() : 0
}

/**
 * Why the rules of `policy`, the roles' policy read under `count` of {@link heldGrantsCount}, that hold a pattern
 * abstain, or `undefined` when they do not, the grants charged then; see {@link heldGrantsRefusal}. `evaluatePolicy`
 * and `explain()`'s trace both ask here, and skip the rules {@link heldGrantRefused} names, so the two cannot drift.
 */
export function heldGrantsGate(
  policy: AccessControl.IPolicy,
  count: number,
  request: IamRequest.IAccessRequest,
  caches?: { regex?: Map<string, RegExp>; path?: Map<string, string[] | null> },
): string | undefined {
  return count === 0 ? undefined : heldGrantsRefusal(policy, count, request, caches)
}

/** Whether rule `i` of `policy` abstains, as {@link heldGrantsGate} answered `refused`: it holds a pattern. */
export function heldGrantRefused(policy: AccessControl.IPolicy, i: number, refused: string | undefined): boolean {
  return refused !== undefined && sharesOf(policy.rules)[i] !== undefined
}

/** The {@link IHeldGrantSteps} of rule `i` of `policy`, the roles' policy, or `undefined` for one with no pattern. */
export function heldGrantShareOf(policy: AccessControl.IPolicy, i: number): IHeldGrantSteps | undefined {
  return sharesOf(policy.rules)[i]
}

/**
 * {@link ruleApplies} for `rule`, a rule of the roles' policy whose share is `share`, read under `count` of
 * {@link heldGrantsCount}: the role and scope tests `rolesToPolicy` puts first, then the permission's own conditions
 * through {@link sharedConditionsHold}, so a permission that several held roles pass on runs once. A rule of another
 * shape is read whole, as `ruleApplies` reads it.
 * NOTE: `evalConditionGroup` reads `{ all: [base, own] }` at depth `0` so: the key, each item by index, each a group at
 * depth `1`, stopping at the first that does not hold. This reads it the same way.
 */
export function heldRuleApplies(
  rule: AccessControl.IRule,
  share: IHeldGrantSteps,
  count: number,
  request: IamRequest.IAccessRequest,
  caches?: { regex?: Map<string, RegExp>; path?: Map<string, string[] | null> },
): boolean {
  if (!ruleTargetsMatch(rule, request)) return false
  const group: unknown = rule.conditions
  if (typeof group !== 'object' || group === null || groupKeyOf(group) !== 'all') {
    return evalConditionGroup(request, rule.conditions, 0, caches)
  }
  const all: unknown = (group as { all?: unknown }).all
  if (!Array.isArray(all) || all.length !== 2) return evalConditionGroup(request, rule.conditions, 0, caches)
  const base: unknown = all[0]
  const own: unknown = all[1]
  if (!isGroupItem(base) || !isGroupItem(own)) return evalConditionGroup(request, rule.conditions, 0, caches)
  if (!evalConditionGroup(request, base, 1, caches)) return false
  return sharedConditionsHold(share, count, request, own, 1, caches)
}

/** Whether `item`, an item of a condition list, is a group, as `evalConditionGroup` tells one from a leaf. */
function isGroupItem(item: unknown): item is AccessControl.IConditionGroup {
  return typeof item === 'object' && item !== null && !isCondition(item as AccessControl.IConditionGroup)
}

/**
 * Charges the patterns of the role permissions the check holds, of `policy`, the roles' policy, to the check under
 * way, and answers why it refuses them when they would take it past {@link MAX_REGEX_STEPS}; nothing is charged then.
 * A permission counts when the request is its action and resource, a role the subject holds has it or inherits it, and
 * the scope is one where it holds; each counts once, however many of those roles pass it on, as it runs once.
 * SECURITY: each role is held to the limit when it is saved, but a subject that holds many ran the patterns of all of
 * them, so two roles each just under it cost twice what one check may spend. Past the budget, each rule of the policy
 * whose conditions hold a pattern abstains, which can only lose access, as role permissions are allow-only. The
 * compiled table counts the same grants, at the same place, as `heldGrantsStepsRefusal`.
 */
function heldGrantsRefusal(
  policy: AccessControl.IPolicy,
  count: number,
  request: IamRequest.IAccessRequest,
  caches: { regex?: Map<string, RegExp>; path?: Map<string, string[] | null> } | undefined,
): string | undefined {
  const rules = policy.rules
  const shares = sharesOf(rules)
  let steps = 0
  for (let i = 0; i < rules.length; i++) {
    const share = shares[i]
    if (share === undefined || share.countedBy === count) continue
    const rule = rules[i] as AccessControl.IRule
    if (!ruleTargetsMatch(rule, request) || !baseHolds(rule, request, caches)) continue
    share.countedBy = count
    steps += share.steps
  }
  return heldGrantsStepsRefusal(steps)
}

/**
 * Charges `steps`, the patterns of the role permissions a check holds, to the check under way, and answers why it
 * refuses them when they would take it past {@link MAX_REGEX_STEPS}; nothing is charged then. See
 * {@link heldGrantsRefusal}.
 */
export function heldGrantsStepsRefusal(steps: number): string | undefined {
  if (steps === 0) return undefined
  const spent = checkPatternSteps ?? 0
  if (spent + steps > MAX_REGEX_STEPS) {
    const together =
      spent === 0
        ? 'the "matches" patterns of the role permissions it holds take'
        : 'with the policies this check read before them, the "matches" patterns of the role permissions it holds take'
    return `${together} more than ${MAX_REGEX_STEPS} steps together on a ${MAX_REGEX_INPUT_LENGTH}-character value, the most one check may spend on them; those permissions abstain`
  }
  if (checkPatternSteps !== undefined) checkPatternSteps = spent + steps
  return undefined
}

/** What the roles' policy is reported with when {@link heldGrantsRefusal} refuses, for `detail`, the reason. */
export function heldGrantsBudgetError(detail: string): Error {
  return fail('IAM_POLICY_COMPILE_FAILED', { detail, policyId: IAM_RBAC_POLICY_ID })
}

/**
 * Whether the fast path hands a policy whose patterns take `steps` to the interpreter: when {@link chargePatternSteps}
 * may throw for it, or a check over many policies is under way, whose budget the interpreter charges.
 * PERF: it takes the steps kept with the rule index ({@link indexedPolicy}), so a policy with no pattern costs one
 * comparison.
 */
export function patternsNeedInterpreter(steps: number): boolean {
  return steps > 0 && (checkPatternSteps !== undefined || steps > MAX_REGEX_STEPS)
}

/**
 * Whether the policy carries a deny rule, so failing to evaluate it could hide a deny; used to fail closed.
 * A row with no `rules` array can hide nothing and stays skippable.
 * SECURITY: anything that is not `'allow'` counts, so a mistyped deny still makes the policy fail closed.
 */
export function policyHasDenyRule(policy: AccessControl.IPolicy): boolean {
  return Array.isArray(policy.rules) && policy.rules.some((r) => r.effect !== 'allow')
}

/**
 * Priority for ranking under `first-match` / `highest-priority`; the other two algorithms never call it.
 * SECURITY: a non-finite priority on an unvalidated row is Indeterminate. Ranking it as `0` made a deny lose to
 * any allow with a positive priority, which is the same outcome as dropping the deny.
 */
export function rulePriority(rule: { readonly priority: number }): number {
  if (!Number.isFinite(rule.priority)) {
    throwIamError('IAM_EVALUATE_RULE_PRIORITY_INVALID', { priority: rule.priority })
  }
  return rule.priority
}

/**
 * Whether the conditions must go through `evalConditionGroup` rather than read as an unconditional match.
 * SECURITY: a group that can never match, and an absent or non-object one, belong here too; skipping either
 * would make the fast path honour a rule the interpreter refuses.
 */
function needsConditionEval(c: AccessControl.IConditionGroup | undefined): boolean {
  return !matchesUnconditionally(c)
}

/** Whether evaluating one condition can throw: see {@link conditionsMayThrow}. */
function conditionMayThrow(condition: object): boolean {
  if (leafHasForeignKey(condition)) return true
  const field = Reflect.get(condition, 'field')
  const operator = Reflect.get(condition, 'operator')
  if (typeof field !== 'string' || !isOperator(operator)) return true
  // `matches` can throw on an oversized input or a refused pattern whatever its operand looks like.
  if (operator === 'matches') return true
  if (VALUELESS_OPERATORS.has(operator)) return false
  const value = Reflect.get(condition, 'value')
  if (typeof value === 'string' && value.startsWith('$')) return true
  const expected = OPERAND_TYPES.get(operator)
  return value === undefined || expected === undefined || !operandHasType(expected, value)
}

/**
 * Whether evaluating a rule's conditions can throw, so that the policy is handed to the interpreter.
 * SECURITY: goes through them as `evalConditionGroup` does, and covers every throw site there and in `evalCondition`
 * that the rule itself can cause. Missing one would answer a rule the interpreter throws on; one too many only costs a
 * delegation. A field of a type its operator cannot compare throws too, which no index can know. The fast path is safe
 * from that because it stops early only at a deny, and the interpreter answers such a throw in that policy with a deny.
 */
function conditionsMayThrow(group: unknown, depth = 0): boolean {
  if (depth >= MAX_CONDITION_DEPTH || group === null || typeof group !== 'object') return true
  const key = groupKeyOf(group)
  if (key === null) return true
  if (key === '') return Object.keys(group).length !== 0
  const items: unknown = Reflect.get(group, key)
  if (!Array.isArray(items)) return true
  // By index, as `evalConditionGroup` reads the list: a hole is `undefined`, which throws there.
  for (let i = 0; i < items.length; i++) {
    const item: unknown = items[i]
    const isLeaf = item !== null && typeof item === 'object' && definesKey(item, 'field')
    if (isLeaf ? conditionMayThrow(item) : conditionsMayThrow(item, depth + 1)) return true
  }
  return false
}

/**
 * How many entries {@link indexPolicy} files for a policy: one for each rule, and for a rule that names its actions and
 * resources, one for each action and each pair of them; for a rule with a wildcard on one side, one for each name on
 * the other side.
 * PERF: counted before a policy is indexed, against `IAM_MAX_TABLE_PAIRS`. Keep it in step with `indexPolicy`.
 */
export function indexEntriesOf(policy: AccessControl.IPolicy): number {
  let entries = 0
  for (const rule of policy.rules) {
    const actions = new Set<string>(rule.actions).size
    const resources = new Set<string>(rule.resources).size
    const wildAction = rule.actions.some(isExpansivePattern)
    const wildResource = rule.resources.some(isExpansivePattern)
    entries += 1
    if (wildAction && wildResource) continue
    if (wildResource) entries += actions
    else if (wildAction) entries += resources
    else entries += actions + actions * resources
  }
  return entries
}

/**
 * Builds, or retrieves from cache, the {@link Evaluate.IPolicyRuleIndex} for a policy.
 * SECURITY: the index of one rules array under another policy id is built again. Under `__rbac__` a rule that throws
 * abstains, so `mayThrow` hands its policy to the interpreter, and the index the same rules got under another id threw
 * on the fast path where the interpreter skipped the grant.
 */
export function indexPolicy(policy: AccessControl.IPolicy): Evaluate.IPolicyRuleIndex {
  return indexedPolicy(policy).index
}

/** {@link indexPolicy}, with the steps of the policy's patterns kept beside the index. */
export function indexedPolicy(policy: AccessControl.IPolicy): IIndexedPolicy {
  const rules = policy.rules
  const cached = indexCache.get(rules)
  if (cached && cached.length === rules.length && cached.algorithm === policy.algorithm && cached.id === policy.id) {
    return cached
  }
  const entry: IIndexedPolicy = {
    algorithm: policy.algorithm,
    id: policy.id,
    index: buildPolicyIndex(policy),
    length: rules.length,
    patternSteps: policyPatternSteps(policy),
  }
  indexCache.set(rules, entry)
  return entry
}

/**
 * A new {@link Evaluate.IPolicyRuleIndex} for a policy, which no cache holds: `iamIndexPolicy` hands this one out.
 * SECURITY: it handed out the cached index, whose maps a caller could change, and the fast path then answered from
 * them: clearing a bucket that held a deny turned it into an allow.
 */
export function buildPolicyIndex(policy: AccessControl.IPolicy): Evaluate.IPolicyRuleIndex {
  const byActionResource = new Map<string, Map<string, Evaluate.IIndexedRule[]>>()
  const byActionWildcardResource = new Map<string, Evaluate.IIndexedRule[]>()
  const byResourceWildcardAction = new Map<string, Evaluate.IIndexedRule[]>()
  const wildcardBoth: Evaluate.IIndexedRule[] = []

  let mayThrow = false
  // SECURITY: the interpreter skips a rule that throws in the allow-only policy built from the roles, and only there
  // (`rulesAbstainOnThrow` in `evaluatePolicy`). A condition can throw from a request field of the wrong type, which no
  // index sees coming, so the fast path threw where the interpreter skipped the grant. Such a policy with a condition
  // goes to the interpreter.
  const abstains = policy.id === IAM_RBAC_POLICY_ID && !policy.rules.some((rule) => rule.effect === 'deny')
  for (const [order, rule] of policy.rules.entries()) {
    const c = rule.conditions
    const hasConditions = needsConditionEval(c)
    // An unrecognised effect throws in the interpreter, so the fast path must delegate rather than scan past it.
    // NOTE: a non-finite priority needs no flag here; `evaluatePolicyFast` refuses one before it builds the index.
    // PERF: a rule with no conditions to evaluate cannot throw from them, and the fast path never evaluates them, so
    // only a rule that has some is walked by `conditionsMayThrow`. Each walk reads the keys of every group.
    if (!mayThrow && ((hasConditions && (abstains || conditionsMayThrow(c))) || !isRuleEffect(rule.effect))) {
      mayThrow = true
    }
    const actions = new Set<string>(rule.actions)
    const resources = new Set<string>(rule.resources)
    let hasWildcardAction = false
    for (const a of actions) {
      if (isExpansivePattern(a)) {
        hasWildcardAction = true
        break
      }
    }
    let hasWildcardResource = false
    for (const r of resources) {
      if (isExpansivePattern(r)) {
        hasWildcardResource = true
        break
      }
    }
    const entry: Evaluate.IIndexedRule = {
      rule,
      actions,
      hasConditions,
      order,
    }

    if (hasWildcardAction && hasWildcardResource) {
      // Neither side is literal - nothing to key on, stays a linear scan.
      wildcardBoth.push(entry)
    } else if (hasWildcardResource) {
      // Action is all-literal here, so key on every literal action; a request finds this entry by its exact action.
      for (const a of actions) addToBucket(byActionWildcardResource, a, entry)
    } else if (hasWildcardAction) {
      // Mirror of the above: resource is guaranteed all-literal here.
      for (const r of resources) addToBucket(byResourceWildcardAction, r, entry)
    } else {
      for (const a of actions) {
        for (const r of resources) addToPairBucket(byActionResource, a, r, entry)
      }
    }
  }

  // PERF: pre-compute unconditional exact-match rules, but only when no wildcard rule could override the result.
  const precomputed = new Map<string, Map<string, boolean>>()
  const algo = policy.algorithm
  const hasNoWildcards =
    wildcardBoth.length === 0 && byActionWildcardResource.size === 0 && byResourceWildcardAction.size === 0

  // `highest-priority` ranks identically to `first-match`, so it precomputes too.
  const precomputable =
    algo === 'deny-overrides' || algo === 'allow-overrides' || algo === 'first-match' || algo === 'highest-priority'

  if (hasNoWildcards && precomputable) {
    for (const rule of policy.rules) {
      const c = rule.conditions
      if (needsConditionEval(c)) continue
      if (rule.actions.some(isExpansivePattern) || rule.resources.some(isExpansivePattern)) continue

      for (const a of rule.actions) {
        for (const r of rule.resources) {
          const entries = byActionResource.get(a)?.get(r)
          if (!entries) continue

          // Only when every entry in the bucket is unconditional; otherwise the result depends on the request.
          let allUnconditional = true
          for (const e of entries) {
            const ec = e.rule.conditions
            if (needsConditionEval(ec)) {
              allUnconditional = false
              break
            }
          }
          if (!allUnconditional) continue

          // Simulate combining algorithm
          let result: boolean | undefined
          if (algo === 'deny-overrides') {
            let hasAllow = false
            for (const e of entries) {
              if (e.rule.effect === 'deny') {
                result = false
                break
              }
              if (e.rule.effect === 'allow') hasAllow = true
            }
            if (result === undefined && hasAllow) result = true
          } else if (algo === 'allow-overrides') {
            let hasDeny = false
            for (const e of entries) {
              if (e.rule.effect === 'allow') {
                result = true
                break
              }
              if (e.rule.effect === 'deny') hasDeny = true
            }
            if (result === undefined && hasDeny) result = false
          } else {
            // Entries are appended in `policy.rules` order, so ties break as the interpreter's linear scan does.
            const best = topByPriority(entries)
            if (best) result = best.rule.effect === 'allow'
          }

          if (result !== undefined) {
            let actionMap = precomputed.get(a)
            if (!actionMap) {
              actionMap = new Map()
              precomputed.set(a, actionMap)
            }
            actionMap.set(r, result)
          }
        }
      }
    }
  }

  return {
    byActionResource,
    byActionWildcardResource,
    byResourceWildcardAction,
    wildcardBoth,
    precomputed,
    mayThrow,
  }
}

/**
 * Hooks already reported as throwing, latched per hook so one engine cannot silence another's.
 * SECURITY: the report is reachable per policy per request on an attacker-controlled path, so repeating it is a
 * log flood; a WeakSet, since the key is the operator's own function and must not keep their engine alive.
 */
const _ERROR_HOOK_THREW = new WeakSet<object>()

/**
 * Runs an error-reporting hook so a throw inside it cannot escape; the hook itself keys the warn-once latch.
 * SECURITY: callers sit inside the Indeterminate catch, so a throwing hook would unwind the vote it reports. A hook
 * that is no function is passed over, so that neither calling it nor latching it can throw there either.
 * @param hook - The operator's reporter, or `undefined` when none is wired.
 * @param err - Whatever was thrown; normalised to an `Error` for the hook.
 * @param policy - The policy the throw came from.
 */
export function safeErrorReport(
  hook: ((err: Error, policy: AccessControl.IPolicy) => void) | undefined,
  err: unknown,
  policy: AccessControl.IPolicy,
): void {
  if (typeof hook !== 'function') return
  try {
    hook(toError(err), policy)
  } catch (hookErr) {
    if (_ERROR_HOOK_THREW.has(hook)) return
    _ERROR_HOOK_THREW.add(hook)
    try {
      console.error(
        '[@gentleduck/iam:evaluate] an error-reporting hook threw - swallowed to preserve the decision. ' +
          'This is reported once per hook; the hook is still broken.',
        hookErr,
      )
    } catch {
      /* last-resort: give up logging; the decision matters more than diagnostics */
    }
  }
}
