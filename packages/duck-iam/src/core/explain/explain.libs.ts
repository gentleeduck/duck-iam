import { evalConditionGroup } from '../conditions/conditions'
import {
  evalCondition,
  isCondition,
  MAX_REGEX_STEPS,
  operandOf,
  refuseConditionItem,
} from '../conditions/conditions.libs'
import { toErrorMessage, toErrorText } from '../errors/normalize'
import {
  combiners,
  heldGrantRefused,
  heldGrantsCount,
  heldGrantsGate,
  isAlgorithm,
  isRuleEffect,
  patternStepsRefusal,
  policyApplies,
  policyHasDenyRule,
  policyPatternSteps,
  ranksByPriority,
  ruleTargetsMatch,
  targetsProblem,
} from '../evaluate/evaluate.libs'
import { IAM_RBAC_POLICY_ID } from '../rbac/rbac'
import { matchesAction, matchesResource, resolve } from '../resolve'
import { resolveHeld } from '../resolve/resolve'
import type { AccessControl, IamRequest } from '../types'
import type { Explain } from './explain.types'

/** The regex and path caches the engine checks with, so a trace compiles and splits nothing it has not already. */
type Caches = { regex?: Map<string, RegExp>; path?: Map<string, string[] | null> }

/**
 * Trace a single leaf condition, capturing actual vs expected values and the result.
 * NOTE: `result` comes from `evalCondition`, the function the engine decides with, never the raw operator table,
 * which skips refusals. `actual` and `expected` are resolved again only because they are display values.
 */
function traceLeaf(
  req: IamRequest.IAccessRequest,
  cond: AccessControl.ICondition,
  caches?: Caches,
): Explain.ILeafTrace {
  const actual = resolve(req, cond.field, caches)
  const expected = operandOf(req, cond, caches)
  const result = evalCondition(req, cond, caches)
  const leaf: Explain.ILeafTrace = {
    type: 'condition',
    field: cond.field,
    operator: cond.operator,
    expected,
    actual,
    result,
  }
  if (actual !== null) return leaf
  const kind = heldKind(resolveHeld(req, cond.field, caches))
  return kind === undefined ? leaf : { ...leaf, actualKind: kind }
}

/**
 * What a value the request holds is, when it is none a condition compares, so `actual` shows `null` for it: `'Date'`,
 * `'bigint'`, `'an object'` for a record that holds more than plain values, `'a list'`, or the class of an object such
 * as `'Decimal'` or `'Map'`. `undefined` for nothing at all.
 * SECURITY: `actual: null` reads as "the path does not resolve", while the field is there and a condition on it may
 * have thrown or held.
 * NOTE: the class name is read from property descriptors, so no getter of the app runs for it.
 */
function heldKind(value: unknown): string | undefined {
  if (value == null) return undefined
  if (typeof value !== 'object') return typeof value
  if (Array.isArray(value)) return 'a list'
  const tag: string = Object.prototype.toString.call(value)
  if (tag !== '[object Object]') return tag.slice(8, -1)
  const proto: unknown = Object.getPrototypeOf(value)
  if (proto === null || proto === Object.prototype) return 'an object'
  const ctor: unknown = Object.getOwnPropertyDescriptor(proto, 'constructor')?.value
  const name: unknown = typeof ctor === 'function' ? Object.getOwnPropertyDescriptor(ctor, 'name')?.value : undefined
  return typeof name === 'string' && name !== '' ? name : 'an object'
}

/**
 * A group's items, and the key the engine reads them under. `{}` is no conditions, the same as an empty `all`.
 * NOTE: called once `evalConditionGroup` has read the group, so it holds one of the keys, with a list, or none.
 */
function itemsOf(
  group: AccessControl.IConditionGroup,
): [Explain.IGroupTrace['logic'], ReadonlyArray<AccessControl.ICondition | AccessControl.IConditionGroup>] {
  if (group.all !== undefined) return ['all', group.all]
  if (group.any !== undefined) return ['any', group.any]
  if (group.none !== undefined) return ['none', group.none]
  return ['all', []]
}

/**
 * Recursively trace a condition group, producing child traces for each item.
 * SECURITY: `result` is what the engine answers, and what the engine refuses throws the same error here.
 * NOTE: items after the one that settled the group are traced too. The engine never asked those, so one it could not
 * have answered says nothing about the decision and is left out.
 */
function traceGroup(
  req: IamRequest.IAccessRequest,
  group: AccessControl.IConditionGroup,
  depth = 0,
  caches?: Caches,
): Explain.IGroupTrace {
  const result = evalConditionGroup(req, group, depth, caches)
  const [logic, items] = itemsOf(group)
  const children: Explain.Trace[] = []
  // By index, as `evalConditionGroup` reads the list, so a hole is refused here as it is there.
  for (let i = 0; i < items.length; i++) {
    const item = items[i]
    try {
      // SECURITY: refused as `evalConditionGroup` refuses it; `isCondition` throws a bare `TypeError` on a non-object.
      if (item === null || typeof item !== 'object') refuseConditionItem(item)
      children.push(isCondition(item) ? traceLeaf(req, item, caches) : traceGroup(req, item, depth + 1, caches))
    } catch {
      // Left out: see the NOTE above.
    }
  }
  return { type: 'group', logic, result, children }
}

/** Trace a single rule evaluation: action match, resource match, and condition tree. */
function traceRule(rule: AccessControl.IRule, req: IamRequest.IAccessRequest, caches?: Caches): Explain.IRuleTrace {
  const actionMatch = rule.actions.some((a) => matchesAction(a, req.action))

  const resourceMatch = rule.resources.some((r) => matchesResource(r, req.resource.type))

  // `evalConditionGroup` throws on an unknown operator, a non-group `conditions` and an oversized regex input -
  // exactly the cases `explain()` exists for. Record the failure so `tracePolicy` can cast the Indeterminate vote.
  let conditions: Explain.IGroupTrace
  let conditionError: string | undefined
  try {
    conditions = traceGroup(req, rule.conditions, 0, caches)
  } catch (err) {
    conditionError = toErrorMessage(err)
    conditions = { type: 'group', logic: 'all', result: false, children: [] }
  }

  return {
    ruleId: rule.id,
    description: rule.description,
    effect: rule.effect,
    priority: rule.priority,
    actionMatch,
    resourceMatch,
    conditionsMet: conditions.result,
    conditions,
    matched: actionMatch && resourceMatch && conditions.result,
    ...(conditionError === undefined ? {} : { conditionError }),
  }
}

/**
 * The trace of `rule`, a rule of the roles' policy that abstains past the pattern budget of the check, as
 * `heldGrantsGate` answered `refused`: unmatched, its conditions not run, and the refusal as its `conditionError`.
 */
function refusedRuleTrace(
  rule: AccessControl.IRule,
  req: IamRequest.IAccessRequest,
  refused: string,
): Explain.IRuleTrace {
  return {
    ruleId: rule.id,
    description: rule.description,
    effect: rule.effect,
    priority: rule.priority,
    actionMatch: rule.actions.some((a) => matchesAction(a, req.action)),
    resourceMatch: rule.resources.some((r) => matchesResource(r, req.resource.type)),
    conditionsMet: false,
    conditions: { type: 'group', logic: 'all', result: false, children: [] },
    matched: false,
    conditionError: refused,
  }
}

/**
 * The decision path's policy-level refusals, in the order `evaluate` applies them; `undefined` when it would answer.
 * SECURITY: without these the trace reports an allow for a policy the engine refuses, which is what `explain()` is
 * read to understand. Like both evaluators, only for a policy with a rule about this request.
 */
function policyRefusal(policy: AccessControl.IPolicy, matched: readonly AccessControl.IRule[]): string | undefined {
  const targets = targetsProblem(policy)
  if (targets !== undefined) return `targets cannot be read: ${targets}`
  if (!isAlgorithm(policy.algorithm)) {
    return `unknown combining algorithm "${toErrorText(policy.algorithm)}"`
  }
  if (ranksByPriority(policy.algorithm) && policy.rules.some((rule) => !Number.isFinite(rule.priority))) {
    return 'a rule priority is not a finite number'
  }
  const badEffect = matched.find((rule) => !isRuleEffect(rule.effect))
  return badEffect === undefined ? undefined : `unknown effect on rule "${badEffect.id}"`
}

/**
 * The steps the patterns of the policies an explanation traces with no vote have taken; `undefined` outside one, as
 * for a policy traced alone. See {@link openTraceBudget}.
 */
let traceSteps: number | undefined

/** Starts the trace budget of one explanation; returns the one it replaces, for {@link closeTraceBudget}. */
export function openTraceBudget(): number | undefined {
  const outer = traceSteps
  traceSteps = 0
  return outer
}

/** Ends the trace budget {@link openTraceBudget} started, putting back the one it replaced. */
export function closeTraceBudget(outer: number | undefined): void {
  traceSteps = outer
}

/**
 * Whether the rules of a policy that casts no vote may be traced, which runs its literal `matches` patterns: while
 * they and those traced before them stay under {@link MAX_REGEX_STEPS} together. Charges them when they do.
 */
function fitsTraceBudget(policy: AccessControl.IPolicy): boolean {
  const steps = policyPatternSteps(policy)
  if (steps === 0) return true
  const spent = traceSteps ?? 0
  if (spent + steps > MAX_REGEX_STEPS) return false
  if (traceSteps !== undefined) traceSteps = spent + steps
  return true
}

/** The 3 fields every {@link Explain.IPolicyTrace} carries regardless of outcome. */
function policyTraceHeader(
  policy: AccessControl.IPolicy,
): Pick<Explain.IPolicyTrace, 'policyId' | 'policyName' | 'algorithm'> {
  return { policyId: policy.id, policyName: policy.name, algorithm: policy.algorithm }
}

/**
 * Trace a full policy evaluation: target matching, rule traces, and the combining algorithm's result.
 *
 * @param defaultEffect - Effect to record when no rule fires.
 * @param caches - The engine's regex and path caches; left out, the process-wide ones.
 * @returns An {@link Explain.IPolicyTrace} describing the policy's outcome.
 */
export function tracePolicy(
  policy: AccessControl.IPolicy,
  req: IamRequest.IAccessRequest,
  defaultEffect: AccessControl.Effect,
  caches?: Caches,
): Explain.IPolicyTrace {
  const targetMatch = policyApplies(policy, req)
  let heldRefused: string | undefined

  // SECURITY: NotApplicable, with `evaluatePolicy`'s own reasons. Reported as a vote of the default effect, the roles'
  // policy read "deny" on a request it let another policy allow.
  if (!targetMatch) {
    return {
      ...policyTraceHeader(policy),
      targetMatch: false,
      applicable: false,
      rules: [],
      result: defaultEffect,
      reason: `Policy "${policy.id}" targets do not match. Not applicable.`,
    }
  }

  // SECURITY: charged where `evaluatePolicy` charges it, after both NotApplicable tests and before any pattern runs, so
  // the two refuse the same policies. Refused, no rule is traced, since tracing runs the patterns.
  if (!policy.rules.some((rule) => ruleTargetsMatch(rule, req))) {
    // No rule is about this request, so the policy casts no vote and the check's budget is not charged. Its rules are
    // still traced, against a budget of the explanation's own, and left out past it.
    if (!fitsTraceBudget(policy)) {
      return {
        ...policyTraceHeader(policy),
        targetMatch: true,
        applicable: false,
        rules: [],
        result: defaultEffect,
        reason: `Policy "${policy.id}" has no rule for this action/resource. Not applicable.`,
      }
    }
  } else {
    const refused = patternStepsRefusal(policy)
    if (refused !== undefined) {
      const hasDeny = policyHasDenyRule(policy)
      return {
        ...policyTraceHeader(policy),
        targetMatch: true,
        rules: [],
        result: hasDeny ? 'deny' : defaultEffect,
        reason: hasDeny
          ? `Policy evaluation error: ${refused} - denied (indeterminate)`
          : `Policy evaluation error: ${refused} - defaulted to ${defaultEffect} (indeterminate)`,
      }
    }
    // SECURITY: the roles' policy is charged for the grants the check holds where `evaluatePolicy` charges it, through
    // the same gate. Past the budget each of its rules with a pattern abstains there, so it is not traced here, which
    // would run the patterns, and would show a grant matching that `authorize()` refused.
    heldRefused = heldGrantsGate(policy, heldGrantsCount(policy), req, caches)
  }

  const ruleTraces = policy.rules.map((rule, i) =>
    heldRefused !== undefined && heldGrantRefused(policy, i, heldRefused)
      ? refusedRuleTrace(rule, req, heldRefused)
      : traceRule(rule, req, caches),
  )
  // No rule is about this request, so the policy has no say in it, and nothing else about it is looked at.
  if (!ruleTraces.some((r) => r.actionMatch && r.resourceMatch)) {
    return {
      ...policyTraceHeader(policy),
      targetMatch: true,
      applicable: false,
      rules: ruleTraces,
      result: defaultEffect,
      reason: `Policy "${policy.id}" has no rule for this action/resource. Not applicable.`,
    }
  }
  const matched = policy.rules.filter((_, i) => ruleTraces[i]?.matched)

  // SECURITY: a rule that threw, or a policy the decision path refuses, is Indeterminate rather than "did not
  // match"; combining the survivors would report an allow the decision path never gives. Uses `evaluate`'s own
  // `policyHasDenyRule` so the two cannot drift.
  // Only a rule whose targets match: `ruleApplies` never evaluates the conditions of one that does not, so an
  // unrelated rule's throwing condition must not poison the policy here either. The allow-only RBAC union lets a
  // throwing rule abstain, as `evaluatePolicy` does, since skipping one there can only lose access.
  const abstainOnThrow = policy.id === IAM_RBAC_POLICY_ID && !policyHasDenyRule(policy)
  const threw =
    !abstainOnThrow && ruleTraces.some((r) => r.conditionError !== undefined && r.actionMatch && r.resourceMatch)
  const cause = threw ? undefined : policyRefusal(policy, matched)
  if (threw || cause !== undefined) {
    const hasDeny = policyHasDenyRule(policy)
    const detail = cause === undefined ? '' : `: ${cause}`
    return {
      ...policyTraceHeader(policy),
      targetMatch: true,
      rules: ruleTraces,
      result: hasDeny ? 'deny' : defaultEffect,
      reason: hasDeny
        ? `Policy evaluation error${detail} - denied (indeterminate)`
        : `Policy evaluation error${detail} - defaulted to ${defaultEffect} (indeterminate)`,
    }
  }

  // SECURITY: `evaluate`'s own combiner, so the trace cannot name another rule than the one that decided.
  const { effect, reason, rule } = combiners[policy.algorithm](
    matched.map((rule) => ({ rule, effect: rule.effect })),
    defaultEffect,
  )

  return {
    ...policyTraceHeader(policy),
    targetMatch: true,
    rules: ruleTraces,
    result: effect,
    reason,
    decidingRuleId: rule?.id,
    decidingRule: rule,
  }
}
